import type { IncomingMessage, Server as HttpServer } from "node:http";
import { WebSocketServer, WebSocket } from "ws";
import { decodeAccessToken, tokenStore } from "./security.js";

class RealtimeManager {
  private connections = new Map<number, Set<WebSocket>>();

  connect(ws: WebSocket, userId: number): void {
    let set = this.connections.get(userId);
    if (!set) {
      set = new Set();
      this.connections.set(userId, set);
    }
    set.add(ws);
  }

  disconnect(ws: WebSocket, userId: number): void {
    const set = this.connections.get(userId);
    if (!set) return;
    set.delete(ws);
    if (set.size === 0) {
      this.connections.delete(userId);
    }
  }

  broadcast(event: { type: string; payload: unknown }): void {
    const data = JSON.stringify(event);
    for (const set of this.connections.values()) {
      for (const ws of set) {
        if (ws.readyState === WebSocket.OPEN) {
          ws.send(data);
        }
      }
    }
  }

  sendToUser(userId: number, event: { type: string; payload: unknown }): void {
    const set = this.connections.get(userId);
    if (!set) return;
    const data = JSON.stringify(event);
    for (const ws of set) {
      if (ws.readyState === WebSocket.OPEN) {
        ws.send(data);
      }
    }
  }
}

export const realtimeManager = new RealtimeManager();

export function attachWebSocketServer(httpServer: HttpServer): WebSocketServer {
  const wss = new WebSocketServer({ noServer: true });

  httpServer.on("upgrade", (req: IncomingMessage, socket, head) => {
    const urlStr = req.url ?? "/";
    const parsedUrl = new URL(urlStr, "http://localhost");
    if (parsedUrl.pathname !== "/ws/incidents") {
      socket.destroy();
      return;
    }

    const token = parsedUrl.searchParams.get("token");
    if (!token) {
      socket.write("HTTP/1.1 401 Unauthorized\r\n\r\n");
      socket.destroy();
      return;
    }

    let userId: number;
    try {
      const claims = decodeAccessToken(token);
      if (tokenStore.isJtiBlocked(claims.jti)) {
        throw new Error("revoked");
      }
      const revokedSince = tokenStore.userRevokedSince(Number(claims.sub));
      if (revokedSince !== null && claims.iat < revokedSince) {
        throw new Error("revoked");
      }
      userId = Number(claims.sub);
    } catch {
      socket.write("HTTP/1.1 401 Unauthorized\r\n\r\n");
      socket.destroy();
      return;
    }

    wss.handleUpgrade(req, socket, head, (ws) => {
      realtimeManager.connect(ws, userId);
      ws.on("message", (raw) => {
        const msg = raw.toString("utf-8").trim();
        if (msg === "ping") {
          ws.send(
            JSON.stringify({
              type: "pong",
              payload: { ts: new Date().toISOString() },
            }),
          );
        }
      });
      ws.on("close", () => {
        realtimeManager.disconnect(ws, userId);
      });
      ws.on("error", () => {
        realtimeManager.disconnect(ws, userId);
      });
    });
  });

  return wss;
}
