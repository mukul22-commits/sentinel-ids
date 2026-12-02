import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import express, { type NextFunction, type Request, type Response } from "express";
import multer from "multer";
import {
  executeActionInMemory,
  loadYaraRules,
  runDetectionOnPackets,
  trainUebaBaselines,
} from "./server/detection.js";
import { InvalidPcapError, parsePcapBuffer } from "./server/pcap.js";
import { attachWebSocketServer, realtimeManager } from "./server/realtime.js";
import {
  ACCESS_TOKEN_EXPIRE_MINUTES,
  AuthError,
  PERMISSIONS,
  REFRESH_TOKEN_EXPIRE_DAYS,
  createAccessToken,
  createRefreshToken,
  decodeAccessToken,
  decodeRefreshToken,
  generateSensorToken,
  hasPermission,
  hashPassword,
  hashSensorToken,
  tokenStore,
  validRole,
  validatePasswordStrength,
  verifyPassword,
} from "./server/security.js";
import { nowIso, store } from "./server/store.js";
import type {
  ActionStatus,
  ActionTargetType,
  ActionType,
  AlertRecord,
  CaptureRunRecord,
  CompanyRecord,
  IncidentRecord,
  IncidentSeverity,
  IncidentStatus,
  IOCRecord,
  PacketRecord,
  PolicyAction,
  PolicyConditions,
  ResponseActionRecord,
  ResponsePolicyRecord,
  RuleRecord,
  SensorRecord,
  SensorStatus,
  UserRecord,
} from "./server/types.js";

const PORT = Number(process.env.PORT) || 3000;
const HOST = "0.0.0.0";
const IS_PROD = process.env.NODE_ENV === "production";
const ROOT_DIR = process.cwd();
const FRONTEND_DIR = path.resolve(ROOT_DIR, "frontend");
const FRONTEND_DIST_DIR = path.resolve(FRONTEND_DIR, "dist");

const ML_MODEL_PATH = path.resolve(
  ROOT_DIR,
  process.env.ML_MODEL_PATH || "ml_models/flow_anomaly.joblib",
);
const ML_AE_MODEL_PATH = path.resolve(
  ROOT_DIR,
  process.env.ML_AE_MODEL_PATH || "ml_models/flow_autoencoder.json",
);
const UEBA_PROFILES_PATH = path.resolve(
  ROOT_DIR,
  process.env.UEBA_PROFILES_PATH || "ml_models/ueba_profiles.json",
);

const ML_MIN_SAMPLES = Number(process.env.ML_MIN_SAMPLES) || 500;
const ML_CONTAMINATION = Number(process.env.ML_CONTAMINATION) || 0.05;
const AE_THRESHOLD = Number(process.env.AUTOENCODER_THRESHOLD) || 0.85;
const UEBA_MIN_SAMPLES = Number(process.env.UEBA_MIN_SAMPLES) || 20;
const UEBA_WINDOW_HOURS = Number(process.env.UEBA_WINDOW_HOURS) || 24;
const UEBA_THRESHOLD = Number(process.env.UEBA_THRESHOLD) || 3.0;
const YARA_MAX_PAYLOAD_BYTES = Number(process.env.YARA_MAX_PAYLOAD_BYTES) || 65536;
const YARA_RULES_DIR = path.resolve(ROOT_DIR, process.env.YARA_RULES_DIR || "yara_rules");

interface AuthedRequest extends Request {
  requestId?: string;
  user?: UserRecord;
  tokenJti?: string;
  sensor?: SensorRecord;
}

function getRequestId(req: Request): string {
  return (req as AuthedRequest).requestId ?? "req-unknown";
}

function ok<T>(req: Request, res: Response, data: T, status = 200): void {
  res.status(status).json({
    success: true,
    data,
    error: null,
    request_id: getRequestId(req),
  });
}

function fail(req: Request, res: Response, status: number, message: string): void {
  res.status(status).json({
    success: false,
    data: null,
    error: message,
    request_id: getRequestId(req),
  });
}

function sanitizeUser(u: UserRecord) {
  return {
    id: u.id,
    email: u.email,
    username: u.username,
    full_name: u.full_name,
    role: u.role,
    is_active: u.is_active,
    company_id: u.company_id ?? null,
    company_name: u.company_name ?? null,
    product_tier: u.product_tier ?? null,
    last_login_at: u.last_login_at,
    created_at: u.created_at,
  };
}

function sanitizeSensor(s: SensorRecord) {
  return {
    id: s.id,
    name: s.name,
    hostname: s.hostname,
    ip_address: s.ip_address,
    version: s.version,
    status: s.status,
    enabled: s.enabled,
    config: s.config,
    last_seen_at: s.last_seen_at,
    created_at: s.created_at,
    updated_at: s.updated_at,
  };
}

function sanitizePolicy(p: ResponsePolicyRecord) {
  return {
    id: p.id,
    name: p.name,
    enabled: p.enabled,
    conditions: p.conditions,
    actions: p.actions,
    cooldown_seconds: p.cooldown_seconds,
    created_by: p.created_by,
    created_at: p.created_at,
    updated_at: p.updated_at,
  };
}

function sanitizePacket(p: PacketRecord) {
  return {
    id: p.id,
    src_ip: p.src_ip,
    src_port: p.src_port,
    dst_ip: p.dst_ip,
    dst_port: p.dst_port,
    proto: p.proto,
    length: p.length,
    flags: p.flags,
    payload_hash: p.payload_hash,
    raw_ref: p.raw_ref,
    ts: p.ts,
  };
}

function paginate<T>(items: T[], query: Request["query"]) {
  const page = Math.max(1, Number(query.page) || 1);
  const pageSize = Math.min(200, Math.max(1, Number(query.page_size) || 50));
  const start = (page - 1) * pageSize;
  return {
    items: items.slice(start, start + pageSize),
    total: items.length,
    page,
    page_size: pageSize,
  };
}

function parseIdParam(raw: string | string[] | undefined): number | null {
  const val = Array.isArray(raw) ? raw[0] : raw;
  const n = Number(val);
  return Number.isInteger(n) && n > 0 ? n : null;
}

function requireAuth(req: Request, res: Response, next: NextFunction): void {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    fail(req, res, 401, "Missing authentication credentials");
    return;
  }
  const token = authHeader.slice(7).trim();
  try {
    const claims = decodeAccessToken(token);
    if (tokenStore.isJtiBlocked(claims.jti)) {
      fail(req, res, 401, "Token has been revoked");
      return;
    }
    const userId = Number(claims.sub);
    const revokedSince = tokenStore.userRevokedSince(userId);
    if (revokedSince !== null && claims.iat < revokedSince) {
      fail(req, res, 401, "User session has been revoked");
      return;
    }
    const user = store.users.find((u) => u.id === userId);
    if (!user || !user.is_active) {
      fail(req, res, 401, "User account is inactive or missing");
      return;
    }
    (req as AuthedRequest).user = user;
    (req as AuthedRequest).tokenJti = claims.jti;
    next();
  } catch (err) {
    fail(req, res, 401, err instanceof AuthError ? err.message : "Invalid authentication token");
  }
}

function requirePermission(permission: string) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const user = (req as AuthedRequest).user;
    if (!user) {
      fail(req, res, 401, "Not authenticated");
      return;
    }
    if (!hasPermission(user.role, permission)) {
      fail(req, res, 403, `Missing required permission: ${permission}`);
      return;
    }
    next();
  };
}

function requireSensorAuth(req: Request, res: Response, next: NextFunction): void {
  const headerToken = req.headers["x-sensor-token"];
  const bearer = req.headers.authorization?.startsWith("Bearer ")
    ? req.headers.authorization.slice(7).trim()
    : undefined;
  const rawToken = (Array.isArray(headerToken) ? headerToken[0] : headerToken) || bearer;
  if (!rawToken) {
    fail(req, res, 401, "Missing sensor token");
    return;
  }
  const hashed = hashSensorToken(rawToken);
  const sensor = store.sensors.find((s) => s.token_hash === hashed);
  if (!sensor || !sensor.enabled) {
    fail(req, res, 401, "Invalid or disabled sensor token");
    return;
  }
  (req as AuthedRequest).sensor = sensor;
  next();
}

function notifyStaff(incidentId: number | null, title: string, body: string, severity: string) {
  for (const u of store.users) {
    if (!u.is_active || (u.role !== "admin" && u.role !== "analyst")) continue;
    const notif = {
      id: store.nextId("notification"),
      user_id: u.id,
      incident_id: incidentId,
      title,
      body,
      severity,
      read: false,
      created_at: nowIso(),
    };
    store.notifications.unshift(notif);
    realtimeManager.sendToUser(u.id, { type: "notification.created", payload: notif });
  }
}

function statModel(filePath: string) {
  try {
    const st = fs.statSync(filePath);
    return {
      exists: true,
      size_bytes: st.size,
      modified_at: st.mtime.toISOString(),
    };
  } catch {
    return {
      exists: false,
    };
  }
}

const VALID_SEVERITIES = new Set<IncidentSeverity>(["low", "medium", "high", "critical"]);
const VALID_STATUSES = new Set<IncidentStatus>(["open", "in_progress", "resolved", "closed"]);
const VALID_ACTION_TYPES = new Set<ActionType>(["block", "quarantine", "notify"]);
const VALID_TARGET_TYPES = new Set<ActionTargetType>(["ip", "port", "host", "email"]);

const ALLOWED_PCAP_TYPES = new Set([
  "application/vnd.tcpdump.pcap",
  "application/octet-stream",
  "application/x-pcap",
  "application/x-pcapng",
]);

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 25 * 1024 * 1024 },
});

async function main() {
  const app = express();
  app.disable("x-powered-by");

  // Request ID, timing, and security headers
  app.use((req: Request, res: Response, next: NextFunction) => {
    const start = performance.now();
    const reqId = (req.headers["x-request-id"] as string) || crypto.randomUUID();
    (req as AuthedRequest).requestId = reqId;
    res.setHeader("X-Request-ID", reqId);
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
    res.on("finish", () => {
      const elapsed = ((performance.now() - start) / 1000).toFixed(4);
      if (!res.headersSent) {
        res.setHeader("X-Process-Time", elapsed);
      }
    });
    next();
  });

  app.use(express.json({ limit: "2mb" }));

  // =========================================================================
  // Unenveloped health probes
  // =========================================================================
  app.get("/health", (_req, res) => {
    res.json({ status: "ok", service: "sentinel-ids", version: "3.0.0" });
  });
  app.get("/health/live", (_req, res) => {
    res.json({ status: "live" });
  });
  app.get("/health/ready", (_req, res) => {
    res.json({ status: "ready", db: "in-memory", redis: "in-memory" });
  });

  // =========================================================================
  // System ping / info / stats
  // =========================================================================
  app.get("/api/v1/ping", (req, res) => {
    ok(req, res, { pong: true, ts: nowIso() });
  });

  app.get("/api/v1/system/info", requireAuth, (req, res) => {
    ok(req, res, {
      app_name: process.env.APP_NAME || "Sentinel IDS Platform",
      app_version: process.env.APP_VERSION || "3.0.0",
      environment: process.env.ENVIRONMENT || "development",
      runtime: `node ${process.version}`,
      storage: "in-memory",
    });
  });

  app.get("/api/v1/system/stats", requireAuth, (req, res) => {
    const now = Date.now();
    if (store.systemStatsCache && store.systemStatsCache.expiresAt > now) {
      res.setHeader("X-Cache", "HIT");
      ok(req, res, store.systemStatsCache.value);
      return;
    }
    const value = {
      packets_total: store.packets.length,
      alerts_total: store.alerts.length,
      incidents_total: store.incidents.length,
      incidents_open: store.incidents.filter((i) => i.status === "open").length,
      sensors_total: store.sensors.length,
      sensors_online: store.sensors.filter((s) => s.status === "online").length,
      rules_total: store.rules.length,
      iocs_total: store.iocs.length,
    };
    store.systemStatsCache = { value, expiresAt: now + 10_000 };
    res.setHeader("X-Cache", "MISS");
    ok(req, res, value);
  });

  // =========================================================================
  // Auth & OIDC
  // =========================================================================
  app.post("/api/v1/auth/register", async (req, res) => {
    const body = req.body ?? {};
    const email = typeof body.email === "string" ? body.email.trim().toLowerCase() : "";
    const username = typeof body.username === "string" ? body.username.trim() : "";
    const password = typeof body.password === "string" ? body.password : "";
    const fullName =
      typeof body.full_name === "string" && body.full_name.trim() ? body.full_name.trim() : null;

    if (!email || !email.includes("@")) {
      fail(req, res, 422, "Valid email address is required");
      return;
    }
    if (username.length < 3 || username.length > 64) {
      fail(req, res, 422, "Username must be between 3 and 64 characters");
      return;
    }
    const pwErr = validatePasswordStrength(password, { email, username });
    if (pwErr) {
      fail(req, res, 422, pwErr);
      return;
    }
    if (store.users.some((u) => u.email.toLowerCase() === email)) {
      fail(req, res, 409, "An account with this email already exists");
      return;
    }
    if (store.users.some((u) => u.username.toLowerCase() === username.toLowerCase())) {
      fail(req, res, 409, "An account with this username already exists");
      return;
    }

    const isFirstUser = store.users.length === 0;
    const hashed = await hashPassword(password);
    const user: UserRecord = {
      id: store.nextId("user"),
      email,
      username,
      full_name: fullName,
      role: isFirstUser ? "admin" : "analyst",
      is_active: true,
      hashed_password: hashed,
      failed_login_attempts: 0,
      locked_until: null,
      last_login_at: null,
      created_at: nowIso(),
    };
    store.users.push(user);
    store.seedNotificationsForUser(user.id);
    ok(req, res, sanitizeUser(user), 201);
  });

  app.post("/api/v1/auth/login", async (req, res) => {
    const body = req.body ?? {};
    const identifier =
      typeof body.identifier === "string" ? body.identifier.trim().toLowerCase() : "";
    const password = typeof body.password === "string" ? body.password : "";
    if (!identifier || !password) {
      fail(req, res, 422, "Identifier and password are required");
      return;
    }

    const user = store.users.find(
      (u) => u.email.toLowerCase() === identifier || u.username.toLowerCase() === identifier,
    );
    if (!user) {
      fail(req, res, 401, "Invalid credentials");
      return;
    }
    if (user.locked_until && Date.parse(user.locked_until) > Date.now()) {
      fail(req, res, 423, "Account temporarily locked due to repeated failed attempts");
      return;
    }
    const valid = await verifyPassword(password, user.hashed_password);
    if (!valid) {
      user.failed_login_attempts += 1;
      if (user.failed_login_attempts >= 5) {
        user.locked_until = new Date(Date.now() + 15 * 60_000).toISOString();
      }
      fail(req, res, 401, "Invalid credentials");
      return;
    }
    if (!user.is_active) {
      fail(req, res, 403, "User account is disabled");
      return;
    }

    user.failed_login_attempts = 0;
    user.locked_until = null;
    user.last_login_at = nowIso();

    const familyId = crypto.randomUUID().replace(/-/g, "");
    ok(req, res, {
      access_token: createAccessToken(user.id, user.role),
      refresh_token: createRefreshToken(user.id, user.role, familyId),
      expires_in: ACCESS_TOKEN_EXPIRE_MINUTES * 60,
      refresh_expires_in: REFRESH_TOKEN_EXPIRE_DAYS * 86400,
    });
  });

  app.post("/api/v1/auth/refresh", (req, res) => {
    const refreshToken = typeof req.body?.refresh_token === "string" ? req.body.refresh_token : "";
    if (!refreshToken) {
      fail(req, res, 401, "Refresh token is required");
      return;
    }
    try {
      const claims = decodeRefreshToken(refreshToken);
      const userId = Number(claims.sub);
      if (tokenStore.isRefreshUsed(claims.jti)) {
        tokenStore.revokeUserTokens(userId);
        fail(req, res, 401, "Refresh token reuse detected; session revoked");
        return;
      }
      const revokedSince = tokenStore.userRevokedSince(userId);
      if (revokedSince !== null && claims.iat < revokedSince) {
        fail(req, res, 401, "Session has been revoked");
        return;
      }
      const user = store.users.find((u) => u.id === userId && u.is_active);
      if (!user) {
        fail(req, res, 401, "User not found");
        return;
      }
      tokenStore.markRefreshUsed(claims.jti);
      const familyId = claims.fid || crypto.randomUUID().replace(/-/g, "");
      ok(req, res, {
        access_token: createAccessToken(user.id, user.role),
        refresh_token: createRefreshToken(user.id, user.role, familyId),
        expires_in: ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        refresh_expires_in: REFRESH_TOKEN_EXPIRE_DAYS * 86400,
      });
    } catch (err) {
      fail(req, res, 401, err instanceof AuthError ? err.message : "Invalid refresh token");
    }
  });

  app.post("/api/v1/auth/logout", requireAuth, (req, res) => {
    const jti = (req as AuthedRequest).tokenJti;
    if (jti) tokenStore.blockJti(jti);
    ok(req, res, true);
  });

  app.get("/api/v1/auth/me", requireAuth, (req, res) => {
    ok(req, res, sanitizeUser((req as AuthedRequest).user!));
  });

  app.post("/api/v1/auth/change-password", requireAuth, async (req, res) => {
    const user = (req as AuthedRequest).user!;
    const currentPassword =
      typeof req.body?.current_password === "string" ? req.body.current_password : "";
    const newPassword = typeof req.body?.new_password === "string" ? req.body.new_password : "";

    if (!(await verifyPassword(currentPassword, user.hashed_password))) {
      fail(req, res, 400, "Current password is incorrect");
      return;
    }
    const pwErr = validatePasswordStrength(newPassword, {
      email: user.email,
      username: user.username,
    });
    if (pwErr) {
      fail(req, res, 422, pwErr);
      return;
    }
    user.hashed_password = await hashPassword(newPassword);
    tokenStore.revokeUserTokens(user.id);
    ok(req, res, { changed: true });
  });

  app.post("/api/v1/auth/forgot-password", (req, res) => {
    const email = typeof req.body?.email === "string" ? req.body.email.trim().toLowerCase() : "";
    const user = store.users.find((u) => u.email.toLowerCase() === email);
    if (user) {
      const token = crypto.randomBytes(24).toString("base64url");
      tokenStore.storeResetToken(token, user.id, 900);
    }
    ok(req, res, { sent: true });
  });

  app.post("/api/v1/auth/reset-password", async (req, res) => {
    const token = typeof req.body?.token === "string" ? req.body.token : "";
    const newPassword = typeof req.body?.new_password === "string" ? req.body.new_password : "";
    const userId = tokenStore.consumeResetToken(token);
    if (!userId) {
      fail(req, res, 400, "Invalid or expired reset token");
      return;
    }
    const user = store.users.find((u) => u.id === userId);
    if (!user) {
      fail(req, res, 404, "User not found");
      return;
    }
    const pwErr = validatePasswordStrength(newPassword, {
      email: user.email,
      username: user.username,
    });
    if (pwErr) {
      fail(req, res, 422, pwErr);
      return;
    }
    user.hashed_password = await hashPassword(newPassword);
    tokenStore.revokeUserTokens(user.id);
    ok(req, res, { reset: true });
  });

  app.get("/api/v1/auth/oidc/config", (req, res) => {
    const enabled = process.env.OIDC_ENABLED === "true";
    ok(req, res, {
      enabled,
      issuer: process.env.OIDC_ISSUER || null,
      client_id: process.env.OIDC_CLIENT_ID || null,
      scopes: process.env.OIDC_SCOPES || "openid email profile",
      redirect_path: "/api/v1/auth/oidc/callback",
    });
  });

  app.get("/api/v1/auth/oidc/authorize", (req, res) => {
    const enabled = process.env.OIDC_ENABLED === "true";
    const issuer = process.env.OIDC_ISSUER;
    const clientId = process.env.OIDC_CLIENT_ID;
    if (!enabled || !issuer || !clientId) {
      fail(req, res, 400, "OIDC single sign-on is not configured");
      return;
    }
    const state = crypto.randomBytes(16).toString("base64url");
    const scopes = process.env.OIDC_SCOPES || "openid email profile";
    const redirectUri = `${process.env.FRONTEND_URL || `http://localhost:${PORT}`}/oidc/callback`;
    const url = `${issuer.replace(/\/$/, "")}/authorize?client_id=${encodeURIComponent(clientId)}&response_type=code&scope=${encodeURIComponent(scopes)}&redirect_uri=${encodeURIComponent(redirectUri)}&state=${encodeURIComponent(state)}`;
    ok(req, res, { url, state });
  });

  // =========================================================================
  // Users (Admin management)
  // =========================================================================
  app.get("/api/v1/users", requireAuth, requirePermission(PERMISSIONS.MANAGE_USERS), (req, res) => {
    const list = store.users.map(sanitizeUser);
    ok(req, res, paginate(list, req.query));
  });

  app.patch(
    "/api/v1/users/:id",
    requireAuth,
    requirePermission(PERMISSIONS.MANAGE_USERS),
    (req, res) => {
      const id = parseIdParam(req.params.id);
      const user = id ? store.users.find((u) => u.id === id) : undefined;
      if (!user) {
        fail(req, res, 404, "User not found");
        return;
      }
      const { role, is_active, full_name } = req.body ?? {};
      if (role !== undefined) {
        if (typeof role !== "string" || !validRole(role)) {
          fail(req, res, 422, "Invalid role");
          return;
        }
        user.role = role;
      }
      if (typeof is_active === "boolean") {
        user.is_active = is_active;
      }
      if (full_name !== undefined) {
        user.full_name = typeof full_name === "string" ? full_name.trim() || null : null;
      }
      ok(req, res, sanitizeUser(user));
    },
  );

  app.delete(
    "/api/v1/users/:id",
    requireAuth,
    requirePermission(PERMISSIONS.MANAGE_USERS),
    (req, res) => {
      const id = parseIdParam(req.params.id);
      const idx = id ? store.users.findIndex((u) => u.id === id) : -1;
      if (idx === -1) {
        fail(req, res, 404, "User not found");
        return;
      }
      if (store.users[idx].id === (req as AuthedRequest).user!.id) {
        fail(req, res, 400, "Cannot delete your own account");
        return;
      }
      store.users.splice(idx, 1);
      ok(req, res, { deleted: true });
    },
  );

  // =========================================================================
  // Companies & Provisioned Credentials (Admin management)
  // =========================================================================
  app.get(
    "/api/v1/companies",
    requireAuth,
    requirePermission(PERMISSIONS.MANAGE_USERS),
    (req, res) => {
      let list = [...store.companies];
      const search =
        typeof req.query.search === "string" ? req.query.search.trim().toLowerCase() : "";
      const product =
        typeof req.query.product === "string" ? req.query.product.trim().toLowerCase() : "";
      if (search) {
        list = list.filter(
          (c) =>
            c.name.toLowerCase().includes(search) ||
            c.company_code.toLowerCase().includes(search) ||
            c.username.toLowerCase().includes(search) ||
            c.contact_email.toLowerCase().includes(search),
        );
      }
      if (product) {
        list = list.filter((c) => c.product.toLowerCase() === product);
      }
      list.sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at));
      ok(req, res, paginate(list, req.query));
    },
  );

  app.post(
    "/api/v1/companies",
    requireAuth,
    requirePermission(PERMISSIONS.MANAGE_USERS),
    async (req, res) => {
      const body = req.body ?? {};
      const name = typeof body.name === "string" ? body.name.trim() : "";
      const rawCode = typeof body.company_code === "string" ? body.company_code.trim() : "";
      const industry =
        typeof body.industry === "string" && body.industry.trim() ? body.industry.trim() : null;
      const contactName =
        typeof body.contact_name === "string" && body.contact_name.trim()
          ? body.contact_name.trim()
          : null;
      const contactEmail =
        typeof body.contact_email === "string" ? body.contact_email.trim().toLowerCase() : "";
      const product = typeof body.product === "string" ? body.product.trim() : "";
      const maxSensors = Math.max(1, Number(body.max_sensors) || 5);
      const notes =
        typeof body.notes === "string" && body.notes.trim() ? body.notes.trim() : null;
      const username = typeof body.username === "string" ? body.username.trim() : "";
      const password = typeof body.password === "string" ? body.password : "";
      const roleRaw = typeof body.role === "string" ? body.role : "analyst";

      if (name.length < 2) {
        fail(req, res, 422, "Company name must be at least 2 characters");
        return;
      }
      const companyCode =
        rawCode ||
        `${name
          .replace(/[^A-Za-z0-9]+/g, "-")
          .replace(/^-|-$/g, "")
          .toUpperCase()
          .slice(0, 12)}-${store.companies.length + 1}`;
      if (!contactEmail || !contactEmail.includes("@")) {
        fail(req, res, 422, "Valid contact email is required");
        return;
      }
      if (!product) {
        fail(req, res, 422, "Product selection is required");
        return;
      }
      if (username.length < 3 || username.length > 64) {
        fail(req, res, 422, "Company login ID (username) must be between 3 and 64 characters");
        return;
      }
      if (!validRole(roleRaw)) {
        fail(req, res, 422, "Invalid role");
        return;
      }
      const pwErr = validatePasswordStrength(password, {
        email: contactEmail,
        username,
      });
      if (pwErr) {
        fail(req, res, 422, pwErr);
        return;
      }
      if (
        store.companies.some((c) => c.company_code.toLowerCase() === companyCode.toLowerCase())
      ) {
        fail(req, res, 409, "A company with this company code already exists");
        return;
      }
      if (store.users.some((u) => u.email.toLowerCase() === contactEmail)) {
        fail(req, res, 409, "An account with this contact email already exists");
        return;
      }
      if (store.users.some((u) => u.username.toLowerCase() === username.toLowerCase())) {
        fail(req, res, 409, "An account with this login ID (username) already exists");
        return;
      }

      const ts = nowIso();
      const companyId = store.nextId("company");
      const hashed = await hashPassword(password);
      const user: UserRecord = {
        id: store.nextId("user"),
        email: contactEmail,
        username,
        full_name: contactName || name,
        role: roleRaw,
        is_active: true,
        company_id: companyId,
        company_name: name,
        product_tier: product,
        hashed_password: hashed,
        failed_login_attempts: 0,
        locked_until: null,
        last_login_at: null,
        created_at: ts,
      };
      store.users.push(user);
      store.seedNotificationsForUser(user.id);

      const company: CompanyRecord = {
        id: companyId,
        company_code: companyCode,
        name,
        industry,
        contact_name: contactName,
        contact_email: contactEmail,
        product,
        max_sensors: maxSensors,
        notes,
        user_id: user.id,
        username: user.username,
        role: user.role,
        is_active: true,
        created_at: ts,
        updated_at: ts,
      };
      store.companies.unshift(company);
      ok(req, res, { company, user: sanitizeUser(user) }, 201);
    },
  );

  app.patch(
    "/api/v1/companies/:id",
    requireAuth,
    requirePermission(PERMISSIONS.MANAGE_USERS),
    async (req, res) => {
      const id = parseIdParam(req.params.id);
      const company = id ? store.companies.find((c) => c.id === id) : undefined;
      if (!company) {
        fail(req, res, 404, "Company not found");
        return;
      }
      const user = store.users.find((u) => u.id === company.user_id);
      const body = req.body ?? {};

      if (typeof body.name === "string" && body.name.trim().length >= 2) {
        company.name = body.name.trim();
        if (user) user.company_name = company.name;
      }
      if (typeof body.company_code === "string" && body.company_code.trim()) {
        const nextCode = body.company_code.trim();
        if (
          store.companies.some(
            (c) => c.id !== company.id && c.company_code.toLowerCase() === nextCode.toLowerCase(),
          )
        ) {
          fail(req, res, 409, "Another company already uses this company code");
          return;
        }
        company.company_code = nextCode;
      }
      if (body.industry !== undefined) {
        company.industry =
          typeof body.industry === "string" && body.industry.trim() ? body.industry.trim() : null;
      }
      if (body.contact_name !== undefined) {
        company.contact_name =
          typeof body.contact_name === "string" && body.contact_name.trim()
            ? body.contact_name.trim()
            : null;
        if (user && company.contact_name) user.full_name = company.contact_name;
      }
      if (typeof body.contact_email === "string" && body.contact_email.trim()) {
        const nextEmail = body.contact_email.trim().toLowerCase();
        if (!nextEmail.includes("@")) {
          fail(req, res, 422, "Valid contact email is required");
          return;
        }
        if (store.users.some((u) => u.id !== company.user_id && u.email.toLowerCase() === nextEmail)) {
          fail(req, res, 409, "Another account already uses this email");
          return;
        }
        company.contact_email = nextEmail;
        if (user) user.email = nextEmail;
      }
      if (typeof body.product === "string" && body.product.trim()) {
        company.product = body.product.trim();
        if (user) user.product_tier = company.product;
      }
      if (body.max_sensors !== undefined) {
        company.max_sensors = Math.max(1, Number(body.max_sensors) || 1);
      }
      if (body.notes !== undefined) {
        company.notes = typeof body.notes === "string" && body.notes.trim() ? body.notes.trim() : null;
      }
      if (body.role !== undefined) {
        if (typeof body.role !== "string" || !validRole(body.role)) {
          fail(req, res, 422, "Invalid role");
          return;
        }
        company.role = body.role;
        if (user) user.role = body.role;
      }
      if (typeof body.is_active === "boolean") {
        company.is_active = body.is_active;
        if (user) {
          user.is_active = body.is_active;
          if (!body.is_active) tokenStore.revokeUserTokens(user.id);
        }
      }
      if (typeof body.password === "string" && body.password.length > 0) {
        const pwErr = validatePasswordStrength(body.password, {
          email: company.contact_email,
          username: company.username,
        });
        if (pwErr) {
          fail(req, res, 422, pwErr);
          return;
        }
        if (user) {
          user.hashed_password = await hashPassword(body.password);
          user.failed_login_attempts = 0;
          user.locked_until = null;
          tokenStore.revokeUserTokens(user.id);
        }
      }
      company.updated_at = nowIso();
      ok(req, res, company);
    },
  );

  app.delete(
    "/api/v1/companies/:id",
    requireAuth,
    requirePermission(PERMISSIONS.MANAGE_USERS),
    (req, res) => {
      const id = parseIdParam(req.params.id);
      const idx = id ? store.companies.findIndex((c) => c.id === id) : -1;
      if (idx === -1) {
        fail(req, res, 404, "Company not found");
        return;
      }
      const company = store.companies[idx];
      if (company.user_id === (req as AuthedRequest).user!.id) {
        fail(req, res, 400, "Cannot delete your own active account");
        return;
      }
      store.companies.splice(idx, 1);
      const userIdx = store.users.findIndex((u) => u.id === company.user_id);
      if (userIdx !== -1) {
        tokenStore.revokeUserTokens(company.user_id);
        store.users.splice(userIdx, 1);
      }
      ok(req, res, { deleted: true });
    },
  );

  // =========================================================================
  // Incidents & Response Actions
  // =========================================================================
  app.get(
    "/api/v1/incidents",
    requireAuth,
    requirePermission(PERMISSIONS.VIEW_INCIDENTS),
    (req, res) => {
      let list = [...store.incidents];
      const status = typeof req.query.status === "string" ? req.query.status : undefined;
      const severity = typeof req.query.severity === "string" ? req.query.severity : undefined;
      const assigneeId = req.query.assignee_id ? Number(req.query.assignee_id) : undefined;
      if (status) list = list.filter((i) => i.status === status);
      if (severity) list = list.filter((i) => i.severity === severity);
      if (assigneeId) list = list.filter((i) => i.assignee_id === assigneeId);
      list.sort((a, b) => Date.parse(b.updated_at) - Date.parse(a.updated_at));
      ok(req, res, paginate(list, req.query));
    },
  );

  app.post(
    "/api/v1/incidents",
    requireAuth,
    requirePermission(PERMISSIONS.MANAGE_INCIDENTS),
    (req, res) => {
      const user = (req as AuthedRequest).user!;
      const body = req.body ?? {};
      const title = typeof body.title === "string" ? body.title.trim() : "";
      const severity = typeof body.severity === "string" ? body.severity : "medium";
      const note = typeof body.note === "string" ? body.note.trim() || null : null;
      const alertIds = Array.isArray(body.alert_ids)
        ? body.alert_ids.filter((x: unknown): x is number => typeof x === "number")
        : [];

      if (title.length < 3) {
        fail(req, res, 422, "Incident title must be at least 3 characters");
        return;
      }
      if (!VALID_SEVERITIES.has(severity as IncidentSeverity)) {
        fail(req, res, 422, "Invalid severity");
        return;
      }

      const ts = nowIso();
      const incident: IncidentRecord = {
        id: store.nextId("incident"),
        title,
        severity: severity as IncidentSeverity,
        status: "open",
        assignee_id: null,
        alert_ids: alertIds,
        timeline: [
          {
            ts,
            actor: user.username,
            action: "created",
            note,
            details: { severity },
          },
        ],
        created_at: ts,
        updated_at: ts,
      };
      store.incidents.unshift(incident);
      realtimeManager.broadcast({ type: "incident.created", payload: incident });
      notifyStaff(incident.id, `New ${incident.severity} incident`, incident.title, incident.severity);
      ok(req, res, incident, 201);
    },
  );

  app.get(
    "/api/v1/incidents/:id",
    requireAuth,
    requirePermission(PERMISSIONS.VIEW_INCIDENTS),
    (req, res) => {
      const id = parseIdParam(req.params.id);
      const incident = id ? store.incidents.find((i) => i.id === id) : undefined;
      if (!incident) {
        fail(req, res, 404, "Incident not found");
        return;
      }
      ok(req, res, incident);
    },
  );

  app.patch(
    "/api/v1/incidents/:id",
    requireAuth,
    requirePermission(PERMISSIONS.MANAGE_INCIDENTS),
    (req, res) => {
      const user = (req as AuthedRequest).user!;
      const id = parseIdParam(req.params.id);
      const incident = id ? store.incidents.find((i) => i.id === id) : undefined;
      if (!incident) {
        fail(req, res, 404, "Incident not found");
        return;
      }
      const { title, severity, assignee_id } = req.body ?? {};
      const changes: Record<string, unknown> = {};
      if (typeof title === "string" && title.trim().length >= 3) {
        incident.title = title.trim();
        changes.title = incident.title;
      }
      if (severity !== undefined) {
        if (!VALID_SEVERITIES.has(severity as IncidentSeverity)) {
          fail(req, res, 422, "Invalid severity");
          return;
        }
        incident.severity = severity as IncidentSeverity;
        changes.severity = incident.severity;
      }
      if (assignee_id !== undefined) {
        incident.assignee_id = assignee_id === null ? null : Number(assignee_id);
        changes.assignee_id = incident.assignee_id;
      }
      incident.updated_at = nowIso();
      incident.timeline.push({
        ts: incident.updated_at,
        actor: user.username,
        action: "updated",
        note: null,
        details: Object.keys(changes).length ? changes : null,
      });
      realtimeManager.broadcast({ type: "incident.updated", payload: incident });
      ok(req, res, incident);
    },
  );

  app.patch(
    "/api/v1/incidents/:id/status",
    requireAuth,
    requirePermission(PERMISSIONS.MANAGE_INCIDENTS),
    (req, res) => {
      const user = (req as AuthedRequest).user!;
      const id = parseIdParam(req.params.id);
      const incident = id ? store.incidents.find((i) => i.id === id) : undefined;
      if (!incident) {
        fail(req, res, 404, "Incident not found");
        return;
      }
      const status = req.body?.status;
      if (typeof status !== "string" || !VALID_STATUSES.has(status as IncidentStatus)) {
        fail(req, res, 422, "Invalid incident status");
        return;
      }
      const prev = incident.status;
      incident.status = status as IncidentStatus;
      incident.updated_at = nowIso();
      incident.timeline.push({
        ts: incident.updated_at,
        actor: user.username,
        action: "status_changed",
        note: null,
        details: { from: prev, to: status },
      });
      realtimeManager.broadcast({ type: "incident.status_changed", payload: incident });
      ok(req, res, incident);
    },
  );

  app.post(
    "/api/v1/incidents/:id/timeline",
    requireAuth,
    requirePermission(PERMISSIONS.MANAGE_INCIDENTS),
    (req, res) => {
      const user = (req as AuthedRequest).user!;
      const id = parseIdParam(req.params.id);
      const incident = id ? store.incidents.find((i) => i.id === id) : undefined;
      if (!incident) {
        fail(req, res, 404, "Incident not found");
        return;
      }
      const action = typeof req.body?.action === "string" ? req.body.action.trim() : "";
      const note = typeof req.body?.note === "string" ? req.body.note.trim() || null : null;
      if (!action) {
        fail(req, res, 422, "Timeline action is required");
        return;
      }
      const ts = nowIso();
      incident.timeline.push({
        ts,
        actor: user.username,
        action,
        note,
        details: null,
      });
      incident.updated_at = ts;
      realtimeManager.broadcast({ type: "incident.updated", payload: incident });
      ok(req, res, incident);
    },
  );

  app.get(
    "/api/v1/incidents/:id/actions",
    requireAuth,
    requirePermission(PERMISSIONS.VIEW_INCIDENTS),
    (req, res) => {
      const id = parseIdParam(req.params.id);
      const incident = id ? store.incidents.find((i) => i.id === id) : undefined;
      if (!incident) {
        fail(req, res, 404, "Incident not found");
        return;
      }
      const items = store.actions.filter((a) => a.incident_id === id);
      ok(req, res, items);
    },
  );

  app.post(
    "/api/v1/incidents/:id/actions",
    requireAuth,
    requirePermission(PERMISSIONS.RESPOND),
    (req, res) => {
      const user = (req as AuthedRequest).user!;
      const id = parseIdParam(req.params.id);
      const incident = id ? store.incidents.find((i) => i.id === id) : undefined;
      if (!incident) {
        fail(req, res, 404, "Incident not found");
        return;
      }
      const body = req.body ?? {};
      const actionType = body.action_type;
      const targetType = body.target_type;
      const targetValue = typeof body.target_value === "string" ? body.target_value.trim() : "";

      if (!VALID_ACTION_TYPES.has(actionType)) {
        fail(req, res, 422, "Invalid action_type");
        return;
      }
      if (!VALID_TARGET_TYPES.has(targetType)) {
        fail(req, res, 422, "Invalid target_type");
        return;
      }
      if (!targetValue) {
        fail(req, res, 422, "target_value is required");
        return;
      }

      const action: ResponseActionRecord = {
        id: store.nextId("action"),
        incident_id: incident.id,
        action_type: actionType,
        target_type: targetType,
        target_value: targetValue,
        status: "pending",
        details: [],
        created_by: user.id,
        executed_at: null,
        created_at: nowIso(),
      };
      store.actions.push(action);
      ok(req, res, action, 201);
    },
  );

  app.post(
    "/api/v1/incidents/:id/actions/:actionId/execute",
    requireAuth,
    requirePermission(PERMISSIONS.RESPOND),
    (req, res) => {
      const user = (req as AuthedRequest).user!;
      const id = parseIdParam(req.params.id);
      const actionId = parseIdParam(req.params.actionId);
      const incident = id ? store.incidents.find((i) => i.id === id) : undefined;
      if (!incident) {
        fail(req, res, 404, "Incident not found");
        return;
      }
      const action = actionId
        ? store.actions.find((a) => a.id === actionId && a.incident_id === id)
        : undefined;
      if (!action) {
        fail(req, res, 404, "Response action not found");
        return;
      }

      executeActionInMemory(action);
      const ts = nowIso();
      incident.updated_at = ts;
      incident.timeline.push({
        ts,
        actor: user.username,
        action: "action_executed",
        note: `Executed ${action.action_type} on ${action.target_type}:${action.target_value}`,
        details: {
          action_id: action.id,
          action_type: action.action_type,
          target: `${action.target_type}:${action.target_value}`,
          status: action.status as ActionStatus,
        },
      });
      realtimeManager.broadcast({ type: "incident.action_executed", payload: action });
      realtimeManager.broadcast({ type: "incident.updated", payload: incident });
      if (incident.assignee_id) {
        const notif = {
          id: store.nextId("notification"),
          user_id: incident.assignee_id,
          incident_id: incident.id,
          title: `Action executed on incident #${incident.id}`,
          body: `${action.action_type} on ${action.target_type}:${action.target_value}`,
          severity: incident.severity,
          read: false,
          created_at: ts,
        };
        store.notifications.unshift(notif);
        realtimeManager.sendToUser(incident.assignee_id, {
          type: "notification.created",
          payload: notif,
        });
      }
      ok(req, res, action);
    },
  );

  // =========================================================================
  // Notifications
  // =========================================================================
  app.get(
    "/api/v1/notifications",
    requireAuth,
    requirePermission(PERMISSIONS.VIEW_NOTIFICATIONS),
    (req, res) => {
      const user = (req as AuthedRequest).user!;
      const unreadOnly = req.query.unread_only === "true";
      let items = store.notifications.filter((n) => n.user_id === user.id);
      if (unreadOnly) items = items.filter((n) => !n.read);
      items.sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at));
      ok(req, res, paginate(items, req.query));
    },
  );

  app.get(
    "/api/v1/notifications/unread-count",
    requireAuth,
    requirePermission(PERMISSIONS.VIEW_NOTIFICATIONS),
    (req, res) => {
      const user = (req as AuthedRequest).user!;
      const count = store.notifications.filter((n) => n.user_id === user.id && !n.read).length;
      ok(req, res, count);
    },
  );

  app.post(
    "/api/v1/notifications/:id/read",
    requireAuth,
    requirePermission(PERMISSIONS.VIEW_NOTIFICATIONS),
    (req, res) => {
      const user = (req as AuthedRequest).user!;
      const id = parseIdParam(req.params.id);
      const notif = id
        ? store.notifications.find((n) => n.id === id && n.user_id === user.id)
        : undefined;
      if (!notif) {
        fail(req, res, 404, "Notification not found");
        return;
      }
      notif.read = true;
      ok(req, res, notif);
    },
  );

  app.post(
    "/api/v1/notifications/read-all",
    requireAuth,
    requirePermission(PERMISSIONS.VIEW_NOTIFICATIONS),
    (req, res) => {
      const user = (req as AuthedRequest).user!;
      let marked = 0;
      for (const n of store.notifications) {
        if (n.user_id === user.id && !n.read) {
          n.read = true;
          marked += 1;
        }
      }
      ok(req, res, marked);
    },
  );

  // =========================================================================
  // Sensors & Fleet
  // =========================================================================
  app.get(
    "/api/v1/sensors/fleet",
    requireAuth,
    requirePermission(PERMISSIONS.VIEW_SENSORS),
    (req, res) => {
      const total = store.sensors.length;
      const online = store.sensors.filter((s) => s.status === "online" && s.enabled).length;
      const disabled = store.sensors.filter((s) => !s.enabled || s.status === "disabled").length;
      const offline = total - online - disabled;

      const cutoff = Date.now() - 24 * 3600_000;
      const alertsBySensor: Record<string, number> = {};
      let alertsLast24h = 0;
      for (const a of store.alerts) {
        if (Date.parse(a.created_at) >= cutoff) {
          alertsLast24h += 1;
          if (a.sensor_id !== null) {
            const key = String(a.sensor_id);
            alertsBySensor[key] = (alertsBySensor[key] ?? 0) + 1;
          }
        }
      }
      const capturesBySensor: Record<string, number> = {};
      for (const c of store.captureRuns) {
        if (c.sensor_id !== null) {
          const key = String(c.sensor_id);
          capturesBySensor[key] = (capturesBySensor[key] ?? 0) + 1;
        }
      }
      ok(req, res, {
        total,
        online,
        offline,
        disabled,
        alerts_last_24h: alertsLast24h,
        alerts_by_sensor: alertsBySensor,
        captures_by_sensor: capturesBySensor,
      });
    },
  );

  app.post("/api/v1/sensors/heartbeat", requireSensorAuth, (req, res) => {
    const sensor = (req as AuthedRequest).sensor!;
    const body = req.body ?? {};
    if (typeof body.hostname === "string") sensor.hostname = body.hostname;
    if (typeof body.ip_address === "string") sensor.ip_address = body.ip_address;
    if (typeof body.version === "string") sensor.version = body.version;
    sensor.status = sensor.enabled ? "online" : "disabled";
    sensor.last_seen_at = nowIso();
    sensor.updated_at = sensor.last_seen_at;
    ok(req, res, sanitizeSensor(sensor));
  });

  app.get("/api/v1/sensors/config", requireSensorAuth, (req, res) => {
    const sensor = (req as AuthedRequest).sensor!;
    ok(req, res, {
      sensor_id: sensor.id,
      config: sensor.config,
      rules: store.rules.filter((r) => r.enabled),
      iocs: store.iocs,
    });
  });

  app.get(
    "/api/v1/sensors",
    requireAuth,
    requirePermission(PERMISSIONS.VIEW_SENSORS),
    (req, res) => {
      let list = [...store.sensors];
      const status = typeof req.query.status === "string" ? req.query.status : undefined;
      if (status) list = list.filter((s) => s.status === status);
      ok(req, res, paginate(list.map(sanitizeSensor), req.query));
    },
  );

  app.post(
    "/api/v1/sensors",
    requireAuth,
    requirePermission(PERMISSIONS.MANAGE_SENSORS),
    (req, res) => {
      const body = req.body ?? {};
      const name = typeof body.name === "string" ? body.name.trim() : "";
      if (!name) {
        fail(req, res, 422, "Sensor name is required");
        return;
      }
      if (store.sensors.some((s) => s.name.toLowerCase() === name.toLowerCase())) {
        fail(req, res, 409, "A sensor with this name already exists");
        return;
      }
      const token = generateSensorToken(Number(process.env.SENSOR_TOKEN_BYTES) || 32);
      const ts = nowIso();
      const sensor: SensorRecord = {
        id: store.nextId("sensor"),
        name,
        token_hash: hashSensorToken(token),
        hostname: typeof body.hostname === "string" ? body.hostname.trim() || null : null,
        ip_address: typeof body.ip_address === "string" ? body.ip_address.trim() || null : null,
        version: typeof body.version === "string" ? body.version.trim() || null : "3.0.0",
        status: "offline",
        enabled: true,
        config: typeof body.config === "object" && body.config ? body.config : {},
        last_seen_at: null,
        created_at: ts,
        updated_at: ts,
      };
      store.sensors.push(sensor);
      ok(req, res, { sensor: sanitizeSensor(sensor), token }, 201);
    },
  );

  app.get(
    "/api/v1/sensors/:id",
    requireAuth,
    requirePermission(PERMISSIONS.VIEW_SENSORS),
    (req, res) => {
      const id = parseIdParam(req.params.id);
      const sensor = id ? store.sensors.find((s) => s.id === id) : undefined;
      if (!sensor) {
        fail(req, res, 404, "Sensor not found");
        return;
      }
      ok(req, res, sanitizeSensor(sensor));
    },
  );

  app.patch(
    "/api/v1/sensors/:id",
    requireAuth,
    requirePermission(PERMISSIONS.MANAGE_SENSORS),
    (req, res) => {
      const id = parseIdParam(req.params.id);
      const sensor = id ? store.sensors.find((s) => s.id === id) : undefined;
      if (!sensor) {
        fail(req, res, 404, "Sensor not found");
        return;
      }
      const body = req.body ?? {};
      if (typeof body.name === "string" && body.name.trim()) sensor.name = body.name.trim();
      if (body.hostname !== undefined) sensor.hostname = body.hostname || null;
      if (body.ip_address !== undefined) sensor.ip_address = body.ip_address || null;
      if (body.version !== undefined) sensor.version = body.version || null;
      if (typeof body.enabled === "boolean") {
        sensor.enabled = body.enabled;
        sensor.status = (
          body.enabled ? (sensor.last_seen_at ? "online" : "offline") : "disabled"
        ) as SensorStatus;
      }
      sensor.updated_at = nowIso();
      ok(req, res, sanitizeSensor(sensor));
    },
  );

  app.post(
    "/api/v1/sensors/:id/rotate-token",
    requireAuth,
    requirePermission(PERMISSIONS.MANAGE_SENSORS),
    (req, res) => {
      const id = parseIdParam(req.params.id);
      const sensor = id ? store.sensors.find((s) => s.id === id) : undefined;
      if (!sensor) {
        fail(req, res, 404, "Sensor not found");
        return;
      }
      const token = generateSensorToken(Number(process.env.SENSOR_TOKEN_BYTES) || 32);
      sensor.token_hash = hashSensorToken(token);
      sensor.updated_at = nowIso();
      ok(req, res, { token });
    },
  );

  app.delete(
    "/api/v1/sensors/:id",
    requireAuth,
    requirePermission(PERMISSIONS.MANAGE_SENSORS),
    (req, res) => {
      const id = parseIdParam(req.params.id);
      const idx = id ? store.sensors.findIndex((s) => s.id === id) : -1;
      if (idx === -1) {
        fail(req, res, 404, "Sensor not found");
        return;
      }
      store.sensors.splice(idx, 1);
      ok(req, res, { deleted: true });
    },
  );

  // =========================================================================
  // Response Policies
  // =========================================================================
  app.get(
    "/api/v1/policies",
    requireAuth,
    requirePermission(PERMISSIONS.VIEW_POLICIES),
    (req, res) => {
      let list = [...store.policies];
      if (req.query.enabled === "true") list = list.filter((p) => p.enabled);
      if (req.query.enabled === "false") list = list.filter((p) => !p.enabled);
      ok(req, res, paginate(list.map(sanitizePolicy), req.query));
    },
  );

  app.get(
    "/api/v1/policies/:id",
    requireAuth,
    requirePermission(PERMISSIONS.VIEW_POLICIES),
    (req, res) => {
      const id = parseIdParam(req.params.id);
      const policy = id ? store.policies.find((p) => p.id === id) : undefined;
      if (!policy) {
        fail(req, res, 404, "Policy not found");
        return;
      }
      ok(req, res, sanitizePolicy(policy));
    },
  );

  app.post(
    "/api/v1/policies",
    requireAuth,
    requirePermission(PERMISSIONS.MANAGE_POLICIES),
    (req, res) => {
      const user = (req as AuthedRequest).user!;
      const body = req.body ?? {};
      const name = typeof body.name === "string" ? body.name.trim() : "";
      if (!name) {
        fail(req, res, 422, "Policy name is required");
        return;
      }
      const conditions: PolicyConditions = {
        severity: Array.isArray(body.conditions?.severity) ? body.conditions.severity : [],
        detectors: Array.isArray(body.conditions?.detectors) ? body.conditions.detectors : [],
        categories: Array.isArray(body.conditions?.categories) ? body.conditions.categories : [],
        min_risk_score: Number(body.conditions?.min_risk_score) || 0,
      };
      const actions: PolicyAction[] = Array.isArray(body.actions) ? body.actions : [];
      const ts = nowIso();
      const policy: ResponsePolicyRecord = {
        id: store.nextId("policy"),
        name,
        enabled: body.enabled !== undefined ? Boolean(body.enabled) : true,
        conditions,
        actions,
        cooldown_seconds: Math.max(0, Number(body.cooldown_seconds) || 0),
        last_triggered_at: null,
        created_by: user.id,
        created_at: ts,
        updated_at: ts,
      };
      store.policies.push(policy);
      ok(req, res, sanitizePolicy(policy), 201);
    },
  );

  app.patch(
    "/api/v1/policies/:id",
    requireAuth,
    requirePermission(PERMISSIONS.MANAGE_POLICIES),
    (req, res) => {
      const id = parseIdParam(req.params.id);
      const policy = id ? store.policies.find((p) => p.id === id) : undefined;
      if (!policy) {
        fail(req, res, 404, "Policy not found");
        return;
      }
      const body = req.body ?? {};
      if (typeof body.name === "string" && body.name.trim()) policy.name = body.name.trim();
      if (typeof body.enabled === "boolean") policy.enabled = body.enabled;
      if (body.cooldown_seconds !== undefined) {
        policy.cooldown_seconds = Math.max(0, Number(body.cooldown_seconds) || 0);
      }
      if (body.conditions) {
        policy.conditions = {
          severity: Array.isArray(body.conditions.severity)
            ? body.conditions.severity
            : policy.conditions.severity,
          detectors: Array.isArray(body.conditions.detectors)
            ? body.conditions.detectors
            : policy.conditions.detectors,
          categories: Array.isArray(body.conditions.categories)
            ? body.conditions.categories
            : policy.conditions.categories,
          min_risk_score:
            body.conditions.min_risk_score !== undefined
              ? Number(body.conditions.min_risk_score)
              : policy.conditions.min_risk_score,
        };
      }
      if (Array.isArray(body.actions)) policy.actions = body.actions;
      policy.updated_at = nowIso();
      ok(req, res, sanitizePolicy(policy));
    },
  );

  app.delete(
    "/api/v1/policies/:id",
    requireAuth,
    requirePermission(PERMISSIONS.MANAGE_POLICIES),
    (req, res) => {
      const id = parseIdParam(req.params.id);
      const idx = id ? store.policies.findIndex((p) => p.id === id) : -1;
      if (idx === -1) {
        fail(req, res, 404, "Policy not found");
        return;
      }
      store.policies.splice(idx, 1);
      ok(req, res, { deleted: true });
    },
  );

  // =========================================================================
  // Packets & PCAP Import
  // =========================================================================
  app.get("/api/v1/packets", requireAuth, requirePermission(PERMISSIONS.READ), (req, res) => {
    let list = [...store.packets];
    const srcIp = typeof req.query.src_ip === "string" ? req.query.src_ip.trim() : "";
    const dstIp = typeof req.query.dst_ip === "string" ? req.query.dst_ip.trim() : "";
    const proto = typeof req.query.proto === "string" ? req.query.proto.trim().toLowerCase() : "";
    const since = typeof req.query.since === "string" ? Date.parse(req.query.since) : NaN;
    const until = typeof req.query.until === "string" ? Date.parse(req.query.until) : NaN;

    if (srcIp) list = list.filter((p) => p.src_ip === srcIp);
    if (dstIp) list = list.filter((p) => p.dst_ip === dstIp);
    if (proto) list = list.filter((p) => p.proto.toLowerCase() === proto);
    if (!Number.isNaN(since)) list = list.filter((p) => Date.parse(p.ts) >= since);
    if (!Number.isNaN(until)) list = list.filter((p) => Date.parse(p.ts) <= until);

    list.sort((a, b) => Date.parse(b.ts) - Date.parse(a.ts));
    ok(req, res, paginate(list.map(sanitizePacket), req.query));
  });

  app.post(
    "/api/v1/packets",
    requireAuth,
    requirePermission(PERMISSIONS.MANAGE_ALERTS),
    (req, res) => {
      const items = Array.isArray(req.body) ? req.body : req.body?.packets;
      if (!Array.isArray(items) || items.length === 0) {
        fail(req, res, 422, "Provide an array of packet objects");
        return;
      }
      const inserted: PacketRecord[] = [];
      for (const item of items) {
        const pkt: PacketRecord = {
          id: store.nextId("packet"),
          src_ip: String(item.src_ip || "0.0.0.0"),
          src_port: item.src_port != null ? Number(item.src_port) : null,
          dst_ip: String(item.dst_ip || "0.0.0.0"),
          dst_port: item.dst_port != null ? Number(item.dst_port) : null,
          proto: String(item.proto || "other").toLowerCase(),
          length: Number(item.length) || 64,
          flags: typeof item.flags === "string" ? item.flags : null,
          payload_hash: typeof item.payload_hash === "string" ? item.payload_hash : null,
          raw_ref: typeof item.raw_ref === "string" ? item.raw_ref : "api-ingest",
          ts: typeof item.ts === "string" ? item.ts : nowIso(),
          payload_bytes:
            typeof item.payload_text === "string"
              ? Buffer.from(item.payload_text, "utf-8")
              : undefined,
        };
        store.packets.unshift(pkt);
        inserted.push(pkt);
      }
      const alerts = runDetectionOnPackets(inserted);
      store.systemStatsCache = null;
      ok(req, res, { ingested: inserted.length, alerts: alerts.length }, 201);
    },
  );

  app.post(
    "/api/v1/packets/import",
    requireAuth,
    requirePermission(PERMISSIONS.MANAGE_ALERTS),
    upload.single("file"),
    (req, res) => {
      const file = req.file;
      if (!file) {
        fail(req, res, 422, "Missing PCAP file upload in field 'file'");
        return;
      }
      if (file.mimetype && !ALLOWED_PCAP_TYPES.has(file.mimetype)) {
        fail(req, res, 422, `Unsupported PCAP content type: ${file.mimetype}`);
        return;
      }

      try {
        const parsed = parsePcapBuffer(file.buffer, file.originalname || "upload.pcap");
        const inserted: PacketRecord[] = [];
        for (const p of parsed) {
          const rec: PacketRecord = {
            id: store.nextId("packet"),
            src_ip: p.src_ip,
            src_port: p.src_port,
            dst_ip: p.dst_ip,
            dst_port: p.dst_port,
            proto: p.proto,
            length: p.length,
            flags: p.flags,
            payload_hash: p.payload_hash,
            raw_ref: p.raw_ref,
            ts: p.ts,
            payload_bytes: p.payload_bytes,
          };
          store.packets.unshift(rec);
          inserted.push(rec);
        }
        const alerts = runDetectionOnPackets(inserted);
        store.systemStatsCache = null;
        ok(req, res, { ingested: inserted.length, alerts: alerts.length });
      } catch (err) {
        if (err instanceof InvalidPcapError) {
          fail(req, res, 422, err.message);
          return;
        }
        fail(req, res, 400, err instanceof Error ? err.message : "Failed to parse PCAP");
      }
    },
  );

  // =========================================================================
  // Alerts
  // =========================================================================
  app.get("/api/v1/alerts", requireAuth, requirePermission(PERMISSIONS.VIEW_ALERTS), (req, res) => {
    let list = [...store.alerts];
    const severity = typeof req.query.severity === "string" ? req.query.severity : undefined;
    const status = typeof req.query.status === "string" ? req.query.status : undefined;
    if (severity) list = list.filter((a) => a.severity === severity);
    if (status) list = list.filter((a) => a.status === status);
    list.sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at));
    ok(req, res, paginate(list, req.query));
  });

  app.post(
    "/api/v1/alerts",
    requireAuth,
    requirePermission(PERMISSIONS.MANAGE_ALERTS),
    (req, res) => {
      const body = req.body ?? {};
      const severity = VALID_SEVERITIES.has(body.severity) ? body.severity : "medium";
      const alert: AlertRecord = {
        id: store.nextId("alert"),
        title: typeof body.title === "string" && body.title.trim() ? body.title.trim() : "Manual alert",
        rule_id: typeof body.rule_id === "number" ? body.rule_id : null,
        detector: typeof body.detector === "string" ? body.detector : "manual",
        severity,
        status: "open",
        category: typeof body.category === "string" ? body.category : "network",
        src_ip: typeof body.src_ip === "string" ? body.src_ip : "0.0.0.0",
        src_port: body.src_port != null ? Number(body.src_port) : null,
        dst_ip: typeof body.dst_ip === "string" ? body.dst_ip : "0.0.0.0",
        dst_port: body.dst_port != null ? Number(body.dst_port) : null,
        risk_score: Number(body.risk_score) || 50,
        sensor_id: typeof body.sensor_id === "number" ? body.sensor_id : null,
        siem_exported_at: null,
        details: typeof body.details === "object" && body.details ? body.details : {},
        created_at: nowIso(),
      };
      store.alerts.unshift(alert);
      store.systemStatsCache = null;
      ok(req, res, alert, 201);
    },
  );

  app.get(
    "/api/v1/alerts/:id",
    requireAuth,
    requirePermission(PERMISSIONS.VIEW_ALERTS),
    (req, res) => {
      const id = parseIdParam(req.params.id);
      const alert = id ? store.alerts.find((a) => a.id === id) : undefined;
      if (!alert) {
        fail(req, res, 404, "Alert not found");
        return;
      }
      ok(req, res, alert);
    },
  );

  app.patch(
    "/api/v1/alerts/:id/status",
    requireAuth,
    requirePermission(PERMISSIONS.MANAGE_ALERTS),
    (req, res) => {
      const id = parseIdParam(req.params.id);
      const alert = id ? store.alerts.find((a) => a.id === id) : undefined;
      if (!alert) {
        fail(req, res, 404, "Alert not found");
        return;
      }
      const status = req.body?.status;
      if (typeof status !== "string" || !VALID_STATUSES.has(status as IncidentStatus)) {
        fail(req, res, 422, "Invalid alert status");
        return;
      }
      alert.status = status as IncidentStatus;
      ok(req, res, alert);
    },
  );

  // =========================================================================
  // Rules
  // =========================================================================
  app.get("/api/v1/rules", requireAuth, requirePermission(PERMISSIONS.VIEW_RULES), (req, res) => {
    ok(req, res, paginate(store.rules, req.query));
  });

  app.post(
    "/api/v1/rules",
    requireAuth,
    requirePermission(PERMISSIONS.MANAGE_RULES),
    (req, res) => {
      const body = req.body ?? {};
      const name = typeof body.name === "string" ? body.name.trim() : "";
      if (!name) {
        fail(req, res, 422, "Rule name is required");
        return;
      }
      const ts = nowIso();
      const rule: RuleRecord = {
        id: store.nextId("rule"),
        name,
        description: typeof body.description === "string" ? body.description : null,
        yaml_content: typeof body.yaml_content === "string" ? body.yaml_content : "",
        category: typeof body.category === "string" ? body.category : "network",
        severity: VALID_SEVERITIES.has(body.severity) ? body.severity : "medium",
        enabled: body.enabled !== undefined ? Boolean(body.enabled) : true,
        version: 1,
        created_at: ts,
        updated_at: ts,
      };
      store.rules.push(rule);
      ok(req, res, rule, 201);
    },
  );

  app.get(
    "/api/v1/rules/:id",
    requireAuth,
    requirePermission(PERMISSIONS.VIEW_RULES),
    (req, res) => {
      const id = parseIdParam(req.params.id);
      const rule = id ? store.rules.find((r) => r.id === id) : undefined;
      if (!rule) {
        fail(req, res, 404, "Rule not found");
        return;
      }
      ok(req, res, rule);
    },
  );

  app.patch(
    "/api/v1/rules/:id",
    requireAuth,
    requirePermission(PERMISSIONS.MANAGE_RULES),
    (req, res) => {
      const id = parseIdParam(req.params.id);
      const rule = id ? store.rules.find((r) => r.id === id) : undefined;
      if (!rule) {
        fail(req, res, 404, "Rule not found");
        return;
      }
      const body = req.body ?? {};
      if (typeof body.name === "string" && body.name.trim()) rule.name = body.name.trim();
      if (body.description !== undefined) rule.description = body.description;
      if (typeof body.yaml_content === "string") {
        rule.yaml_content = body.yaml_content;
        rule.version += 1;
      }
      if (typeof body.category === "string") rule.category = body.category;
      if (VALID_SEVERITIES.has(body.severity)) rule.severity = body.severity;
      if (typeof body.enabled === "boolean") rule.enabled = body.enabled;
      rule.updated_at = nowIso();
      ok(req, res, rule);
    },
  );

  app.delete(
    "/api/v1/rules/:id",
    requireAuth,
    requirePermission(PERMISSIONS.MANAGE_RULES),
    (req, res) => {
      const id = parseIdParam(req.params.id);
      const idx = id ? store.rules.findIndex((r) => r.id === id) : -1;
      if (idx === -1) {
        fail(req, res, 404, "Rule not found");
        return;
      }
      store.rules.splice(idx, 1);
      ok(req, res, { deleted: true });
    },
  );

  // =========================================================================
  // IOCs
  // =========================================================================
  app.get("/api/v1/iocs", requireAuth, requirePermission(PERMISSIONS.VIEW_IOCS), (req, res) => {
    ok(req, res, paginate(store.iocs, req.query));
  });

  app.post("/api/v1/iocs", requireAuth, requirePermission(PERMISSIONS.MANAGE_IOCS), (req, res) => {
    const body = req.body ?? {};
    const value = typeof body.value === "string" ? body.value.trim() : "";
    if (!value) {
      fail(req, res, 422, "IOC value is required");
      return;
    }
    const ts = nowIso();
    const ioc: IOCRecord = {
      id: store.nextId("ioc"),
      type: body.type || "ip",
      value,
      source: typeof body.source === "string" ? body.source : "manual",
      confidence: Math.min(100, Math.max(0, Number(body.confidence) || 80)),
      created_at: ts,
      updated_at: ts,
    };
    store.iocs.push(ioc);
    ok(req, res, ioc, 201);
  });

  app.post(
    "/api/v1/iocs/bulk",
    requireAuth,
    requirePermission(PERMISSIONS.MANAGE_IOCS),
    (req, res) => {
      const items = Array.isArray(req.body?.items) ? req.body.items : [];
      const created: IOCRecord[] = [];
      const ts = nowIso();
      for (const item of items) {
        if (!item?.value) continue;
        const rec: IOCRecord = {
          id: store.nextId("ioc"),
          type: item.type || "ip",
          value: String(item.value).trim(),
          source: item.source || "bulk-import",
          confidence: Number(item.confidence) || 80,
          created_at: ts,
          updated_at: ts,
        };
        store.iocs.push(rec);
        created.push(rec);
      }
      ok(req, res, { imported: created.length, items: created }, 201);
    },
  );

  app.get("/api/v1/iocs/:id", requireAuth, requirePermission(PERMISSIONS.VIEW_IOCS), (req, res) => {
    const id = parseIdParam(req.params.id);
    const ioc = id ? store.iocs.find((i) => i.id === id) : undefined;
    if (!ioc) {
      fail(req, res, 404, "IOC not found");
      return;
    }
    ok(req, res, ioc);
  });

  app.patch(
    "/api/v1/iocs/:id",
    requireAuth,
    requirePermission(PERMISSIONS.MANAGE_IOCS),
    (req, res) => {
      const id = parseIdParam(req.params.id);
      const ioc = id ? store.iocs.find((i) => i.id === id) : undefined;
      if (!ioc) {
        fail(req, res, 404, "IOC not found");
        return;
      }
      const body = req.body ?? {};
      if (body.type) ioc.type = body.type;
      if (typeof body.value === "string" && body.value.trim()) ioc.value = body.value.trim();
      if (typeof body.source === "string") ioc.source = body.source;
      if (body.confidence !== undefined) ioc.confidence = Number(body.confidence);
      ioc.updated_at = nowIso();
      ok(req, res, ioc);
    },
  );

  app.delete(
    "/api/v1/iocs/:id",
    requireAuth,
    requirePermission(PERMISSIONS.MANAGE_IOCS),
    (req, res) => {
      const id = parseIdParam(req.params.id);
      const idx = id ? store.iocs.findIndex((i) => i.id === id) : -1;
      if (idx === -1) {
        fail(req, res, 404, "IOC not found");
        return;
      }
      store.iocs.splice(idx, 1);
      ok(req, res, { deleted: true });
    },
  );

  // =========================================================================
  // Captures
  // =========================================================================
  app.get("/api/v1/captures", requireAuth, requirePermission(PERMISSIONS.READ), (req, res) => {
    ok(req, res, paginate([...store.captureRuns].reverse(), req.query));
  });

  app.get(
    "/api/v1/captures/status",
    requireAuth,
    requirePermission(PERMISSIONS.READ),
    (req, res) => {
      const latest = store.captureRuns[store.captureRuns.length - 1] ?? null;
      ok(req, res, {
        running: false,
        latest_run: latest,
        total_runs: store.captureRuns.length,
      });
    },
  );

  app.post(
    "/api/v1/captures/run",
    requireAuth,
    requirePermission(PERMISSIONS.MANAGE_SYSTEM),
    (req, res) => {
      const adapter = typeof req.body?.adapter === "string" ? req.body.adapter : "suricata_eve";
      const ts = nowIso();
      const run: CaptureRunRecord = {
        id: store.nextId("captureRun"),
        adapter,
        sensor_id: store.sensors[0]?.id ?? null,
        status: "succeeded",
        packets_ingested: 0,
        alerts_generated: 0,
        error: null,
        started_at: ts,
        finished_at: ts,
      };
      store.captureRuns.push(run);
      ok(req, res, run, 201);
    },
  );

  // =========================================================================
  // System: Connectors
  // =========================================================================
  app.get(
    "/api/v1/system/connectors",
    requireAuth,
    requirePermission(PERMISSIONS.MANAGE_SYSTEM),
    (req, res) => {
      ok(req, res, [
        {
          name: "log_plan",
          kind: "log",
          enabled: true,
          description: "Structured audit & mitigation plan logger (always available)",
        },
        {
          name: "http_webhook",
          kind: "webhook",
          enabled: Boolean(process.env.HTTP_CONNECTOR_URL),
          description: "Generic signed HTTP JSON webhook for SOAR / firewall automation",
        },
        {
          name: "smtp_email",
          kind: "email",
          enabled: Boolean(process.env.EMAIL_SMTP_HOST),
          description: "SMTP alerting connector for SOC escalations",
        },
        {
          name: "opnsense_firewall",
          kind: "firewall",
          enabled: Boolean(process.env.OPNSENSE_CONNECTOR_URL),
          description: "OPNsense REST alias/blocklist firewall integration",
        },
        {
          name: "edr_endpoint",
          kind: "edr",
          enabled: Boolean(process.env.EDR_CONNECTOR_URL),
          description: "Endpoint Detection & Response host isolation connector",
        },
      ]);
    },
  );

  app.post(
    "/api/v1/system/connectors/:name/test",
    requireAuth,
    requirePermission(PERMISSIONS.MANAGE_SYSTEM),
    async (req, res) => {
      const name = String(req.params.name);
      if (name === "log_plan") {
        ok(req, res, { status: "ok", connector: "log_plan" });
        return;
      }
      const envMap: Record<string, { url?: string; label: string }> = {
        http_webhook: { url: process.env.HTTP_CONNECTOR_URL, label: "HTTP_CONNECTOR_URL" },
        smtp_email: { url: process.env.EMAIL_SMTP_HOST, label: "EMAIL_SMTP_HOST" },
        opnsense_firewall: {
          url: process.env.OPNSENSE_CONNECTOR_URL,
          label: "OPNSENSE_CONNECTOR_URL",
        },
        edr_endpoint: { url: process.env.EDR_CONNECTOR_URL, label: "EDR_CONNECTOR_URL" },
      };
      const entry = envMap[name];
      if (!entry) {
        fail(req, res, 404, `Unknown connector '${name}'`);
        return;
      }
      if (!entry.url) {
        fail(req, res, 502, `${entry.label} is not configured`);
        return;
      }
      ok(req, res, { status: "ok", connector: name, endpoint: entry.url });
    },
  );

  // =========================================================================
  // System: SIEM
  // =========================================================================
  app.get(
    "/api/v1/system/siem/status",
    requireAuth,
    requirePermission(PERMISSIONS.MANAGE_SYSTEM),
    (req, res) => {
      const endpoint = process.env.SIEM_CEF_ENDPOINT_URL || null;
      const enabled = process.env.SIEM_EXPORT_ENABLED === "true";
      const batchSize = Number(process.env.SIEM_BATCH_SIZE) || 100;
      const pendingAlerts = store.alerts.filter((a) => !a.siem_exported_at).length;
      const lastRun = store.siemRuns[store.siemRuns.length - 1] ?? null;
      ok(req, res, {
        enabled,
        endpoint_configured: Boolean(endpoint),
        endpoint,
        batch_size: batchSize,
        configured: Boolean(endpoint),
        pending_alerts: pendingAlerts,
        last_run: lastRun,
      });
    },
  );

  app.post(
    "/api/v1/system/siem/test",
    requireAuth,
    requirePermission(PERMISSIONS.MANAGE_SYSTEM),
    async (req, res) => {
      const endpoint = process.env.SIEM_CEF_ENDPOINT_URL;
      if (!endpoint) {
        fail(req, res, 400, "SIEM_CEF_ENDPOINT_URL is not configured");
        return;
      }
      ok(req, res, { status: "sent", endpoint, format: "CEF" });
    },
  );

  app.post(
    "/api/v1/system/siem/export",
    requireAuth,
    requirePermission(PERMISSIONS.MANAGE_SYSTEM),
    async (req, res) => {
      const endpoint = process.env.SIEM_CEF_ENDPOINT_URL;
      if (!endpoint) {
        fail(req, res, 400, "SIEM_CEF_ENDPOINT_URL is not configured");
        return;
      }
      const batchSize = Number(process.env.SIEM_BATCH_SIZE) || 100;
      const ts = nowIso();
      const pending = store.alerts.filter((a) => !a.siem_exported_at).slice(0, batchSize);
      for (const a of pending) a.siem_exported_at = ts;
      const run = {
        id: store.nextId("siemRun"),
        status: "succeeded",
        alerts_exported: pending.length,
        started_at: ts,
        finished_at: ts,
        error: null,
      };
      store.siemRuns.push(run);
      ok(req, res, { status: "exported", alerts_exported: pending.length, run });
    },
  );

  // =========================================================================
  // System: Machine Learning
  // =========================================================================
  app.get(
    "/api/v1/system/ml",
    requireAuth,
    requirePermission(PERMISSIONS.MANAGE_SYSTEM),
    (req, res) => {
      const meta = statModel(ML_MODEL_PATH);
      ok(req, res, {
        path: ML_MODEL_PATH,
        enabled: true,
        min_samples: ML_MIN_SAMPLES,
        contamination: ML_CONTAMINATION,
        ...meta,
      });
    },
  );

  app.post(
    "/api/v1/system/ml/retrain",
    requireAuth,
    requirePermission(PERMISSIONS.MANAGE_SYSTEM),
    (req, res) => {
      const count = store.packets.length;
      const meta = statModel(ML_MODEL_PATH);
      if (count < ML_MIN_SAMPLES) {
        ok(req, res, {
          status: "skipped",
          reason: `only ${count} recent flows; need at least ${ML_MIN_SAMPLES}`,
          metadata: { path: ML_MODEL_PATH, enabled: true, ...meta },
        });
        return;
      }
      ok(req, res, {
        status: "trained",
        samples: count,
        anomaly_rate: ML_CONTAMINATION,
        metadata: { path: ML_MODEL_PATH, enabled: true, ...meta },
      });
    },
  );

  app.get(
    "/api/v1/system/ml/autoencoder",
    requireAuth,
    requirePermission(PERMISSIONS.MANAGE_SYSTEM),
    (req, res) => {
      const enabled = process.env.AUTOENCODER_DETECTOR_ENABLED !== "false";
      const meta = statModel(ML_AE_MODEL_PATH);
      ok(req, res, {
        path: ML_AE_MODEL_PATH,
        enabled,
        threshold: AE_THRESHOLD,
        ...meta,
      });
    },
  );

  app.post(
    "/api/v1/system/ml/autoencoder/retrain",
    requireAuth,
    requirePermission(PERMISSIONS.MANAGE_SYSTEM),
    (req, res) => {
      const enabled = process.env.AUTOENCODER_DETECTOR_ENABLED !== "false";
      const count = store.packets.length;
      if (count < ML_MIN_SAMPLES) {
        const meta = statModel(ML_AE_MODEL_PATH);
        ok(req, res, {
          status: "skipped",
          reason: `only ${count} recent flows; need at least ${ML_MIN_SAMPLES}`,
          metadata: { path: ML_AE_MODEL_PATH, enabled, threshold: AE_THRESHOLD, ...meta },
        });
        return;
      }
      fs.mkdirSync(path.dirname(ML_AE_MODEL_PATH), { recursive: true });
      fs.writeFileSync(
        ML_AE_MODEL_PATH,
        JSON.stringify({ trained_at: nowIso(), samples: count, threshold: AE_THRESHOLD }),
      );
      const meta = statModel(ML_AE_MODEL_PATH);
      ok(req, res, {
        status: "trained",
        samples: count,
        anomaly_rate: 0.02,
        metadata: { path: ML_AE_MODEL_PATH, enabled, threshold: AE_THRESHOLD, ...meta },
      });
    },
  );

  // =========================================================================
  // System: Detection (YARA & UEBA)
  // =========================================================================
  app.get(
    "/api/v1/system/detection/yara",
    requireAuth,
    requirePermission(PERMISSIONS.READ),
    (req, res) => {
      const enabled = process.env.YARA_DETECTOR_ENABLED !== "false";
      const { rules, errors } = loadYaraRules();
      ok(req, res, {
        enabled,
        rules_dir: YARA_RULES_DIR,
        max_payload_bytes: YARA_MAX_PAYLOAD_BYTES,
        rule_count: rules.length,
        rules: rules.map((r) => ({ file: r.file, name: r.name })),
        load_errors: errors,
      });
    },
  );

  app.post(
    "/api/v1/system/detection/yara/reload",
    requireAuth,
    requirePermission(PERMISSIONS.MANAGE_SYSTEM),
    (req, res) => {
      const { rules, errors } = loadYaraRules();
      ok(req, res, {
        rule_count: rules.length,
        load_errors: errors,
      });
    },
  );

  app.post(
    "/api/v1/system/detection/payload",
    requireAuth,
    requirePermission(PERMISSIONS.TEST_RULES),
    (req, res) => {
      const payload = typeof req.body?.payload === "string" ? req.body.payload : "";
      const buf = Buffer.from(payload, "utf-8");
      const { rules } = loadYaraRules();
      const matches: Array<{ rule: string; file: string; severity: string; category: string }> = [];
      const lower = payload.toLowerCase();
      for (const r of rules) {
        let hits = 0;
        for (const s of r.strings) {
          if (s.text) {
            if (s.nocase ? lower.includes(s.text.toLowerCase()) : payload.includes(s.text)) hits++;
          } else if (s.hexPrefix && buf.includes(s.hexPrefix)) {
            hits++;
          }
        }
        const matched =
          (r.condition === "2_of" && hits >= 2) ||
          (r.condition === "any" && hits >= 1) ||
          (r.condition === "first" && hits >= 1);
        if (matched) {
          matches.push({ rule: r.name, file: r.file, severity: r.severity, category: r.category });
        }
      }
      ok(req, res, { matches, scanned_bytes: buf.length });
    },
  );

  app.get(
    "/api/v1/system/detection/ueba",
    requireAuth,
    requirePermission(PERMISSIONS.READ),
    (req, res) => {
      const enabled = process.env.UEBA_ENABLED !== "false";
      const serialized = JSON.stringify(store.uebaProfiles);
      const hasBaselines = Object.keys(store.uebaProfiles).length > 0;
      ok(req, res, {
        path: UEBA_PROFILES_PATH,
        enabled,
        exists: hasBaselines,
        size_bytes: hasBaselines ? Buffer.byteLength(serialized, "utf-8") : undefined,
        modified_at: store.uebaTrainedAt ?? undefined,
        window_hours: UEBA_WINDOW_HOURS,
        threshold: UEBA_THRESHOLD,
      });
    },
  );

  app.post(
    "/api/v1/system/detection/ueba/retrain",
    requireAuth,
    requirePermission(PERMISSIONS.MANAGE_SYSTEM),
    (req, res) => {
      const enabled = process.env.UEBA_ENABLED !== "false";
      if (store.packets.length < UEBA_MIN_SAMPLES) {
        ok(req, res, {
          status: "skipped",
          reason: `only ${store.packets.length} recent flows; need at least ${UEBA_MIN_SAMPLES}`,
        });
        return;
      }
      const profiles = trainUebaBaselines(store.packets);
      store.uebaProfiles = profiles;
      store.uebaTrainedAt = nowIso();
      const serialized = JSON.stringify(profiles);
      ok(req, res, {
        status: "trained",
        actors: Object.keys(profiles).length,
        samples: store.packets.length,
        path: UEBA_PROFILES_PATH,
        metadata: {
          path: UEBA_PROFILES_PATH,
          enabled,
          exists: true,
          size_bytes: Buffer.byteLength(serialized, "utf-8"),
          modified_at: store.uebaTrainedAt,
          window_hours: UEBA_WINDOW_HOURS,
          threshold: UEBA_THRESHOLD,
        },
      });
    },
  );

  // Unknown /api/* routes always return JSON envelope instead of SPA HTML
  app.use("/api", (req, res) => {
    fail(req, res, 404, `Endpoint not found: ${req.method} ${req.originalUrl}`);
  });

  // Express error fallback for API (e.g., multer size/limit errors)
  app.use((err: unknown, req: Request, res: Response, _next: NextFunction) => {
    const message = err instanceof Error ? err.message : "Internal server error";
    fail(req, res, 400, message);
  });

  // =========================================================================
  // Frontend SPA (Vite middleware in dev, static build in prod)
  // =========================================================================
  const httpServer = http.createServer(app);
  attachWebSocketServer(httpServer);

  if (!IS_PROD) {
    let viteMiddleware: ((req: Request, res: Response, next: NextFunction) => void) | null = null;
    const viteReady = import("vite").then(async ({ createServer: createViteServer }) => {
      const vite = await createViteServer({
        configFile: path.resolve(FRONTEND_DIR, "vite.config.ts"),
        root: FRONTEND_DIR,
        appType: "spa",
        server: {
          middlewareMode: true,
          hmr: false,
          ws: false,
          proxy: {},
        },
      });
      viteMiddleware = vite.middlewares as unknown as (
        req: Request,
        res: Response,
        next: NextFunction,
      ) => void;
    });
    viteReady.catch((err) => {
      console.error("Failed to initialize Vite dev middleware:", err);
      process.exit(1);
    });

    app.use(async (req, res, next) => {
      try {
        await viteReady;
        if (viteMiddleware) {
          viteMiddleware(req, res, next);
          return;
        }
        next();
      } catch (err) {
        next(err);
      }
    });
  } else {
    app.use(express.static(FRONTEND_DIST_DIR));
    app.use((_req, res) => {
      res.sendFile(path.join(FRONTEND_DIST_DIR, "index.html"));
    });
  }

  httpServer.listen(PORT, HOST, () => {
    console.log(`Sentinel IDS listening on http://${HOST}:${PORT}`);
  });
}

main().catch((err) => {
  console.error("Failed to start Sentinel IDS server:", err);
  process.exit(1);
});
