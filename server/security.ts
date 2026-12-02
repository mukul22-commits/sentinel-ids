import crypto from "node:crypto";
import bcrypt from "bcryptjs";
import type { Role } from "./types.js";

const SECRET_KEY = process.env.SECRET_KEY || "sentinel-dev-secret-change-in-production-32bytes";
const JWT_ISSUER = "sentinel-ids";
const JWT_AUDIENCE = "sentinel-ids-api";
export const ACCESS_TOKEN_EXPIRE_MINUTES = 15;
export const REFRESH_TOKEN_EXPIRE_DAYS = 7;
export const MIN_PASSWORD_LENGTH = 12;

const COMMON_PASSWORDS = new Set([
  "password",
  "password1",
  "password123",
  "12345678",
  "123456789",
  "qwerty123",
  "qwertyuiop",
  "letmein",
  "admin123",
  "welcome1",
  "iloveyou",
  "monkey123",
  "dragon123",
  "abc12345",
  "passw0rd",
  "sentinel",
  "sentinel123",
]);

export const PERMISSIONS = {
  READ: "read",
  RESPOND: "respond",
  MANAGE_USERS: "manage_users",
  MANAGE_RULES: "manage_rules",
  VIEW_RULES: "view_rules",
  TEST_RULES: "test_rules",
  MANAGE_IOCS: "manage_iocs",
  VIEW_IOCS: "view_iocs",
  MANAGE_ALERTS: "manage_alerts",
  VIEW_ALERTS: "view_alerts",
  MANAGE_SYSTEM: "manage_system",
  MANAGE_POLICIES: "manage_policies",
  VIEW_POLICIES: "view_policies",
  VIEW_INCIDENTS: "view_incidents",
  MANAGE_INCIDENTS: "manage_incidents",
  VIEW_NOTIFICATIONS: "view_notifications",
  VIEW_SENSORS: "view_sensors",
  MANAGE_SENSORS: "manage_sensors",
} as const;

const PERMISSION_MATRIX: Record<Role, Set<string>> = {
  admin: new Set(Object.values(PERMISSIONS)),
  analyst: new Set([
    PERMISSIONS.READ,
    PERMISSIONS.RESPOND,
    PERMISSIONS.VIEW_RULES,
    PERMISSIONS.TEST_RULES,
    PERMISSIONS.VIEW_IOCS,
    PERMISSIONS.MANAGE_ALERTS,
    PERMISSIONS.VIEW_ALERTS,
    PERMISSIONS.VIEW_POLICIES,
    PERMISSIONS.VIEW_INCIDENTS,
    PERMISSIONS.MANAGE_INCIDENTS,
    PERMISSIONS.VIEW_NOTIFICATIONS,
    PERMISSIONS.VIEW_SENSORS,
  ]),
  viewer: new Set([
    PERMISSIONS.READ,
    PERMISSIONS.VIEW_RULES,
    PERMISSIONS.VIEW_IOCS,
    PERMISSIONS.VIEW_ALERTS,
    PERMISSIONS.VIEW_POLICIES,
    PERMISSIONS.VIEW_INCIDENTS,
    PERMISSIONS.VIEW_NOTIFICATIONS,
    PERMISSIONS.VIEW_SENSORS,
  ]),
};

export function hasPermission(role: string, permission: string): boolean {
  const set = PERMISSION_MATRIX[role as Role];
  return set ? set.has(permission) : false;
}

export function validRole(role: string): role is Role {
  return role === "admin" || role === "analyst" || role === "viewer";
}

export async function hashPassword(password: string): Promise<string> {
  return bcrypt.hash(password, 10);
}

export async function verifyPassword(password: string, hashed: string): Promise<boolean> {
  try {
    return await bcrypt.compare(password, hashed);
  } catch {
    return false;
  }
}

export function validatePasswordStrength(
  password: string,
  opts: { email?: string; username?: string } = {},
): string | null {
  if (password.length < MIN_PASSWORD_LENGTH) {
    return `Password must be at least ${MIN_PASSWORD_LENGTH} characters long`;
  }
  const lowered = password.toLowerCase();
  if (COMMON_PASSWORDS.has(lowered)) {
    return "Password is too common; choose a stronger one";
  }
  if (opts.email && lowered === opts.email.toLowerCase().split("@")[0]) {
    return "Password must not match the email local part";
  }
  if (opts.username && lowered === opts.username.toLowerCase()) {
    return "Password must not match the username";
  }
  return null;
}

export interface JwtClaims {
  sub: string;
  role: Role;
  jti: string;
  iat: number;
  exp: number;
  aud: string;
  iss: string;
  typ: "access" | "refresh";
  fid?: string;
}

function base64UrlEncode(input: Buffer | string): string {
  return Buffer.from(input)
    .toString("base64")
    .replace(/=/g, "")
    .replace(/\+/g, "-")
    .replace(/\//g, "_");
}

function base64UrlDecode(input: string): Buffer {
  const padded = input.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (input.length % 4)) % 4);
  return Buffer.from(padded, "base64");
}

function signJwt(payload: JwtClaims): string {
  const header = base64UrlEncode(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const body = base64UrlEncode(JSON.stringify(payload));
  const data = `${header}.${body}`;
  const sig = base64UrlEncode(crypto.createHmac("sha256", SECRET_KEY).update(data).digest());
  return `${data}.${sig}`;
}

export class AuthError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.code = code;
  }
}

function verifyJwt(token: string, expectedType: "access" | "refresh"): JwtClaims {
  const parts = token.split(".");
  if (parts.length !== 3) {
    throw new AuthError("invalid", "Invalid or malformed token");
  }
  const [headerB64, payloadB64, sigB64] = parts;
  const data = `${headerB64}.${payloadB64}`;
  const expectedSig = base64UrlEncode(crypto.createHmac("sha256", SECRET_KEY).update(data).digest());
  const a = Buffer.from(sigB64);
  const b = Buffer.from(expectedSig);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    throw new AuthError("invalid", "Invalid or malformed token");
  }
  let claims: JwtClaims;
  try {
    claims = JSON.parse(base64UrlDecode(payloadB64).toString("utf-8")) as JwtClaims;
  } catch {
    throw new AuthError("invalid", "Invalid or malformed token");
  }
  const now = Math.floor(Date.now() / 1000);
  if (claims.exp <= now) {
    throw new AuthError("expired", "Token has expired");
  }
  if (claims.aud !== JWT_AUDIENCE) {
    throw new AuthError("audience", "Token audience is invalid");
  }
  if (claims.iss !== JWT_ISSUER) {
    throw new AuthError("issuer", "Token issuer is invalid");
  }
  if (claims.typ !== expectedType) {
    throw new AuthError("type", "Token type is invalid for this operation");
  }
  return claims;
}

export function createAccessToken(userId: number, role: Role): string {
  const now = Math.floor(Date.now() / 1000);
  return signJwt({
    sub: String(userId),
    role,
    jti: crypto.randomUUID().replace(/-/g, ""),
    iat: now,
    exp: now + ACCESS_TOKEN_EXPIRE_MINUTES * 60,
    aud: JWT_AUDIENCE,
    iss: JWT_ISSUER,
    typ: "access",
  });
}

export function createRefreshToken(userId: number, role: Role, familyId: string): string {
  const now = Math.floor(Date.now() / 1000);
  return signJwt({
    sub: String(userId),
    role,
    jti: crypto.randomUUID().replace(/-/g, ""),
    iat: now,
    exp: now + REFRESH_TOKEN_EXPIRE_DAYS * 86400,
    aud: JWT_AUDIENCE,
    iss: JWT_ISSUER,
    typ: "refresh",
    fid: familyId,
  });
}

export function decodeAccessToken(token: string): JwtClaims {
  return verifyJwt(token, "access");
}

export function decodeRefreshToken(token: string): JwtClaims {
  return verifyJwt(token, "refresh");
}

export const tokenStore = {
  blockedJtis: new Set<string>(),
  usedRefreshJtis: new Set<string>(),
  revokedSinceByUser: new Map<number, number>(),
  resetTokens: new Map<string, { userId: number; expiresAt: number }>(),

  blockJti(jti: string) {
    this.blockedJtis.add(jti);
  },
  isJtiBlocked(jti: string): boolean {
    return this.blockedJtis.has(jti);
  },
  markRefreshUsed(jti: string) {
    this.usedRefreshJtis.add(jti);
  },
  isRefreshUsed(jti: string): boolean {
    return this.usedRefreshJtis.has(jti);
  },
  revokeUserTokens(userId: number) {
    this.revokedSinceByUser.set(userId, Math.floor(Date.now() / 1000));
  },
  userRevokedSince(userId: number): number | null {
    return this.revokedSinceByUser.get(userId) ?? null;
  },
  storeResetToken(token: string, userId: number, ttlSeconds: number) {
    this.resetTokens.set(token, { userId, expiresAt: Date.now() + ttlSeconds * 1000 });
  },
  consumeResetToken(token: string): number | null {
    const entry = this.resetTokens.get(token);
    this.resetTokens.delete(token);
    if (!entry || entry.expiresAt < Date.now()) {
      return null;
    }
    return entry.userId;
  },
};

export function hashSensorToken(token: string): string {
  return crypto.createHash("sha256").update(token, "utf8").digest("hex");
}

export function generateSensorToken(bytes = 32): string {
  return crypto.randomBytes(bytes).toString("base64url");
}
