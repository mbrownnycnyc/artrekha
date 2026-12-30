import crypto from "node:crypto";
import type { Request, Response, NextFunction } from "express";
import type { AppConfig } from "../config.js";
import type { AuthIdentity, AuthRole } from "../types.js";
import { readCookie, SESSION_COOKIE, type AccountStore } from "./accounts.js";

const ROLE_RANK: Record<AuthRole, number> = {
  submitter: 0,
  viewer: 1,
  operator: 2,
  approver: 3,
  admin: 4
};

const SESSION_MS = 12 * 3_600_000;
const MAX_TOKEN_SESSIONS = 256;

export type TokenSessionRole = Exclude<AuthRole, "submitter">;
type TokenSession = { username: string; role: TokenSessionRole; expires: number };

/**
 * In-memory session store for token-mode console logins carried via HttpOnly session cookie.
 * Caps active sessions and evicts expired entries before oldest entries.
 */
export class TokenSessionStore {
  private readonly sessions = new Map<string, TokenSession>();
  private readonly now: () => number;

  constructor(now: () => number = Date.now) {
    this.now = now;
  }

  create(username: string, role: TokenSessionRole): string {
    const now = this.now();
    if (this.sessions.size >= MAX_TOKEN_SESSIONS) {
      for (const [k, s] of this.sessions) {
        if (s.expires < now) this.sessions.delete(k);
      }
      while (this.sessions.size >= MAX_TOKEN_SESSIONS) {
        const oldest = this.sessions.keys().next().value;
        if (!oldest) break;
        this.sessions.delete(oldest);
      }
    }
    const id = crypto.randomBytes(32).toString("base64url");
    this.sessions.set(id, { username, role, expires: now + SESSION_MS });
    return id;
  }

  get(id: string | undefined): TokenSession | null {
    if (!id) return null;
    const s = this.sessions.get(id);
    if (!s) return null;
    if (s.expires < this.now()) {
      this.sessions.delete(id);
      return null;
    }
    return s;
  }

  delete(id: string | undefined): void {
    if (id) this.sessions.delete(id);
  }
}

// Account and token session stores are bound per app config (tests create several apps in one process).
const accountStores = new WeakMap<AppConfig, AccountStore>();
const tokenSessionStores = new WeakMap<AppConfig, TokenSessionStore>();
export function bindAccountStore(config: AppConfig, store: AccountStore): void {
  accountStores.set(config, store);
}
export function accountStoreFor(config: AppConfig): AccountStore | undefined {
  return accountStores.get(config);
}
export function tokenSessionStoreFor(config: AppConfig): TokenSessionStore {
  let store = tokenSessionStores.get(config);
  if (!store) {
    store = new TokenSessionStore();
    tokenSessionStores.set(config, store);
  }
  return store;
}
export function sessionTokenOf(req: Request): string | undefined {
  const a = (req.headers.authorization || "").trim();
  if (a.toLowerCase().startsWith("bearer ")) return a.slice(7).trim();
  return readCookie(req.headers.cookie, SESSION_COOKIE);
}

function constantTimeTokenMatch(candidate: string, expected: string): boolean {
  const h1 = crypto.createHash("sha256").update(candidate, "utf8").digest();
  const h2 = crypto.createHash("sha256").update(expected, "utf8").digest();
  return crypto.timingSafeEqual(h1, h2);
}

/**
 * Match a raw bearer/login token against configured static auth tokens using constant-time comparison.
 */
export function matchAuthToken(
  candidate: string,
  config: AppConfig
): { username: string; role: AuthRole } | null {
  if (!candidate) return null;
  for (const entry of config.auth.tokens) {
    if (constantTimeTokenMatch(candidate, entry.token)) {
      return { username: entry.username, role: entry.role };
    }
  }
  return null;
}

export function resolveRequestIdentity(
  req: Request,
  config: AppConfig
): AuthIdentity | null {
  if (config.auth.mode === "off") {
    return {
      username: "local-operator",
      role: "approver",
      authMode: "off",
      source: "loopback-unauth"
    };
  }

  const authHeader = (req.headers.authorization || "").trim();
  if (authHeader.toLowerCase().startsWith("bearer ")) {
    const bearer = authHeader.slice(7).trim();
    // Machine tokens (cells, MCP shim, enforcer) work in token and accounts mode alike.
    const matched = matchAuthToken(bearer, config);
    if (matched) {
      return {
        username: matched.username,
        role: matched.role,
        authMode: config.auth.mode,
        source: "bearer-token"
      };
    }
    if (config.auth.mode !== "accounts") return null;
  }

  if (config.auth.mode === "accounts") {
    const s = accountStoreFor(config)?.session(sessionTokenOf(req));
    return s ? { username: s.username, role: s.role, authMode: "accounts", source: "session" } : null;
  }

  if (config.auth.mode === "token") {
    const s = tokenSessionStoreFor(config).get(readCookie(req.headers.cookie, SESSION_COOKIE));
    if (s) {
      return {
        username: s.username,
        role: s.role,
        authMode: "token",
        source: "session"
      };
    }
  }

  if (config.auth.trustProxyHeaders) {
    const fwdUser = String(req.headers["x-forwarded-user"] || "").trim();
    const fwdRoleRaw = String(req.headers["x-forwarded-role"] || "").trim().toLowerCase();
    if (
      fwdUser &&
      (fwdRoleRaw === "viewer" || fwdRoleRaw === "operator" || fwdRoleRaw === "approver")
    ) {
      return {
        username: fwdUser,
        role: fwdRoleRaw,
        authMode: "token",
        source: "trusted-proxy-header"
      };
    }
  }

  return null;
}

export function requireRole(
  config: AppConfig,
  minRole: AuthRole
): (req: Request, res: Response, next: NextFunction) => void {
  return (req, res, next) => {
    const identity = resolveRequestIdentity(req, config);
    if (!identity) {
      res.status(401).json({ error: "AUTH_REQUIRED: Valid Bearer token required" });
      return;
    }
    if (ROLE_RANK[identity.role] < ROLE_RANK[minRole]) {
      res.status(403).json({
        error: `RBAC_DENIED: Role '${identity.role}' lacks required '${minRole}' privilege`
      });
      return;
    }
    (req as Request & { artrekhaUser?: AuthIdentity }).artrekhaUser = identity;
    next();
  };
}

// Allows exactly the listed roles (no rank inheritance). Used for the machine-only
// submitter endpoint so a human viewer token cannot inject candidates either.
export function requireAnyRole(
  config: AppConfig,
  roles: AuthRole[]
): (req: Request, res: Response, next: NextFunction) => void {
  return (req, res, next) => {
    const identity = resolveRequestIdentity(req, config);
    if (!identity) {
      res.status(401).json({ error: "AUTH_REQUIRED: Valid Bearer token required" });
      return;
    }
    // An admin may do anything an approver may (never the machine-only submitter role).
    if (!roles.includes(identity.role) && !(identity.role === "admin" && roles.includes("approver"))) {
      res.status(403).json({ error: `RBAC_DENIED: Role '${identity.role}' not in [${roles.join(", ")}]` });
      return;
    }
    (req as Request & { artrekhaUser?: AuthIdentity }).artrekhaUser = identity;
    next();
  };
}

export function checkSeparationOfDuties(params: {
  authMode: "off" | "token" | "accounts";
  approver: string;
  lastScopeModifiedBy?: string;
}): { ok: boolean; error?: string } {
  if (params.authMode === "off" || !params.lastScopeModifiedBy) {
    return { ok: true };
  }
  if (params.approver.trim().toLowerCase() === params.lastScopeModifiedBy.trim().toLowerCase()) {
    return {
      ok: false,
      error: `SOD_VIOLATION: Approver '${params.approver}' cannot self-approve a scope modified by '${params.lastScopeModifiedBy}'`
    };
  }
  return { ok: true };
}
