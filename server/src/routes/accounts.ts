// Console accounts API (auth mode "accounts"). Same contract as the ANTEX console:
//   GET  /api/auth/status           public: auth mode + whether the first admin still has to be created
//   POST /api/auth/setup            first admin only, from this machine (loopback socket) and only while no account exists
//   POST /api/auth/login|logout     session cookie (HttpOnly, SameSite=Strict) + token for API clients
//   GET/POST /api/users, PUT /api/users/:name/role, DELETE /api/users/:name   (admin)
import express, { type Request, type Response } from "express";
import type { AppConfig } from "../config.js";
import type { StateStore } from "../store.js";
import type { AuthIdentity } from "../types.js";
import { AccountError, readCookie, SESSION_COOKIE, type AccountRole, type AccountStore } from "../engine/accounts.js";
import { matchAuthToken, requireRole, sessionTokenOf, tokenSessionStoreFor } from "../engine/auth.js";
import { isLoopbackRequest, tokenFromRequest, type SetupAccess } from "../setup/access.js";

// Secure when the console serves TLS itself, or a reverse proxy says the client used https.
const secureCookie = (config: AppConfig, req: Request) => Boolean(config.tls) || String(req.headers["x-forwarded-proto"] ?? "").split(",")[0].trim() === "https";
const cookie = (token: string, maxAge: number, secure: boolean) => `${SESSION_COOKIE}=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${maxAge}${secure ? "; Secure" : ""}`;

export function createAccountsRouter(config: AppConfig, accounts: AccountStore, store: StateStore, access?: SetupAccess, onSettle?: () => void): express.Router {
  const router = express.Router();
  const who = (req: Request) => (req as Request & { artrekhaUser?: AuthIdentity }).artrekhaUser;
  const fail = (res: Response, e: unknown) => {
    if (e instanceof AccountError) res.status(e.status).json({ error: e.message });
    else res.status(500).json({ error: "internal error" });
  };
  const audit = (action: string, actor: string, outcome: "OK" | "BLOCKED", summary: string, details?: Record<string, unknown>) =>
    store.appendAudit({ category: "auth", action, actor, outcome, summary, details });

  router.get("/auth/status", (req, res) => {
    res.json({
      mode: config.auth.mode,
      setupNeeded: config.auth.mode === "accounts" && accounts.count === 0,
      loopback: isLoopbackRequest(req),
      features: { mock: config.features.mock }
    });
  });

  router.post("/auth/setup", (req, res) => {
    if (config.auth.mode !== "accounts") return res.status(409).json({ error: "accounts mode is not enabled (ARTREKHA_AUTH_MODE)" });
    if (accounts.count > 0) return res.status(409).json({ error: "already set up: sign in" });
    const b = (req.body ?? {}) as { username?: unknown; password?: unknown; setupToken?: unknown };
    // From this machine, or with the one-time setup token (needed behind Docker NAT).
    const tokenOk = access ? access.authorizes(req, tokenFromRequest(req, b.setupToken)) : isLoopbackRequest(req);
    if (!tokenOk) return res.status(403).json({ error: "SETUP_TOKEN_REQUIRED: create the first admin from this machine, or enter the setup token from the container log ('ARTREKHA setup token: ...')." });
    try {
      accounts.create(String(b.username ?? ""), String(b.password ?? ""), "admin", "first-run");
      audit("account_bootstrap", String(b.username), "OK", "First admin account created");
      onSettle?.();
      res.status(201).json({ ok: true });
    } catch (e) { fail(res, e); }
  });

  router.post("/auth/login", (req, res) => {
    if (config.auth.mode === "token") {
      const b = (req.body ?? {}) as { token?: unknown };
      const rawToken = String(b.token ?? "").trim();
      const matched = matchAuthToken(rawToken, config);
      if (!matched) {
        audit("login_failed", "(token)", "BLOCKED", "Token sign-in failed");
        return res.status(401).json({ error: "invalid token" });
      }
      if (matched.role === "submitter") {
        audit("login_failed", matched.username, "BLOCKED", "Machine submitter token refused for console login");
        return res.status(403).json({ error: "submitter tokens are machine-only and cannot sign in to the console" });
      }
      const prevSid = readCookie(req.headers.cookie, SESSION_COOKIE);
      if (prevSid) tokenSessionStoreFor(config).delete(prevSid);
      const sid = tokenSessionStoreFor(config).create(matched.username, matched.role);
      audit("login", matched.username, "OK", `Signed in via token as ${matched.role}`);
      res.setHeader("Set-Cookie", cookie(sid, 43_200, secureCookie(config, req)));
      return res.json({ username: matched.username, role: matched.role, authMode: "token", source: "session" });
    }
    if (config.auth.mode !== "accounts") return res.status(409).json({ error: "accounts mode is not enabled (ARTREKHA_AUTH_MODE)" });
    const b = (req.body ?? {}) as { username?: unknown; password?: unknown };
    const username = String(b.username ?? "").slice(0, 64);
    const token = accounts.login(username, String(b.password ?? ""));
    if (!token) {
      audit("login_failed", username || "(empty)", "BLOCKED", "Sign-in failed");
      return res.status(401).json({ error: "invalid credentials" });
    }
    const s = accounts.session(token)!;
    audit("login", s.username, "OK", `Signed in as ${s.role}`);
    res.setHeader("Set-Cookie", cookie(token, 43_200, secureCookie(config, req)));
    res.json({ username: s.username, role: s.role, authMode: "accounts", source: "session", token });
  });

  router.post("/auth/logout", (req, res) => {
    const t = sessionTokenOf(req);
    if (t) accounts.logout(t);
    const sid = readCookie(req.headers.cookie, SESSION_COOKIE);
    if (sid) tokenSessionStoreFor(config).delete(sid);
    res.setHeader("Set-Cookie", cookie("", 0, secureCookie(config, req)));
    res.json({ ok: true });
  });

  router.get("/users", requireRole(config, "admin"), (_req, res) => {
    res.json(accounts.list());
  });

  router.post("/users", requireRole(config, "admin"), (req, res) => {
    const b = (req.body ?? {}) as { username?: unknown; password?: unknown; role?: unknown };
    try {
      accounts.create(String(b.username ?? ""), String(b.password ?? ""), String(b.role ?? "viewer") as AccountRole, who(req)!.username);
      audit("account_create", who(req)!.username, "OK", `Created ${String(b.username)} (${String(b.role ?? "viewer")})`);
      res.status(201).json({ ok: true });
    } catch (e) { fail(res, e); }
  });

  router.put("/users/:name/role", requireRole(config, "admin"), (req, res) => {
    const role = String((req.body ?? {}).role ?? "") as AccountRole;
    try {
      accounts.setRole(req.params.name, role);
      audit("account_role", who(req)!.username, "OK", `${req.params.name} is now ${role}`);
      res.json({ ok: true });
    } catch (e) { fail(res, e); }
  });

  router.delete("/users/:name", requireRole(config, "admin"), (req, res) => {
    if (req.params.name === who(req)!.username) return res.status(409).json({ error: "you cannot remove your own account" });
    try {
      accounts.remove(req.params.name);
      audit("account_remove", who(req)!.username, "OK", `Removed ${req.params.name}`);
      res.json({ ok: true });
    } catch (e) { fail(res, e); }
  });

  return router;
}
