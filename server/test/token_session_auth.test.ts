import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type http from "node:http";
import { createApp } from "../src/app.js";
import { makeTestConfig } from "./helpers.js";

test("Token mode: unauthenticated requests get no data or health metadata, token login issues HttpOnly session cookies, and switching tokens rotates sessions", async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "artrekha-tok-sess-"));
  const tokens = [
    { token: "sub-tok-0123456789", role: "submitter" as const, username: "osint-shim" },
    { token: "view-tok-0123456789", role: "viewer" as const, username: "fleet-viewer" },
    { token: "op-tok-0123456789", role: "operator" as const, username: "operator" },
    { token: "app-tok-0123456789", role: "approver" as const, username: "approver" }
  ];
  const config = makeTestConfig(tmpDir, { mode: "token", tokens });
  const { app, ttlMonitor } = createApp(config);
  const server: http.Server = await new Promise((resolve) => {
    const s = app.listen(0, "127.0.0.1", () => resolve(s));
  });
  t.after(async () => {
    ttlMonitor.stop();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  const base = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
  const get = (p: string, headers: Record<string, string> = {}) => fetch(base + p, { headers });
  const post = (p: string, body: unknown, headers: Record<string, string> = {}) =>
    fetch(base + p, {
      method: "POST",
      headers: { "Content-Type": "application/json", ...headers },
      body: JSON.stringify(body)
    });
  const put = (p: string, body: unknown, headers: Record<string, string> = {}) =>
    fetch(base + p, {
      method: "PUT",
      headers: { "Content-Type": "application/json", ...headers },
      body: JSON.stringify(body)
    });

  // 1. Unauthenticated /api/health returns { ok: true } with zero leaked metadata.
  const unauthHealth = await get("/api/health");
  assert.equal(unauthHealth.status, 200);
  assert.deepEqual(await unauthHealth.json(), { ok: true });

  // Authenticated /api/health (via Bearer token) returns full metadata.
  const bearerHealth = await get("/api/health", { Authorization: "Bearer view-tok-0123456789" });
  assert.equal(bearerHealth.status, 200);
  const bearerHealthJson = (await bearerHealth.json()) as Record<string, unknown>;
  assert.equal(bearerHealthJson.ok, true);
  assert.equal(bearerHealthJson.engagementId, "artrekha-lab-2026-q4");
  assert.equal(bearerHealthJson.policyStatus, "LOCKDOWN");
  assert.ok(bearerHealthJson.signingKeyFingerprint);

  // 2. Unauthenticated requests to protected endpoints return 401.
  for (const endpoint of ["/api/auth/whoami", "/api/scope", "/api/inventory", "/api/gates", "/api/audit", "/api/events"]) {
    const res = await get(endpoint);
    assert.equal(res.status, 401, `expected 401 for unauthenticated ${endpoint}`);
  }

  // 3. Invalid token login fails with 401 and sets no cookie.
  const badLogin = await post("/api/auth/login", { token: "wrong-token" });
  assert.equal(badLogin.status, 401);
  assert.equal(badLogin.headers.get("set-cookie"), null);

  // 4. Machine submitter token is refused for console login with 403 and sets no cookie.
  const subLogin = await post("/api/auth/login", { token: "sub-tok-0123456789" });
  assert.equal(subLogin.status, 403);
  assert.equal(subLogin.headers.get("set-cookie"), null);

  // 5. Operator token login succeeds, sets HttpOnly SameSite=Strict cookie, and grants operator access.
  const opLogin = await post("/api/auth/login", { token: "op-tok-0123456789" });
  assert.equal(opLogin.status, 200);
  const opSetCookie = opLogin.headers.get("set-cookie") ?? "";
  assert.match(opSetCookie, /artrekha_session=[^;]+; HttpOnly; SameSite=Strict/);
  const opCookie = opSetCookie.split(";")[0];
  const opIdent = (await opLogin.json()) as { username: string; role: string; authMode: string; source: string };
  assert.deepEqual(opIdent, { username: "operator", role: "operator", authMode: "token", source: "session" });

  // Authenticated /api/health via session cookie returns full metadata.
  const cookieHealth = await get("/api/health", { Cookie: opCookie });
  assert.equal(cookieHealth.status, 200);
  const cookieHealthJson = (await cookieHealth.json()) as Record<string, unknown>;
  assert.equal(cookieHealthJson.engagementId, "artrekha-lab-2026-q4");
  assert.ok(cookieHealthJson.signingKeyFingerprint);

  // Operator session can read and update scope, but cannot approve gates (403).
  const scopeRes = await get("/api/scope", { Cookie: opCookie });
  assert.equal(scopeRes.status, 200);
  const scopeBody = (await scopeRes.json()) as { scopeYaml: string };
  assert.equal((await put("/api/scope", { yamlText: scopeBody.scopeYaml }, { Cookie: opCookie })).status, 200);
  assert.equal((await post("/api/gates/approve", { rationale: "operator cannot sign" }, { Cookie: opCookie })).status, 403);

  // 6. Explicit invalid Bearer header fails closed even when a valid session cookie is also present.
  assert.equal(
    (await get("/api/scope", { Cookie: opCookie, Authorization: "Bearer invalid-bearer" })).status,
    401
  );

  // 7. Switching to approver token rotates cookie, invalidates old operator cookie, and passes RBAC + SoD.
  const appLogin = await post("/api/auth/login", { token: "app-tok-0123456789" }, { Cookie: opCookie });
  assert.equal(appLogin.status, 200);
  const appSetCookie = appLogin.headers.get("set-cookie") ?? "";
  assert.match(appSetCookie, /artrekha_session=[^;]+; HttpOnly; SameSite=Strict/);
  const appCookie = appSetCookie.split(";")[0];
  assert.notEqual(appCookie, opCookie);
  assert.equal((await get("/api/scope", { Cookie: opCookie })).status, 401, "old operator cookie invalidated on switch");

  const appWho = (await get("/api/auth/whoami", { Cookie: appCookie }).then((r) => r.json())) as { username: string; role: string };
  assert.equal(appWho.username, "approver");
  assert.equal(appWho.role, "approver");

  const approveAttempt = await post("/api/gates/approve", { rationale: "independent signoff" }, { Cookie: appCookie });
  assert.notEqual(approveAttempt.status, 401);
  assert.notEqual(approveAttempt.status, 403);

  // 8. Logout revokes session and clears cookie.
  const logoutRes = await post("/api/auth/logout", {}, { Cookie: appCookie });
  assert.equal(logoutRes.status, 200);
  assert.match(logoutRes.headers.get("set-cookie") ?? "", /Max-Age=0/);
  assert.equal((await get("/api/scope", { Cookie: appCookie })).status, 401);

  // 9. Auth audit trail records login_failed and login.
  const auditRes = await get("/api/audit?limit=100", { Authorization: "Bearer view-tok-0123456789" });
  assert.equal(auditRes.status, 200);
  const auditEvents = ((await auditRes.json()) as { events: Array<{ category: string; action: string }> }).events;
  const authActions = new Set(auditEvents.filter((e) => e.category === "auth").map((e) => e.action));
  assert.ok(authActions.has("login_failed"));
  assert.ok(authActions.has("login"));
});

test("Accounts mode: unauthenticated /api/health returns only { ok: true }", async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "artrekha-acct-health-"));
  const config = makeTestConfig(tmpDir, { mode: "accounts" });
  const { app, ttlMonitor } = createApp(config);
  const server: http.Server = await new Promise((resolve) => {
    const s = app.listen(0, "127.0.0.1", () => resolve(s));
  });
  t.after(async () => {
    ttlMonitor.stop();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  const base = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
  const res = await fetch(`${base}/api/health`);
  assert.equal(res.status, 200);
  assert.deepEqual(await res.json(), { ok: true });
});
