import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type http from "node:http";
import { createApp } from "../src/app.js";
import { makeTestConfig } from "./helpers.js";

test("RBAC with console accounts: first admin, sessions, role checks, SoD, admin-only user management", async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "artrekha-acct-"));
  const config = makeTestConfig(tmpDir, { mode: "accounts", tokens: [{ token: "cell-submitter-token-0123456789", role: "submitter", username: "cell-01" }] });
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
  const post = (p: string, body: unknown, cookie = "") => fetch(base + p, { method: "POST", headers: { "Content-Type": "application/json", ...(cookie ? { Cookie: cookie } : {}) }, body: JSON.stringify(body) });
  const put = (p: string, body: unknown, cookie: string) => fetch(base + p, { method: "PUT", headers: { "Content-Type": "application/json", Cookie: cookie }, body: JSON.stringify(body) });
  const get = (p: string, cookie = "") => fetch(base + p, { headers: cookie ? { Cookie: cookie } : {} });
  const login = async (u: string, pw: string) => {
    const r = await post("/api/auth/login", { username: u, password: pw });
    assert.equal(r.status, 200, `login ${u}`);
    const c = r.headers.get("set-cookie") ?? "";
    assert.match(c, /artrekha_session=[^;]+; HttpOnly; SameSite=Strict/);
    return c.split(";")[0];
  };

  // First run: nothing is readable without a session; first admin only once.
  assert.deepEqual(await get("/api/auth/status").then((r) => r.json()), { mode: "accounts", setupNeeded: true, loopback: true, features: { mock: false } });
  assert.equal((await get("/api/scope")).status, 401);
  assert.equal((await post("/api/auth/setup", { username: "root-admin", password: "short" })).status, 400);
  assert.equal((await post("/api/auth/setup", { username: "root-admin", password: "admin-password-123" })).status, 201);
  assert.equal((await post("/api/auth/setup", { username: "second", password: "admin-password-123" })).status, 409);
  assert.equal((await post("/api/auth/login", { username: "root-admin", password: "wrong-password-xx" })).status, 401);

  const admin = await login("root-admin", "admin-password-123");
  assert.equal((await get("/api/auth/whoami", admin).then((r) => r.json())).role, "admin");
  for (const [u, role] of [["dana", "operator"], ["lee", "approver"], ["vic", "viewer"]]) {
    assert.equal((await post("/api/users", { username: u, password: `${u}-password-1234`, role }, admin)).status, 201);
  }
  const dana = await login("dana", "dana-password-1234");
  const lee = await login("lee", "lee-password-1234");
  const vic = await login("vic", "vic-password-1234");

  // Admin-only user management.
  assert.equal((await get("/api/users", lee)).status, 403);
  assert.equal((await post("/api/users", { username: "eve", password: "eve-password-1234", role: "admin" }, dana)).status, 403);
  assert.equal((await get("/api/users", admin).then((r) => r.json())).length, 4);

  // Role ladder: viewer reads, operator edits scope, only approver/admin sign.
  assert.equal((await get("/api/scope", vic)).status, 200);
  const scope = (await get("/api/scope", vic).then((r) => r.json())) as { scopeYaml: string };
  assert.equal((await put("/api/scope", { yamlText: scope.scopeYaml }, vic)).status, 403);
  assert.equal((await post("/api/gates/approve", { rationale: "looks right" }, dana)).status, 403);

  // SoD: whoever last modified the scope cannot sign it, even as approver; the identity comes from the session.
  assert.equal((await put("/api/scope", { yamlText: scope.scopeYaml }, lee)).status, 200);
  const sod = await post("/api/gates/approve", { rationale: "self approval attempt", approver: "someone-else" }, lee);
  assert.equal(sod.status, 403);
  assert.match((await sod.json()).error, /SOD_VIOLATION: Approver 'lee'/);
  const byAdmin = await post("/api/gates/approve", { rationale: "independent review" }, admin);
  assert.notEqual(byAdmin.status, 401);
  assert.notEqual(byAdmin.status, 403, "admin passes the approver role check and is not the scope author");

  // Machine tokens keep working in accounts mode, and stay confined to their role.
  const sub = { Authorization: "Bearer cell-submitter-token-0123456789" };
  assert.equal((await fetch(`${base}/api/auth/whoami`, { headers: sub }).then((r) => r.json())).role, "submitter");
  assert.equal((await fetch(`${base}/api/scope`, { headers: sub })).status, 403);

  // Role change and removal end the user's sessions; the last admin is protected.
  assert.equal((await put("/api/users/vic/role", { role: "operator" }, admin)).status, 200);
  assert.equal((await get("/api/scope", vic)).status, 401, "old session dropped after a role change");
  assert.equal((await put("/api/users/root-admin/role", { role: "viewer" }, admin)).status, 409);
  assert.equal((await fetch(`${base}/api/users/root-admin`, { method: "DELETE", headers: { Cookie: admin } })).status, 409);
  assert.equal((await fetch(`${base}/api/users/dana`, { method: "DELETE", headers: { Cookie: admin } })).status, 200);
  assert.equal((await get("/api/scope", dana)).status, 401);

  // Logout ends the session; every account action is audited under "auth".
  assert.equal((await post("/api/auth/logout", {}, lee)).status, 200);
  assert.equal((await get("/api/scope", lee)).status, 401);
  const audit = ((await get("/api/audit?limit=500", admin).then((r) => r.json())) as { events: Array<{ category: string; action: string }> }).events;
  const actions = new Set(audit.filter((a) => a.category === "auth").map((a) => a.action));
  for (const a of ["account_bootstrap", "login", "login_failed", "account_create", "sod_violation", "account_role", "account_remove"]) assert.ok(actions.has(a), `audited: ${a}`);
  const users = fs.readFileSync(path.join(tmpDir, "data", "users.json"), "utf8");
  assert.ok(!users.includes("password-123"), "no plaintext passwords on disk");
});
