// Delete all data (admin): password + typed name, nothing deleted while running, applied at start with a
// verified backup; Terraform state, the staged deploy tree and keys under the data dir survive.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import http from "node:http";
import { createApp } from "../src/app.js";
import { artrekhaWipeKeep } from "../src/routes/adminData.js";
import { applyPendingWipe, assertSafeDir, listBackups, pendingWipe } from "../src/engine/wipe.js";
import { makeTestConfig } from "./helpers.js";

test("delete all data: a top-level mount like /data is allowed; the root and system dirs are refused", () => {
  const root = path.resolve("/");
  assert.equal(assertSafeDir(path.join(root, "data")), path.join(root, "data"));
  assert.equal(assertSafeDir(path.join(root, "var", "lib", "artrekha", "data")), path.join(root, "var", "lib", "artrekha", "data"));
  for (const bad of [root, path.join(root, "etc"), path.join(root, "usr"), path.join(root, "var"), path.join(root, "app"), path.join(root, "Users")]) {
    assert.throws(() => assertSafeDir(bad), /root-like/, bad);
  }
});

test("delete all data: admin API, then applied at start with tfstate/stage/keys kept", async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "artrekha-wipe-"));
  const config = makeTestConfig(tmpDir, { mode: "accounts" });
  config.keysDir = path.join(config.dataDir, "keys");
  let restarted = 0;
  const { app, ttlMonitor, accounts } = createApp(config, { restart: () => { restarted++; } });
  fs.mkdirSync(path.join(config.dataDir, "tfstate"), { recursive: true });
  fs.writeFileSync(path.join(config.dataDir, "tfstate", "docker.tfstate"), "{\"resources\":[1]}");
  fs.mkdirSync(path.join(config.dataDir, "stage"), { recursive: true });
  fs.writeFileSync(path.join(config.dataDir, "stage", "compose.yml"), "services: {}\n");
  fs.mkdirSync(config.keysDir, { recursive: true });
  fs.writeFileSync(path.join(config.keysDir, "signing.pem"), "KEY");
  accounts.create("root-admin", "root-password-1234", "admin", "test");
  accounts.create("dana", "dana-password-123", "operator", "test");

  const server: http.Server = await new Promise((resolve) => { const s = app.listen(0, "127.0.0.1", () => resolve(s)); });
  t.after(async () => {
    ttlMonitor.stop();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });
  const base = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
  const login = async (u: string, p: string) => ((await (await fetch(`${base}/api/auth/login`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ username: u, password: p }) })).json()) as { token: string }).token;
  const admin = await login("root-admin", "root-password-1234"), dana = await login("dana", "dana-password-123");
  const post = (tok: string, p: string, b: unknown) => fetch(`${base}${p}`, { method: "POST", headers: { authorization: `Bearer ${tok}`, "content-type": "application/json" }, body: JSON.stringify(b) });

  assert.equal((await post(dana, "/api/admin/data/wipe", { password: "dana-password-123", confirm: "ARTREKHA" })).status, 403, "admins only");
  assert.equal((await post(admin, "/api/admin/data/wipe", { password: "nope-nope-nope", confirm: "ARTREKHA" })).status, 403, "password re-check");
  assert.equal((await post(admin, "/api/admin/data/wipe", { password: "root-password-1234", confirm: "artrekha" })).status, 400, "exact name");
  assert.equal((await post(admin, "/api/admin/data/wipe", { password: "root-password-1234", confirm: "ARTREKHA" })).status, 202);
  assert.ok(fs.existsSync(path.join(config.dataDir, "users.json")), "nothing deleted while running");
  await new Promise((r) => setTimeout(r, 600));
  assert.equal(restarted, 1);
  const st = await (await fetch(`${base}/api/admin/data`, { headers: { authorization: `Bearer ${admin}` } })).json() as { keep: string[]; pending: { by: string } | null };
  assert.deepEqual(st.keep, ["stage", "tfstate", "keys"]);
  assert.equal(st.pending?.by, "root-admin");
  assert.deepEqual(artrekhaWipeKeep(config, { ARTREKHA_WIPE_KEEP: "vault, ../x" } as NodeJS.ProcessEnv), ["stage", "tfstate", "keys", "vault"]);

  // Next start: applied before anything reads the data dir.
  const r = applyPendingWipe(config.dataDir, { keep: artrekhaWipeKeep(config) });
  assert.equal(r.applied, true);
  assert.equal(pendingWipe(config.dataDir), null);
  assert.ok(!fs.existsSync(path.join(config.dataDir, "users.json")), "accounts gone: the wizard runs again");
  assert.equal(fs.readFileSync(path.join(config.dataDir, "tfstate", "docker.tfstate"), "utf8"), "{\"resources\":[1]}");
  assert.ok(fs.existsSync(path.join(config.dataDir, "stage", "compose.yml")));
  assert.equal(fs.readFileSync(path.join(config.keysDir, "signing.pem"), "utf8"), "KEY");
  const [b] = listBackups(config.dataDir);
  assert.ok(fs.existsSync(path.join(config.dataDir, "backups", b.name, "users.json")), "accounts are in the backup");
});
