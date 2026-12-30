import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type http from "node:http";
import type { Request } from "express";
import { createApp } from "../src/app.js";
import { SetupAccess } from "../src/setup/access.js";
import { parseFeatures } from "../src/config.js";
import { makeTestConfig } from "./helpers.js";

const fakeReq = (addr: string) => ({ socket: { remoteAddress: addr }, headers: {} }) as unknown as Request;

test("SetupAccess: token file, reuse across restart, constant-time check, release", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "artrekha-sa-"));
  const a = new SetupAccess(dir);
  const first = a.init(true);
  assert.ok(first.fresh && first.token && first.token.length >= 24);
  assert.match(first.token!, /^[A-Za-z0-9_-]+$/, "ASCII-safe token for a single log line");
  assert.equal(fs.readFileSync(path.join(dir, "setup-token"), "utf8").trim(), first.token);
  if (process.platform !== "win32") assert.equal(fs.statSync(path.join(dir, "setup-token")).mode & 0o777, 0o600);

  // A restart before completion keeps the token the operator already copied from the log.
  const again = new SetupAccess(dir).init(true);
  assert.equal(again.token, first.token);
  assert.equal(again.fresh, false);

  assert.equal(a.check(first.token), true);
  assert.equal(a.check(first.token + "x"), false);
  assert.equal(a.check(""), false);
  assert.equal(a.check(undefined), false);

  // loopback OR token
  assert.equal(a.authorizes(fakeReq("127.0.0.1"), ""), true);
  assert.equal(a.authorizes(fakeReq("::ffff:127.0.0.1"), ""), true);
  assert.equal(a.authorizes(fakeReq("172.17.0.1"), ""), false);
  assert.equal(a.authorizes(fakeReq("172.17.0.1"), first.token), true);
  assert.equal(a.authorizes(fakeReq("172.17.0.1"), "nope"), false);

  a.release();
  assert.equal(fs.existsSync(path.join(dir, "setup-token")), false);
  assert.equal(a.check(first.token), false, "released token no longer works");

  // Not open (setup finished): no token is made and a stale file is removed.
  fs.writeFileSync(path.join(dir, "setup-token"), "stale-stale-stale-stale-stale\n");
  const closed = new SetupAccess(dir).init(false);
  assert.equal(closed.token, null);
  assert.equal(fs.existsSync(path.join(dir, "setup-token")), false);
  fs.rmSync(dir, { recursive: true, force: true });
});

test("ARTREKHA_FEATURES: comma list, default empty, mock is the only feature", () => {
  assert.deepEqual(parseFeatures(undefined), { mock: false });
  assert.deepEqual(parseFeatures(""), { mock: false });
  assert.deepEqual(parseFeatures("other, nonsense"), { mock: false });
  assert.deepEqual(parseFeatures("MOCK"), { mock: true });
  assert.deepEqual(parseFeatures("x, mock ,y"), { mock: true });
});

function nonLoopbackIpv4(): string | null {
  for (const list of Object.values(os.networkInterfaces())) {
    for (const ni of list ?? []) if (ni.family === "IPv4" && !ni.internal) return ni.address;
  }
  return null;
}

test("first-run setup over HTTP: non-loopback needs the token, loopback does not, token burns, 410 lock stays", async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "artrekha-setup-"));
  const config = makeTestConfig(tmpDir, { mode: "accounts" });
  config.setupWizard = { mode: "auto", repoRoot: tmpDir };
  config.features = { mock: true };
  const { app, ttlMonitor, setupAccess, wizard } = createApp(config);
  const tokenFile = path.join(config.dataDir, "setup-token");
  assert.ok(setupAccess.token, "fresh install with no accounts generates a token");
  assert.equal(fs.readFileSync(tokenFile, "utf8").trim(), setupAccess.token);
  const token = setupAccess.token!;

  const server: http.Server = await new Promise((resolve) => {
    const s = app.listen(0, "0.0.0.0", () => resolve(s));
  });
  t.after(async () => {
    ttlMonitor.stop();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });
  const port = (server.address() as { port: number }).port;
  const lan = nonLoopbackIpv4();
  const loop = `http://127.0.0.1:${port}`;
  const json = { "Content-Type": "application/json" };

  // status is public and carries the feature flag + whether the console must ask for the token.
  const st = await fetch(`${loop}/api/auth/status`).then((r) => r.json());
  assert.deepEqual(st, { mode: "accounts", setupNeeded: true, loopback: true, features: { mock: true } });

  // setup status names the token file (never the token), mapped to the host path when the data root is.
  const sst = await fetch(`${loop}/api/setup/status`).then((r) => r.json());
  assert.equal(sst.tokenFile, tokenFile);
  assert.equal(sst.hostTokenFile, null, "no ARTREKHA_HOST_DATA_ROOT: no host path");
  assert.equal(typeof sst.container, "boolean");
  assert.ok(!JSON.stringify(sst).includes(token), "status never leaks the token");
  process.env.ARTREKHA_HOST_DATA_ROOT = "/volume1/docker/artrekha/data";
  t.after(() => { delete process.env.ARTREKHA_HOST_DATA_ROOT; });
  const hst = await fetch(`${loop}/api/setup/status`).then((r) => r.json());
  // Host-path mapping is POSIX (the console runs in a Linux container); Windows dev paths stay unmapped.
  if (path.sep === "/") assert.equal(hst.hostTokenFile, "/volume1/docker/artrekha/data/setup-token");
  else assert.equal(hst.hostTokenFile, null);
  delete process.env.ARTREKHA_HOST_DATA_ROOT;

  if (lan) {
    const net = `http://${lan}:${port}`;
    const nst = await fetch(`${net}/api/auth/status`).then((r) => r.json());
    assert.equal(nst.loopback, false, "a Docker-NAT style client is not loopback");
    // wizard API: refused without the token, accepted with it
    assert.equal((await fetch(`${net}/api/setup/state`)).status, 401);
    assert.equal((await fetch(`${net}/api/setup/state`, { headers: { "x-setup-token": "wrong-wrong-wrong-wrong-wrong" } })).status, 401);
    assert.equal((await fetch(`${net}/api/setup/state`, { headers: { "x-setup-token": token } })).status, 200);
    // first admin: refused without the token, accepted with it (body field or header)
    const noTok = await fetch(`${net}/api/auth/setup`, { method: "POST", headers: json, body: JSON.stringify({ username: "root-admin", password: "admin-password-123" }) });
    assert.equal(noTok.status, 403);
    assert.match((await noTok.json()).error, /SETUP_TOKEN_REQUIRED/);
    const badTok = await fetch(`${net}/api/auth/setup`, { method: "POST", headers: json, body: JSON.stringify({ username: "root-admin", password: "admin-password-123", setupToken: "nope-nope-nope-nope-nope" }) });
    assert.equal(badTok.status, 403);
  }

  // Wizard still open: finishing only the admin must NOT burn the token.
  const viaToken = await fetch(`${loop}/api/auth/setup`, { method: "POST", headers: json, body: JSON.stringify({ username: "root-admin", password: "admin-password-123" }) });
  assert.equal(viaToken.status, 201, "loopback needs no token");
  assert.ok(fs.existsSync(tokenFile), "wizard is still open, token stays");

  // Finish the wizard (skip) -> setup is complete -> token file deleted, 410 lock.
  assert.equal((await fetch(`${loop}/api/setup/skip`, { method: "POST" })).status, 200);
  assert.equal(wizard.isActive(), false);
  assert.equal(fs.existsSync(tokenFile), false, "token deleted when setup completes");
  assert.equal(setupAccess.token, null);
  assert.equal((await fetch(`${loop}/api/setup/state`, { headers: { "x-setup-token": token } })).status, 410, "410 lock after completion");
  if (lan) {
    const late = await fetch(`http://${lan}:${port}/api/setup/state`, { headers: { "x-setup-token": token } });
    assert.equal(late.status, 410);
  }
  assert.equal((await fetch(`${loop}/api/auth/setup`, { method: "POST", headers: json, body: JSON.stringify({ username: "second", password: "admin-password-123" }) })).status, 409);
});

test("a restart with finished setup creates no token", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "artrekha-setup2-"));
  const config = makeTestConfig(tmpDir, { mode: "accounts" });
  config.setupWizard = { mode: "off", repoRoot: tmpDir };
  const first = createApp(config);
  assert.ok(first.setupAccess.token, "no accounts yet: first admin still needs a token from outside");
  first.accounts.create("root-admin", "admin-password-123", "admin", "test");
  first.ttlMonitor.stop();
  const second = createApp(config);
  assert.equal(second.setupAccess.token, null);
  assert.equal(fs.existsSync(path.join(config.dataDir, "setup-token")), false);
  second.ttlMonitor.stop();
  fs.rmSync(tmpDir, { recursive: true, force: true });
});
