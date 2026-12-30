// Optional native TLS: env parsing (fail closed on half config) and a live HTTPS server whose session cookie is Secure.
// The live test mints a throwaway cert with openssl; without openssl on PATH it is skipped with a message.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import https from "node:https";
import { createApp } from "../src/app.js";
import { readTls, tlsPathsFromEnv } from "../src/tls.js";
import { makeTestConfig } from "./helpers.js";

test("tlsPathsFromEnv: unset is plain HTTP, half-set throws, both set returns paths", () => {
  assert.equal(tlsPathsFromEnv({}), null);
  assert.throws(() => tlsPathsFromEnv({ ARTREKHA_TLS_CERT: "/c.pem" }), /both be set/);
  assert.throws(() => tlsPathsFromEnv({ ARTREKHA_TLS_KEY: "/k.pem" }), /both be set/);
  assert.deepEqual(tlsPathsFromEnv({ ARTREKHA_TLS_CERT: "/c.pem", ARTREKHA_TLS_KEY: "/k.pem" }), { certPath: "/c.pem", keyPath: "/k.pem" });
  assert.throws(() => readTls({ certPath: "/no/such/c.pem", keyPath: "/no/such/k.pem" }), /cannot read TLS files/);
});

test("console serves HTTPS and the session cookie carries Secure", async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "artrekha-tls-"));
  t.after(() => fs.rmSync(tmpDir, { recursive: true, force: true }));
  const cert = path.join(tmpDir, "c.pem"), key = path.join(tmpDir, "k.pem");
  const r = spawnSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert, "-days", "2", "-subj", "/CN=localhost"], { encoding: "utf8" });
  if (r.status !== 0) return t.skip("openssl not found on PATH: live TLS test skipped");

  const config = { ...makeTestConfig(tmpDir, { mode: "accounts" }), tls: { certPath: cert, keyPath: key } };
  const { app, ttlMonitor } = createApp(config);
  const server = https.createServer({ ...readTls(config.tls), minVersion: "TLSv1.2" }, app);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  t.after(async () => {
    ttlMonitor.stop();
    server.closeAllConnections?.();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });
  const port = (server.address() as { port: number }).port;
  const post = (p: string, body: unknown) =>
    new Promise<{ status: number; cookie: string }>((resolve, reject) => {
      const data = JSON.stringify(body);
      const rq = https.request({ host: "127.0.0.1", port, path: p, method: "POST", rejectUnauthorized: false, headers: { "content-type": "application/json", "content-length": Buffer.byteLength(data) } }, (rs) => {
        rs.resume();
        rs.on("end", () => resolve({ status: rs.statusCode ?? 0, cookie: String(rs.headers["set-cookie"] ?? "") }));
      });
      rq.on("error", reject);
      rq.end(data);
    });
  assert.equal((await post("/api/auth/setup", { username: "root-admin", password: "admin-password-123" })).status, 201);
  const login = await post("/api/auth/login", { username: "root-admin", password: "admin-password-123" });
  assert.equal(login.status, 200);
  assert.match(login.cookie, /artrekha_session=[^;]+; HttpOnly; SameSite=Strict; Path=\/; Max-Age=\d+; Secure/);
});
