// docker/ensure-tls.sh: HTTPS is the default. The wrapper generates a self-signed cert under the
// data dir when none exists, respects an operator-provided cert, and the explicit opt-out. These
// tests drive the POSIX-sh script directly (no app deps); they skip when sh or openssl is missing.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const SCRIPT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../docker/ensure-tls.sh");
const haveSh = spawnSync("sh", ["-c", "true"]).status === 0;
const haveOpenssl = spawnSync("openssl", ["version"]).status === 0;

// The final arg is the "app": a tiny sh command that prints the TLS env the wrapper exported.
const PRINT_ENV = ["sh", "-c", 'printf "CERT=%s\\nKEY=%s\\n" "${ARTREKHA_TLS_CERT:-}" "${ARTREKHA_TLS_KEY:-}"'];

function runEntrypoint(dataDir: string, env: Record<string, string>) {
  return spawnSync("sh", [SCRIPT, ...PRINT_ENV], {
    encoding: "utf8",
    env: { ...process.env, DATA_DIR: dataDir, ...env }
  });
}

test("ensure-tls.sh generates a cert by default and exports the paths", (t) => {
  if (!haveSh || !haveOpenssl) return t.skip("sh/openssl not on PATH");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "artrekha-ensure-tls-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));

  const r = runEntrypoint(dir, { ARTREKHA_TLS_SAN: "DNS:unit.example.lan", ARTREKHA_TLS_CN: "unit-console" });
  assert.equal(r.status, 0, r.stderr);

  const crt = path.join(dir, "tls", "console.crt");
  const key = path.join(dir, "tls", "console.key");
  assert.ok(fs.existsSync(crt), "console.crt should be generated");
  assert.ok(fs.existsSync(key), "console.key should be generated");
  // The wrapper exec'd the app with the two env vars pointing at the generated files.
  assert.match(r.stdout, new RegExp(`CERT=${crt.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}`));
  assert.match(r.stdout, new RegExp(`KEY=${key.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}`));

  // Key is private (0600). Cert carries the base SAN plus the operator's extra SAN.
  assert.equal(fs.statSync(key).mode & 0o777, 0o600);
  const san = spawnSync("openssl", ["x509", "-in", crt, "-noout", "-ext", "subjectAltName"], { encoding: "utf8" }).stdout;
  assert.match(san, /DNS:localhost/);
  assert.match(san, /127\.0\.0\.1/);
  assert.match(san, /unit\.example\.lan/);
});

test("ensure-tls.sh reuses an existing cert (no regeneration, NixOS sealed-key path)", (t) => {
  if (!haveSh || !haveOpenssl) return t.skip("sh/openssl not on PATH");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "artrekha-ensure-tls-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));

  assert.equal(runEntrypoint(dir, {}).status, 0);
  const crt = path.join(dir, "tls", "console.crt");
  const before = fs.readFileSync(crt);
  assert.equal(runEntrypoint(dir, {}).status, 0);
  assert.deepEqual(fs.readFileSync(crt), before, "existing cert must be reused unchanged");
});

test("ensure-tls.sh: ARTREKHA_TLS_DISABLE=1 serves plain HTTP (no cert, no env)", (t) => {
  if (!haveSh) return t.skip("sh not on PATH");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "artrekha-ensure-tls-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));

  const r = runEntrypoint(dir, { ARTREKHA_TLS_DISABLE: "1" });
  assert.equal(r.status, 0);
  assert.ok(!fs.existsSync(path.join(dir, "tls")), "no tls dir should be created when disabled");
  assert.match(r.stdout, /CERT=\nKEY=\n/);
});

test("ensure-tls.sh: operator-provided cert is passed through unchanged", (t) => {
  if (!haveSh) return t.skip("sh not on PATH");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "artrekha-ensure-tls-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));

  const r = runEntrypoint(dir, { ARTREKHA_TLS_CERT: "/certs/fullchain.pem", ARTREKHA_TLS_KEY: "/certs/privkey.pem" });
  assert.equal(r.status, 0);
  assert.ok(!fs.existsSync(path.join(dir, "tls")), "must not generate when a cert is supplied");
  assert.match(r.stdout, /CERT=\/certs\/fullchain\.pem\nKEY=\/certs\/privkey\.pem\n/);
});
