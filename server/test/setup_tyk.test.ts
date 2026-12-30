// API proxy (Tyk) choice in the setup wizard: bundled (default) or an existing Tyk OSS gateway.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  buildSteps,
  buildTfvars,
  defaultAnswers,
  ensureSecrets,
  publishedHostPorts,
  setupPaths,
  tykGatewayFrom,
  upgradeAnswers,
  validateAnswers,
  validateUserSecrets
} from "../src/setup/plan.js";
import { registerCell, validateRegisterInput } from "../src/engine/fleetTool.js";
import { checkFleetCompose } from "../src/setup/containerGuard.js";
import type { WizardAnswers } from "../src/setup/types.js";

const repoRoot = path.resolve(process.cwd(), "..");
const external = { mode: "external", gatewayAddress: "192.0.2.50:8080", adminUrl: "http://192.0.2.50:9696/", shimHost: "192.0.2.130" };
const raw = (over: Record<string, unknown> = {}) => {
  const base = defaultAnswers(repoRoot);
  return {
    ...base,
    models: { ...base.models, model: "claude-sonnet-5-5" },
    ...over,
    cell: { ...base.cell, operator: "bob", approver: "carol" }
  };
};
const ok = (over: Record<string, unknown> = {}): WizardAnswers => {
  const r = validateAnswers(raw(over), repoRoot);
  if (!r.ok) throw new Error(r.errors.join("; "));
  return r.value;
};

test("Tyk defaults to bundled, and answers saved before the choice upgrade to bundled", () => {
  assert.equal(ok().tyk.mode, "bundled");
  const legacy = { ...ok() } as Partial<WizardAnswers>;
  delete legacy.tyk;
  assert.equal(upgradeAnswers(legacy as WizardAnswers).tyk.mode, "bundled");
});

test("external Tyk: gateway is an IPv4 (cells have no DNS), control URL and host address are required", () => {
  assert.deepEqual(tykGatewayFrom("192.0.2.50"), { scheme: "http", ip: "192.0.2.50", port: 8080 });
  assert.deepEqual(tykGatewayFrom("https://10.0.0.5:8443/"), { scheme: "https", ip: "10.0.0.5", port: 8443 });
  assert.equal(tykGatewayFrom("tyk.example.lan:8080"), null);
  assert.equal(tykGatewayFrom("300.1.1.1"), null);

  const a = ok({ tyk: external });
  assert.equal(a.tyk.adminUrl, "http://192.0.2.50:9696");

  const bad = validateAnswers(raw({ tyk: { ...external, gatewayAddress: "tyk.example.lan", adminUrl: "", shimHost: "host" } }), repoRoot);
  assert.equal(bad.ok, false);
  if (!bad.ok) assert.equal(bad.errors.filter((e) => /Tyk|host's address/.test(e)).length, 3);

  const internal = validateAnswers(raw({ tyk: { ...external, gatewayAddress: "10.77.0.10" } }), repoRoot);
  assert.equal(internal.ok, false);

  const k8s = validateAnswers(raw({ target: "kubernetes", tyk: external, kubernetes: { ...defaultAnswers(repoRoot).kubernetes, imageRegistry: "registry.example.lan/a" } }), repoRoot);
  assert.equal(k8s.ok, false);
  if (!k8s.ok) assert.ok(k8s.errors.some((e) => /Docker target only/.test(e)));
});

test("external Tyk needs its control API secret; bundled does not", () => {
  const base = { spiderfootPassword: "Correct-Horse-1", modelApiKey: "sk-test-0123456789" };
  assert.equal(validateUserSecrets(base, null, "anthropic", "bundled", "bundled", "bundled").ok, true);
  assert.equal(validateUserSecrets(base, null, "anthropic", "bundled", "bundled", "external").ok, false);
  assert.equal(validateUserSecrets({ ...base, tykAdminSecret: "has space" }, null, "anthropic", "bundled", "bundled", "external").ok, false);
  const v = validateUserSecrets({ ...base, tykAdminSecret: "tyk-secret-value" }, null, "anthropic", "bundled", "bundled", "external");
  assert.equal(v.ok, true);
  if (v.ok) assert.equal(ensureSecrets(null, v).tykExternalSecret, "tyk-secret-value");
});

test("external Tyk: tfvars carry the gateway and the external secret; the shim port is published", () => {
  const a = ok({ tyk: external });
  const s = ensureSecrets(null, { modelApiKey: "k", spiderfootPassword: "p", tykAdminSecret: "tyk-secret-value" });
  const p = setupPaths(repoRoot, path.join(os.tmpdir(), "artrekha-tyk-test"), "docker");
  const vars = buildTfvars(a, s, p) as { shared: Record<string, unknown> };
  assert.equal(vars.shared.tyk_mode, "external");
  assert.equal(vars.shared.tyk_gateway_ip, "192.0.2.50");
  assert.equal(vars.shared.tyk_gateway_port, 8080);
  assert.equal(vars.shared.tyk_admin_url, "http://192.0.2.50:9696");
  assert.equal(vars.shared.tyk_shim_host, "192.0.2.130");
  assert.equal(vars.shared.tyk_gw_secret, "tyk-secret-value");
  assert.ok(publishedHostPorts(a).includes(18901));

  const bundled = buildTfvars(ok(), s, p) as { shared: Record<string, unknown> };
  assert.equal(bundled.shared.tyk_mode, "bundled");
  assert.equal(bundled.shared.tyk_gw_secret, s.tykGwSecret);
  assert.ok(!publishedHostPorts(ok()).includes(18901));
});

test("external Tyk: register-cell pushes the cell's API definition and ARTEX gets the external MCP URL", () => {
  const a = ok({ tyk: external });
  const s = ensureSecrets(null, { modelApiKey: "k", spiderfootPassword: "p", tykAdminSecret: "tyk-secret-value" });
  const p = setupPaths(repoRoot, path.join(os.tmpdir(), "artrekha-tyk-test"), "docker");
  const steps = buildSteps(a, s, p, null);
  const reg = steps.find((x) => x.id === "register-cell")!.commands[0];
  const body = JSON.parse(reg.stdin!) as { apiDefinition: { api_id: string; proxy: { target_url: string; listen_path: string } } };
  assert.equal(body.apiDefinition.api_id, "mcp-cell-01");
  assert.equal(body.apiDefinition.proxy.target_url, "http://192.0.2.130:18901/mcp");
  assert.equal(body.apiDefinition.proxy.listen_path, "/mcp/cell-01/");
  assert.ok(!reg.stdinPreview!.includes(s.cell.shimCellToken));
  assert.ok(reg.argv.some((x) => x.endsWith("compose.shared.tyk-external.yml")));

  const boot = steps.find((x) => x.id === "artex-bootstrap")!.commands.at(-1)!;
  assert.match(boot.stdinPreview!, /http:\/\/192\.0\.2\.50:8080\/mcp\/cell-01\//);

  const bundledReg = buildSteps(ok(), s, p, null).find((x) => x.id === "register-cell")!.commands[0];
  assert.equal((JSON.parse(bundledReg.stdin!) as { apiDefinition?: unknown }).apiDefinition, undefined);
});

test("fleet-tool: an API definition is created (POST) when Tyk lacks it, updated (PUT) when present", async () => {
  const input = validateRegisterInput({
    cellId: "cell-01",
    litellmKey: "sk-" + "a".repeat(30),
    tykKey: "b".repeat(24),
    budgetUsd: 10,
    apiDefinition: { api_id: "mcp-cell-01", name: "mcp-cell-01" }
  });
  assert.throws(() => validateRegisterInput({ ...input, apiDefinition: { api_id: "mcp-other" } }), /api_id/);

  for (const present of [false, true]) {
    const calls: string[] = [];
    const fake = (async (url: string, init: RequestInit) => {
      const method = init.method ?? "GET";
      calls.push(`${method} ${url.replace("http://tyk:9696", "")}`);
      const status = method === "GET" && url.endsWith("/tyk/apis/mcp-cell-01") && !present && calls.length === 1 ? 404 : 200;
      return new Response("{}", { status });
    }) as unknown as typeof fetch;
    const out = await registerCell(input, { litellmUrl: "http://llm", litellmMasterKey: "m", tykUrl: "http://tyk:9696", tykSecret: "s" }, fake);
    assert.equal(out.ok, true);
    assert.equal(calls[1], present ? "PUT /tyk/apis/mcp-cell-01" : "POST /tyk/apis");
    assert.equal(calls[2], "GET /tyk/reload/group");
  }
});

test("the external-Tyk compose overlays pass the container guard", () => {
  const fleetDir = path.join(repoRoot, "deploy", "fleet");
  assert.ok(fs.existsSync(path.join(fleetDir, "shared", "compose.shared.tyk-external.yml")));
  assert.ok(fs.existsSync(path.join(fleetDir, "cell", "compose.cell.tyk-external.yml")));
  const bad = checkFleetCompose(fleetDir, { ARTEX_SRC: path.resolve(repoRoot, "..", "ARTEX"), TYK_APPS_DIR: path.join(os.tmpdir(), "tyk-apps") }, {
    allowedRoots: [fleetDir, path.resolve(repoRoot, "..", "ARTEX"), os.tmpdir()]
  });
  assert.deepEqual(bad.filter((b) => /tyk-external/.test(b)), []);
});
