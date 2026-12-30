import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import http from "node:http";
import express from "express";
import {
  checkK8sServerVersion,
  checkLocalDockerEndpoint,
  versionAtLeast,
  buildSteps,
  buildTfvars,
  defaultAnswers,
  ensureSecrets,
  k8sFixedIps,
  maskText,
  secretValues,
  setupPaths,
  validateAnswers,
  validateUserSecrets,
  vaultSecretsFromEnv,
  checkSteerStatus,
  checkNftProbe,
  checkHostPorts,
  publishedHostPorts,
  DSM_RESERVED_PORTS,
  NOISE_CEILING_CHECK_RULESET,
  steerSinkProbePy
} from "../src/setup/plan.js";
import { runCommands, spawnExec, type ExecFn } from "../src/setup/runner.js";
import { SetupWizard } from "../src/setup/wizard.js";
import { createSetupRouter, isLoopbackRequest } from "../src/routes/setup.js";
import { bootstrapArtex, registerCell, validateRegisterInput } from "../src/engine/fleetTool.js";
import type { WizardAnswers } from "../src/setup/types.js";

const repoRoot = path.resolve(process.cwd(), "..");
const userSecrets = { modelApiKey: "sk-ant-test-0123456789abcdef", spiderfootPassword: "Correct-Horse-1" };

function answers(over: Partial<WizardAnswers> = {}): WizardAnswers {
  const base = defaultAnswers(repoRoot);
  return {
    ...base,
    ...over,
    // The wizard has no default model: the owner picks one. Tests use a fixed id.
    models: { ...base.models, model: "claude-sonnet-5-5", ...(over.models ?? {}) },
    cell: { ...base.cell, operator: "bob", approver: "carol", ...(over.cell ?? {}) }
  };
}

function tmp(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), "artrekha-setup-"));
}

// ---- validation ---------------------------------------------------------------------------

test("answers: separation of duties, cell id and Kubernetes fields are validated", () => {
  const sod = validateAnswers(answers({ cell: { ...answers().cell, approver: "BOB" } }), repoRoot);
  assert.equal(sod.ok, false);
  assert.ok(!sod.ok && sod.errors.some((e) => e.includes("different people")));

  const badId = validateAnswers(answers({ cell: { ...answers().cell, cellId: "Cell 01" } }), repoRoot);
  assert.ok(!badId.ok && badId.errors.some((e) => e.includes("Cell ID")));

  const k8s = validateAnswers(answers({ target: "kubernetes", kubernetes: { ...answers().kubernetes, imageRegistry: "", serviceCidr: "10.96.0.0/24" } }), repoRoot);
  assert.ok(!k8s.ok && k8s.errors.some((e) => e.includes("registry")) && k8s.errors.some((e) => e.includes("/23")));

  assert.equal(validateAnswers(answers(), repoRoot).ok, true);
});

test("Kubernetes fixed ClusterIPs sit low in the service range and differ per cell", () => {
  assert.deepEqual(k8sFixedIps("10.96.0.0/12", 1), { litellm: "10.96.0.40", tyk: "10.96.0.41", cellDb: "10.96.0.101" });
  assert.equal(k8sFixedIps("10.96.0.0/12", 7).cellDb, "10.96.0.107");
});

test("secrets are generated once and masked everywhere", () => {
  const s1 = ensureSecrets(null, userSecrets);
  const s2 = ensureSecrets(s1, userSecrets);
  assert.equal(s1.litellmMasterKey, s2.litellmMasterKey, "re-running setup must not rotate live secrets");
  assert.equal(s1.cell.operatorToken, s2.cell.operatorToken);
  assert.notEqual(s1.cell.operatorToken, s1.cell.approverToken);
  const masked = maskText(`key=${s1.litellmMasterKey} pw=${userSecrets.spiderfootPassword}`, secretValues(s1));
  assert.ok(!masked.includes(s1.litellmMasterKey) && !masked.includes(userSecrets.spiderfootPassword));
});

// The wizard's tfvars must match the Terraform variable schema exactly (catches drift).
function tfObjectFields(file: string, variable: string): string[] {
  const text = fs.readFileSync(file, "utf8");
  const start = text.indexOf(`variable "${variable}"`);
  const block = text.slice(start, text.indexOf("\n}\n", start));
  const obj = block.slice(block.indexOf("object({") + 8, block.indexOf("})"));
  return [...obj.matchAll(/^\s*([a-z0-9_]+)\s*=/gm)].map((m) => m[1]).sort();
}

test("tfvars match both Terraform modules' variable schemas", () => {
  const s = ensureSecrets(null, userSecrets);
  for (const target of ["docker", "kubernetes"] as const) {
    const a = answers({ target, kubernetes: { ...answers().kubernetes, imageRegistry: "reg.example/p" } });
    const p = setupPaths(repoRoot, tmp(), target);
    const vars = buildTfvars(a, s, p) as { shared: Record<string, unknown>; cells: Record<string, Record<string, unknown>> };
    const varsFile = path.join(p.tfModuleDir, "variables.tf");
    assert.deepEqual(Object.keys(vars.shared).sort(), tfObjectFields(varsFile, "shared"), `${target}: shared`);
    assert.deepEqual(Object.keys(vars.cells["cell-01"]).sort(), tfObjectFields(varsFile, "cells"), `${target}: cells`);
    const declared = [...fs.readFileSync(varsFile, "utf8").matchAll(/^variable "([a-z0-9_]+)"/gm)].map((m) => m[1]);
    for (const key of Object.keys(vars)) assert.ok(declared.includes(key), `${target}: tfvars key '${key}' is not a declared variable`);
  }
});

test("Helm chart copies of fleet config files have not drifted", () => {
  const pairs: Array<[string, string]> = [
    ["deploy/fleet/shared/litellm/config.yaml", "deploy/helm/artex-fleet/files/litellm-config.yaml"],
    ["deploy/fleet/shared/litellm/artex_steer.py", "deploy/helm/artex-fleet/files/artex_steer.py"],
    ["deploy/fleet/shared/tyk/tyk.conf", "deploy/helm/artex-fleet/files/tyk.conf"],
    ["deploy/fleet/cell/tyk-mcp-api.template.json", "deploy/helm/artex-fleet/files/tyk-mcp-api.template.json"],
    ["deploy/fleet/shared/egress/egress-cgroups.nft", "deploy/helm/artex-fleet/files/egress-cgroups.nft"]
  ];
  for (const [a, b] of pairs) {
    const norm = (f: string) => fs.readFileSync(path.join(repoRoot, f), "utf8").replace(/\r\n/g, "\n");
    assert.equal(norm(a), norm(b), `${b} differs from ${a}`);
  }
});

// ---- runner -------------------------------------------------------------------------------

test("runner: only allowlisted binaries, no shell", async () => {
  const res = await spawnExec(["powershell", "-c", "echo hi"], { env: {}, timeoutMs: 1000 });
  assert.match(res.error ?? "", /not allowed/);
  const res2 = await spawnExec(["docker;rm", "x"], { env: {}, timeoutMs: 1000 });
  assert.match(res2.error ?? "", /not allowed/);
});

test("runner: expectFailure, retry-until and soft retry", async () => {
  const calls: string[][] = [];
  let n = 0;
  const fake: ExecFn = async (argv) => {
    calls.push(argv);
    if (argv[1] === "blocked") return { code: 1, stdout: "", stderr: "refused", timedOut: false };
    if (argv[1] === "open") return { code: 0, stdout: "200", stderr: "", timedOut: false };
    if (argv[1] === "status") return { code: 0, stdout: JSON.stringify({ state: ++n >= 3 ? "ENFORCING" : "LOCKDOWN_BASELINE" }), stderr: "", timedOut: false };
    return { code: 0, stdout: "no token here", stderr: "", timedOut: false };
  };
  const noDelay = async () => undefined;
  const log: string[] = [];
  const ok = await runCommands(
    [
      { argv: ["docker", "blocked"], expectFailure: true, timeoutMs: 1, label: "must fail" },
      { argv: ["docker", "status"], timeoutMs: 1, label: "wait", retry: { attempts: 5, delayMs: 0, until: (o) => o.includes("ENFORCING"), describe: "x" } },
      { argv: ["docker", "logs"], timeoutMs: 1, label: "soft", retry: { attempts: 2, delayMs: 0, until: () => false, describe: "x", soft: true } }
    ],
    {},
    (l) => log.push(l),
    fake,
    noDelay
  );
  assert.equal(ok.ok, true);
  assert.equal(calls.filter((c) => c[1] === "status").length, 3);

  const bad = await runCommands([{ argv: ["docker", "open"], expectFailure: true, timeoutMs: 1, label: "egress" }], {}, () => undefined, fake, noDelay);
  assert.equal(bad.ok, false, "a containment check that succeeds must fail the step");

  const cleanupLog: string[] = [];
  const cleanupResult = await runCommands(
    [
      { argv: ["docker", "compose", "down"], bestEffort: true, timeoutMs: 1, label: "cleanup" },
      { argv: ["docker", "status"], timeoutMs: 1, label: "must succeed" }
    ],
    {},
    (l) => cleanupLog.push(l),
    async (a) => ({ code: a[1] === "compose" ? 1 : 0, stdout: "", stderr: "no such project", timedOut: false }),
    noDelay
  );
  assert.equal(cleanupResult.ok, true, "bestEffort failure must not block subsequent commands");
});

// ---- wizard flow --------------------------------------------------------------------------

function fakeDeployExec(record: string[][]): ExecFn {
  return async (argv, opts) => {
    record.push(argv);
    const joined = argv.join(" ");
    if (joined.includes("context inspect")) return { code: 0, stdout: "unix:///var/run/docker.sock\n", stderr: "", timedOut: false };
    if (joined.startsWith("docker info")) return { code: 0, stdout: "linux 6.8.0 27.3.1\n", stderr: "", timedOut: false };
    if (joined.includes("compose version")) return { code: 0, stdout: "2.29.7\n", stderr: "", timedOut: false };
    if (joined.includes("gateway-status.json")) return { code: 0, stdout: '{"state":"ENFORCING","sha256":"ab"}', stderr: "", timedOut: false };
    if (joined.includes(" ps --all --format")) return { code: 0, stdout: "artex running \nartex-db running healthy\ncell-dns running \ncell-gateway running healthy\ncontrol-plane running healthy\nosint-shim running \n", stderr: "", timedOut: false };
    if (joined.includes("sha256sum")) return { code: 0, stdout: `${"c".repeat(64)}  /etc/artrekha/policy/policy-public.pem\n`, stderr: "", timedOut: false };
    if (joined.includes(" logs ")) return { code: 0, stdout: `2026/11/26 [auth] no admin password is set. Setup token for the /setup page: ${"a".repeat(32)}\n`, stderr: "", timedOut: false };
    if (joined.includes("register-cell")) return { code: 0, stdout: '{"ok":true}', stderr: "", timedOut: false };
    if (joined.includes("artex-bootstrap")) {
      assert.match(opts.stdin ?? "", /"setupToken":"a{32}"/, "setup token from the log is passed on stdin");
      return { code: 0, stdout: '{"ok":true}', stderr: "", timedOut: false };
    }
    if (joined.includes("artex_steer") && joined.includes("urlopen")) return { code: 0, stdout: '{"accepted":0,"dropped":0,"actions":[]}', stderr: "", timedOut: false };
    if (joined.includes("artex_steer")) return { code: 0, stdout: "mode enforce sinks cell-01\n", stderr: "", timedOut: false };
    if (joined.includes("NET_ADMIN") && joined.includes("PROBE_NFT")) return { code: 0, stdout: "table inet artrekha\nPROBE_NFT_OK\n", stderr: "", timedOut: false };
    if (joined.includes("curl") || joined.includes("getent") || joined.includes("nft list")) return { code: 1, stdout: "", stderr: "blocked", timedOut: false };
    return { code: 0, stdout: "ok", stderr: "", timedOut: false };
  };
}

test("wizard: hash-confirmed, ordered steps run a full Docker setup and then lock", async () => {
  const dataDir = tmp();
  const record: string[][] = [];
  const wiz = new SetupWizard({ dataDir, repoRoot, mode: "auto", exec: fakeDeployExec(record), delay: async () => undefined, token: "t".repeat(24) });
  assert.equal(wiz.isActive(), true);

  assert.equal(wiz.setAnswers(answers(), userSecrets).ok, true);
  const ids = wiz.steps().map((s) => s.id);
  assert.deepEqual(ids, ["preflight", "write-config", "iac-init", "iac-plan", "iac-apply", "register-cell", "artex-bootstrap", "wait-lockdown", "pin-key", "iac-plan-pin", "iac-apply-pin", "verify", "verify-steering"]);

  // Out of order and stale confirmations are refused.
  const early = wiz.run("iac-apply", wiz.preview("iac-apply")!.previewHash);
  assert.equal(early.ok, false);
  const stale = wiz.run("preflight", "0".repeat(64));
  assert.ok(!stale.ok && stale.status === 409);

  // Secrets never appear in a preview.
  const wc = wiz.preview("write-config")!;
  const s = JSON.parse(fs.readFileSync(path.join(dataDir, "setup", "secrets.json"), "utf8"));
  assert.ok(!JSON.stringify(wc).includes(s.litellmMasterKey));
  assert.ok(!JSON.stringify(wc).includes(userSecrets.modelApiKey));

  for (const id of ids) {
    const p = wiz.preview(id)!;
    assert.equal(p.blockedBy, null, `${id} should be runnable`);
    const r = wiz.run(id, p.previewHash);
    assert.ok(r.ok, `${id}: ${!r.ok ? r.error : ""}`);
    await wiz.current;
    const v = wiz.view().steps.find((x) => x.id === id)!;
    assert.equal(v.status, "ok", `${id} failed:\n${v.log}`);
    assert.ok(!v.log.includes(s.cell.cellTykKey), `${id} log leaks a secret`);
  }

  // Terraform ran with the plan file it showed; argv never contains a secret.
  const tfvars = JSON.parse(fs.readFileSync(path.join(dataDir, "setup", "docker", "terraform.tfvars.json"), "utf8"));
  assert.equal(tfvars.cells["cell-01"].pinned_pubkey_sha256, "c".repeat(64), "pin-key wrote the observed fingerprint");
  for (const argv of record) assert.ok(!argv.join(" ").includes(s.litellmMasterKey));
  assert.ok(record.some((a) => a[0] === "terraform" && a.includes("apply")));

  assert.ok(wiz.view().handoff?.operator.token);
  assert.equal(wiz.complete().ok, true);
  assert.equal(wiz.isActive(), false, "setup closes after completion");

  // A restart in auto mode stays closed; reopen mode opens it again.
  assert.equal(new SetupWizard({ dataDir, repoRoot, mode: "auto" }).isActive(), false);
  assert.equal(new SetupWizard({ dataDir, repoRoot, mode: "reopen" }).isActive(), true);
  fs.rmSync(dataDir, { recursive: true, force: true });
});

test("wizard: a containment check that passes traffic fails 'verify' and blocks completion", async () => {
  const dataDir = tmp();
  const base = fakeDeployExec([]);
  const leaky: ExecFn = async (argv, opts) => (argv.includes("curl") ? { code: 0, stdout: "<html>", stderr: "", timedOut: false } : base(argv, opts));
  const wiz = new SetupWizard({ dataDir, repoRoot, mode: "auto", exec: leaky, delay: async () => undefined });
  wiz.setAnswers(answers(), userSecrets);
  for (const id of wiz.steps().map((x) => x.id)) {
    wiz.run(id, wiz.preview(id)!.previewHash);
    await wiz.current;
  }
  assert.equal(wiz.view().steps.find((x) => x.id === "verify")!.status, "failed");
  assert.equal(wiz.complete().ok, false);
  fs.rmSync(dataDir, { recursive: true, force: true });
});

// ---- preflight: nf_tables + DSM ports -----------------------------------------------------

test("preflight: nf_tables probe output is judged (ok / no registry / no kernel support)", () => {
  assert.equal(checkNftProbe("table inet filter\nPROBE_NFT_OK\n"), null);
  assert.equal(checkNftProbe("PROBE_NFT_OK"), null, "an empty ruleset (no tables) is fine");
  assert.match(checkNftProbe("PROBE_APK_FAILED") ?? "", /internet access/);
  const noKernel = checkNftProbe("Error: Could not process rule: Operation not supported\nPROBE_NFT_FAILED\n") ?? "";
  assert.match(noKernel, /nf_tables/);
  assert.match(noKernel, /Synology/);
  assert.match(noKernel, /blocked/);
  assert.match(noKernel, /Operation not supported/);
});

test("preflight: published ports avoid DSM's 80/443/5000/5001", () => {
  assert.deepEqual(DSM_RESERVED_PORTS, [80, 443, 5000, 5001]);
  assert.deepEqual(publishedHostPorts(answers()), [18701, 18801]);
  assert.equal(checkHostPorts(publishedHostPorts(answers())), null);
  for (const p of DSM_RESERVED_PORTS) assert.match(checkHostPorts([18701, p]) ?? "", new RegExp(`${p}`));
  assert.match(checkHostPorts([443, 5001]) ?? "", /443, 5001/);
});

test("preflight: a Docker host without nf_tables blocks every later step with an explanation", async () => {
  const dataDir = tmp();
  const record: string[][] = [];
  const base = fakeDeployExec(record);
  const noNft: ExecFn = async (argv, opts) =>
    argv.includes("NET_ADMIN")
      ? { code: 0, stdout: "Error: Could not process rule: Operation not supported\nPROBE_NFT_FAILED\n", stderr: "", timedOut: false }
      : base(argv, opts);
  const wiz = new SetupWizard({ dataDir, repoRoot, mode: "auto", exec: noNft, delay: async () => undefined });
  wiz.setAnswers(answers(), userSecrets);

  // The probe is a throwaway container run with the context the user chose.
  const preview = wiz.preview("preflight")!;
  const probe = preview.commands.find((c) => c.argv.includes("NET_ADMIN"))!;
  assert.deepEqual(probe.argv.slice(0, 5), ["docker", "run", "--rm", "--cap-add", "NET_ADMIN"]);
  assert.ok(probe.argv.join(" ").includes("nft list tables"));
  assert.equal(preview.env.DOCKER_CONTEXT, "default");

  assert.ok(wiz.run("preflight", preview.previewHash).ok);
  await wiz.current;
  const v = wiz.view().steps.find((s) => s.id === "preflight")!;
  assert.equal(v.status, "failed");
  assert.match(v.log, /FAIL: this Docker host cannot run nftables inside a container with NET_ADMIN/);
  assert.match(v.log, /Cell deployment is blocked/);
  assert.match(v.log, /Synology DSM/);

  // Nothing after preflight can run, and the reason is stated.
  const wc = wiz.preview("write-config")!;
  assert.match(wc.blockedBy ?? "", /preflight/);
  const early = wiz.run("write-config", wc.previewHash);
  assert.ok(!early.ok && early.status === 409);
  assert.ok(!record.some((a) => a.includes("apply")), "no terraform apply was attempted");
  fs.rmSync(dataDir, { recursive: true, force: true });
});

// ---- HTTP locks ---------------------------------------------------------------------------

test("setup API: loopback OR token, closed after completion", async (t) => {
  const dataDir = tmp();
  const wiz = new SetupWizard({ dataDir, repoRoot, mode: "auto", token: "k".repeat(24), exec: fakeDeployExec([]), delay: async () => undefined });
  const app = express();
  app.use(express.json());
  // Pretend the client is a Docker bridge address (NAT) when asked: socket address only, as in production.
  app.use((req, _res, next) => {
    if (req.headers["x-test-nat"]) Object.defineProperty(req.socket, "remoteAddress", { value: "172.17.0.1", configurable: true });
    next();
  });
  app.use("/api/setup", createSetupRouter(wiz));
  const server: http.Server = await new Promise((r) => {
    const s = app.listen(0, "127.0.0.1", () => r(s));
  });
  t.after(() => {
    server.close();
    fs.rmSync(dataDir, { recursive: true, force: true });
  });
  const base = `http://127.0.0.1:${(server.address() as { port: number }).port}/api/setup`;

  const st = await fetch(`${base}/status`).then((r) => r.json());
  assert.equal(st.active, true);
  assert.equal(st.loopback, true);
  // From this machine: no token needed.
  assert.equal((await fetch(`${base}/state`)).status, 200);
  // Through NAT: the token is required, and only the right one works.
  const nat = (extra: Record<string, string> = {}) => ({ headers: { "x-test-nat": "1", ...extra } });
  assert.equal((await fetch(`${base}/status`, nat())).status, 200);
  assert.equal(((await fetch(`${base}/status`, nat()).then((r) => r.json())) as { loopback: boolean }).loopback, false);
  assert.equal((await fetch(`${base}/state`, nat())).status, 401);
  assert.equal((await fetch(`${base}/state`, nat({ "x-setup-token": "wrong-token-xxxxxxxxxxxx" }))).status, 401);
  assert.equal((await fetch(`${base}/state`, nat({ "x-setup-token": "short" }))).status, 401);
  const ok = await fetch(`${base}/state`, nat({ "x-setup-token": "k".repeat(24) }));
  assert.equal(ok.status, 200);

  const bad = await fetch(`${base}/answers`, {
    method: "PUT",
    headers: { "x-setup-token": "k".repeat(24), "Content-Type": "application/json" },
    body: JSON.stringify({ answers: answers({ cell: { ...answers().cell, approver: "bob" } }), secrets: userSecrets })
  });
  assert.equal(bad.status, 400);
  assert.ok(((await bad.json()) as { errors: string[] }).errors.length > 0);

  wiz.skip();
  assert.equal((await fetch(`${base}/state`, { headers: { "x-setup-token": "k".repeat(24) } })).status, 410);
  assert.equal((await fetch(`${base}/state`)).status, 410, "the lock holds for loopback too");

  assert.equal(isLoopbackRequest({ socket: { remoteAddress: "10.1.2.3" } } as never), false);
  assert.equal(isLoopbackRequest({ socket: { remoteAddress: "::ffff:127.0.0.1" } } as never), true);
});

// ---- fleet-tool ---------------------------------------------------------------------------

function fakeFetch(routes: Array<[RegExp, (init: RequestInit) => [number, unknown]]>, log: string[]) {
  return (async (url: string | URL, init: RequestInit = {}) => {
    const key = `${init.method ?? "GET"} ${String(url)}`;
    log.push(key);
    for (const [re, fn] of routes) {
      if (re.test(key)) {
        const [status, body] = fn(init);
        return new Response(typeof body === "string" ? body : JSON.stringify(body), { status });
      }
    }
    return new Response("not found", { status: 404 });
  }) as typeof fetch;
}

test("fleet-tool register-cell: idempotent Tyk + LiteLLM registration", async () => {
  const log: string[] = [];
  const input = validateRegisterInput({ cellId: "cell-01", litellmKey: `sk-${"a".repeat(30)}`, tykKey: "b".repeat(24), budgetUsd: 50, models: ["artex-worker"] });
  const f = fakeFetch(
    [
      [/GET .*\/tyk\/reload\/group/, () => [200, { status: "ok" }]],
      [/GET .*\/tyk\/apis\/mcp-cell-01/, () => [200, { api_id: "mcp-cell-01" }]],
      [/POST .*\/tyk\/keys\//, () => [500, "exists"]],
      [/PUT .*\/tyk\/keys\//, (init) => [200, { key: "x", body: JSON.parse(String(init.body)).access_rights }]],
      [/POST .*\/key\/generate/, () => [400, "duplicate"]],
      [/POST .*\/key\/update/, (init) => (String(init.body).includes("key_alias") ? [400, "no alias on update"] : [200, { key: "ok" }])]
    ],
    log
  );
  const out = await registerCell(input, { litellmUrl: "http://litellm:4000", litellmMasterKey: "sk-m", tykUrl: "http://tyk:9696", tykSecret: "s" }, f);
  assert.deepEqual(out, { ok: true, cellId: "cell-01", tyk: "registered", litellm: "updated" });
  assert.ok(log.some((l) => l.startsWith("PUT http://tyk:9696/tyk/keys/")));
  assert.throws(() => validateRegisterInput({ cellId: "x y", litellmKey: "nope", tykKey: "1", budgetUsd: 0 }));
});

test("fleet-tool artex-bootstrap: claims once with the setup token, then logs in; updates the MCP server", async () => {
  const env = { artexUrl: "http://artex:8787", adminPassword: "Ax9-" + "p".repeat(30) };
  const input = { setupToken: "a".repeat(32), mcpUrl: "http://10.77.0.10:8080/mcp/cell-01/", mcpAuthorization: "Bearer k" };
  let initialized = false;
  const saved: unknown[] = [];
  const routes: Array<[RegExp, (init: RequestInit) => [number, unknown]]> = [
    [/GET .*\/api\/auth\/status/, () => [200, { initialized }]],
    [/POST .*\/api\/auth\/init/, (init) => {
      assert.equal(JSON.parse(String(init.body)).setup_token, "a".repeat(32));
      initialized = true;
      return [200, { token: "jwt1" }];
    }],
    [/POST .*\/api\/auth\/login/, (init) => [JSON.parse(String(init.body)).username === "ARTEX" ? 200 : 401, { token: "jwt2" }]],
    [/GET .*\/api\/mcp$/, () => [200, { servers: saved.length ? [{ id: 7, name: "artrekha" }] : [] }]],
    [/POST .*\/api\/mcp$/, (init) => {
      saved.push(JSON.parse(String(init.body)));
      return [200, { id: 7 }];
    }],
    [/POST .*\/api\/mcp\/7\/refresh/, () => [200, { tools: [{ name: "scope_status" }, { name: "research_fetch" }] }]]
  ];
  const first = await bootstrapArtex(input, env, fakeFetch(routes, []));
  assert.equal(first.claimed, true);
  assert.deepEqual(first.tools, ["scope_status", "research_fetch"]);
  const second = await bootstrapArtex({ ...input, setupToken: "" }, env, fakeFetch(routes, []));
  assert.equal(second.claimed, false);
  assert.equal((saved[1] as { id?: number }).id, 7, "second run updates the existing MCP server");
  assert.deepEqual((saved[0] as { env: Record<string, string> }).env, { Authorization: "Bearer k" });
});

test("preflight checks reject remote engines, old Compose and old clusters", () => {
  assert.equal(checkLocalDockerEndpoint("unix:///var/run/docker.sock\n"), null);
  assert.match(checkLocalDockerEndpoint("ssh://ops@host") ?? "", /local Linux engine/);
  assert.match(checkLocalDockerEndpoint("npipe:////./pipe/docker_engine") ?? "", /unix socket/);
  assert.equal(versionAtLeast("v2.24.0", 2, 24), true);
  assert.equal(versionAtLeast("2.23.9", 2, 24), false);
  assert.equal(versionAtLeast("3.0.0", 2, 24), true);
  assert.equal(checkK8sServerVersion(JSON.stringify({ serverVersion: { major: "1", minor: "30+" } })), null);
  assert.match(checkK8sServerVersion(JSON.stringify({ serverVersion: { major: "1", minor: "28" } })) ?? "", /1.29/);
});
test("enforcer task binding can be changed at runtime", async () => {
  const { ArtexEnforcer } = await import("../src/engine/artexEnforcer.js");
  const enf = new ArtexEnforcer({
    cellId: "cell-01",
    baseUrl: "http://artex:8787",
    username: "ARTEX",
    password: "p".repeat(16),
    taskId: "",
    unknownTargetAction: "deny",
    removeDriftRows: false,
    getPolicy: () => ({ status: "LOCKDOWN", endpoints: [] }) as never
  });
  assert.equal(enf.getStatus().taskId, "");
  enf.setTaskId("42");
  assert.equal(enf.getStatus().taskId, "42");
});

test("wizard: steering verification fails on audit mode or a missing sink, and blocks completion", async () => {
  assert.equal(checkSteerStatus("mode enforce sinks cell-01,cell-02\n", "cell-01"), null);
  assert.match(checkSteerStatus("mode audit sinks cell-01\n", "cell-01") ?? "", /expected 'enforce'/);
  assert.match(checkSteerStatus("mode enforce sinks \n", "cell-01") ?? "", /no event sink/);
  assert.match(checkSteerStatus("ModuleNotFoundError: No module named 'artex_steer'", "cell-01") ?? "", /did not load/);
  assert.ok(NOISE_CEILING_CHECK_RULESET.includes("update @target_new_conn") && NOISE_CEILING_CHECK_RULESET.includes("flags dynamic, timeout"));
  assert.ok(steerSinkProbePy("cell-01").includes('sinks["cell-01"]'));
  const dataDir = tmp();
  const base = fakeDeployExec([]);
  const audit: ExecFn = async (argv, opts) =>
    argv.join(" ").includes("artex_steer") && !argv.join(" ").includes("urlopen") ? { code: 0, stdout: "mode audit sinks cell-01\n", stderr: "", timedOut: false } : base(argv, opts);
  const wiz = new SetupWizard({ dataDir, repoRoot, mode: "auto", exec: audit, delay: async () => undefined });
  wiz.setAnswers(answers(), userSecrets);
  for (const id of wiz.steps().map((x) => x.id)) {
    wiz.run(id, wiz.preview(id)!.previewHash);
    await wiz.current;
  }
  assert.equal(wiz.view().steps.find((x) => x.id === "verify")!.status, "ok");
  assert.equal(wiz.view().steps.find((x) => x.id === "verify-steering")!.status, "failed");
  assert.equal(wiz.complete().ok, false);
  fs.rmSync(dataDir, { recursive: true, force: true });
});

test("macvlan env configures cell macvlan tfvars, compose overlay, no host ports, and VLAN handoff URLs", async () => {
  const keys = ["ARTREKHA_CELL_MACVLAN_NETWORK", "ARTREKHA_CELL_MACVLAN_PREFIX", "ARTREKHA_CELL_MGMT_CIDR", "ARTREKHA_CELL_MACVLAN_DNS"] as const;
  const saved = Object.fromEntries(keys.map((k) => [k, process.env[k]]));
  const dataDir = tmp();
  try {
    process.env.ARTREKHA_CELL_MACVLAN_NETWORK = "vlan10";
    process.env.ARTREKHA_CELL_MACVLAN_PREFIX = "203.0.113";
    process.env.ARTREKHA_CELL_MGMT_CIDR = "192.0.2.0/24";
    process.env.ARTREKHA_CELL_MACVLAN_DNS = "192.0.2.1";

    const s = ensureSecrets(null, userSecrets);
    const a = answers();
    const p = setupPaths(repoRoot, dataDir, "docker");
    const vars = buildTfvars(a, s, p) as Record<string, unknown>;
    assert.equal(vars.cell_macvlan_network, "vlan10");
    assert.equal(vars.cell_macvlan_subnet_prefix, "203.0.113");
    assert.equal(vars.cell_mgmt_cidr, "192.0.2.0/24");
    assert.equal(vars.cell_macvlan_dns, "192.0.2.1");

    const declared = [...fs.readFileSync(path.join(p.tfModuleDir, "variables.tf"), "utf8").matchAll(/^variable "([a-z0-9_]+)"/gm)].map((m) => m[1]);
    for (const key of Object.keys(vars)) assert.ok(declared.includes(key), `tfvars key '${key}' must exist in variables.tf`);
    assert.deepEqual(publishedHostPorts(a), []);

    const steps = buildSteps(a, s, p, null);
    const verify = steps.find((st) => st.id === "verify")!;
    assert.ok(verify.commands.some((c) => c.argv.some((arg) => arg.endsWith("compose.cell.macvlan.yml"))));

    const wiz = new SetupWizard({ dataDir, repoRoot, mode: "auto", exec: fakeDeployExec([]), delay: async () => undefined });
    assert.equal(wiz.setAnswers(a, userSecrets).ok, true);
    for (const id of wiz.steps().map((x) => x.id)) {
      const r = wiz.run(id, wiz.preview(id)!.previewHash);
      assert.ok(r.ok);
      await wiz.current;
    }
    assert.equal(wiz.view().handoff?.consoleUrl, "http://203.0.113.121:8790");
    assert.equal(wiz.view().handoff?.artexUrl, "http://203.0.113.21:8787");
  } finally {
    for (const k of keys) {
      if (saved[k] === undefined) delete process.env[k];
      else process.env[k] = saved[k];
    }
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});

test("vault tmpfs env allows omitted API keys, emits top-level tfvars matching variables.tf, and attaches compose.shared.vault.yml", () => {
  const keys = ["ARTREKHA_VAULT_SECRETS_VOLUME", "ARTREKHA_PRIVATE_LLM_API_KEY_FILE", "ARTREKHA_LLM_API_KEY_FILE", "ARTREKHA_ANTHROPIC_API_KEY_FILE"] as const;
  const saved = Object.fromEntries(keys.map((k) => [k, process.env[k]]));
  const dataDir = tmp();
  try {
    process.env.ARTREKHA_VAULT_SECRETS_VOLUME = "artrekha_vault_secrets";
    process.env.ARTREKHA_PRIVATE_LLM_API_KEY_FILE = "/vault/secrets/private_llm_api_key";
    // The older variable name is still honoured when the new one is unset.
    delete process.env.ARTREKHA_LLM_API_KEY_FILE;
    process.env.ARTREKHA_ANTHROPIC_API_KEY_FILE = "/vault/secrets/anthropic_api_key";

    assert.equal(vaultSecretsFromEnv().volume, "artrekha_vault_secrets");
    const vs = validateUserSecrets({ modelApiKey: "", privateLlmApiKey: "", spiderfootPassword: "Correct-Horse-1" }, null);
    assert.equal(vs.ok, true);
    const vsIgnored = validateUserSecrets(
      { modelApiKey: "env var ARTREKHA_VAULT_SECRETS_VOLUME is configured", privateLlmApiKey: "sk-should-be-ignored", spiderfootPassword: "Correct-Horse-1" },
      null
    );
    assert.equal(vsIgnored.ok, true);
    if (vsIgnored.ok) {
      assert.equal(vsIgnored.modelApiKey, "");
      assert.equal(vsIgnored.privateLlmApiKey, "");
    }

    const wiz = new SetupWizard({ dataDir, repoRoot, mode: "auto" });
    assert.equal(wiz.view().vaultSecretsVolume, "artrekha_vault_secrets");

    const a = answers();
    const s = ensureSecrets(null, { modelApiKey: "", spiderfootPassword: "Correct-Horse-1", privateLlmApiKey: "" });
    const p = setupPaths(repoRoot, dataDir, "docker");
    const vars = buildTfvars(a, s, p) as Record<string, unknown>;
    assert.equal(vars.shared_vault_secrets_volume, "artrekha_vault_secrets");
    assert.equal(vars.private_llm_api_key_file, "/vault/secrets/private_llm_api_key");
    assert.equal(vars.llm_api_key_file, "/vault/secrets/anthropic_api_key");

    const declared = [...fs.readFileSync(path.join(p.tfModuleDir, "variables.tf"), "utf8").matchAll(/^variable "([a-z0-9_]+)"/gm)].map((m) => m[1]);
    for (const key of Object.keys(vars)) assert.ok(declared.includes(key), `tfvars key '${key}' must exist in variables.tf`);

    const steps = buildSteps(a, s, p, null);
    const verSteering = steps.find((st) => st.id === "verify-steering")!;
    assert.ok(verSteering.commands.some((c) => c.argv.some((arg) => arg.endsWith("compose.shared.vault.yml"))));

    delete process.env.ARTREKHA_VAULT_SECRETS_VOLUME;
    assert.equal(wiz.view().vaultSecretsVolume, "");
  } finally {
    for (const k of keys) {
      if (saved[k] === undefined) delete process.env[k];
      else process.env[k] = saved[k];
    }
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});
test("wizard: a failed apply spends its plan; re-planning unblocks apply", async () => {
  const dataDir = tmp();
  let failApply = true;
  const base = fakeDeployExec([]);
  const exec: ExecFn = async (argv, opts) =>
    failApply && argv.includes("apply") ? { code: 1, stdout: "", stderr: "Bind for 0.0.0.0:5001 failed: port is already allocated", timedOut: false } : base(argv, opts);
  const wiz = new SetupWizard({ dataDir, repoRoot, mode: "auto", exec, delay: async () => undefined });
  assert.equal(wiz.setAnswers(answers(), userSecrets).ok, true);
  const runStep = async (id: string) => {
    const r = wiz.run(id, wiz.preview(id)!.previewHash);
    assert.ok(r.ok, `${id}: ${!r.ok ? r.error : ""}`);
    await wiz.current;
    return wiz.view().steps.find((x) => x.id === id)!;
  };
  for (const id of ["preflight", "write-config", "iac-init", "iac-plan"]) assert.equal((await runStep(id)).status, "ok", id);
  const applied = await runStep("iac-apply");
  assert.equal(applied.status, "failed");
  assert.match(applied.log, /run 'iac-plan' again/);
  const plan = wiz.view().steps.find((x) => x.id === "iac-plan")!;
  assert.equal(plan.status, "failed");
  assert.match(plan.log, /Spent/);
  assert.match(wiz.preview("iac-apply")!.blockedBy ?? "", /'iac-plan' has not completed/, "apply cannot retry the spent plan");
  failApply = false;
  assert.equal((await runStep("iac-plan")).status, "ok");
  assert.equal(wiz.preview("iac-apply")!.blockedBy, null);
  assert.equal((await runStep("iac-apply")).status, "ok");
});