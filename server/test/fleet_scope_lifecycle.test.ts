import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type http from "node:http";
import { createApp } from "../src/app.js";
import type { AppConfig } from "../src/config.js";
import { parseAuthTokensEnv, parseFleetPeers, parseInfraEndpoints } from "../src/config.js";
import { parseScopeYaml } from "../src/engine/scope.js";
import { renderCellNftablesRuleset, renderLockdownRuleset, setPolicyRenderOptions } from "../src/engine/nftables.js";
import {
  ArtexEnforcer,
  decideTargetRequest,
  extractNetworkTargets,
  findDriftRows
} from "../src/engine/artexEnforcer.js";
import { buildApprovedTargetSet, promoteCandidateIntoScope, submitCandidate } from "../src/engine/reviewQueue.js";
import { handleMcpMessage, parseCellTokens } from "../src/engine/osintShim.js";
import { isScanTargetWithinEngagement } from "../src/engine/spiderfoot.js";
import type { PolicyRenderOptions, PolicySnapshot } from "../src/types.js";

const scopePath = fs.existsSync(path.resolve(process.cwd(), "..", "scope.example.yaml"))
  ? path.resolve(process.cwd(), "..", "scope.example.yaml")
  : path.resolve(process.cwd(), "scope.example.yaml");
const scope = parseScopeYaml(fs.readFileSync(scopePath, "utf8"));

const CELL_OPTS: PolicyRenderOptions = {
  hookMode: "cell",
  infraEndpoints: parseInfraEndpoints("172.31.10.10:tcp:4000:litellm,172.31.20.10:tcp:8792:osint-shim"),
  mgmtCidr: "172.31.0.0/24",
  mgmtPorts: [8787]
};

function enforcingPolicy(): PolicySnapshot {
  return {
    status: "ENFORCING",
    sha256: "a".repeat(64),
    rulesText: "",
    endpoints: [
      { ip: "198.51.100.10", proto: "tcp", port: 443, domain: "app.acme-lab.example", assetId: "x1" },
      { ip: "198.51.100.11", proto: "tcp", port: 443, domain: "api.acme-lab.example", assetId: "x2" }
    ],
    l2Signature: "",
    approvedBy: "carol",
    appliedAt: new Date().toISOString(),
    engagementId: scope.engagement_id
  };
}

test("cell-mode nftables filters OUTPUT, drops IPv6, admits infra before the private-range deny", () => {
  const out = renderCellNftablesRuleset(scope, [], CELL_OPTS);
  const t = out.rulesText;
  assert.match(t, /type filter hook output priority 0; policy drop;/);
  assert.match(t, /meta nfproto ipv6 counter log prefix "ARTREKHA_DENY_V6: " drop/);
  assert.ok(t.indexOf("172.31.10.10 tcp dport 4000") < t.indexOf("ip daddr @denied_cidrs"), "infra accept must precede deny");
  assert.match(t, /ip saddr \{ 172\.31\.0\.0\/24 \} tcp dport \{ 8787 \} counter accept/);
  assert.match(t, /Empty allowlist \(fail-closed default deny\)/);
  assert.doesNotMatch(t, /masquerade/);
  // Deterministic: same inputs, same hash (what is reviewed is what is signed).
  assert.equal(out.sha256, renderCellNftablesRuleset(scope, [], CELL_OPTS).sha256);
  // Process-wide options drive lockdown rendering too.
  setPolicyRenderOptions(CELL_OPTS);
  try {
    assert.match(renderLockdownRuleset(scope).rulesText, /hook=output, shared netns/);
  } finally {
    setPolicyRenderOptions(null);
  }
  assert.throws(() => parseInfraEndpoints("not-an-ip:tcp:1:x"));
  assert.equal(parseFleetPeers("cell-02=http://cp2:8790|tok")[0].token, "tok");
});

test("target extraction is greedy and ignores file names", () => {
  const hosts = extractNetworkTargets({
    command: "nmap -sT -p 443 app.acme-lab.example && ffuf -w wordlist.txt -u https://evil.example.net:8443/FUZZ -o out.json"
  });
  assert.deepEqual(hosts, ["app.acme-lab.example", "evil.example.net"]);
  assert.deepEqual(extractNetworkTargets(JSON.stringify({ url: "https://198.51.100.10/login" })), ["198.51.100.10"]);
});

test("enforcer decisions follow only the signed ENFORCING policy", () => {
  const approved = buildApprovedTargetSet(enforcingPolicy());
  const row = (input: unknown) => ({ id: 1, task_id: "7", tool_name: "Bash", tool_input: input, decision_source: "target" });

  const ok = decideTargetRequest(row({ command: "curl -sk https://app.acme-lab.example/" }), approved, "deny");
  assert.equal(ok.decision, "allowed");

  const bad = decideTargetRequest(row({ command: "curl https://app.acme-lab.example https://payroll.other.example" }), approved, "deny");
  assert.equal(bad.decision, "denied");
  assert.deepEqual(bad.outside, ["payroll.other.example"]);

  assert.equal(decideTargetRequest(row({ command: "curl https://x.other.example" }), approved, "escalate").decision, "escalated");

  const locked = buildApprovedTargetSet({ ...enforcingPolicy(), status: "LOCKDOWN" });
  assert.equal(decideTargetRequest(row({ command: "curl https://app.acme-lab.example" }), locked, "escalate").decision, "denied");
});

test("drift detection flags agent-widened ARTEX task scope", () => {
  const approved = buildApprovedTargetSet(enforcingPolicy());
  const drift = findDriftRows(
    [
      { id: 1, kind: "subdomain", domain: "app.acme-lab.example", source: "manual", reason: "artrekha:aaa" },
      { id: 2, kind: "subdomain", domain: "vpn.acme-lab.example", source: "agent" },
      { id: 3, kind: "root_domain", domain: "acme-lab.example", source: "agent", reason: "widen" },
      { id: 4, kind: "ip", net: "198.51.100.11/32", source: "auto" }
    ],
    approved
  );
  assert.deepEqual(drift.map((d) => d.id), [2, 3]);
});

test("promotion edits only the draft and never duplicates", () => {
  const q = submitCandidate([], { kind: "host", value: "vpn.newco.example", reason: "seen in TLS SAN", source: "artex-agent" }, "shim");
  const again = submitCandidate(q.queue, { kind: "host", value: "vpn.newco.example", reason: "seen again", source: "artex-agent" }, "shim");
  assert.equal(again.duplicate, true);
  const next = promoteCandidateIntoScope(scope, q.entry);
  assert.ok(next.allowed_domains.includes("vpn.newco.example"));
  assert.ok(!scope.allowed_domains.includes("vpn.newco.example"), "input scope untouched");
  assert.equal(isScanTargetWithinEngagement("www.acme-lab.example", scope), true);
  assert.equal(isScanTargetWithinEngagement("google.com", scope), false);
});

test("MCP shim: handshake, tool list, and candidate submission carry the authenticated cell id", async () => {
  const calls: Array<{ url: string; body: Record<string, unknown>; auth: string }> = [];
  const fetchImpl = (async (url: string, init: RequestInit) => {
    calls.push({ url, body: JSON.parse(String(init.body)), auth: String((init.headers as Record<string, string>).Authorization) });
    return new Response(JSON.stringify({ duplicate: false, alreadyInScope: false }), { status: 201 });
  }) as unknown as typeof fetch;
  const deps = { controlPlaneUrl: "http://cp", submitterToken: "sub-token", brokerUrl: "http://argus", fetchImpl };
  const ctx = { cellId: "cell-07" };

  const init = await handleMcpMessage({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-11-25" } }, ctx, deps);
  assert.equal((init?.result as { protocolVersion: string }).protocolVersion, "2025-11-25");
  assert.equal(await handleMcpMessage({ jsonrpc: "2.0", method: "notifications/initialized" }, ctx, deps), null);
  const bad = await handleMcpMessage({ jsonrpc: "2.0", id: 2, method: "initialize", params: { protocolVersion: "1999-01-01" } }, ctx, deps);
  assert.equal((bad?.error as { code: number }).code, -32602);

  const list = await handleMcpMessage({ jsonrpc: "2.0", id: 3, method: "tools/list" }, ctx, deps);
  assert.ok(((list?.result as { tools: Array<{ name: string }> }).tools).some((t) => t.name === "osint_submit_candidate"));

  const res = await handleMcpMessage(
    { jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "osint_submit_candidate", arguments: { kind: "host", value: "a.b.example", reason: "found in CT logs", cellId: "spoofed" } } },
    ctx,
    deps
  );
  assert.equal((res?.result as { isError: boolean }).isError, false);
  assert.equal(calls[0].url, "http://cp/api/review/candidates");
  assert.equal(calls[0].body.cellId, "cell-07", "cell id comes from auth, not from agent arguments");
  assert.equal(calls[0].auth, "Bearer sub-token");
  assert.equal(parseCellTokens("cell-01:short").size, 0, "tokens under 24 chars are refused");
});

test("ArtexEnforcer.syncOnce logs in, decides target rows, pushes signed scope, reports drift", async () => {
  const seen: string[] = [];
  const fetchImpl = (async (url: string, init: RequestInit) => {
    const method = init.method || "GET";
    seen.push(`${method} ${url.replace("http://artex", "")}${init.body ? ` ${init.body}` : ""}`);
    const json = (b: unknown) => new Response(JSON.stringify(b), { status: 200 });
    if (url.endsWith("/api/auth/login")) return json({ token: "jwt" });
    if (url.endsWith("/api/intercept/pending")) {
      return json({
        pending: [
          { id: 11, task_id: "7", tool_name: "Bash", tool_input: { command: "curl https://app.acme-lab.example" }, decision_source: "target" },
          { id: 12, task_id: "7", tool_name: "Bash", tool_input: { command: "curl https://other.example" }, decision_source: "target" },
          { id: 13, task_id: "7", tool_name: "Bash", tool_input: { command: "rm -rf /" }, decision_source: "rule" }
        ]
      });
    }
    if (url.endsWith("/api/tasks/7/scope") && method === "GET") {
      return json({ scope: [{ id: 5, kind: "subdomain", domain: "shadow.acme-lab.example", source: "agent" }] });
    }
    return json({ ok: true });
  }) as unknown as typeof fetch;

  const outOfScope: string[] = [];
  const enf = new ArtexEnforcer({
    cellId: "cell-07",
    baseUrl: "http://artex",
    username: "fleet-enforcer",
    password: "pw",
    taskId: "7",
    unknownTargetAction: "deny",
    removeDriftRows: false,
    getPolicy: enforcingPolicy,
    onOutOfScope: (hosts) => outOfScope.push(...hosts),
    fetchImpl
  });
  const status = await enf.syncOnce();
  assert.equal(status.connected, true, status.lastError);
  assert.ok(seen.includes(`POST /api/intercept/pending/11/decide {"decision":"allowed"}`));
  assert.ok(seen.includes(`POST /api/intercept/pending/12/decide {"decision":"denied"}`));
  assert.ok(!seen.some((s) => s.includes("/pending/13/")), "non-target rows are left to humans");
  assert.equal(seen.filter((s) => s.startsWith("POST /api/tasks/7/scope")).length, 4, "2 hosts + 2 IPs pushed");
  assert.deepEqual(status.driftRows.map((d) => d.value), ["shadow.acme-lab.example"]);
  assert.deepEqual(outOfScope, ["other.example"]);
});

test("submitter role can only submit candidates; promotion triggers SoD at Gate 3", async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "artrekha-fleet-"));
  const tokens = parseAuthTokensEnv(
    "tok-sub-0123456789abcdef:submitter:osint-shim,tok-view:viewer:vera,tok-op:operator:bob,tok-appr:approver:carol"
  );
  const config: AppConfig = {
    port: 0,
    bindAddr: "127.0.0.1",
    deploymentTarget: "auto",
    dockerHost: "unix:///nonexistent/artrekha-test/docker.sock", // never the CI runner's real Docker
    k8s: { namespace: "artrekha-system", apiServer: "", bearerToken: "", allowInsecureTls: false },
    auth: { mode: "token", allowUnauthNonLoopback: false, trustProxyHeaders: false, tokens },
    keysDir: path.join(tmpDir, "keys"),
    signingPrivateKeyB64: null,
    policyOutputDir: path.join(tmpDir, "policy"),
    dataDir: path.join(tmpDir, "data"),
    scopePolicyFile: scopePath,
    webDistDir: path.join(tmpDir, "missing-web"),
    gatewayStatusFile: path.join(tmpDir, "gateway-status.json"),
    gatewayStatusUrl: "",
    policyConfigMap: "",
    setupWizard: { mode: "off", repoRoot: tmpDir },
    features: { mock: false },
    engagementTtlMinutes: 240,
    runpod: { apiBase: "https://api.runpod.io/v2", apiKey: "", maxHourlyUsd: 3.5, maxPods: 2, autoStopOnLockdown: true },
    spiderfoot: { mode: "external", url: "", user: "", pass: "", allowActive: false },
    researchBroker: { port: 0, maxBytes: 1024, timeoutMs: 5000, allowDomains: [], upstreamBridgeUrl: null },
    classifierEndpointUrl: null,
    policyRender: CELL_OPTS,
    cellId: "cell-07",
    fleetPeers: [],
    artexEnforcer: { url: "", username: "", password: "", taskId: "", intervalMs: 5000, unknownTargetAction: "deny", removeDriftRows: false },
    opsec: { required: false, llmUrl: "", llmKey: "", llmModel: "artex-fast", cellModelAlias: "artex-worker", brokerUrl: "", egressIp: "" },
    osintShim: { port: 0, controlPlaneUrl: "", submitterToken: "", brokerUrl: "" }
  };
  const { app, ttlMonitor } = createApp(config);
  const server: http.Server = await new Promise((resolve) => {
    const s = app.listen(0, "127.0.0.1", () => resolve(s));
  });
  t.after(async () => {
    ttlMonitor.stop();
    setPolicyRenderOptions(null);
    await new Promise<void>((r) => server.close(() => r()));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });
  const addr = server.address() as { port: number };
  const base = `http://127.0.0.1:${addr.port}/api`;
  const req = (method: string, p: string, token: string, body?: unknown) =>
    fetch(`${base}${p}`, {
      method,
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body)
    });

  // Submitter: may submit, may read signed scope, may NOT read or change anything else.
  assert.equal((await req("GET", "/scope", "tok-sub-0123456789abcdef")).status, 403);
  assert.equal((await req("PUT", "/scope", "tok-sub-0123456789abcdef", { scope: {} })).status, 403);
  assert.equal((await req("GET", "/review/signed-scope", "tok-sub-0123456789abcdef")).status, 200);
  const sub = await req("POST", "/review/candidates", "tok-sub-0123456789abcdef", {
    kind: "host", value: "vpn.newco.example", reason: "TLS SAN on app host", cellId: "cell-07"
  });
  assert.equal(sub.status, 201);
  const { candidate } = (await sub.json()) as { candidate: { id: string } };

  // Human viewer cannot inject candidates.
  assert.equal((await req("POST", "/review/candidates", "tok-view", { kind: "host", value: "x.example.org", reason: "nope nope" })).status, 403);
  // Submitter cannot decide.
  assert.equal((await req("POST", `/review/candidates/${candidate.id}/decide`, "tok-sub-0123456789abcdef", { action: "promote" })).status, 403);

  // Operator promotes: draft widened, operator becomes lastScopeModifiedBy.
  const dec = await req("POST", `/review/candidates/${candidate.id}/decide`, "tok-op", { action: "promote", note: "client confirmed ownership" });
  assert.equal(dec.status, 200);
  const decBody = (await dec.json()) as { scopeChanged: boolean };
  assert.equal(decBody.scopeChanged, true);
  const scopeBody = (await (await req("GET", "/scope", "tok-view")).json()) as { lastModifiedBy: string; scope: { allowed_domains: string[] } };
  assert.equal(scopeBody.lastModifiedBy, "bob");
  assert.ok(scopeBody.scope.allowed_domains.includes("vpn.newco.example"));

  // Signed policy is still LOCKDOWN: promotion never enforces anything by itself.
  const signed = (await (await req("GET", "/review/signed-scope", "tok-view")).json()) as { status: string; hosts: string[] };
  assert.equal(signed.status, "LOCKDOWN");
  assert.equal(signed.hosts.length, 0);

  const fleet = (await (await req("GET", "/fleet/status", "tok-view")).json()) as { cells: Array<{ cellId: string; hookMode: string; pendingCandidates: number }> };
  assert.equal(fleet.cells[0].cellId, "cell-07");
  assert.equal(fleet.cells[0].hookMode, "cell");
  assert.equal(fleet.cells[0].pendingCandidates, 0);
});
