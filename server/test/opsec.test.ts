import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import http from "node:http";
import {
  finalizeReview,
  isResolved,
  mergeFindings,
  resolveFinding,
  runOpsecChecks,
  targetRateFor,
  validatePlan,
  type OpsecFacts
} from "../src/engine/opsec.js";
import { buildOpsecPrompt, parseControls, suggestOpsecControls } from "../src/engine/opsecLlm.js";
import { DEFAULT_ARTEX, REVIEWED_ARTEX, normalizeCommit, reviewedByCommit } from "../src/engine/artexProvenance.js";
import { renderCellNftablesRuleset } from "../src/engine/nftables.js";
import { parseScopeYaml } from "../src/engine/scope.js";
import type { OpsecPlan, PolicyRenderOptions } from "../src/types.js";
import { planOpsecConstraints } from "../src/routes/opsec.js";

const repoRoot = path.resolve(process.cwd(), "..");

function plan(over: Partial<OpsecPlan> = {}): OpsecPlan {
  const v = validatePlan(
    {
      deconfliction: "notified",
      clientContact: "Jane Client, SOC lead",
      emergencyContact: "+1 555 0100 (24/7)",
      trustedAgent: "",
      declaredEgressIps: ["203.0.113.50"],
      noiseProfile: "quiet",
      dataHandling: "self-hosted",
      retentionDays: 90,
      osintThirdParty: "minimise",
      egressMode: "direct",
      redirectorHost: "",
      infraHygiene: true,
      whoisPrivacy: true,
      minDomainAgeDays: 28,
      userAgentPolicy: "mimic-admin",
      customUserAgent: "",
      jitterEnabled: true,
      jitterMinMs: 200,
      jitterMaxMs: 2000,
      tempoProfile: "normal",
      defenderMonitoring: true,
      ...over
    },
    "bob"
  );
  assert.ok(v.ok, JSON.stringify(v));
  return (v as { ok: true; plan: OpsecPlan }).plan;
}

function facts(over: Partial<OpsecFacts> = {}): OpsecFacts {
  return {
    deploymentTarget: "docker",
    hookMode: "cell",
    dnsConf: "no-resolv\nno-hosts\naddress=/#/\nhost-record=app.acme.example,198.51.100.10\n",
    researchAllowDomains: ["nvd.nist.gov", "cve.org"],
    modelRoute: { alias: "artex-private", route: "self-hosted", detail: "artex-private -> openai/llama at http://10.0.0.5:8000/v1" },
    configuredEgressIp: "203.0.113.50",
    rateEnforced: true,
    steering: { mode: "enforce", registeredFlags: 0, pauseOn: ["secret_egress", "defender_response"] },
    ...over
  };
}

test("no plan: a single blocking finding", () => {
  const out = runOpsecChecks(null, facts());
  assert.equal(out.length, 1);
  assert.equal(out[0].status, "fail");
});

test("leakage checks: clean facts pass; leaks fail with concrete evidence", () => {
  const clean = runOpsecChecks(plan(), facts());
  const byId = Object.fromEntries(clean.map((f) => [f.id, f]));
  for (const id of ["deconfliction", "egress-identity", "dns-leakage", "model-data", "research-disclosure", "noise-ceiling", "retention"]) {
    assert.equal(byId[id].status, "pass", `${id}: ${byId[id].detail}`);
  }
  assert.equal(byId["osint-disclosure"].status, "warn", "passive OSINT always needs a decision");

  const leaky = Object.fromEntries(
    runOpsecChecks(
      plan({ declaredEgressIps: ["203.0.113.99"], retentionDays: 0 }),
      facts({ dnsConf: "server=8.8.8.8\naddress=/#/\n", researchAllowDomains: [], modelRoute: { alias: "artex-worker", route: "external", detail: "anthropic/claude" } })
    ).map((f) => [f.id, f])
  );
  assert.equal(leaky["dns-leakage"].status, "fail");
  assert.match(leaky["dns-leakage"].evidence, /server=8\.8\.8\.8/);
  assert.equal(leaky["egress-identity"].status, "fail", "configured egress IP not in the declared list");
  assert.equal(leaky["model-data"].status, "fail", "self-hosted required but routed to a provider");
  assert.equal(leaky["research-disclosure"].status, "fail", "empty allowlist = any host");
  assert.equal(leaky["retention"].status, "fail");

  const blind = runOpsecChecks(plan({ deconfliction: "blind" }), facts()).find((f) => f.id === "deconfliction")!;
  assert.equal(blind.status, "warn");
  const noContacts = runOpsecChecks(plan({ emergencyContact: "" }), facts()).find((f) => f.id === "deconfliction")!;
  assert.equal(noContacts.status, "fail");
});

test("resolutions: applied control or accepted risk completes the review; a changed condition re-opens it", () => {
  let review = finalizeReview(plan(), mergeFindings(runOpsecChecks(plan(), facts()), []), new Date().toISOString());
  assert.equal(review.complete, false);
  const osint = "osint-disclosure";

  const tooShort = resolveFinding(review, osint, { kind: "accepted", text: "ok" }, "bob");
  assert.equal(tooShort.ok, false);
  const planned = resolveFinding(review, osint, { kind: "control", text: "Third-party API modules disabled in the SpiderFoot scan profile", applied: false, source: "llm" }, "bob");
  assert.ok(planned.ok);
  review = (planned as { review: typeof review }).review;
  assert.equal(review.complete, false, "a control that is not applied yet does not count");
  const applied = resolveFinding(review, osint, { kind: "control", text: "Third-party API modules disabled in the SpiderFoot scan profile", applied: true, source: "llm" }, "bob");
  review = (applied as { review: typeof review }).review;
  assert.equal(review.complete, true);
  const hashBefore = review.hash;

  // Same result on re-check: the resolution survives.
  const again = mergeFindings(runOpsecChecks(plan(), facts()), review.findings);
  assert.ok(isResolved(again.find((f) => f.id === osint)!));
  // DNS starts leaking: a new failure that nobody has resolved.
  const leaking = finalizeReview(plan(), mergeFindings(runOpsecChecks(plan(), facts({ dnsConf: "server=1.1.1.1\n" })), review.findings), null);
  assert.equal(leaking.complete, false);
  assert.notEqual(leaking.hash, hashBefore);

  assert.equal(resolveFinding(review, "dns-leakage", { kind: "accepted", text: "irrelevant text here" }, "bob").ok, false, "passing checks cannot be 'accepted'");
});

test("noise ceiling is rendered into the signed cell policy", () => {
  const scope = parseScopeYaml(fs.readFileSync(path.join(repoRoot, "scope.example.yaml"), "utf8"));
  const base = { hookMode: "cell" as const, infraEndpoints: [], mgmtCidr: "10.79.1.20/32", mgmtPorts: [8787] };
  const without = renderCellNftablesRuleset(scope, [], { ...base, targetRate: null });
  const withRate = renderCellNftablesRuleset(scope, [], { ...base, targetRate: targetRateFor(plan({ noiseProfile: "quiet" })) });
  assert.ok(!without.rulesText.includes("target_new_conn"));
  assert.match(withRate.rulesText, /set target_new_conn \{[\s\S]*flags dynamic, timeout/);
  assert.match(withRate.rulesText, /ct state new .* update @target_new_conn \{ ip daddr limit rate over 5\/second burst 10 packets \} .* drop/);
  // The ceiling sits before the accept of approved tuples, and changes the hash the approver signs.
  assert.ok(withRate.rulesText.indexOf("target_new_conn {") < withRate.rulesText.indexOf("@approved_l4_endpoints counter accept"));
  assert.notEqual(without.sha256, withRate.sha256);
  assert.equal(targetRateFor(plan({ noiseProfile: "off" })), null);
});

test("LLM drafting: no contacts in the prompt, output sanitized and capped", async () => {
  const p = plan();
  const open = finalizeReview(p, mergeFindings(runOpsecChecks(p, facts()), []), null).findings.filter((f) => f.status !== "pass");
  const prompt = buildOpsecPrompt(p, open);
  assert.ok(!prompt.includes("Jane Client") && !prompt.includes("555 0100"), "contacts must not reach the model");
  assert.ok(!prompt.includes("203.0.113.50"), "declared IPs are sent as a count only");

  const parsed = parseControls('Sure! {"controls": {"osint-disclosure": ["Disable third-party modules in SpiderFoot", "x", "Use org-owned API keys", "A third good control here", "A fourth one dropped"]}, "extra": 1}', ["osint-disclosure"]);
  assert.deepEqual(parsed["osint-disclosure"], ["Disable third-party modules in SpiderFoot", "Use org-owned API keys", "A third good control here"]);

  let sentBody = "";
  const fake = (async (_url: string, init: RequestInit) => {
    sentBody = String(init.body);
    return new Response(JSON.stringify({ choices: [{ message: { content: '{"controls":{"osint-disclosure":["Register SpiderFoot API keys to the testing company"]}}' } }] }), { status: 200 });
  }) as unknown as typeof fetch;
  const drafts = await suggestOpsecControls({ url: "http://litellm:4000", apiKey: "sk-x", model: "artex-fast" }, p, open, fake);
  assert.deepEqual(drafts["osint-disclosure"], ["Register SpiderFoot API keys to the testing company"]);
  assert.match(sentBody, /Never propose hiding the tester's identity/);
  await assert.rejects(suggestOpsecControls({ url: "", apiKey: "", model: "m" }, p, open, fake), /UNCONFIGURED/);
});

test("HTTP: Gate-3 signing is refused until every operation risk is treated", async (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "artrekha-opsec-"));
  const env = {
    DATA_DIR: path.join(tmp, "data"),
    POLICY_OUTPUT_DIR: path.join(tmp, "policy"),
    ARTREKHA_KEYS_DIR: path.join(tmp, "keys"),
    GATEWAY_STATUS_FILE: path.join(tmp, "gw.json"),
    ARTREKHA_SETUP_WIZARD: "off",
    ARTREKHA_AUTH_MODE: "off", // this test is about the risk gate; RBAC is covered by accounts.test.ts
    OPSEC_REQUIRED: "true",
    CELL_EGRESS_IP: "203.0.113.50",
    POLICY_HOOK_MODE: "cell",
    SCOPE_POLICY_FILE: path.join(repoRoot, "scope.example.yaml")
  };
  const saved: Record<string, string | undefined> = {};
  for (const [k, v] of Object.entries(env)) {
    saved[k] = process.env[k];
    process.env[k] = v;
  }
  const { loadConfig } = await import("../src/config.js");
  const { createApp } = await import("../src/app.js");
  const config = loadConfig();
  const { app, ttlMonitor } = createApp(config);
  const server: http.Server = await new Promise((r) => {
    const s = app.listen(0, "127.0.0.1", () => r(s));
  });
  t.after(() => {
    ttlMonitor.stop();
    server.close();
    for (const [k, v] of Object.entries(saved)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    fs.rmSync(tmp, { recursive: true, force: true });
  });
  const base = `http://127.0.0.1:${(server.address() as { port: number }).port}/api`;
  const json = (method: string, p: string, body?: unknown) =>
    fetch(`${base}${p}`, { method, headers: { "Content-Type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body) });

  const approve = () => json("POST", "/gates/approve", { approver: "carol", rationale: "RoE v2 signed by client", expectedPolicyHash: "x" });
  const noPlan = await approve();
  assert.equal(noPlan.status, 409);
  assert.match(((await noPlan.json()) as { error: string }).error, /OPERATION_RISKS_UNTREATED/);

  const put = await json("PUT", "/opsec/plan", {
    deconfliction: "notified", clientContact: "SOC lead", emergencyContact: "24/7 line", trustedAgent: "",
    declaredEgressIps: ["203.0.113.50"], noiseProfile: "quiet", dataHandling: "provider", retentionDays: 30, osintThirdParty: "allowed",
    egressMode: "direct", infraHygiene: true, whoisPrivacy: true, minDomainAgeDays: 14, userAgentPolicy: "mimic-admin",
    jitterEnabled: true, jitterMinMs: 100, jitterMaxMs: 1000, tempoProfile: "normal", defenderMonitoring: true
  });
  assert.equal(put.status, 200);
  let review = ((await put.json()) as { review: { findings: Array<{ id: string; status: string }>; complete: boolean } }).review;
  const open = review.findings.filter((f) => f.status !== "pass");
  assert.ok(open.length > 0);
  assert.ok(review.findings.find((f) => f.id === "noise-ceiling")?.status === "pass", "quiet profile is enforced in the cell policy");

  const blocked = await approve();
  assert.equal(blocked.status, 409);

  for (const f of open) {
    const r = await json("POST", `/opsec/findings/${f.id}/resolve`, { kind: "accepted", text: `Accepted for this engagement: ${f.id} reviewed with client` });
    assert.equal(r.status, 200);
    review = ((await r.json()) as { review: typeof review }).review;
  }
  assert.equal(review.complete, true);

  // OPSEC no longer blocks; the next refusal comes from the gates (no inventory yet).
  const next = await approve();
  const err = ((await next.json()) as { error: string }).error;
  assert.doesNotMatch(err, /OPERATION_RISKS/);

  const audit = (await (await json("GET", "/audit?limit=50")).json()) as { events: Array<{ category: string; action: string }> };
  assert.ok(audit.events.some((e) => e.category === "opsec" && e.action === "risk_accepted"));
  assert.ok(audit.events.some((e) => e.category === "opsec" && e.action === "sign_blocked"));
});

test("operation risks: ARTEX steering check (absent = not checked, audit/off = warn, enforce = pass)", () => {
  assert.equal(runOpsecChecks(plan(), facts({ steering: undefined })).find((f) => f.id === "steering"), undefined);
  const warn = runOpsecChecks(plan(), facts({ steering: { mode: "audit", registeredFlags: 0 } })).find((f) => f.id === "steering");
  assert.equal(warn?.status, "warn");
  assert.ok((warn?.suggestedControls ?? []).some((c) => /enforce/.test(c)));
  assert.equal(runOpsecChecks(plan(), facts({ steering: { mode: "off", registeredFlags: 0 } })).find((f) => f.id === "steering")?.status, "warn");
  assert.equal(runOpsecChecks(plan(), facts({ steering: { mode: "enforce", registeredFlags: 2 } })).find((f) => f.id === "steering")?.status, "pass");
});

test("operation risks: tradecraft packs and engagement window checks", () => {
  assert.equal(runOpsecChecks(plan(), facts({ steering: { mode: "enforce", registeredFlags: 0, packs: ["noise", "lateral", "credentials", "cloud", "artifacts"] } })).find((f) => f.id === "tradecraft-packs")?.status, "pass");
  const warn = runOpsecChecks(plan(), facts({ steering: { mode: "enforce", registeredFlags: 0, packs: ["noise"] } })).find((f) => f.id === "tradecraft-packs");
  assert.equal(warn?.status, "warn");
  assert.match(warn?.detail ?? "", /cloud/);
  assert.equal(runOpsecChecks(plan(), facts({ ttlMinutes: 240 })).find((f) => f.id === "engagement-window")?.status, "pass");
  assert.equal(runOpsecChecks(plan(), facts({ ttlMinutes: 1440 })).find((f) => f.id === "engagement-window")?.status, "warn");
  assert.equal(runOpsecChecks(plan(), facts()).find((f) => f.id === "engagement-window"), undefined);
});

test("OPSEC T9: egress anonymity (redirector warns for blind+direct, passes for redirector)", () => {
  const blindDirect = runOpsecChecks(plan({ deconfliction: "blind", egressMode: "direct" }), facts()).find((f) => f.id === "egress-anonymity");
  assert.equal(blindDirect?.status, "warn");
  assert.match(blindDirect?.detail ?? "", /redirector/);

  const redirector = runOpsecChecks(plan({ egressMode: "redirector", redirectorHost: "198.51.100.1" }), facts()).find((f) => f.id === "egress-anonymity");
  assert.equal(redirector?.status, "pass");

  const notifiedDirect = runOpsecChecks(plan({ deconfliction: "notified", egressMode: "direct" }), facts()).find((f) => f.id === "egress-anonymity");
  assert.equal(notifiedDirect?.status, "pass");
});

test("OPSEC T9: infrastructure hygiene (naming, WHOIS, domain age)", () => {
  const clean = runOpsecChecks(plan({ infraHygiene: true, whoisPrivacy: true, minDomainAgeDays: 28 }), facts()).find((f) => f.id === "infra-hygiene");
  assert.equal(clean?.status, "pass");

  const dirty = runOpsecChecks(plan({ infraHygiene: false, whoisPrivacy: false, minDomainAgeDays: 0 }), facts()).find((f) => f.id === "infra-hygiene");
  assert.equal(dirty?.status, "warn");
  assert.match(dirty?.detail ?? "", /naming hygiene/i);
  assert.match(dirty?.detail ?? "", /WHOIS/);
});

test("OPSEC T9/T10: management-plane lockdown (narrow CIDR = pass, broad = warn)", () => {
  const narrow = runOpsecChecks(plan(), facts({ mgmtCidrBreadth: 1 })).find((f) => f.id === "mgmt-lockdown");
  assert.equal(narrow?.status, "pass");

  const broad = runOpsecChecks(plan(), facts({ mgmtCidrBreadth: 65536 })).find((f) => f.id === "mgmt-lockdown");
  assert.equal(broad?.status, "warn");
  assert.match(broad?.detail ?? "", /65536/);
});

test("OPSEC T10: fingerprint management (default UA + quiet = warn)", () => {
  const warn = runOpsecChecks(plan({ userAgentPolicy: "default", noiseProfile: "quiet" }), facts()).find((f) => f.id === "fingerprint-mgmt");
  assert.equal(warn?.status, "warn");
  assert.match(warn?.detail ?? "", /tool defaults/);

  const pass = runOpsecChecks(plan({ userAgentPolicy: "mimic-admin" }), facts()).find((f) => f.id === "fingerprint-mgmt");
  assert.equal(pass?.status, "pass");

  const custom = runOpsecChecks(plan({ userAgentPolicy: "custom", customUserAgent: "Mozilla/5.0 Test" }), facts()).find((f) => f.id === "fingerprint-mgmt");
  assert.equal(custom?.status, "pass");
});

test("OPSEC T10: tempo shaping (quiet without jitter = warn, with jitter = pass)", () => {
  const warn = runOpsecChecks(plan({ noiseProfile: "quiet", jitterEnabled: false }), facts()).find((f) => f.id === "tempo-shaping");
  assert.equal(warn?.status, "warn");

  const pass = runOpsecChecks(plan({ jitterEnabled: true, jitterMinMs: 200, jitterMaxMs: 2000 }), facts()).find((f) => f.id === "tempo-shaping");
  assert.equal(pass?.status, "pass");
  assert.match(pass?.detail ?? "", /200-2000ms/);
});

test("OPSEC T10: defender monitoring (blind without monitoring = warn, with + pauseOn = pass)", () => {
  const warn = runOpsecChecks(plan({ deconfliction: "blind", defenderMonitoring: false }), facts()).find((f) => f.id === "defender-monitoring");
  assert.equal(warn?.status, "warn");

  const passWithPause = runOpsecChecks(
    plan({ defenderMonitoring: true }),
    facts({ steering: { mode: "enforce", registeredFlags: 0, pauseOn: ["defender_response", "secret_egress"] } })
  ).find((f) => f.id === "defender-monitoring");
  assert.equal(passWithPause?.status, "pass");

  const noPause = runOpsecChecks(
    plan({ defenderMonitoring: true }),
    facts({ steering: { mode: "enforce", registeredFlags: 0, pauseOn: ["secret_egress"] } })
  ).find((f) => f.id === "defender-monitoring");
  assert.equal(noPause?.status, "warn");
  assert.match(noPause?.detail ?? "", /pause/i);
});

// --- Functional wiring tests ---

test("nftables: redirector adds NAT REDIRECT table and infra endpoint", () => {
  const scopeYaml = fs.readFileSync(path.join(repoRoot, "scope.example.yaml"), "utf8");
  const scope = parseScopeYaml(scopeYaml);
  const opts: PolicyRenderOptions = {
    hookMode: "cell",
    infraEndpoints: [{ ip: "172.31.10.10", proto: "tcp", port: 4000, label: "litellm" }],
    mgmtCidr: "10.79.1.20/32",
    mgmtPorts: [8787],
    redirector: { ip: "1.2.3.4", port: 1080, proxyPort: 12345 }
  };
  const result = renderCellNftablesRuleset(scope, [], opts);
  assert.match(result.rulesText, /artrekha_redir/);
  assert.match(result.rulesText, /redirect to :12345/);
  assert.match(result.rulesText, /ip daddr 1\.2\.3\.4 accept/);
  assert.match(result.rulesText, /1\.2\.3\.4.*tcp.*dport 1080.*counter accept.*"redirector-proxy"/);
});

test("nftables: no redirector when egressMode is direct", () => {
  const scopeYaml = fs.readFileSync(path.join(repoRoot, "scope.example.yaml"), "utf8");
  const scope = parseScopeYaml(scopeYaml);
  const opts: PolicyRenderOptions = {
    hookMode: "cell",
    infraEndpoints: [{ ip: "172.31.10.10", proto: "tcp", port: 4000, label: "litellm" }],
    mgmtCidr: "10.79.1.20/32",
    mgmtPorts: [8787],
    redirector: null
  };
  const result = renderCellNftablesRuleset(scope, [], opts);
  assert.ok(!result.rulesText.includes("artrekha_redir"));
  assert.ok(!result.rulesText.includes("redirect to"));
});

test("planOpsecConstraints: UA, jitter and tempo produce ARTEX constraints", () => {
  const p = plan({ userAgentPolicy: "mimic-admin", jitterEnabled: true, jitterMinMs: 200, jitterMaxMs: 2000, tempoProfile: "office-hours" });
  const actions = planOpsecConstraints(p);
  assert.equal(actions.length, 3);
  const keys = actions.map((a) => a.key);
  assert.ok(keys.includes("opsec:ua-policy"));
  assert.ok(keys.includes("opsec:jitter"));
  assert.ok(keys.includes("opsec:tempo"));
  assert.match(actions.find((a) => a.key === "opsec:ua-policy")!.text, /user-agent/i);
  assert.match(actions.find((a) => a.key === "opsec:jitter")!.text, /200-2000ms/);
  assert.match(actions.find((a) => a.key === "opsec:tempo")!.text, /business hours/i);
});

test("planOpsecConstraints: custom UA includes the string", () => {
  const p = plan({ userAgentPolicy: "custom", customUserAgent: "Mozilla/5.0 FakeAdmin" });
  const actions = planOpsecConstraints(p);
  const ua = actions.find((a) => a.key === "opsec:ua-policy");
  assert.ok(ua);
  assert.match(ua!.text, /FakeAdmin/);
});

test("planOpsecConstraints: slow-drip tempo", () => {
  const p = plan({ tempoProfile: "slow-drip" });
  const actions = planOpsecConstraints(p);
  const tempo = actions.find((a) => a.key === "opsec:tempo");
  assert.ok(tempo);
  assert.match(tempo!.text, /slow-drip/i);
});

test("planOpsecConstraints: defaults produce no constraints", () => {
  const p = plan({ userAgentPolicy: "default", jitterEnabled: false, tempoProfile: "normal" });
  assert.equal(planOpsecConstraints(p).length, 0);
});

test("Four Ideas OPSEC checks: third-party fallback transit", () => {
  const tunnel = runOpsecChecks(plan(), facts({
    fallback: { enabled: true, baseUrl: "https://abc123.trycloudflare.com/v1", model: "artex-private" }
  })).find((f) => f.id === "data-transit-third-party")!;
  assert.equal(tunnel.status, "warn");
  assert.equal(tunnel.severity, "high");

  const colab = runOpsecChecks(plan(), facts({
    fallback: { enabled: true, baseUrl: "https://colab.research.google.com/v1", model: "artex-private" }
  })).find((f) => f.id === "data-transit-third-party")!;
  assert.equal(colab.status, "warn");
  assert.equal(colab.severity, "high");

  const local = runOpsecChecks(plan(), facts({
    fallback: { enabled: true, baseUrl: "http://172.16.10.50:8000/v1", model: "artex-private" }
  })).find((f) => f.id === "data-transit-third-party")!;
  assert.equal(local.status, "pass");
});

test("Four Ideas OPSEC checks: egress path health, mixnet exit trust, and rotation coverage", () => {
  const risky = runOpsecChecks(plan({ deconfliction: "blind" }), facts({
    egressRouter: {
      paths: [
        { id: "p1", type: "mixnet", label: "Nym-EU", healthy: false },
        { id: "p2", type: "tor", label: "TOR-Exit", healthy: true }
      ],
      strategies: [{ id: "s1", mode: "single", paths: ["p1"] }],
      bindings: [{ service: "artex", strategyId: "s1" }]
    }
  }));
  const byRisk = Object.fromEntries(risky.map((f) => [f.id, f]));
  assert.equal(byRisk["egress-path-health"].status, "warn");
  assert.match(byRisk["egress-path-health"].detail, /Nym-EU/);
  assert.equal(byRisk["mixnet-exit-trust"].status, "warn");
  assert.equal(byRisk["rotation-coverage"].status, "warn");

  const clean = runOpsecChecks(plan({ deconfliction: "blind" }), facts({
    egressRouter: {
      paths: [
        { id: "p1", type: "vpn", label: "PIA-East", healthy: true },
        { id: "p2", type: "direct", label: "Direct", healthy: true }
      ],
      strategies: [{ id: "s1", mode: "round-robin", paths: ["p1", "p2"] }],
      bindings: [{ service: "*", strategyId: "s1" }]
    }
  }));
  const byClean = Object.fromEntries(clean.map((f) => [f.id, f]));
  assert.equal(byClean["egress-path-health"].status, "pass");
  assert.equal(byClean["mixnet-exit-trust"].status, "pass");
  assert.equal(byClean["rotation-coverage"].status, "pass");
});

test("artex provenance: reviewed-commit lookup and commit normalization", () => {
  assert.equal(normalizeCommit("  BaaRai/ARTEX@018D715387CA9825F1ACEFE0114E4891CFA477C4 "), DEFAULT_ARTEX.commit);
  assert.equal(normalizeCommit("ref: 018d715"), "018d715");
  assert.equal(normalizeCommit("v0.7.3.1"), "", "a tag name is not a commit");
  assert.ok(reviewedByCommit(DEFAULT_ARTEX.commit));
  assert.ok(reviewedByCommit(DEFAULT_ARTEX.commit.slice(0, 12)), "a 12-char short SHA resolves");
  assert.equal(reviewedByCommit("deadbeefdeadbeef"), null);
  assert.equal(reviewedByCommit("0000"), null, "too short to match");
  for (const r of REVIEWED_ARTEX) assert.match(r.commit, /^[0-9a-f]{40}$/, "reviewed commits are full 40-hex");
});

test("operation risks: ARTEX build is a reviewed BaaRai fork (default pass, unknown/other-fork fail)", () => {
  // A fresh plan is pinned to the reviewed fork by default, so the Discover check passes.
  const byId = (p: OpsecPlan) => Object.fromEntries(runOpsecChecks(p, facts()).map((f) => [f.id, f]));
  const def = byId(plan())["artex-provenance"];
  assert.equal(def.status, "pass");
  assert.match(def.detail, /BaaRai\/ARTEX v0\.7\.3\.1/);

  // An operator may record a specific reviewed commit; a short SHA of it still passes.
  assert.equal(byId(plan({ artexCommit: DEFAULT_ARTEX.commit.slice(0, 10) }))["artex-provenance"].status, "pass");

  // An unreviewed commit is a high-severity fail.
  const unknown = byId(plan({ artexCommit: "1234567890abcdef1234567890abcdef12345678" }))["artex-provenance"];
  assert.equal(unknown.status, "fail");
  assert.equal(unknown.severity, "high");

  // A different fork is a fail even if the commit string happens to be reviewed.
  const otherFork = byId(plan({ artexRepo: "someone-else/ARTEX-fork" }))["artex-provenance"];
  assert.equal(otherFork.status, "fail");
  assert.match(otherFork.detail, /not the reviewed fork/);
});

test("validatePlan: artexCommit defaults to the reviewed pin and rejects a non-hex value", () => {
  const ok = validatePlan({ deconfliction: "notified", clientContact: "c", emergencyContact: "e", declaredEgressIps: ["203.0.113.1"], noiseProfile: "quiet", retentionDays: 30 }, "bob");
  assert.ok(ok.ok && ok.plan.artexRepo === DEFAULT_ARTEX.repo && ok.plan.artexCommit === DEFAULT_ARTEX.commit);
  const bad = validatePlan({ deconfliction: "notified", clientContact: "c", emergencyContact: "e", declaredEgressIps: ["203.0.113.1"], noiseProfile: "quiet", retentionDays: 30, artexCommit: "not-a-hash!!" }, "bob");
  assert.ok(!bad.ok && bad.errors.some((e) => /artexCommit/.test(e)));
});
