import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { parseScopeYaml } from "../src/engine/scope.js";
import { ingestSpiderFootEvents, loadDemoSpiderFootEvents } from "../src/engine/spiderfoot.js";
import { evaluateGates } from "../src/engine/gates.js";
import { diffPolicies, renderLockdownRuleset, renderNftablesRuleset, renderScopedDnsConfig } from "../src/engine/nftables.js";

function loadDefaultScope() {
  const p = path.resolve(process.cwd(), "..", "scope.example.yaml");
  const yamlPath = fs.existsSync(p) ? p : path.resolve(process.cwd(), "scope.example.yaml");
  return parseScopeYaml(fs.readFileSync(yamlPath, "utf8"));
}

test("Gates 1-4 quarantine CDN/excluded/private/stale/FP assets and emit deterministic nftables diff", () => {
  const scope = loadDefaultScope();
  const lockdown = renderLockdownRuleset(scope);
  const events = loadDemoSpiderFootEvents();
  const { assets } = ingestSpiderFootEvents(events, "demo");

  const eval1 = evaluateGates({
    scope,
    assets,
    warnAcknowledgedIds: [],
    activePolicy: lockdown,
    nowIso: "2026-11-22T00:00:00.000Z"
  });

  // Deterministic hash check across repeated evaluations
  const eval2 = evaluateGates({
    scope,
    assets,
    warnAcknowledgedIds: [],
    activePolicy: lockdown,
    nowIso: "2026-11-22T00:00:00.000Z"
  });
  assert.equal(eval1.gate3.candidatePolicyHash, eval2.gate3.candidatePolicyHash);
  assert.equal(eval1.gate3.status, "PENDING_SIGNOFF");

  const byVal = (v: string) => eval1.assets.find((a) => a.value === v);

  assert.equal(byVal("api.acme-lab.example")?.finalStatus, "ELIGIBLE");
  assert.equal(byVal("auth.acme-lab.example")?.finalStatus, "ELIGIBLE");
  assert.equal(byVal("portal.acme-lab.example")?.finalStatus, "ELIGIBLE");

  // Gate 1 quarantines
  assert.equal(byVal("cdn.acme-lab.example")?.gate1Status, "QUARANTINED");
  assert.ok(byVal("cdn.acme-lab.example")?.gate1Reasons.includes("QUARANTINE_SHARED_CDN"));

  assert.equal(byVal("hr-payroll.acme-lab.example")?.gate1Status, "QUARANTINED");
  assert.ok(byVal("hr-payroll.acme-lab.example")?.gate1Reasons.includes("QUARANTINE_EXCLUDED_DOMAIN"));

  assert.equal(byVal("telemetry.thirdparty-saas.example")?.gate1Status, "QUARANTINED");
  assert.equal(byVal("internal-db.acme-lab.example")?.gate1Status, "QUARANTINED");
  assert.ok(byVal("internal-db.acme-lab.example")?.gate1Reasons.includes("QUARANTINE_PRIVATE_BOGON_IP"));

  assert.equal(byVal("bastion.acme-lab.example")?.gate1Status, "QUARANTINED");
  assert.ok(byVal("bastion.acme-lab.example")?.gate1Reasons.includes("QUARANTINE_DISALLOWED_PORT"));

  // Gate 2 checks: false positive quarantined, single source & stale flagged as WARN
  assert.equal(byVal("bogus-cname.acme-lab.example")?.finalStatus, "QUARANTINED");
  assert.ok(byVal("bogus-cname.acme-lab.example")?.gate2Reasons.includes("QUARANTINE_FALSE_POSITIVE_FLAGGED"));

  assert.equal(byVal("beta-staging.acme-lab.example")?.finalStatus, "WARN_NEEDS_REVIEW");
  assert.equal(byVal("legacy-2023.acme-lab.example")?.finalStatus, "WARN_NEEDS_REVIEW");

  // Candidate nftables includes NAT masquerade, approved endpoints, and excludes quarantined IPs
  assert.ok(eval1.gate3.candidateRulesText.includes("table ip artrekha_nat"));
  assert.ok(eval1.gate3.candidateRulesText.includes("masquerade"));
  assert.ok(eval1.gate3.candidateRulesText.includes("198.51.100.11 . tcp . 8443"));
  assert.ok(!eval1.gate3.candidateRulesText.includes("104.16.132.229 . tcp . 443"));
  assert.ok(!eval1.gate3.candidateRulesText.includes("10.20.30.40 . tcp . 5432"));
  assert.ok(!eval1.gate3.candidateRulesText.includes("198.51.100.250 . tcp . 443"));

  // Scoped split-horizon DNS includes approved domains and excludes quarantined domains
  const dnsConf = renderScopedDnsConfig(scope, eval1.assets);
  assert.ok(dnsConf.includes("host-record=api.acme-lab.example,198.51.100.11"));
  assert.ok(!dnsConf.includes("hr-payroll.acme-lab.example"));
  assert.ok(dnsConf.includes("address=/#/"));

  // Diff vs lockdown shows additions only
  assert.equal(eval1.gate3.diff.added.length, eval1.gate3.candidateEndpoints.length);
  assert.equal(eval1.gate3.diff.removed.length, 0);

  // Manifest respects token budget
  assert.ok(eval1.gate4.manifest.estimatedTokens <= scope.gates.max_manifest_tokens);
});

test("L2 VLAN/MAC enforcement emits explicit nftables rules when enabled", () => {
  const scope = loadDefaultScope();
  scope.l2.enforce_l2 = true;
  scope.l2.vlan_id = 250;
  scope.l2.allowed_src_macs = ["02:42:ac:1e:00:10"];

  const rendered = renderNftablesRuleset(scope, []);
  assert.ok(rendered.rulesText.includes("meta protocol 8021q vlan id != 250"));
  assert.ok(rendered.rulesText.includes("ether saddr != { 02:42:ac:1e:00:10 }"));

  const base = renderLockdownRuleset(loadDefaultScope());
  const d = diffPolicies(base, [], rendered.l2Signature);
  assert.equal(d.l2Changed, true);
});
