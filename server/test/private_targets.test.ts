// Internal engagements: l3.private_target_cidrs lets a signed scope admit specific RFC1918 hosts
// (e.g. a lab's own Element at 172.16.10.143) while every other private range stays hard-denied.
import test from "node:test";
import assert from "node:assert/strict";
import { computeScopeHash, parseScopeYaml } from "../src/engine/scope.js";
import { ingestSpiderFootEvents } from "../src/engine/spiderfoot.js";
import { evaluateGates } from "../src/engine/gates.js";
import { renderCellNftablesRuleset, renderLockdownRuleset, renderNftablesRuleset } from "../src/engine/nftables.js";
import type { PolicyRenderOptions, ScopePolicy } from "../src/types.js";

const scopeYaml = (privateTargets: string | null) => `
engagement_id: element-lab
engagement_ttl_minutes: 120
l3:
  allowed_cidrs:
    - "172.16.10.143/32"
${privateTargets === null ? "" : `  private_target_cidrs:\n    - "${privateTargets}"\n`}l4:
  allowed_ports:
    - { proto: tcp, port: 80 }
    - { proto: tcp, port: 443 }
allowed_domains:
  - "element.example.lan"
`;

const seed = [
  { module: "roe-manual", type: "INTERNET_NAME", data: "element.example.lan", host: "element.example.lan", ip: "172.16.10.143" },
  { module: "roe-manual", type: "TCP_PORT_OPEN", data: "172.16.10.143:443", host: "element.example.lan", ip: "172.16.10.143", port: 443 },
  { module: "roe-manual", type: "TCP_PORT_OPEN", data: "172.16.10.143:80", host: "element.example.lan", ip: "172.16.10.143", port: 80 }
];

const cellOpts: PolicyRenderOptions = {
  hookMode: "cell",
  infraEndpoints: [{ ip: "172.31.10.10", proto: "tcp", port: 4000, label: "litellm" }],
  mgmtCidr: "10.79.1.20/32",
  mgmtPorts: [8787],
  targetRate: { perSecond: 5, burst: 10 }
};

function admit(scope: ScopePolicy) {
  const { assets } = ingestSpiderFootEvents(seed, "upload", Date.parse("2026-12-02T00:00:00Z"));
  const first = evaluateGates({ scope, assets, warnAcknowledgedIds: [], activePolicy: renderLockdownRuleset(scope), nowIso: "2026-12-02T01:00:00.000Z" });
  const ack = first.assets.filter((a) => a.finalStatus === "WARN_NEEDS_REVIEW").map((a) => a.id);
  return evaluateGates({ scope, assets, warnAcknowledgedIds: ack, activePolicy: renderLockdownRuleset(scope), nowIso: "2026-12-02T01:00:00.000Z" });
}

test("private target: without the opt-in a LAN host stays hard-quarantined", () => {
  const ev = admit(parseScopeYaml(scopeYaml(null)));
  const el = ev.assets.find((a) => a.value === "element.example.lan");
  assert.equal(el?.gate1Status, "QUARANTINED");
  assert.ok(el?.gate1Reasons.includes("QUARANTINE_PRIVATE_BOGON_IP"));
});

test("private target: opted-in host is admitted and passes the private deny only for its signed tuples", () => {
  const scope = parseScopeYaml(scopeYaml("172.16.10.143/32"));
  const ev = admit(scope);
  const el = ev.assets.find((a) => a.value === "element.example.lan");
  assert.equal(el?.gate1Status, "IN_SCOPE");
  const endpoints = [
    { ip: "172.16.10.143", proto: "tcp" as const, port: 443 },
    { ip: "172.16.10.143", proto: "tcp" as const, port: 80 }
  ];
  const cell = renderCellNftablesRuleset(scope, endpoints as never, cellOpts).rulesText;
  assert.match(cell, /set approved_private_l4_endpoints \{[\s\S]*172\.16\.10\.143 \. tcp \. 443/);
  const privAccept = cell.indexOf("@approved_private_l4_endpoints counter accept");
  const reservedDeny = cell.indexOf("@denied_cidrs counter log");
  assert.ok(privAccept > 0 && privAccept < reservedDeny, "private accept precedes the reserved deny");
  assert.ok(cell.indexOf("@approved_private_l4_endpoints update @target_new_conn") < privAccept, "noise ceiling applies to private targets too");
  assert.match(cell, /172\.16\.0\.0\/12/, "the rest of 172.16/12 stays denied");
  const gw = renderNftablesRuleset(scope, endpoints as never, { ...cellOpts, hookMode: "forward" }).rulesText;
  assert.ok(gw.indexOf("@approved_private_l4_endpoints counter accept") < gw.indexOf("@denied_cidrs counter log"));
});

test("private target: unsafe opt-ins are rejected at parse time", () => {
  const bad: [string, RegExp][] = [
    ["172.16.0.0/16", /wider than/],
    ["127.0.0.1/32", /not RFC1918/],
    ["169.254.169.254/32", /not RFC1918/],
    ["172.31.10.10/32", /cell's internal networks/],
    ["172.16.10.144/32", /inside l3.allowed_cidrs/]
  ];
  for (const [cidr, re] of bad) {
    assert.throws(() => parseScopeYaml(scopeYaml(cidr)), re, cidr);
  }
});

test("private target: absent field leaves the scope hash and rendered policy unchanged", () => {
  const scope = parseScopeYaml(scopeYaml(null));
  assert.equal("private_target_cidrs" in scope.l3, false);
  const endpoints = [{ ip: "203.0.113.7", proto: "tcp" as const, port: 443 }];
  const text = renderCellNftablesRuleset(scope, endpoints as never, cellOpts).rulesText;
  assert.ok(!text.includes("approved_private_l4_endpoints"));
  assert.equal(computeScopeHash(scope), computeScopeHash(parseScopeYaml(scopeYaml(null))));
});
