// Regression: l3.excluded_cidrs may name hosts (e.g. 172.16.10.142/32) that fall inside a
// BASE_DENIED_CIDRS range (172.16.0.0/12). An nft `flags interval` set rejects such overlaps
// with "conflicting intervals specified", which left the cell gateway stuck fail-closed and the
// signed scope unreachable. The denied_cidrs set must carry `auto-merge` so nft coalesces the
// contained intervals instead of erroring.
import test from "node:test";
import assert from "node:assert/strict";
import { parseScopeYaml } from "../src/engine/scope.js";
import { renderCellNftablesRuleset, renderNftablesRuleset, renderLockdownRuleset } from "../src/engine/nftables.js";
import type { PolicyRenderOptions } from "../src/types.js";

const scopeYaml = `
engagement_id: overlap-lab
engagement_ttl_minutes: 120
l3:
  allowed_cidrs:
    - "172.16.62.20/32"
  excluded_cidrs:
    - "172.16.10.142/32"
    - "172.16.62.10/32"
  private_target_cidrs:
    - "172.16.62.20/32"
l4:
  allowed_ports:
    - { proto: tcp, port: 8080 }
`;

const opts: PolicyRenderOptions = {
  hookMode: "cell",
  infraEndpoints: [{ ip: "172.31.10.10", proto: "tcp", port: 4000, label: "litellm" }],
  mgmtCidr: "10.79.1.20/32",
  mgmtPorts: [8787],
  targetRate: { perSecond: 5, burst: 10 }
};

const endpoints = [{ ip: "172.16.62.20", proto: "tcp" as const, port: 8080 }];

function deniedSet(text: string): string {
  const m = text.match(/set denied_cidrs \{[\s\S]*?\n {2}\}/);
  assert.ok(m, "denied_cidrs set present");
  return m![0];
}

test("denied_cidrs set carries auto-merge so excluded hosts inside a denied range do not conflict", () => {
  const scope = parseScopeYaml(scopeYaml);
  for (const render of [
    () => renderCellNftablesRuleset(scope, endpoints as never, opts).rulesText,
    () => renderNftablesRuleset(scope, endpoints as never, { ...opts, hookMode: "forward" }).rulesText
  ]) {
    const set = deniedSet(render());
    assert.match(set, /flags interval/);
    assert.match(set, /auto-merge/, "auto-merge must follow flags interval");
    // the overlap that previously broke `nft -f` is still both present and now safe to load
    assert.match(set, /172\.16\.0\.0\/12/);
    assert.match(set, /172\.16\.10\.142\/32/);
  }
});

test("lockdown ruleset also renders a loadable denied_cidrs set", () => {
  const scope = parseScopeYaml(scopeYaml);
  const text = renderLockdownRuleset(scope).rulesText;
  const set = deniedSet(text);
  assert.match(set, /auto-merge/);
});
