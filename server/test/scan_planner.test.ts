import assert from "node:assert/strict";
import { describe, test } from "node:test";
import {
  buildScanPlan,
  findEnrichmentTargets,
  getModuleCatalogue,
  isTargetInScope,
  planToModuleList,
} from "../src/engine/scanPlanner.js";
import type { CanonicalAsset, ScopePolicy } from "../src/types.js";

function makeScope(overrides?: Partial<ScopePolicy>): ScopePolicy {
  return {
    engagement_id: "test",
    engagement_name: "Test",
    owner: "operator",
    signed_by: "approver",
    deployment_target: "docker",
    engagement_ttl_minutes: 240,
    l2: { enforce_l2: false, vlan_id: 0, allowed_src_macs: [] },
    l3: {
      allowed_cidrs: ["93.184.216.34/32"],
      excluded_cidrs: [],
      cdn_quarantine_asns: [],
      private_target_cidrs: [],
    },
    l4: { allowed_ports: [] },
    allowed_domains: ["example.com", "*.example.com"],
    excluded_domains: [],
    gates: {
      min_sources: 1,
      max_stale_days: 30,
      max_manifest_tokens: 100,
      require_human_signoff: true,
      quarantine_shared_cdn: false,
    },
    ...overrides,
  } as ScopePolicy;
}

describe("scanPlanner", () => {
  test("getModuleCatalogue returns non-empty list of passive modules", () => {
    const modules = getModuleCatalogue();
    assert.ok(modules.length > 10);
    assert.ok(modules.every((m) => m.passive));
    assert.ok(modules.every((m) => m.id.startsWith("sfp_")));
  });

  test("buildScanPlan selects modules for a domain target", () => {
    const result = buildScanPlan({
      target: "example.com",
      scope: makeScope(),
      availableApiKeys: new Set(),
      actor: "op",
    });
    assert.ok(result.ok);
    if (!result.ok) return;
    assert.ok(result.plan.modules.length > 0);
    assert.equal(result.plan.target, "example.com");
    assert.equal(result.plan.status, "draft");
    assert.ok(result.plan.modules.some((m) => m.id === "sfp_dnsresolve"));
  });

  test("buildScanPlan includes API-key modules when keys are available", () => {
    const result = buildScanPlan({
      target: "example.com",
      scope: makeScope(),
      availableApiKeys: new Set(["SHODAN_API_KEY"]),
      actor: "op",
    });
    assert.ok(result.ok);
    if (!result.ok) return;
    assert.ok(result.plan.modules.some((m) => m.id === "sfp_shodan"));
  });

  test("buildScanPlan excludes API-key modules when key is missing", () => {
    const result = buildScanPlan({
      target: "example.com",
      scope: makeScope(),
      availableApiKeys: new Set(),
      actor: "op",
    });
    assert.ok(result.ok);
    if (!result.ok) return;
    assert.ok(!result.plan.modules.some((m) => m.id === "sfp_shodan"));
  });

  test("buildScanPlan rejects out-of-scope target", () => {
    const result = buildScanPlan({
      target: "evil.com",
      scope: makeScope(),
      availableApiKeys: new Set(),
      actor: "op",
    });
    assert.ok(!result.ok);
    if (result.ok) return;
    assert.ok(result.error.includes("outside the engagement scope"));
  });

  test("buildScanPlan rejects empty target", () => {
    const result = buildScanPlan({
      target: "",
      scope: makeScope(),
      availableApiKeys: new Set(),
      actor: "op",
    });
    assert.ok(!result.ok);
  });

  test("buildScanPlan for IP target excludes domain-only modules", () => {
    const result = buildScanPlan({
      target: "93.184.216.34",
      scope: makeScope(),
      availableApiKeys: new Set(),
      actor: "op",
    });
    assert.ok(result.ok);
    if (!result.ok) return;
    assert.ok(!result.plan.modules.some((m) => m.id === "sfp_dnsresolve"));
    assert.ok(!result.plan.modules.some((m) => m.id === "sfp_emailformat"));
  });

  test("planToModuleList joins module IDs", () => {
    const result = buildScanPlan({
      target: "example.com",
      scope: makeScope(),
      availableApiKeys: new Set(),
      actor: "op",
    });
    assert.ok(result.ok);
    if (!result.ok) return;
    const moduleList = planToModuleList(result.plan);
    assert.ok(moduleList.includes("sfp_dnsresolve"));
  });

  test("isTargetInScope checks domain allowlist", () => {
    const scope = makeScope();
    assert.ok(isTargetInScope("example.com", scope));
    assert.ok(isTargetInScope("sub.example.com", scope));
    assert.ok(!isTargetInScope("evil.com", scope));
  });

  test("isTargetInScope checks IP CIDR", () => {
    const scope = makeScope();
    assert.ok(isTargetInScope("93.184.216.34", scope));
    assert.ok(!isTargetInScope("10.0.0.1", scope));
  });

  test("findEnrichmentTargets returns new in-scope targets", () => {
    const scope = makeScope();
    const assets: CanonicalAsset[] = [
      { kind: "domain", value: "example.com", source: "spiderfoot" },
    ];
    const hosts = ["sub.example.com", "example.com", "evil.com"];
    const newTargets = findEnrichmentTargets(hosts, assets, scope);
    assert.ok(newTargets.includes("sub.example.com"));
    assert.ok(!newTargets.includes("example.com"));
    assert.ok(!newTargets.includes("evil.com"));
  });
});
