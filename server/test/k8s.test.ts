import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import yaml from "js-yaml";
import { parseScopeYaml } from "../src/engine/scope.js";
import {
  renderCiliumNetworkPolicy,
  renderK8sNetworkPolicy
} from "../src/engine/k8sNetworkPolicy.js";
import { ingestSpiderFootEvents, loadDemoSpiderFootEvents } from "../src/engine/spiderfoot.js";
import { evaluateGates } from "../src/engine/gates.js";
import { renderLockdownRuleset } from "../src/engine/nftables.js";

function repoRoot(): string {
  return fs.existsSync(path.resolve(process.cwd(), "deploy"))
    ? process.cwd()
    : path.resolve(process.cwd(), "..");
}

test("Kubernetes NetworkPolicy & CiliumNetworkPolicy render valid lockdown and enforcing YAML", () => {
  const scope = parseScopeYaml(
    fs.readFileSync(path.join(repoRoot(), "scope.example.yaml"), "utf8")
  );
  const lockdown = renderLockdownRuleset(scope);
  const { assets } = ingestSpiderFootEvents(loadDemoSpiderFootEvents(), "demo");
  const evaluated = evaluateGates({
    scope,
    assets,
    warnAcknowledgedIds: [],
    activePolicy: lockdown
  });

  // Lockdown K8s NetworkPolicy has zero ipBlock entries
  const lockdownYaml = renderK8sNetworkPolicy(scope, [], "artrekha-system");
  const lockdownDoc = yaml.load(lockdownYaml) as {
    kind: string;
    spec: { egress: Array<{ to: Array<{ ipBlock?: unknown }> }> };
  };
  assert.equal(lockdownDoc.kind, "NetworkPolicy");
  assert.equal(
    lockdownDoc.spec.egress.some((r) => r.to.some((t) => Boolean(t.ipBlock))),
    false
  );

  // Approved K8s NetworkPolicy adds exact /32 ipBlock rules
  const enforcingYaml = renderK8sNetworkPolicy(
    scope,
    evaluated.gate3.candidateEndpoints,
    "artrekha-system"
  );
  const enforcingDoc = yaml.load(enforcingYaml) as {
    spec: { egress: Array<{ to: Array<{ ipBlock?: { cidr: string } }> }> };
  };
  const cidrs = enforcingDoc.spec.egress.flatMap((r) =>
    r.to.map((t) => t.ipBlock?.cidr).filter(Boolean)
  );
  assert.ok(cidrs.includes("198.51.100.11/32"));
  assert.ok(!cidrs.includes("104.16.132.229/32"));

  // Cilium L7 policy validates cleanly
  const ciliumYaml = renderCiliumNetworkPolicy(
    scope,
    evaluated.gate3.candidateEndpoints,
    evaluated.assets,
    "artrekha-system"
  );
  const ciliumDoc = yaml.load(ciliumYaml) as { kind: string; apiVersion: string };
  assert.equal(ciliumDoc.kind, "CiliumNetworkPolicy");
  assert.equal(ciliumDoc.apiVersion, "cilium.io/v2");
});

test("All static Kubernetes Kustomize manifests under deploy/k8s parse cleanly as YAML", () => {
  const k8sDir = path.join(repoRoot(), "deploy", "k8s");
  const files: string[] = [];
  const walk = (dir: string) => {
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) walk(full);
      else if (ent.name.endsWith(".yaml") || ent.name.endsWith(".yml")) files.push(full);
    }
  };
  walk(k8sDir);
  assert.ok(files.length >= 12, "Expected >=12 Kubernetes YAML manifests");

  for (const f of files) {
    const docs = yaml.loadAll(fs.readFileSync(f, "utf8"));
    assert.ok(docs.length >= 1, `Expected valid YAML doc in ${f}`);
  }
});
