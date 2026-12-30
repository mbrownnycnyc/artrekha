import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type http from "node:http";
import { createApp } from "../src/app.js";
import { loadDemoSpiderFootEvents } from "../src/engine/spiderfoot.js";
import { makeTestConfig } from "./helpers.js";

function createTestServer() {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "artrekha-test-"));
  const config = makeTestConfig(tmpDir);

  const { app, ttlMonitor, signer } = createApp(config);
  return { app, config, tmpDir, ttlMonitor, signer };
}

test("Control-plane API boots clean with zero fake data, signs policies with Ed25519, and guards RunPod", async (t) => {
  const { app, config, tmpDir, ttlMonitor, signer } = createTestServer();
  const server: http.Server = await new Promise((resolve) => {
    const s = app.listen(0, "127.0.0.1", () => resolve(s));
  });

  t.after(async () => {
    ttlMonitor.stop();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  const addr = server.address() as { port: number };
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  // 1. Honest clean startup: zero fake containers, zero pre-seeded assets, RunPod disconnected
  const health = await fetch(`${baseUrl}/api/health`).then((r) => r.json());
  assert.equal(health.ok, true);
  assert.equal(health.service, "artrekha-control-plane");
  assert.equal(health.policyStatus, "LOCKDOWN");
  assert.ok(health.signingKeyFingerprint);

  const inv = await fetch(`${baseUrl}/api/inventory`).then((r) => r.json());
  assert.equal(inv.runtimeMode, "disconnected");
  assert.equal(inv.containers.length, 0);
  assert.equal(inv.networks.length, 0);

  const rpStatus = await fetch(`${baseUrl}/api/runpod/status`).then((r) => r.json());
  assert.equal(rpStatus.connected, false);
  assert.equal(rpStatus.pods.length, 0);

  // RunPod refuses abliterated/heretic models with 403 even on dryRun
  const badRp = await fetch(`${baseUrl}/api/runpod/pods`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      name: "test-heretic",
      modelId: "Qwen-3.8-Heretic-abliterated",
      dryRun: true
    })
  });
  assert.equal(badRp.status, 403);

  // RunPod dryRun passes for aligned Qwen 2.5 14B preset
  const goodRp = await fetch(`${baseUrl}/api/runpod/pods`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      name: "artrekha-qwen14b",
      presetId: "qwen25-14b-instruct",
      dryRun: true
    })
  });
  assert.equal(goodRp.status, 200);

  // Stack action fails honestly with 503 when Docker & K8s are disconnected
  const stackResp = await fetch(`${baseUrl}/api/inventory/stack/up`, { method: "POST" });
  assert.equal(stackResp.status, 503);

  // 2. Explicit ingestion -> Gates 1-4 evaluation
  const ingested = await fetch(`${baseUrl}/api/spiderfoot/ingest`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ events: loadDemoSpiderFootEvents(), sourceMode: "upload" })
  }).then((r) => r.json());
  assert.ok(ingested.ingestion.tokenReductionPct >= 50);
  assert.equal(ingested.gates.gate3.status, "PENDING_SIGNOFF");

  // 3. Valid hash-pinned approval signs active.nft + writes K8s & DNS artifacts
  const goodApprove = await fetch(`${baseUrl}/api/gates/approve`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      expectedPolicyHash: ingested.gates.gate3.candidatePolicyHash,
      approver: "Lead Architect",
      rationale: "Verified passive OSINT matches signed scope"
    })
  });
  assert.equal(goodApprove.status, 200);
  const approvedJson = await goodApprove.json();
  assert.equal(approvedJson.activePolicy.status, "ENFORCING");
  assert.ok(approvedJson.activePolicy.expiresAt);
  assert.equal(
    signer.verifyText(
      approvedJson.activePolicy.rulesText,
      approvedJson.activePolicy.signatureB64
    ),
    true
  );
  assert.equal(fs.existsSync(path.join(config.policyOutputDir, "active.nft.sig")), true);
  assert.equal(fs.existsSync(path.join(config.policyOutputDir, "active-netpol.yaml")), true);
  assert.equal(fs.existsSync(path.join(config.policyOutputDir, "active-dns.conf")), true);

  // 4. Artifacts endpoint exposes nftables, K8s NetworkPolicy, Cilium, and Scoped DNS
  const art = await fetch(`${baseUrl}/api/deployment/artifacts`).then((r) => r.json());
  assert.ok(art.artifacts.k8sNetworkPolicyYaml.includes("198.51.100.11/32"));

  // 5. Research broker rejects http:// and metadata SSRF with HTTP 403
  const blockedHttp = await fetch(`${baseUrl}/api/research/fetch`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ url: "http://example.com", method: "GET" })
  });
  assert.equal(blockedHttp.status, 403);

  const blockedMeta = await fetch(`${baseUrl}/api/research/fetch`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ url: "https://169.254.169.254/latest/meta-data", method: "GET" })
  });
  assert.equal(blockedMeta.status, 403);

  // 6. Emergency lockdown restores LOCKDOWN policy
  const lockdown = await fetch(`${baseUrl}/api/nftables/lockdown`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ actor: "architect", reason: "Presentation reset" })
  }).then((r) => r.json());
  assert.equal(lockdown.activePolicy.status, "LOCKDOWN");
});
