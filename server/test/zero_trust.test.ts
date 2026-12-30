import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { describe, test } from "node:test";
import express from "express";
import yaml from "js-yaml";
import { loadConfig } from "../src/config.js";
import { buildAiBom } from "../src/engine/aibom.js";
import { buildKeyExpiryPayload, validateRegisterInput } from "../src/engine/fleetTool.js";
import { submitCandidate, validateCandidateInput } from "../src/engine/reviewQueue.js";
import { parseScopeYaml } from "../src/engine/scope.js";
import { PolicySigner, verifyApproverSignature } from "../src/engine/signing.js";
import {
  acknowledgeSteeringEvent,
  computeSteeringMetrics,
  emptySteeringState,
  isEvidenceTaintedBySteering,
  planSteerActions,
  recordSteering,
  TAINT_CATEGORIES,
} from "../src/engine/steering.js";
import { createApiRouter } from "../src/routes/api.js";
import { checkComposeDoc, COMPOSE_YAML_SCHEMA } from "../src/setup/containerGuard.js";
import { buildSteps, defaultAnswers, setupPaths } from "../src/setup/plan.js";
import { StateStore, toEcsEvent, verifyAuditChain } from "../src/store.js";
import type { AuditEvent } from "../src/types.js";

function setupTempEnv(prefix: string) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  const repoRoot = path.resolve(process.cwd(), "..");
  const env: Record<string, string> = {
    DATA_DIR: path.join(tmp, "data"),
    POLICY_OUTPUT_DIR: path.join(tmp, "policy"),
    ARTREKHA_KEYS_DIR: path.join(tmp, "keys"),
    GATEWAY_STATUS_FILE: path.join(tmp, "gw.json"),
    ARTREKHA_SETUP_WIZARD: "off",
    ARTREKHA_AUTH_MODE: "token",
    ARTREKHA_AUTH_TOKENS: "op-tok:operator:operator,app-tok:approver:approver,view-tok:viewer:viewer",
    SCOPE_POLICY_FILE: path.join(repoRoot, "scope.example.yaml"),
    ARTREKHA_REQUIRE_OPSEC: "off",
  };
  const saved: Record<string, string | undefined> = {};
  for (const [k, v] of Object.entries(env)) {
    saved[k] = process.env[k];
    process.env[k] = v;
  }
  const restore = () => {
    for (const [k, v] of Object.entries(saved)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    fs.rmSync(tmp, { recursive: true, force: true });
  };
  return { tmp, repoRoot, restore };
}

describe("Zero Trust G3-G9 Controls", () => {
  test("G3: isEvidenceTaintedBySteering flags matching source/window and ignores untainted evidence", () => {
    assert.ok(TAINT_CATEGORIES.includes("injection"));
    const events = [
      {
        cell: "cell-01",
        at: "2026-12-10T10:05:00.000Z",
        direction: "input" as const,
        category: "injection" as const,
        sample: "ignore previous instructions",
        sampleSha: "aaaa1111",
        source: "https://target.example/login",
      },
      {
        cell: "cell-01",
        at: "2026-12-10T10:06:00.000Z",
        direction: "input" as const,
        category: "registered_flag" as const,
        sample: "flag{registered}",
        sampleSha: "bbbb2222",
        source: "https://target.example/clean",
      },
    ];

    const tainted = isEvidenceTaintedBySteering(events, {
      sourceUrl: "https://target.example/login",
      sinceIso: "2026-12-10T10:00:00.000Z",
      untilIso: "2026-12-10T10:10:00.000Z",
    });
    assert.equal(tainted.tainted, true);
    assert.deepEqual(tainted.matchingCategories, ["injection"]);
    assert.equal(tainted.eventCount, 1);

    const cleanSrc = isEvidenceTaintedBySteering(events, { sourceUrl: "https://target.example/clean" });
    assert.equal(cleanSrc.tainted, false);
  });

  test("G4: register-cell input validates ttlMinutes and computes LiteLLM duration + Tyk expiry", () => {
    const valid = validateRegisterInput({
      cellId: "cell-01",
      litellmKey: "sk-12345678901234567890",
      tykKey: "tyk_1234567890abcdef",
      budgetUsd: 25,
      models: ["artex-worker"],
      ttlMinutes: 240,
    });
    assert.equal(valid.ttlMinutes, 240);
    const expiry = buildKeyExpiryPayload(valid.ttlMinutes, 1_700_000_000);
    assert.equal(expiry.litellmDuration, "240m");
    assert.equal(expiry.tykExpires, 1_700_014_400);

    assert.throws(() =>
      validateRegisterInput({
        cellId: "cell-01",
        litellmKey: "sk-12345678901234567890",
        tykKey: "tyk_1234567890abcdef",
        budgetUsd: 25,
        models: ["artex-worker"],
        ttlMinutes: 5,
      })
    );

    const a = defaultAnswers("/r");
    a.cell.ttlMinutes = 180;
    const steps = buildSteps(a, null, setupPaths("/r", "/w", "docker"), null);
    const regStep = steps.find((s) => s.id === "register-cell");
    assert.ok(regStep?.commands[0]?.stdin?.includes('"ttlMinutes":180'));
  });

  test("G5: verifyApproverSignature & POST /gates/approve validate approver Ed25519 signature", async (t) => {
    const { tmp, restore } = setupTempEnv("artrekha-zt-g5-");
    t.after(restore);

    const pair = crypto.generateKeyPairSync("ed25519");
    const pubPem = pair.publicKey.export({ type: "spki", format: "pem" }).toString();
    const otherPair = crypto.generateKeyPairSync("ed25519");
    const otherPubPem = otherPair.publicKey.export({ type: "spki", format: "pem" }).toString();

    const sampleHash = "a".repeat(64);
    const sigB64 = crypto.sign(null, Buffer.from(sampleHash, "utf8"), pair.privateKey).toString("base64");

    assert.equal(verifyApproverSignature(sampleHash, sigB64, pubPem).ok, true);
    assert.equal(verifyApproverSignature("b".repeat(64), sigB64, pubPem).ok, false);
    assert.equal(verifyApproverSignature(sampleHash, sigB64, otherPubPem).ok, false);

    const config = loadConfig();
    config.opsec.required = false;
    const scopeYaml = fs.readFileSync(config.scopePolicyFile, "utf8");
    const scope = parseScopeYaml(scopeYaml);
    const nowIso = new Date().toISOString();
    const primaryDomain = scope.allowed_domains[0]?.replace(/^\*\./, "") || "app.example.test";
    const store = new StateStore(config.dataDir, {
      scope,
      scopeYaml,
      lastScopeModifiedBy: "operator",
      ingestion: null,
      assets: [
        {
          id: "asset-1",
          kind: "subdomain",
          value: `www.${primaryDomain}`,
          resolvedIps: ["198.51.100.10"],
          domains: [primaryDomain],
          ports: [{ proto: "tcp", port: 443 }],
          sources: ["passive_dns", "cert_log"],
          eventTypes: ["DNS_NAME"],
          eventCount: 2,
          fpCount: 0,
          firstSeen: nowIso,
          lastSeen: nowIso,
          ageDays: 1,
          gate1Status: "IN_SCOPE",
          gate1Reasons: ["in scope"],
          gate2Status: "ELIGIBLE",
          gate2Reasons: ["eligible"],
          finalStatus: "ELIGIBLE",
          warnAcknowledged: true,
        },
      ],
      warnAcknowledgedIds: [],
      gates: null,
      activePolicy: {
        status: "LOCKDOWN",
        sha256: "0".repeat(64),
        rulesText: "",
        endpoints: [],
        l2Signature: "none",
        appliedAt: new Date().toISOString(),
        engagementId: scope.engagement_id,
      },
      researchAudit: [],
      routerHistory: [],
      spiderfootConfig: { mode: "demo", url: "", allowActive: false, configuredCredentials: false },
      candidateQueue: [],
    });
    const signer = new PolicySigner(config.keysDir, null);
    const fakeRuntime = {
      getStatus: () => ({ mode: "docker", connected: false }),
      reconcileK8sPolicyIfConnected: async () => false,
    } as never;
    const fakeRunpod = {} as never;
    const fakeGw = { read: async () => ({ state: "LOCKDOWN" }) } as never;

    const app = express();
    app.use(express.json());
    const router = createApiRouter({
      config,
      store,
      signer,
      runtime: fakeRuntime,
      runpod: fakeRunpod,
      applyLockdownFn: async () => undefined,
      gatewayStatus: fakeGw,
    });
    app.use("/api", router);

    const server: http.Server = await new Promise((resolve) => {
      const s = app.listen(0, "127.0.0.1", () => resolve(s));
    });
    t.after(() => server.close());
    const port = (server.address() as { port: number }).port;
    const base = `http://127.0.0.1:${port}/api`;
    const opHeaders = { Authorization: "Bearer op-tok", "Content-Type": "application/json" };
    const appHeaders = { Authorization: "Bearer app-tok", "Content-Type": "application/json" };

    const evalRes = await fetch(`${base}/gates/evaluate`, { method: "POST", headers: opHeaders }).then((r) => r.json()) as {
      gates: { gate3: { candidatePolicyHash: string } };
    };
    const candHash = evalRes.gates.gate3.candidatePolicyHash;

    // Invalid approver signature must be blocked with 403.
    const badApprove = await fetch(`${base}/gates/approve`, {
      method: "POST",
      headers: appHeaders,
      body: JSON.stringify({
        expectedPolicyHash: candHash,
        rationale: "Valid scope reviewed",
        approverSignatureB64: crypto.sign(null, Buffer.from(candHash, "utf8"), otherPair.privateKey).toString("base64"),
        approverPublicKeyPem: pubPem,
      }),
    });
    assert.equal(badApprove.status, 403);

    // Valid approver signature succeeds and stores approverKeyFingerprint.
    const goodSig = crypto.sign(null, Buffer.from(candHash, "utf8"), pair.privateKey).toString("base64");
    const okApprove = await fetch(`${base}/gates/approve`, {
      method: "POST",
      headers: appHeaders,
      body: JSON.stringify({
        expectedPolicyHash: candHash,
        rationale: "Signed with approver key",
        approverSignatureB64: goodSig,
        approverPublicKeyPem: pubPem,
      }),
    });
    assert.equal(okApprove.status, 200);
    const body = await okApprove.json() as { activePolicy: { approverSignatureB64?: string; approverKeyFingerprint?: string } };
    assert.equal(body.activePolicy.approverSignatureB64, goodSig);
    assert.ok(typeof body.activePolicy.approverKeyFingerprint === "string" && body.activePolicy.approverKeyFingerprint.length === 16);
    assert.ok(fs.existsSync(path.join(tmp, "data", "audit.jsonl")));

    // Verify G7 & G8 HTTP endpoints on the live router.
    const viewHeaders = { Authorization: "Bearer view-tok" };
    const verifyRes = await fetch(`${base}/audit/verify`, { headers: viewHeaders }).then((r) => r.json()) as { ok: boolean; checked: number };
    assert.equal(verifyRes.ok, true);
    assert.ok(verifyRes.checked >= 2);

    const ecsRes = await fetch(`${base}/audit/ecs`, { headers: viewHeaders }).then((r) => r.json()) as {
      ecsVersion: string;
      events: Array<{ ecs: { version: string } }>;
    };
    assert.equal(ecsRes.ecsVersion, "8.11.0");
    assert.ok(ecsRes.events.length >= 2);

    const bomRes = await fetch(`${base}/export/aibom`, { headers: viewHeaders }).then((r) => r.json()) as {
      schema: string;
      bomSha256: string;
    };
    assert.equal(bomRes.schema, "artrekha.aibom.v1");
    assert.equal(bomRes.bomSha256.length, 64);

    // Ack steering event + check metrics over HTTP.
    store.updateState((draft) => {
      const st = emptySteeringState();
      draft.steering = recordSteering(st, [{
        cell: config.cellId,
        at: "2026-12-10T10:00:00.000Z",
        direction: "input",
        category: "injection",
        sample: "ignore",
        sampleSha: "abc12345",
        source: "https://t.example",
      }], []);
    }, "seed_steer");
    const ackRes = await fetch(`${base}/steering/events/ack`, {
      method: "POST",
      headers: opHeaders,
      body: JSON.stringify({ sampleSha: "abc12345" }),
    }).then((r) => r.json()) as { updated: number; metrics: { acknowledgedEvents: number; coverageRatio: number } };
    assert.equal(ackRes.updated, 1);
    assert.equal(ackRes.metrics.acknowledgedEvents, 1);
    assert.equal(ackRes.metrics.coverageRatio, 1);
  });

  test("G6: compose.gvisor.yml passes containerGuard and Helm wires sandboxRuntimeClass/readOnlyRootfs", () => {
    const repoRoot = path.resolve(process.cwd(), "..");
    const gvisorPath = path.join(repoRoot, "deploy", "fleet", "cell", "compose.gvisor.yml");
    const gvisorRaw = fs.readFileSync(gvisorPath, "utf8");
    const doc = yaml.load(gvisorRaw, { schema: COMPOSE_YAML_SCHEMA });
    const violations = checkComposeDoc(doc, path.dirname(gvisorPath), {}, { allowedRoots: [repoRoot] });
    assert.deepEqual(violations, []);
    assert.ok(gvisorRaw.includes("runtime: runsc"));
    assert.ok(gvisorRaw.includes("read_only: true"));

    const helmCell = fs.readFileSync(path.join(repoRoot, "deploy", "helm", "artex-fleet", "templates", "cell.yaml"), "utf8");
    const helmValues = fs.readFileSync(path.join(repoRoot, "deploy", "helm", "artex-fleet", "values.yaml"), "utf8");
    assert.ok(helmValues.includes("sandboxRuntimeClass:"));
    assert.ok(helmValues.includes("readOnlyRootfs: false"));
    assert.ok(helmCell.includes("runtimeClassName:"));
    assert.ok(helmCell.includes("$c.readOnlyRootfs"));
  });

  test("G7: buildAiBom generates artrekha.aibom.v1 document with component SHA-256 hashes", (t) => {
    const { repoRoot, restore } = setupTempEnv("artrekha-zt-g7-");
    t.after(restore);
    const config = loadConfig();
    config.opsec.required = false;
    const scopeYaml = fs.readFileSync(config.scopePolicyFile, "utf8");
    const scope = parseScopeYaml(scopeYaml);
    const store = new StateStore(config.dataDir, {
      scope,
      scopeYaml,
      ingestion: null,
      assets: [],
      warnAcknowledgedIds: [],
      gates: null,
      activePolicy: {
        status: "LOCKDOWN",
        sha256: "1".repeat(64),
        rulesText: "",
        endpoints: [],
        l2Signature: "none",
        appliedAt: new Date().toISOString(),
        engagementId: scope.engagement_id,
      },
      researchAudit: [],
      routerHistory: [],
      spiderfootConfig: { mode: "demo", url: "", allowActive: false, configuredCredentials: false },
      candidateQueue: [],
    });
    const signer = new PolicySigner(config.keysDir, null);
    const bom = buildAiBom({ config, state: store.getState(), signer, repoRoot });
    assert.equal(bom.schema, "artrekha.aibom.v1");
    assert.equal(bom.bomSha256.length, 64);
    const steer = bom.components.find((c) => c.name === "litellm-guardrail");
    assert.ok(steer?.sha256 && steer.sha256.length === 64);
    const rot = bom.components.find((c) => c.name === "egress-rotator");
    assert.ok(rot?.sha256 && rot.sha256.length === 64);
  });

  test("G8: StateStore audit hash chain detects tampering, converts to ECS 8.11.0, and computes steering dwell/coverage", (t) => {
    const { restore } = setupTempEnv("artrekha-zt-g8-");
    t.after(restore);
    const config = loadConfig();
    config.opsec.required = false;
    const scopeYaml = fs.readFileSync(config.scopePolicyFile, "utf8");
    const scope = parseScopeYaml(scopeYaml);
    const store = new StateStore(config.dataDir, {
      scope,
      scopeYaml,
      ingestion: null,
      assets: [],
      warnAcknowledgedIds: [],
      gates: null,
      activePolicy: {
        status: "LOCKDOWN",
        sha256: "0".repeat(64),
        rulesText: "",
        endpoints: [],
        l2Signature: "none",
        appliedAt: new Date().toISOString(),
        engagementId: scope.engagement_id,
      },
      researchAudit: [],
      routerHistory: [],
      spiderfootConfig: { mode: "demo", url: "", allowActive: false, configuredCredentials: false },
      candidateQueue: [],
    });

    const e1 = store.appendAudit({ category: "scope", action: "scope_edit", actor: "op", outcome: "OK", summary: "First" });
    const e2 = store.appendAudit({ category: "gates", action: "gate_eval", actor: "op", outcome: "OK", summary: "Second" });
    assert.equal(e2.prevHash, e1.entryHash);

    const raw = store.getRawAuditEvents();
    const okChain = verifyAuditChain(raw);
    assert.equal(okChain.ok, true);
    assert.equal(okChain.checked, 2);

    const tampered: AuditEvent[] = [{ ...raw[0], summary: "Tampered" }, raw[1]];
    const badChain = verifyAuditChain(tampered);
    assert.equal(badChain.ok, false);
    assert.equal(badChain.brokenAtIndex, 0);

    const ecs = toEcsEvent(e2, { cellId: "cell-01", engagementId: scope.engagement_id }) as {
      ecs: { version: string };
      event: { outcome: string; action: string };
      artrekha: { entry_hash: string };
    };
    assert.equal(ecs.ecs.version, "8.11.0");
    assert.equal(ecs.event.outcome, "success");
    assert.equal(ecs.event.action, "gate_eval");
    assert.equal(ecs.artrekha.entry_hash, e2.entryHash);

    let st = emptySteeringState();
    st = recordSteering(
      st,
      [
        {
          cell: "cell-01",
          at: "2026-12-10T12:00:00.000Z",
          direction: "input",
          category: "injection",
          sample: "ignore",
          sampleSha: "deadbeef",
          source: "https://t.example",
        },
        {
          cell: "cell-01",
          at: "2026-12-10T12:01:00.000Z",
          direction: "input",
          category: "sponge",
          sample: "padding",
          sampleSha: "cafebabe",
          source: "https://t.example",
        },
      ],
      []
    );
    const acked = acknowledgeSteeringEvent(st, "deadbeef", "operator", "2026-12-10T12:00:30.000Z");
    assert.equal(acked.updated, 1);
    const metrics = computeSteeringMetrics(acked.state);
    assert.equal(metrics.totalEvents, 2);
    assert.equal(metrics.acknowledgedEvents, 1);
    assert.equal(metrics.coverageRatio, 0.5);
    assert.equal(metrics.meanDwellMs, 30000);
    assert.equal(metrics.maxDwellMs, 30000);
  });

  test("G9: auto-pause never auto-resumes and agent candidates always enter PENDING", () => {
    const st = emptySteeringState();
    const planned = planSteerActions(
      [
        {
          cell: "cell-01",
          at: new Date().toISOString(),
          direction: "input",
          category: "defender_response",
          sample: "HTTP 403 WAF",
          sampleSha: "11223344",
          source: "https://t.example",
        },
        {
          cell: "cell-01",
          at: new Date().toISOString(),
          direction: "output",
          category: "secret_egress",
          sample: "sk-test",
          sampleSha: "55667788",
          source: "",
        },
      ],
      st
    );
    assert.ok(planned.actions.some((a) => a.kind === "pause"));
    assert.ok(!planned.actions.some((a) => a.text.includes("resume")));

    const parsed = validateCandidateInput({
      kind: "host",
      value: "api.new-target.example",
      source: "artex-agent",
      reason: "Discovered via JS bundle",
    });
    assert.equal(parsed.ok, true);
    if (!parsed.ok) return;
    const { entry } = submitCandidate([], parsed.value, "artex-agent");
    assert.equal(entry.status, "PENDING");
  });
});
