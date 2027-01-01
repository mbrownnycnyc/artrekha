import crypto from "node:crypto";
import dns from "node:dns/promises";
import express, { type Request } from "express";
import type { AppConfig } from "../config.js";
import { toEcsEvent, verifyAuditChain, type StateStore } from "../store.js";
import type { DeploymentRuntimeFacade } from "../engine/runtime.js";
import type { PolicySigner } from "../engine/signing.js";
import type { RunPodClient } from "../engine/runpod.js";
import { verifyApproverSignature, writeSignedPolicyBundle } from "../engine/signing.js";
import { buildAiBom } from "../engine/aibom.js";
import { checkSeparationOfDuties, requireAnyRole, requireRole, resolveRequestIdentity } from "../engine/auth.js";
import type { ArtexEnforcer } from "../engine/artexEnforcer.js";
import type { GatewayStatusSource } from "../engine/gatewayStatus.js";
import { decisionsFromAudit } from "../engine/decisions.js";
import { fetchSpend } from "../engine/spend.js";
import { registerOpsecRoutes } from "./opsec.js";
import { applySteeringPacks, registerSteeringRoutes } from "./steering.js";
import { registerTradecraftRoutes } from "./tradecraft.js";
import { registerEgressRoutes } from "./egress.js";
import { registerReconRoutes } from "./recon.js";
import { registerFallbackRoutes } from "./fallback.js";
import { renderEgressNftRules } from "../engine/egressRouter.js";
import {
  buildApprovedTargetSet,
  isValueAlreadyInScope,
  promoteCandidateIntoScope,
  submitCandidate,
  validateCandidateInput
} from "../engine/reviewQueue.js";
import { computeExpiryIso } from "../engine/ttl.js";
import {
  computeScopeHash,
  parseScopeYaml,
  serializeScopeYaml,
  validateScopePolicy
} from "../engine/scope.js";
import {
  ingestSpiderFootEvents,
  loadDemoSpiderFootEvents,
  parseSpiderFootExport,
  pullExternalSpiderFootScan,
  startPassiveSpiderFootScan,
  testAndListSpiderFootScans
} from "../engine/spiderfoot.js";
import { evaluateGates } from "../engine/gates.js";
import {
  computeL2Signature,
  renderLockdownRuleset,
  renderNftablesRuleset,
  renderScopedDnsConfig
} from "../engine/nftables.js";
import {
  buildK8sNetworkPolicyObject,
  renderCiliumNetworkPolicy,
  renderK8sNetworkPolicy
} from "../engine/k8sNetworkPolicy.js";
import {
  buildResearchContract,
  executeArgusFetch
} from "../engine/researchBroker.js";
import { classifyPolicyRoute } from "../engine/policyRouter.js";
import { CELL_ID_RE, destroyManagedCell, listManagedCells } from "../engine/cellDestroy.js";
import type { ExecFn } from "../setup/runner.js";
import type {
  AuthIdentity,
  DeploymentArtifacts,
  ResearchFetchRequest,
  RunPodActionName,
  RunPodProvisionRequest,
  SpiderFootRawEvent
} from "../types.js";

// Optional side channel for the signed bundle (Kubernetes cells publish it as a ConfigMap).
// Registered once by app.ts; failures are reported, never fatal, and never change the policy.
type ArtifactPublisher = (artifacts: DeploymentArtifacts) => void;
let artifactPublisher: ArtifactPublisher | null = null;
export function setArtifactPublisher(fn: ArtifactPublisher | null): void {
  artifactPublisher = fn;
}

function actorOf(req: Request, fallback = "operator"): string {
  const user = (req as Request & { artrekhaUser?: AuthIdentity }).artrekhaUser;
  return user?.username || fallback;
}

export function buildAndWriteArtifacts(deps: {
  config: AppConfig;
  store: StateStore;
  signer: PolicySigner;
}): DeploymentArtifacts {
  const { config, store, signer } = deps;
  const state = store.getState();
  const active = state.activePolicy;
  const endpoints = active.status === "ENFORCING" ? active.endpoints : [];

  const nftablesSigB64 = signer.signText(active.rulesText);
  const scopedDnsConf =
    active.status === "ENFORCING"
      ? renderScopedDnsConfig(state.scope, state.assets)
      : renderScopedDnsConfig(state.scope, []);
  const k8sNetworkPolicyYaml = renderK8sNetworkPolicy(
    state.scope,
    endpoints,
    config.k8s.namespace
  );
  const ciliumNetworkPolicyYaml = renderCiliumNetworkPolicy(
    state.scope,
    endpoints,
    state.assets,
    config.k8s.namespace
  );

  // Append signed egress routing rules if the egress router has a signed snapshot.
  const egressRouter = state.egressRouter;
  const egressNft = egressRouter?.signedSnapshot
    ? "\n" + egressRouter.signedSnapshot.nftRules
    : "";
  const fullNft = active.rulesText + egressNft;
  const fullSha256 = egressNft
    ? crypto.createHash("sha256").update(fullNft).digest("hex")
    : active.sha256;
  const fullSigB64 = egressNft ? signer.signText(fullNft) : nftablesSigB64;

  const artifacts: DeploymentArtifacts = {
    nftablesConf: fullNft,
    nftablesSha256: fullSha256,
    nftablesSigB64: fullSigB64,
    publicKeyPem: signer.getPublicKeyPem(),
    scopedDnsConf,
    k8sNetworkPolicyYaml,
    ciliumNetworkPolicyYaml
  };

  writeSignedPolicyBundle(config.policyOutputDir, artifacts);
  artifactPublisher?.(artifacts);
  return artifacts;
}

export function createApiRouter(deps: {
  config: AppConfig;
  store: StateStore;
  runtime: DeploymentRuntimeFacade;
  signer: PolicySigner;
  runpod: RunPodClient;
  applyLockdownFn: (actor: string, reason: string) => Promise<void>;
  enforcer?: ArtexEnforcer | null;
  gatewayStatus: GatewayStatusSource;
  cellExec?: ExecFn;
}): express.Router {
  const { config, store, runtime, signer, runpod, applyLockdownFn } = deps;
  const enforcer = deps.enforcer ?? null;
  const router = express.Router();
  const destroyingCells = new Set<string>();

  const researchContract = buildResearchContract(config.researchBroker);

  const runEvaluateAndSave = (actor = "system") => {
    const cur = store.getState();
    const gates = evaluateGates({
      scope: cur.scope,
      assets: cur.assets,
      warnAcknowledgedIds: cur.warnAcknowledgedIds,
      activePolicy: cur.activePolicy
    });
    store.updateState((draft) => {
      draft.assets = gates.assets;
      draft.gates = gates;
    }, "gates_evaluated");
    store.appendAudit({
      category: "gates",
      action: "evaluate",
      actor,
      outcome: gates.gate1.status === "BLOCKED" ? "WARN" : "OK",
      summary: `Evaluated gates: G1(${gates.gate1.inScopeCount} in/${gates.gate1.quarantinedCount} quar), G2(${gates.gate2.eligibleCount} elig/${gates.gate2.warnCount} warn), G3(${gates.gate3.status})`
    });
    return gates;
  };

  registerOpsecRoutes(router, { config, store, localAllowDomains: researchContract.allowDomains, reevaluate: (actor) => runEvaluateAndSave(actor), steeringTarget: enforcer });
  const tradecraft = registerTradecraftRoutes(router, { config, store, target: enforcer });
  const shareTradecraft = () => void tradecraft.sync().catch(() => undefined);
  registerSteeringRoutes(router, { config, store, target: enforcer, onProfile: shareTradecraft });
  // Tools change with the bound task, and a receiver can be down: look again every minute.
  if (config.tradecraftPeers?.antex || config.tradecraftPeers?.gtfo) setInterval(shareTradecraft, 60_000).unref();
  registerEgressRoutes(router, { config, store, onPolicyRebuild: () => buildAndWriteArtifacts({ config, store, signer }) });
  registerReconRoutes(router, { config, store });
  registerFallbackRoutes(router, { config, store });

  router.get("/health", async (req, res) => {
    const identity = resolveRequestIdentity(req, config);
    if (!identity) {
      res.json({ ok: true });
      return;
    }
    const state = store.getState();
    const inv = await runtime.getInventory(state.scope.deployment_target);
    res.json({
      ok: true,
      service: "artrekha-control-plane",
      targetKind: inv.targetKind,
      runtimeMode: inv.runtimeMode,
      policyStatus: state.activePolicy.status,
      policySha256: state.activePolicy.sha256,
      expiresAt: state.activePolicy.expiresAt ?? null,
      signingKeyFingerprint: signer.getFingerprint(),
      authMode: config.auth.mode,
      engagementId: state.scope.engagement_id,
      features: { mock: config.features.mock }
    });
  });

  router.get("/auth/whoami", (req, res) => {
    const identity = resolveRequestIdentity(req, config);
    if (!identity) {
      res.status(401).json({ error: "AUTH_REQUIRED: Valid Bearer token required" });
      return;
    }
    res.json(identity);
  });

  router.get("/events", requireRole(config, "viewer"), (req, res) => {
    res.writeHead(200, {
      "Content-Type": "text/event-stream",
      "Cache-Control": "no-cache",
      Connection: "keep-alive"
    });
    res.write(`event: hello\ndata: ${JSON.stringify({ ts: new Date().toISOString() })}\n\n`);

    const onChange = (payload: unknown) => {
      res.write(`event: change\ndata: ${JSON.stringify(payload)}\n\n`);
    };
    const onAudit = (payload: unknown) => {
      res.write(`event: audit\ndata: ${JSON.stringify(payload)}\n\n`);
    };
    store.on("change", onChange);
    store.on("audit", onAudit);

    const keepalive = setInterval(() => {
      res.write(": ping\n\n");
    }, 20000);

    req.on("close", () => {
      clearInterval(keepalive);
      store.off("change", onChange);
      store.off("audit", onAudit);
    });
  });

  router.get("/inventory", requireRole(config, "viewer"), async (_req, res) => {
    const state = store.getState();
    const snapshot = await runtime.getInventory(state.scope.deployment_target);
    res.json(snapshot);
  });

  router.post(
    "/inventory/containers/:id/:action",
    requireRole(config, "operator"),
    async (req, res) => {
      const { id, action } = req.params;
      if (action !== "start" && action !== "stop" && action !== "restart") {
        res.status(400).json({ error: `Invalid container/pod action '${action}'` });
        return;
      }
      const state = store.getState();
      try {
        const result = await runtime.controlContainerOrPod(
          id,
          action,
          state.scope.deployment_target
        );
        store.appendAudit({
          category: "container",
          action: `workload_${action}`,
          actor: actorOf(req),
          outcome: "OK",
          summary: result.message
        });
        const inventory = await runtime.getInventory(state.scope.deployment_target);
        res.json({ ...result, inventory });
      } catch (err) {
        const msg = err instanceof Error ? err.message : "Workload control failed";
        const unavailable =
          msg.startsWith("DOCKER_UNAVAILABLE") ||
          msg.startsWith("K8S_UNAVAILABLE") ||
          msg.startsWith("RUNTIME_UNAVAILABLE");
        res.status(unavailable ? 503 : 400).json({ error: msg });
      }
    }
  );

  router.post("/inventory/stack/:action", requireRole(config, "operator"), async (req, res) => {
    const { action } = req.params;
    if (action !== "up" && action !== "down") {
      res.status(400).json({ error: `Invalid stack action '${action}'` });
      return;
    }
    const state = store.getState();
    try {
      const result = await runtime.controlStack(action, state.scope.deployment_target);
      store.appendAudit({
        category: "container",
        action: `stack_${action}`,
        actor: actorOf(req),
        outcome: action === "down" ? "WARN" : "OK",
        summary: result.message
      });
      const inventory = await runtime.getInventory(state.scope.deployment_target);
      res.json({ ...result, inventory });
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Stack control failed";
      const unavailable =
        msg.startsWith("DOCKER_UNAVAILABLE") ||
        msg.startsWith("K8S_UNAVAILABLE") ||
        msg.startsWith("RUNTIME_UNAVAILABLE");
      res.status(unavailable ? 503 : 500).json({ error: msg });
    }
  });

  router.get("/scope", requireRole(config, "viewer"), (_req, res) => {
    const state = store.getState();
    res.json({
      scope: state.scope,
      scopeYaml: state.scopeYaml,
      scopeHash: computeScopeHash(state.scope),
      lastModifiedBy: state.lastScopeModifiedBy ?? null
    });
  });

  router.put("/scope", requireRole(config, "operator"), (req, res) => {
    try {
      const body = req.body as { yamlText?: string; scope?: unknown; actor?: string };
      let parsedScope;
      let scopeYaml: string;
      if (typeof body.yamlText === "string") {
        parsedScope = parseScopeYaml(body.yamlText);
        scopeYaml = body.yamlText;
      } else if (body.scope !== undefined) {
        parsedScope = validateScopePolicy(body.scope);
        scopeYaml = serializeScopeYaml(parsedScope);
      } else {
        res.status(400).json({ error: "Provide 'yamlText' or 'scope' payload" });
        return;
      }

      const actor = actorOf(req, (body.actor || "operator").trim());
      store.updateState((draft) => {
        draft.scope = parsedScope;
        draft.scopeYaml = scopeYaml;
        draft.lastScopeModifiedBy = actor;
      }, "scope_updated");
      store.appendAudit({
        category: "scope",
        action: "update_scope",
        actor,
        outcome: "OK",
        summary: `Updated scope policy '${parsedScope.engagement_id}' (${parsedScope.l3.allowed_cidrs.length} CIDRs, ${parsedScope.l4.allowed_ports.length} L4 ports, target=${parsedScope.deployment_target})`
      });
      const gates = runEvaluateAndSave(actor);
      res.json({
        scope: parsedScope,
        scopeYaml,
        scopeHash: computeScopeHash(parsedScope),
        gates
      });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : "Invalid scope policy" });
    }
  });

  router.post("/spiderfoot/ingest-demo", requireRole(config, "operator"), (req, res) => {
    const events = loadDemoSpiderFootEvents();
    const { assets, report } = ingestSpiderFootEvents(events, "demo");
    store.updateState((draft) => {
      draft.ingestion = report;
      draft.assets = assets;
      draft.warnAcknowledgedIds = [];
      draft.spiderfootConfig.mode = "demo";
    }, "spiderfoot_ingested");
    store.appendAudit({
      category: "spiderfoot",
      action: "ingest_demo",
      actor: actorOf(req),
      outcome: "OK",
      summary: `Ingested ${report.rawEventCount} demo SpiderFoot events -> ${report.deduplicatedAssetCount} canonical assets (${report.tokenReductionPct}% token reduction)`
    });
    const gates = runEvaluateAndSave(actorOf(req, "spiderfoot-demo"));
    res.json({ ingestion: report, gates });
  });

  router.post("/spiderfoot/ingest", requireRole(config, "operator"), (req, res) => {
    try {
      const body = req.body as {
        rawText?: string;
        events?: SpiderFootRawEvent[];
        sourceMode?: "upload" | "external";
      };
      const events =
        typeof body.rawText === "string"
          ? parseSpiderFootExport(body.rawText)
          : Array.isArray(body.events)
            ? body.events
            : [];
      if (events.length === 0) {
        res.status(400).json({ error: "No valid SpiderFoot events supplied" });
        return;
      }
      const mode = body.sourceMode === "external" ? "external" : "upload";
      const { assets, report } = ingestSpiderFootEvents(events, mode);
      store.updateState((draft) => {
        draft.ingestion = report;
        draft.assets = assets;
        draft.warnAcknowledgedIds = [];
      }, "spiderfoot_ingested");
      store.appendAudit({
        category: "spiderfoot",
        action: `ingest_${mode}`,
        actor: actorOf(req),
        outcome: "OK",
        summary: `Ingested ${report.rawEventCount} SpiderFoot events -> ${report.deduplicatedAssetCount} assets (${report.tokenReductionPct}% token reduction)`
      });
      const gates = runEvaluateAndSave(actorOf(req, `spiderfoot-${mode}`));
      res.json({ ingestion: report, gates });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : "Failed to ingest SpiderFoot payload" });
    }
  });

  router.post("/spiderfoot/connect", requireRole(config, "operator"), async (req, res) => {
    const body = req.body as {
      action?: "test" | "pull";
      url?: string;
      user?: string;
      pass?: string;
      scanId?: string;
      allowActive?: boolean;
    };

    if (body.allowActive === true || config.spiderfoot.allowActive) {
      store.appendAudit({
        category: "spiderfoot",
        action: "active_mode_blocked",
        actor: actorOf(req),
        outcome: "BLOCKED",
        summary: "Blocked attempt to enable active SpiderFoot modules (passive-only policy enforced)"
      });
      res.status(403).json({
        error: "SpiderFoot active modules are blocked by control-plane policy (passive-only)"
      });
      return;
    }

    const url = (body.url || config.spiderfoot.url || "").trim();
    const user = body.user ?? config.spiderfoot.user;
    const pass = body.pass ?? config.spiderfoot.pass;
    if (!url) {
      res.status(400).json({ error: "Provide SpiderFoot URL or set SPIDERFOOT_URL in .env" });
      return;
    }

    try {
      if (body.action === "pull") {
        if (!body.scanId) {
          res.status(400).json({ error: "scanId is required to pull scan results" });
          return;
        }
        const events = await pullExternalSpiderFootScan({
          url,
          user,
          pass,
          scanId: body.scanId
        });
        const { assets, report } = ingestSpiderFootEvents(events, "external");
        store.updateState((draft) => {
          draft.ingestion = report;
          draft.assets = assets;
          draft.warnAcknowledgedIds = [];
          draft.spiderfootConfig = {
            mode: "external",
            url,
            allowActive: false,
            configuredCredentials: Boolean(user && pass)
          };
        }, "spiderfoot_ingested");
        store.appendAudit({
          category: "spiderfoot",
          action: "pull_external_scan",
          actor: actorOf(req),
          outcome: "OK",
          summary: `Pulled scan ${body.scanId} from external SpiderFoot (${report.rawEventCount} events -> ${report.deduplicatedAssetCount} assets)`
        });
        const gates = runEvaluateAndSave(actorOf(req, "spiderfoot-external"));
        res.json({ ingestion: report, gates });
        return;
      }

      const status = await testAndListSpiderFootScans({
        url,
        user,
        pass,
        allowActive: false
      });
      store.updateState((draft) => {
        draft.spiderfootConfig = {
          mode: "external",
          url,
          allowActive: false,
          configuredCredentials: Boolean(user && pass)
        };
      }, "spiderfoot_config_updated");
      res.json(status);
    } catch (err) {
      res.status(502).json({ error: err instanceof Error ? err.message : "SpiderFoot connection error" });
    }
  });

  router.get("/gates", requireRole(config, "viewer"), (_req, res) => {
    const state = store.getState();
    res.json({
      ingestion: state.ingestion,
      gates: state.gates,
      activePolicy: state.activePolicy,
      spiderfootConfig: state.spiderfootConfig
    });
  });

  router.post("/gates/evaluate", requireRole(config, "operator"), (req, res) => {
    const gates = runEvaluateAndSave(actorOf(req));
    res.json({ gates });
  });

  router.post("/gates/corroborate-dns", requireRole(config, "operator"), async (req, res) => {
    const state = store.getState();
    const results: Array<{
      assetId: string;
      domain: string;
      passiveIps: string[];
      liveIps: string[];
      matchesPassive: boolean;
      error?: string;
    }> = [];

    for (const asset of state.assets) {
      if (asset.gate1Status !== "IN_SCOPE") continue;
      const domain = asset.domains[0] ?? (asset.kind !== "ip" ? asset.value : "");
      if (!domain) continue;
      try {
        const liveIps = await dns.resolve4(domain);
        const matchesPassive = liveIps.some((ip) => asset.resolvedIps.includes(ip));
        results.push({
          assetId: asset.id,
          domain,
          passiveIps: asset.resolvedIps,
          liveIps,
          matchesPassive
        });
      } catch (err) {
        results.push({
          assetId: asset.id,
          domain,
          passiveIps: asset.resolvedIps,
          liveIps: [],
          matchesPassive: false,
          error: err instanceof Error ? err.message : "DNS resolution failed"
        });
      }
    }

    store.appendAudit({
      category: "gates",
      action: "corroborate_dns",
      actor: actorOf(req),
      outcome: "OK",
      summary: `Live DNS corroboration checked ${results.length} in-scope domain(s)`
    });
    res.json({ checkedAt: new Date().toISOString(), results });
  });

  router.post("/gates/override-warn", requireRole(config, "operator"), (req, res) => {
    const body = req.body as { assetId?: string; acknowledged?: boolean; actor?: string };
    if (!body.assetId) {
      res.status(400).json({ error: "assetId is required" });
      return;
    }
    const state = store.getState();
    const asset = state.assets.find((a) => a.id === body.assetId);
    if (!asset) {
      res.status(404).json({ error: `Asset '${body.assetId}' not found` });
      return;
    }
    if (asset.gate1Status !== "IN_SCOPE" || asset.fpCount > 0) {
      res.status(400).json({
        error:
          "Hard-quarantined assets (Gate-1 out-of-scope/CDN/bogon or false-positive) cannot be overridden; adjust scope.yaml instead."
      });
      return;
    }

    const ackSet = new Set(state.warnAcknowledgedIds);
    if (body.acknowledged !== false) {
      ackSet.add(body.assetId);
    } else {
      ackSet.delete(body.assetId);
    }
    store.updateState((draft) => {
      draft.warnAcknowledgedIds = Array.from(ackSet);
    }, "warn_override_updated");
    const actor = actorOf(req, (body.actor || "operator").trim());
    store.appendAudit({
      category: "gates",
      action: body.acknowledged !== false ? "ack_warn_asset" : "revoke_warn_asset",
      actor,
      outcome: "WARN",
      summary: `${body.acknowledged !== false ? "Acknowledged" : "Revoked"} Gate-2 warning for ${asset.value} (${asset.id})`
    });
    const gates = runEvaluateAndSave(actor);
    res.json({ gates });
  });

  router.post("/gates/approve", requireRole(config, "approver"), async (req, res) => {
    const body = req.body as {
      expectedPolicyHash?: string;
      approver?: string;
      rationale?: string;
      approverSignatureB64?: string;
      approverPublicKeyPem?: string;
    };
    const identity = (req as Request & { artrekhaUser?: AuthIdentity }).artrekhaUser;
    const approver =
      config.auth.mode !== "off" && identity
        ? identity.username
        : (body.approver || "").trim();
    const rationale = (body.rationale || "").trim();
    const expectedHash = (body.expectedPolicyHash || "").trim();

    if (approver.length < 2) {
      res.status(400).json({ error: "Approver identity (min 2 chars) is required for Gate-3 sign-off" });
      return;
    }
    if (rationale.length < 5) {
      res.status(400).json({ error: "Approval rationale (min 5 chars) is required for Gate-3 sign-off" });
      return;
    }

    const state = store.getState();
    const sod = checkSeparationOfDuties({
      authMode: config.auth.mode,
      approver,
      lastScopeModifiedBy: state.lastScopeModifiedBy
    });
    if (!sod.ok) {
      store.appendAudit({
        category: "auth",
        action: "sod_violation",
        actor: approver,
        outcome: "BLOCKED",
        summary: sod.error || "Separation of Duties violation"
      });
      res.status(403).json({ error: sod.error });
      return;
    }

    // Operation risks: every discovered risk needs a treatment in place or an accepted risk before signing.
    const opsecReview = state.opsec;
    if (config.opsec.required && !opsecReview?.complete) {
      const open = (opsecReview?.findings ?? []).filter((f) => f.status !== "pass" && !(f.resolution && (f.resolution.kind === "accepted" || f.resolution.applied)));
      store.appendAudit({ category: "opsec", action: "sign_blocked", actor: approver, outcome: "BLOCKED", summary: `Gate-3 refused: operation risks untreated (${opsecReview ? `${open.length} untreated` : "not discovered"})` });
      res.status(409).json({
        error: opsecReview ? `OPERATION_RISKS_UNTREATED: ${open.length} risk(s) need a treatment in place or an accepted risk` : "OPERATION_RISKS_UNTREATED: write the operation risk plan and run discovery first",
        open: open.map((f) => f.id)
      });
      return;
    }

    const latest = evaluateGates({
      scope: state.scope,
      assets: state.assets,
      warnAcknowledgedIds: state.warnAcknowledgedIds,
      activePolicy: state.activePolicy
    });

    if (latest.assets.length === 0) {
      res.status(400).json({ error: "Cannot approve Gate-3 before ingesting passive inventory" });
      return;
    }
    if (latest.gate3.candidatePolicyHash !== expectedHash) {
      res.status(409).json({
        error: "Candidate policy hash changed before sign-off; review updated diff and re-submit",
        currentCandidateHash: latest.gate3.candidatePolicyHash
      });
      return;
    }

    const rendered = renderNftablesRuleset(state.scope, latest.gate3.candidateEndpoints);
    if (rendered.sha256 !== expectedHash) {
      // What gets signed must be byte-identical to what the approver reviewed.
      res.status(409).json({
        error: "Rendered policy differs from the reviewed candidate; re-evaluate and review again",
        currentCandidateHash: rendered.sha256
      });
      return;
    }
    const sigB64 = signer.signText(rendered.rulesText);
    const approverSigB64 = (body.approverSignatureB64 || "").trim();
    const approverPubPem = (body.approverPublicKeyPem || "").trim();
    let approverKeyFingerprint: string | undefined;
    const requireApproverSig = process.env.ARTREKHA_REQUIRE_APPROVER_SIG === "1";

    if (approverSigB64 || requireApproverSig) {
      const verified = verifyApproverSignature(rendered.sha256, approverSigB64, approverPubPem);
      if (!verified.ok) {
        store.appendAudit({
          category: "auth",
          action: "gate3_approver_sig_invalid",
          actor: approver,
          outcome: "BLOCKED",
          summary: verified.error || "Invalid approver-held Gate 3 signature"
        });
        res.status(403).json({ error: verified.error || "Invalid approver signature" });
        return;
      }
      approverKeyFingerprint = verified.fingerprint;
    }

    const ttlMins = state.scope.engagement_ttl_minutes ?? config.engagementTtlMinutes;
    const expiresAt = computeExpiryIso(ttlMins);

    const activePolicy = {
      status: "ENFORCING" as const,
      sha256: rendered.sha256,
      signatureB64: sigB64,
      signingKeyFingerprint: signer.getFingerprint(),
      ...(approverSigB64 ? { approverSignatureB64: approverSigB64 } : {}),
      ...(approverKeyFingerprint ? { approverKeyFingerprint } : {}),
      rulesText: rendered.rulesText,
      endpoints: latest.gate3.candidateEndpoints,
      l2Signature: computeL2Signature(state.scope),
      approvedBy: approver,
      rationale,
      appliedAt: new Date().toISOString(),
      expiresAt,
      engagementId: state.scope.engagement_id,
      opsecHash: opsecReview?.hash
    };

    store.updateState((draft) => {
      draft.activePolicy = activePolicy;
    }, "policy_approved");
    const artifacts = buildAndWriteArtifacts({ config, store, signer });

    let k8sReconciled = false;
    try {
      const k8sObj = buildK8sNetworkPolicyObject(
        state.scope,
        activePolicy.endpoints,
        config.k8s.namespace
      );
      k8sReconciled = await runtime.reconcileK8sPolicyIfConnected(k8sObj);
    } catch (err) {
      store.appendAudit({
        category: "k8s",
        action: "netpol_reconcile_failed",
        actor: approver,
        outcome: "ERROR",
        summary: err instanceof Error ? err.message : "K8s NetworkPolicy reconcile error"
      });
    }

    store.appendAudit({
      category: "nftables",
      action: "gate3_approve_apply",
      actor: approver,
      outcome: "OK",
      summary: `Gate-3 signed (Ed25519 key=${signer.getFingerprint()}, sha256=${activePolicy.sha256.slice(0, 12)}, ${activePolicy.endpoints.length} L4, risks=${opsecReview?.hash.slice(0, 12) ?? "not required"}, k8s=${k8sReconciled})`
    });
    const gates = runEvaluateAndSave(approver);
    res.json({ activePolicy, gates, artifacts, k8sReconciled });
  });

  router.get("/gates/manifest", requireRole(config, "viewer"), (_req, res) => {
    const state = store.getState();
    if (!state.gates) {
      res.status(404).json({ error: "No Gate-4 manifest generated yet" });
      return;
    }
    res.json(state.gates.gate4.manifest);
  });

  router.get("/nftables", requireRole(config, "viewer"), (_req, res) => {
    const state = store.getState();
    res.json({
      activePolicy: state.activePolicy,
      diff: state.gates?.gate3.diff ?? null,
      candidatePolicyHash: state.gates?.gate3.candidatePolicyHash ?? null,
      candidateRulesText: state.gates?.gate3.candidateRulesText ?? null
    });
  });

  router.get("/deployment/artifacts", requireRole(config, "viewer"), (_req, res) => {
    const state = store.getState();
    const active = state.activePolicy;
    const endpoints = active.status === "ENFORCING" ? active.endpoints : [];
    const artifacts: DeploymentArtifacts = {
      nftablesConf: active.rulesText,
      nftablesSha256: active.sha256,
      nftablesSigB64: active.signatureB64 || signer.signText(active.rulesText),
      publicKeyPem: signer.getPublicKeyPem(),
      scopedDnsConf:
        active.status === "ENFORCING"
          ? renderScopedDnsConfig(state.scope, state.assets)
          : renderScopedDnsConfig(state.scope, []),
      k8sNetworkPolicyYaml: renderK8sNetworkPolicy(
        state.scope,
        endpoints,
        config.k8s.namespace
      ),
      ciliumNetworkPolicyYaml: renderCiliumNetworkPolicy(
        state.scope,
        endpoints,
        state.assets,
        config.k8s.namespace
      )
    };
    res.json({
      target: state.scope.deployment_target,
      k8sNamespace: config.k8s.namespace,
      signingKeyFingerprint: signer.getFingerprint(),
      artifacts
    });
  });

  router.post("/nftables/lockdown", requireRole(config, "operator"), async (req, res) => {
    const body = (req.body || {}) as { actor?: string; reason?: string };
    const actor = actorOf(req, (body.actor || "operator").trim());
    const reason = (body.reason || "Emergency lockdown triggered via SPA").trim();

    await applyLockdownFn(actor, reason);
    const gates = runEvaluateAndSave(actor);
    const state = store.getState();
    res.json({ activePolicy: state.activePolicy, gates });
  });

  // ---- RunPod REST API v2.0.0 Endpoints (Model & Cost Policy Guarded) ----
  router.get("/runpod/status", requireRole(config, "viewer"), async (_req, res) => {
    const status = await runpod.getStatus();
    res.json(status);
  });

  router.post("/runpod/pods", requireRole(config, "operator"), async (req, res) => {
    const payload = (req.body || {}) as RunPodProvisionRequest;
    try {
      const result = await runpod.createPod(payload);
      if (!result.validation.ok) {
        store.appendAudit({
          category: "runpod",
          action: "provision_blocked",
          actor: actorOf(req),
          outcome: "BLOCKED",
          summary: `${result.validation.reasonCode}: ${result.validation.detail}`
        });
        res.status(result.validation.httpStatus).json({
          ok: false,
          validation: result.validation
        });
        return;
      }

      store.appendAudit({
        category: "runpod",
        action: payload.dryRun ? "provision_dry_run" : "provision_pod",
        actor: actorOf(req),
        outcome: "OK",
        summary: result.validation.detail
      });
      res.status(payload.dryRun ? 200 : 201).json({
        ok: true,
        validation: result.validation,
        pod: result.pod ?? null
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : "RunPod provision failed";
      store.appendAudit({
        category: "runpod",
        action: "provision_error",
        actor: actorOf(req),
        outcome: "ERROR",
        summary: msg
      });
      res.status(502).json({ error: msg });
    }
  });

  router.post("/runpod/pods/:id/action", requireRole(config, "operator"), async (req, res) => {
    const { id } = req.params;
    const action = String((req.body as { action?: string })?.action || "").toLowerCase() as RunPodActionName;
    if (!["start", "stop", "restart", "terminate"].includes(action)) {
      res.status(400).json({ error: `Invalid RunPod action '${action}'` });
      return;
    }
    try {
      const result = await runpod.triggerPodAction(id, action);
      store.appendAudit({
        category: "runpod",
        action: `pod_${action}`,
        actor: actorOf(req),
        outcome: action === "terminate" ? "WARN" : "OK",
        summary: `RunPod pod ${id} action '${action}' executed`
      });
      res.json(result);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "RunPod action failed";
      res.status(msg.startsWith("RUNPOD_UNCONFIGURED") ? 503 : 502).json({ error: msg });
    }
  });

  router.post("/runpod/kill-all", requireRole(config, "operator"), async (req, res) => {
    const result = await runpod.stopAllRunningPods();
    store.appendAudit({
      category: "runpod",
      action: "kill_all_running",
      actor: actorOf(req),
      outcome: "WARN",
      summary: `Stopped ${result.stoppedIds.length} running RunPod GPU pod(s)`
    });
    res.json(result);
  });

  // ---- Argus Research Broker Endpoints ----
  router.get("/research/contract", requireRole(config, "viewer"), (_req, res) => {
    res.json(researchContract);
  });

  router.get("/research/audit", requireRole(config, "viewer"), (_req, res) => {
    res.json({ entries: store.getState().researchAudit });
  });

  router.post("/research/fetch", requireRole(config, "operator"), async (req, res) => {
    const payload = req.body as ResearchFetchRequest;
    if (!payload || typeof payload.url !== "string" || payload.url.trim().length === 0) {
      res.status(400).json({ error: "url is required" });
      return;
    }
    const st = store.getState();
    const targetFilter = {
      hostnames: [
        ...(st.scope.allowed_domains ?? []).map((d) => d.replace(/^\*\./, "")),
        ...st.assets.flatMap((a) => [a.value, ...a.domains]),
      ],
      ips: [
        ...(st.scope.l3?.allowed_cidrs ?? []).map((c) => c.split("/")[0]).filter((ip) => ip.includes(".")),
        ...st.assets.flatMap((a) => a.resolvedIps),
      ],
    };
    const entry = await executeArgusFetch(payload, researchContract, targetFilter);
    store.updateState((draft) => {
      draft.researchAudit = [entry, ...draft.researchAudit].slice(0, 200);
    }, "research_fetched");
    store.appendAudit({
      category: "research",
      action: entry.decision === "ALLOWED" ? "argus_fetch_allowed" : "argus_fetch_blocked",
      actor: entry.requester,
      outcome: entry.decision === "ALLOWED" ? "OK" : "BLOCKED",
      summary: `${entry.decision} [${entry.reasonCode}] ${entry.method} ${entry.requestedUrl}`
    });
    res.status(entry.decision === "ALLOWED" ? 200 : 403).json({
      ok: entry.decision === "ALLOWED",
      entry
    });
  });

  // ---- Policy Router Endpoints ----
  router.post("/router/classify", requireRole(config, "operator"), async (req, res) => {
    const body = req.body as { prompt?: string };
    if (!body || typeof body.prompt !== "string" || body.prompt.trim().length === 0) {
      res.status(400).json({ error: "prompt is required" });
      return;
    }
    const state = store.getState();
    const decision = await classifyPolicyRoute({
      prompt: body.prompt,
      scope: state.scope,
      externalClassifierUrl: config.classifierEndpointUrl
    });
    store.updateState((draft) => {
      draft.routerHistory = [decision, ...draft.routerHistory].slice(0, 100);
    }, "router_classified");
    store.appendAudit({
      category: "router",
      action: decision.failClosed ? "route_fail_closed" : "route_assigned",
      actor: "policy-router",
      outcome: decision.choice === "policy_block" ? "BLOCKED" : decision.failClosed ? "WARN" : "OK",
      summary: `${decision.choice} (conf=${decision.confidence.toFixed(2)}, ${decision.reasonCode})`
    });
    res.json({ decision, history: store.getState().routerHistory });
  });

  router.get("/router/history", requireRole(config, "viewer"), (_req, res) => {
    res.json({ history: store.getState().routerHistory });
  });

  // ---- Review queue: the only door into scope ----
  router.get("/review/candidates", requireRole(config, "viewer"), (_req, res) => {
    const queue = store.getState().candidateQueue ?? [];
    res.json({ candidates: queue, pendingCount: queue.filter((c) => c.status === "PENDING").length });
  });

  // Machine-only: the OSINT shim (role submitter) or a human operator. Never changes scope.
  router.post(
    "/review/candidates",
    requireAnyRole(config, ["submitter", "operator", "approver"]),
    (req, res) => {
      const parsed = validateCandidateInput(req.body);
      if (!parsed.ok) {
        res.status(400).json({ error: parsed.error });
        return;
      }
      const actor = actorOf(req, "osint-shim");
      try {
        const cur = store.getState();
        const result = submitCandidate(cur.candidateQueue ?? [], parsed.value, actor);
        const alreadyInScope = isValueAlreadyInScope(cur.scope, parsed.value.kind, parsed.value.value);
        if (!result.duplicate) {
          store.updateState((draft) => {
            draft.candidateQueue = result.queue;
          }, "candidate_submitted");
          store.appendAudit({
            category: "review",
            action: "candidate_submitted",
            actor,
            outcome: "OK",
            summary: `${parsed.value.kind} '${parsed.value.value}' queued for human review (source=${parsed.value.source}, cell=${parsed.value.cellId ?? "-"})`
          });
        }
        res.status(result.duplicate ? 200 : 201).json({
          candidate: result.entry,
          duplicate: result.duplicate,
          alreadyInScope,
          enforced: false,
          note: "Queued for human review. NOT in scope until promoted and re-signed at Gate 3."
        });
      } catch (err) {
        res.status(429).json({ error: err instanceof Error ? err.message : "Queue error" });
      }
    }
  );

  // What the cell may reach, exactly as signed. Readable by the shim so the agent stops
  // guessing; contains no scope draft, candidates or keys.
  router.get(
    "/review/signed-scope",
    requireAnyRole(config, ["submitter", "viewer", "operator", "approver"]),
    (_req, res) => {
      const p = store.getState().activePolicy;
      const set = buildApprovedTargetSet(p);
      res.json({
        cellId: config.cellId,
        status: p.status,
        policySha256: p.sha256,
        approvedBy: p.approvedBy ?? null,
        expiresAt: p.expiresAt ?? null,
        hosts: [...set.hosts].sort(),
        endpoints: p.status === "ENFORCING" ? p.endpoints.map((e) => `${e.ip}:${e.proto}/${e.port}`) : []
      });
    }
  );

  router.post("/review/candidates/:id/decide", requireRole(config, "operator"), async (req, res) => {
    const body = (req.body || {}) as { action?: string; note?: string };
    const action = body.action === "promote" ? "promote" : body.action === "reject" ? "reject" : null;
    if (!action) {
      res.status(400).json({ error: "action must be promote or reject" });
      return;
    }
    const actor = actorOf(req);
    const cur = store.getState();
    const candidate = (cur.candidateQueue ?? []).find((c) => c.id === req.params.id);
    if (!candidate) {
      res.status(404).json({ error: "candidate not found" });
      return;
    }
    if (candidate.status !== "PENDING") {
      res.status(409).json({ error: `candidate already ${candidate.status}` });
      return;
    }

    const decided = {
      ...candidate,
      status: action === "promote" ? ("PROMOTED" as const) : ("REJECTED" as const),
      decidedBy: actor,
      decidedAt: new Date().toISOString(),
      decisionNote: (body.note || "").trim().slice(0, 500) || undefined
    };
    const nextScope = action === "promote" ? promoteCandidateIntoScope(cur.scope, candidate) : cur.scope;
    const scopeChanged = nextScope !== cur.scope;

    store.updateState((draft) => {
      draft.candidateQueue = (draft.candidateQueue ?? []).map((c) => (c.id === candidate.id ? decided : c));
      if (scopeChanged) {
        draft.scope = nextScope;
        draft.scopeYaml = serializeScopeYaml(nextScope);
        // SoD: whoever widened the draft cannot be the Gate-3 approver.
        draft.lastScopeModifiedBy = actor;
      }
    }, "candidate_decided");
    store.appendAudit({
      category: "review",
      action: `candidate_${action}`,
      actor,
      outcome: action === "promote" ? "WARN" : "OK",
      summary: `${candidate.kind} '${candidate.value}' ${decided.status}${scopeChanged ? " (scope draft widened; Gate-3 re-sign required)" : ""}`
    });

    // Promotion of a host or scan request starts PASSIVE corroboration when SpiderFoot is
    // wired; the result still has to pass Gates 1-2 and a Gate-3 signature.
    let scan: { scanId?: string; error?: string } | null = null;
    if (action === "promote" && candidate.kind !== "ip" && config.spiderfoot.url) {
      try {
        scan = await startPassiveSpiderFootScan({
          url: config.spiderfoot.url,
          user: config.spiderfoot.user,
          pass: config.spiderfoot.pass,
          target: candidate.value,
          scanName: `artrekha-${config.cellId}-${candidate.value}`,
          scope: store.getState().scope
        });
      } catch (err) {
        scan = { error: err instanceof Error ? err.message : "SpiderFoot scan failed" };
      }
    }
    const gates = runEvaluateAndSave(actor);
    res.json({ candidate: decided, scopeChanged, scan, gates });
  });

  router.post("/spiderfoot/scan", requireRole(config, "operator"), async (req, res) => {
    const target = String((req.body || {}).target || "").trim();
    if (!config.spiderfoot.url) {
      res.status(400).json({ error: "SPIDERFOOT_URL is not configured" });
      return;
    }
    const actor = actorOf(req);
    try {
      const out = await startPassiveSpiderFootScan({
        url: config.spiderfoot.url,
        user: config.spiderfoot.user,
        pass: config.spiderfoot.pass,
        target,
        scanName: `artrekha-${config.cellId}-${target}`,
        scope: store.getState().scope
      });
      store.appendAudit({ category: "spiderfoot", action: "start_passive_scan", actor, outcome: "OK", summary: `Passive scan ${out.scanId} on '${target}'` });
      res.json(out);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "SpiderFoot error";
      store.appendAudit({ category: "spiderfoot", action: "start_passive_scan", actor, outcome: "BLOCKED", summary: msg });
      res.status(msg.startsWith("SF_TARGET_OUT_OF_ENGAGEMENT") ? 403 : 502).json({ error: msg });
    }
  });

  // ---- Fleet: this control plane governs exactly one cell (one engagement) ----
  const cellSummary = () => {
    const state = store.getState();
    const gatewayStatus = deps.gatewayStatus.read();
    return {
      cellId: config.cellId,
      engagementId: state.scope.engagement_id,
      engagementName: state.scope.engagement_name,
      hookMode: config.policyRender.hookMode,
      policy: {
        status: state.activePolicy.status,
        sha256: state.activePolicy.sha256,
        endpoints: state.activePolicy.endpoints.length,
        approvedBy: state.activePolicy.approvedBy ?? null,
        expiresAt: state.activePolicy.expiresAt ?? null
      },
      gateway: gatewayStatus,
      gateStatus: state.gates
        ? { g1: state.gates.gate1.status, g2: state.gates.gate2.status, g3: state.gates.gate3.status, g4: state.gates.gate4.status }
        : null,
      pendingCandidates: (state.candidateQueue ?? []).filter((c) => c.status === "PENDING").length,
      opsec: state.opsec
        ? { complete: state.opsec.complete, open: state.opsec.findings.filter((f) => f.status !== "pass" && !(f.resolution && (f.resolution.kind === "accepted" || f.resolution.applied))).length }
        : { complete: false, open: -1 },
      enforcer: enforcer ? enforcer.getStatus() : null
    };
  };

  router.get("/fleet/cell", requireRole(config, "viewer"), (_req, res) => {
    res.json(cellSummary());
  });

  router.get("/fleet/status", requireRole(config, "viewer"), async (_req, res) => {
    const peers = await Promise.all(
      config.fleetPeers.map(async (peer) => {
        try {
          const r = await fetch(`${peer.url}/api/fleet/cell`, {
            headers: peer.token ? { Authorization: `Bearer ${peer.token}` } : {},
            signal: AbortSignal.timeout(4000)
          });
          if (!r.ok) return { cellId: peer.cellId, reachable: false, error: `HTTP ${r.status}` };
          return { ...(await r.json()), reachable: true };
        } catch (err) {
          return { cellId: peer.cellId, reachable: false, error: err instanceof Error ? err.message : "unreachable" };
        }
      })
    );
    res.json({ cells: [{ ...cellSummary(), reachable: true, local: true }, ...peers] });
  });

  router.get("/fleet/managed-cells", requireRole(config, "viewer"), (_req, res) => {
    const status = listManagedCells({ dataDir: config.dataDir, repoRoot: config.setupWizard.repoRoot });
    res.json({ ...status, destroying: [...destroyingCells] });
  });

  router.post("/fleet/cells/:cellId/destroy", requireRole(config, "operator"), async (req, res) => {
    const cellId = String(req.params.cellId ?? "").trim();
    if (!CELL_ID_RE.test(cellId)) {
      res.status(400).json({ error: `Invalid cellId '${cellId}'` });
      return;
    }
    const body = (req.body ?? {}) as { confirmCellId?: unknown; removeVolumes?: unknown };
    if (String(body.confirmCellId ?? "").trim() !== cellId) {
      res.status(400).json({ error: "Confirmation mismatch: type the exact cellId to confirm destruction" });
      return;
    }
    const status = listManagedCells({ dataDir: config.dataDir, repoRoot: config.setupWizard.repoRoot });
    if (!status.available) {
      res.status(409).json({ error: "Cell destruction is only available on the fleet console that deployed the cell" });
      return;
    }
    const cell = status.cells.find((c) => c.cellId === cellId);
    if (!cell) {
      res.status(404).json({ error: `Managed cell '${cellId}' not found` });
      return;
    }
    if (!cell.deployed) {
      res.status(409).json({ error: `Cell '${cellId}' is already destroyed in IaC state` });
      return;
    }
    if (destroyingCells.has(cellId)) {
      res.status(409).json({ error: `Cell '${cellId}' destruction is already in progress` });
      return;
    }

    const removeVolumes = Boolean(body.removeVolumes);
    const actor = actorOf(req);
    destroyingCells.add(cellId);
    try {
      store.appendAudit({
        category: "fleet",
        action: "cell_destroy_started",
        actor,
        outcome: "WARN",
        summary: `Started destruction of cell ${cellId} (${cell.target}${removeVolumes ? ", removeVolumes=true" : ""})`,
        details: { cellId, target: cell.target, removeVolumes }
      });
      const result = await destroyManagedCell({
        dataDir: config.dataDir,
        repoRoot: config.setupWizard.repoRoot,
        cellId,
        removeVolumes,
        exec: deps.cellExec
      });
      store.appendAudit({
        category: "fleet",
        action: "cell_destroy",
        actor,
        outcome: result.ok ? "OK" : "BLOCKED",
        summary: result.ok
          ? `Destroyed cell ${cellId} (${result.target}; removed ${result.removedVolumes.length} volume(s))`
          : `Failed to destroy cell ${cellId}: ${result.error ?? "unknown error"}`,
        details: { cellId, target: result.target, removeVolumes, removedVolumes: result.removedVolumes }
      });
      res.status(result.ok ? 200 : 500).json(result);
    } finally {
      destroyingCells.delete(cellId);
    }
  });

  router.get("/fleet/enforcer", requireRole(config, "viewer"), (_req, res) => {
    res.json(enforcer ? enforcer.getStatus() : { configured: false });
  });

  // Gate decisions (ARTEX target requests allowed / denied by the signed policy), newest first.
  // Read-only view over the audit trail of this cell; peers keep their own history.
  router.get("/fleet/decisions", requireRole(config, "viewer"), (req, res) => {
    const hours = Math.min(Math.max(Number(req.query.hours) || 24, 1), 720);
    const since = Date.now() - hours * 3_600_000;
    res.json({ cellId: config.cellId, hours, decisions: decisionsFromAudit(store.getAuditEvents(500), config.cellId, since) });
  });

  // LLM spend per cell and model over time (LiteLLM spend logs). Empty with an explanation when LiteLLM is not connected.
  router.get("/fleet/spend", requireRole(config, "viewer"), async (req, res) => {
    res.json(await fetchSpend({ url: config.opsec.llmUrl, key: config.opsec.llmKey, defaultCell: config.cellId, hours: Number(req.query.hours) || 24 }));
  });

  router.post("/fleet/enforcer/task", requireRole(config, "operator"), (req, res) => {
    if (!enforcer) {
      res.status(400).json({ error: "ARTEX enforcer not configured (ARTEX_ENFORCER_URL)" });
      return;
    }
    const taskId = String((req.body || {}).taskId ?? "").trim();
    if (taskId && !/^\d{1,12}$/.test(taskId)) {
      res.status(400).json({ error: "taskId must be an ARTEX task number (or empty to unbind)" });
      return;
    }
    enforcer.setTaskId(taskId);
    store.updateState((draft) => {
      draft.enforcerTaskId = taskId;
    }, "enforcer_task_set");
    store.appendAudit({
      category: "fleet",
      action: "enforcer_task_set",
      actor: actorOf(req),
      outcome: "OK",
      summary: taskId ? `Enforcer now keeps ARTEX task #${taskId}'s scope in sync with the signed policy` : "Enforcer unbound from any ARTEX task"
    });
    // A newly bound task receives the tradecraft packs once (best effort; failures are recorded).
    if (taskId) void applySteeringPacks(store, enforcer).catch(() => undefined);
    res.json(enforcer.getStatus());
  });

  router.post("/fleet/enforcer/sync", requireRole(config, "operator"), async (_req, res) => {
    if (!enforcer) {
      res.status(400).json({ error: "ARTEX enforcer not configured (ARTEX_ENFORCER_URL)" });
      return;
    }
    res.json(await enforcer.syncOnce());
  });

  router.get("/audit", requireRole(config, "viewer"), (req, res) => {
    const limitRaw = Number(req.query.limit || 150);
    const limit = Number.isFinite(limitRaw) && limitRaw > 0 ? Math.min(limitRaw, 500) : 150;
    // Optional filters for drill-down links: ?category=&actor=&outcome=
    const pick = (v: unknown) => (typeof v === "string" && v.length > 0 ? v.slice(0, 64) : "");
    const [category, actor, outcome] = [pick(req.query.category), pick(req.query.actor), pick(req.query.outcome)];
    const events = store
      .getAuditEvents(500)
      .filter((e) => (!category || e.category === category) && (!actor || e.actor === actor) && (!outcome || e.outcome === outcome))
      .slice(0, limit);
    res.json({ events });
  });

  router.get("/audit/verify", requireRole(config, "viewer"), (_req, res) => {
    const raw = store.getRawAuditEvents();
    res.json(verifyAuditChain(raw));
  });

  router.get("/audit/ecs", requireRole(config, "viewer"), (req, res) => {
    const limit = Math.min(500, Math.max(1, Number(req.query.limit) || 200));
    const st = store.getState();
    const mapped = store
      .getAuditEvents(limit)
      .slice()
      .reverse()
      .map((ev) => toEcsEvent(ev, { cellId: config.cellId, engagementId: st.scope.engagement_id }));
    if (req.query.format === "ndjson") {
      res.type("application/x-ndjson").send(mapped.map((e) => JSON.stringify(e)).join("\n") + (mapped.length ? "\n" : ""));
      return;
    }
    res.json({ ecsVersion: "8.11.0", events: mapped });
  });

  router.get("/export/aibom", requireRole(config, "viewer"), (_req, res) => {
    const state = store.getState();
    res.json(buildAiBom({ config, state, signer }));
  });

  router.get("/export/bundle", requireRole(config, "viewer"), (_req, res) => {
    const state = store.getState();
    const active = state.activePolicy;
    const endpoints = active.status === "ENFORCING" ? active.endpoints : [];
    res.json({
      exportedAt: new Date().toISOString(),
      engagementId: state.scope.engagement_id,
      scopeYaml: state.scopeYaml,
      scope: state.scope,
      activePolicy: active,
      artifacts: {
        nftablesConf: active.rulesText,
        nftablesSha256: active.sha256,
        nftablesSigB64: active.signatureB64 || signer.signText(active.rulesText),
        publicKeyPem: signer.getPublicKeyPem(),
        scopedDnsConf:
          active.status === "ENFORCING"
            ? renderScopedDnsConfig(state.scope, state.assets)
            : renderScopedDnsConfig(state.scope, []),
        k8sNetworkPolicyYaml: renderK8sNetworkPolicy(
          state.scope,
          endpoints,
          config.k8s.namespace
        ),
        ciliumNetworkPolicyYaml: renderCiliumNetworkPolicy(
          state.scope,
          endpoints,
          state.assets,
          config.k8s.namespace
        )
      },
      ingestion: state.ingestion,
      manifest: state.gates?.gate4.manifest ?? null,
      aiBom: buildAiBom({ config, state, signer }),
      researchContract,
      auditEvents: store.getAuditEvents(500)
    });
  });

  // Explicit helper for testing lockdown reuse
  void renderLockdownRuleset;

  return router;
}
