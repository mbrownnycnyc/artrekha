import fs from "node:fs";
import path from "node:path";
import express from "express";
import type { AppConfig } from "./config.js";
import { StateStore, type PersistedState } from "./store.js";
import { parseScopeYaml, serializeScopeYaml } from "./engine/scope.js";
import { renderLockdownRuleset, setPolicyRenderOptions, setTargetRate, setRedirector } from "./engine/nftables.js";
import { targetRateFor } from "./engine/opsec.js";
import { evaluateGates } from "./engine/gates.js";
import { DockerRuntimeManager } from "./engine/dockerRuntime.js";
import { K8sRuntimeManager } from "./engine/k8sRuntime.js";
import { DeploymentRuntimeFacade } from "./engine/runtime.js";
import { PolicySigner } from "./engine/signing.js";
import { RunPodClient } from "./engine/runpod.js";
import { buildK8sNetworkPolicyObject } from "./engine/k8sNetworkPolicy.js";
import { EngagementTtlMonitor, isPolicyExpired } from "./engine/ttl.js";
import { buildAndWriteArtifacts, createApiRouter, setArtifactPublisher } from "./routes/api.js";
import { createSetupRouter } from "./routes/setup.js";
import { createAccountsRouter } from "./routes/accounts.js";
import { AccountStore } from "./engine/accounts.js";
import { bindAccountStore } from "./engine/auth.js";
import { SetupWizard } from "./setup/wizard.js";
import { SetupAccess } from "./setup/access.js";
import type { ExecFn } from "./setup/runner.js";
import { GatewayStatusSource } from "./engine/gatewayStatus.js";
import { ArtexEnforcer } from "./engine/artexEnforcer.js";
import { EGRESS_TOOL_NAMES } from "./engine/egressRouter.js";
import { submitCandidate, validateCandidateInput } from "./engine/reviewQueue.js";
import { parseIpv4ToInt } from "./engine/scope.js";
import { FleetRepo } from "./engine/vcs.js";
import { createVcsRouter } from "./routes/vcs.js";
import { createAdminDataRouter } from "./routes/adminData.js";

export function createApp(
  config: AppConfig,
  // restart: called after a "delete all data" / restore request is stored (index.ts exits so the
  // container restarts and applies it); absent in tests, where the request waits for the next start.
  depsOverride?: { runpodFetch?: typeof fetch; restart?: () => void; cellExec?: ExecFn }
): {
  app: express.Express;
  store: StateStore;
  runtime: DeploymentRuntimeFacade;
  signer: PolicySigner;
  runpod: RunPodClient;
  ttlMonitor: EngagementTtlMonitor;
  wizard: SetupWizard;
  gatewayStatus: GatewayStatusSource;
  accounts: AccountStore;
  setupAccess: SetupAccess;
} {
  let scopeYaml: string;
  if (fs.existsSync(config.scopePolicyFile)) {
    scopeYaml = fs.readFileSync(config.scopePolicyFile, "utf8");
  } else {
    scopeYaml = serializeScopeYaml({
      engagement_id: "artrekha-lab-default",
      engagement_name: "Artrekha Contained Security Architecture Baseline",
      owner: "security-architecture",
      signed_by: "Lead Security Architect",
      deployment_target: "auto",
      engagement_ttl_minutes: 240,
      l2: { enforce_l2: false, vlan_id: 250, allowed_src_macs: [] },
      l3: {
        allowed_cidrs: ["198.51.100.0/24", "203.0.113.0/25"],
        excluded_cidrs: ["198.51.100.250/32"],
        cdn_quarantine_asns: ["AS13335", "AS16509", "AS20940", "AS54113"]
      },
      l4: {
        allowed_ports: [
          { proto: "tcp", port: 443 },
          { proto: "tcp", port: 8443 },
          { proto: "tcp", port: 80 }
        ]
      },
      allowed_domains: ["acme-lab.example", "*.acme-lab.example"],
      excluded_domains: ["hr-payroll.acme-lab.example", "*.thirdparty-saas.example"],
      gates: {
        min_sources: 2,
        max_stale_days: 90,
        max_manifest_tokens: 4000,
        require_human_signoff: true,
        quarantine_shared_cdn: true
      }
    });
  }

  setPolicyRenderOptions(config.policyRender);
  if (config.policyRender.redirector) {
    setRedirector(config.policyRender.redirector);
  }
  const signer = new PolicySigner(config.keysDir, config.signingPrivateKeyB64);
  const initialScope = parseScopeYaml(scopeYaml);
  const initialLockdown = renderLockdownRuleset(initialScope);
  initialLockdown.signatureB64 = signer.signText(initialLockdown.rulesText);
  initialLockdown.signingKeyFingerprint = signer.getFingerprint();

  const initialGates = evaluateGates({
    scope: initialScope,
    assets: [],
    warnAcknowledgedIds: [],
    activePolicy: initialLockdown
  });

  const initialState: PersistedState = {
    scope: initialScope,
    scopeYaml,
    ingestion: null,
    assets: [],
    warnAcknowledgedIds: [],
    gates: initialGates,
    activePolicy: initialLockdown,
    researchAudit: [],
    routerHistory: [],
    spiderfootConfig: {
      mode: config.spiderfoot.mode,
      url: config.spiderfoot.url,
      allowActive: false,
      configuredCredentials: Boolean(config.spiderfoot.user && config.spiderfoot.pass)
    },
    candidateQueue: []
  };

  const store = new StateStore(config.dataDir, initialState);
  setTargetRate(targetRateFor(store.getState().opsec?.plan ?? null));

  const docker = new DockerRuntimeManager({
    dockerHost: config.dockerHost,
    gatewayStatusFile: config.gatewayStatusFile
  });
  const k8s = new K8sRuntimeManager(config.k8s);
  const runtime = new DeploymentRuntimeFacade({
    deploymentTarget: config.deploymentTarget,
    docker,
    k8s
  });
  const runpod = new RunPodClient({
    apiBase: config.runpod.apiBase,
    apiKey: config.runpod.apiKey,
    maxHourlyUsd: config.runpod.maxHourlyUsd,
    maxPods: config.runpod.maxPods,
    fetchImpl: depsOverride?.runpodFetch
  });

  // Kubernetes cells: the cell pod mounts the signed bundle from a ConfigMap (pods cannot share
  // a volume). Publishing is best effort; the gateway verifies whatever it is given.
  if (config.policyConfigMap) {
    let publishSeq = 0;
    setArtifactPublisher((artifacts) => {
      const seq = ++publishSeq;
      void k8s
        .upsertConfigMap(config.policyConfigMap, {
          "active.nft": artifacts.nftablesConf,
          "active.nft.sha256": `${artifacts.nftablesSha256}  active.nft\n`,
          "active.nft.sig": `${artifacts.nftablesSigB64}\n`,
          "policy-public.pem": artifacts.publicKeyPem,
          "active-dns.conf": artifacts.scopedDnsConf
        })
        .catch((err: unknown) => {
          if (seq !== publishSeq) return;
          store.appendAudit({
            category: "nftables",
            action: "publish_configmap",
            actor: "control-plane",
            outcome: "BLOCKED",
            summary: `Could not publish signed policy to ConfigMap '${config.policyConfigMap}': ${err instanceof Error ? err.message : String(err)}`
          });
        });
    });
  } else {
    setArtifactPublisher(null);
  }

  // Write initial signed policy bundle (nftables, sig, public key, K8s NetworkPolicy, Cilium, Scoped DNS)
  buildAndWriteArtifacts({ config, store, signer });

  const gatewayStatus = new GatewayStatusSource({ file: config.gatewayStatusFile, url: config.gatewayStatusUrl });
  gatewayStatus.start();

  const applyLockdownFn = async (actor: string, reason: string): Promise<void> => {
    const state = store.getState();
    const lockdown = renderLockdownRuleset(state.scope);
    lockdown.approvedBy = actor;
    lockdown.rationale = reason;
    lockdown.signatureB64 = signer.signText(lockdown.rulesText);
    lockdown.signingKeyFingerprint = signer.getFingerprint();

    store.updateState((draft) => {
      draft.activePolicy = lockdown;
    }, "policy_lockdown");
    buildAndWriteArtifacts({ config, store, signer });

    try {
      const k8sLockdown = buildK8sNetworkPolicyObject(state.scope, [], config.k8s.namespace);
      await runtime.reconcileK8sPolicyIfConnected(k8sLockdown);
    } catch {
      // Non-fatal if K8s is unreachable during emergency lockdown
    }

    if (config.runpod.autoStopOnLockdown && runpod.isConfigured()) {
      try {
        const res = await runpod.stopAllRunningPods();
        if (res.stoppedIds.length > 0) {
          store.appendAudit({
            category: "runpod",
            action: "auto_stop_on_lockdown",
            actor,
            outcome: "WARN",
            summary: `Stopped ${res.stoppedIds.length} RunPod GPU pod(s) on lockdown`
          });
        }
      } catch {
        // Non-fatal
      }
    }

    store.appendAudit({
      category: "nftables",
      action: "emergency_lockdown",
      actor,
      outcome: "WARN",
      summary: `Applied signed fail-closed LOCKDOWN policy (${reason}); sha256=${lockdown.sha256.slice(0, 12)}`
    });
  };

  const ttlMonitor = new EngagementTtlMonitor(async () => {
    const cur = store.getState();
    if (
      cur.activePolicy.status === "ENFORCING" &&
      isPolicyExpired(cur.activePolicy.expiresAt)
    ) {
      await applyLockdownFn("ttl-watchdog", "Engagement TTL expired; reverted to fail-closed LOCKDOWN");
      const gates = evaluateGates({
        scope: cur.scope,
        assets: cur.assets,
        warnAcknowledgedIds: cur.warnAcknowledgedIds,
        activePolicy: store.getState().activePolicy
      });
      store.updateState((draft) => {
        draft.assets = gates.assets;
        draft.gates = gates;
      }, "gates_evaluated");
    }
  });
  ttlMonitor.start(15_000);

  const ec = config.artexEnforcer;
  const enforcer = ec.url
    ? new ArtexEnforcer({
        cellId: config.cellId,
        baseUrl: ec.url,
        username: ec.username,
        password: ec.password,
        taskId: store.getState().enforcerTaskId || ec.taskId,
        unknownTargetAction: ec.unknownTargetAction,
        removeDriftRows: ec.removeDriftRows,
        tools: EGRESS_TOOL_NAMES,
        // Reads the live state on every sync, so a lockdown (TTL or emergency) is seen at once.
        getPolicy: () => store.getState().activePolicy,
        onDecision: (rec) =>
          store.appendAudit({
            category: "fleet",
            action: `artex_target_${rec.decision}`,
            actor: "artex-enforcer",
            outcome: rec.decision === "allowed" ? "OK" : rec.decision === "denied" ? "BLOCKED" : "WARN",
            summary: `ARTEX #${rec.pendingId} ${rec.toolName} [${rec.hosts.slice(0, 4).join(", ")}]: ${rec.reason}`,
            details: { pendingId: rec.pendingId, toolName: rec.toolName, hosts: rec.hosts.slice(0, 20), reason: rec.reason, taskId: rec.taskId }
          }),
        onOutOfScope: (hosts, row) => {
          for (const host of hosts.slice(0, 10)) {
            const parsed = validateCandidateInput({
              kind: parseIpv4ToInt(host) !== null ? "ip" : "host",
              value: host,
              reason: `ARTEX ${row.agent_name || "agent"} tried ${row.tool_name} against it (pending #${row.id})`,
              source: "artex-agent",
              cellId: config.cellId,
              taskId: row.task_id ?? undefined
            });
            if (!parsed.ok) continue;
            try {
              const cur = store.getState();
              const out = submitCandidate(cur.candidateQueue ?? [], parsed.value, "artex-enforcer");
              if (!out.duplicate) {
                store.updateState((draft) => {
                  draft.candidateQueue = out.queue;
                }, "candidate_submitted");
              }
            } catch {
              // Queue full: the audit trail of the denial still records the host.
            }
          }
        },
        onDrift: (rows) =>
          store.appendAudit({
            category: "fleet",
            action: "artex_scope_drift",
            actor: "artex-enforcer",
            outcome: "WARN",
            summary: `${rows.length} ARTEX task_scope row(s) outside signed policy (sources: ${[...new Set(rows.map((r) => r.source))].join(", ")})`
          })
      })
    : null;
  enforcer?.start(ec.intervalMs);

  const app = express();
  app.use(express.json({ limit: "4mb" }));

  // Fleet repo (version control): the wizard's answers become its first commit.
  const fleetRepo = new FleetRepo({ dataDir: config.dataDir, keysDir: config.keysDir, signer });
  const wizard = new SetupWizard({
    dataDir: config.dataDir,
    repoRoot: config.setupWizard.repoRoot,
    mode: config.setupWizard.mode,
    onConfigWritten: async (answers) => {
      const out = await fleetRepo.seedFromWizard(answers);
      return out.committed ? `fleet repo: committed ${out.sha?.slice(0, 7)}` : "fleet repo: no changes to commit";
    }
  });
  // Console accounts (RBAC): bound to this config so requireRole can resolve sessions.
  const accounts = new AccountStore(config.dataDir);
  bindAccountStore(config, accounts);

  // One-time setup token (loopback OR token may run setup). Made while setup is open, burned when
  // the wizard is finished and the first admin exists.
  const setupAccess = new SetupAccess(config.dataDir);
  const setupOpen = () => wizard.isActive() || (config.auth.mode === "accounts" && accounts.count === 0);
  const settleSetup = () => {
    if (!setupOpen()) setupAccess.release();
  };
  setupAccess.init(setupOpen());
  app.use("/api/setup", createSetupRouter(wizard, setupAccess, settleSetup));
  app.use("/api", createAccountsRouter(config, accounts, store, setupAccess, settleSetup));
  app.use("/api", createVcsRouter(config, fleetRepo, store));
  app.use("/api", createAdminDataRouter(config, accounts, store, depsOverride?.restart));

  app.use(
    "/api",
    createApiRouter({ config, store, runtime, signer, runpod, applyLockdownFn, enforcer, gatewayStatus, cellExec: depsOverride?.cellExec })
  );

  if (fs.existsSync(config.webDistDir)) {
    app.use(express.static(config.webDistDir));
    app.get("*", (req, res, next) => {
      if (req.path.startsWith("/api/")) {
        next();
        return;
      }
      res.sendFile(path.join(config.webDistDir, "index.html"));
    });
  }

  return { app, store, runtime, signer, runpod, ttlMonitor, wizard, gatewayStatus, accounts, setupAccess };
}
