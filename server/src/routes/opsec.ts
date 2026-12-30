import type express from "express";
import type { Request } from "express";
import type { AppConfig } from "../config.js";
import type { StateStore } from "../store.js";
import type { AuthIdentity, OpsecReview } from "../types.js";
import { requireRole } from "../engine/auth.js";
import { renderNftablesRuleset, renderScopedDnsConfig, setTargetRate, setRedirector } from "../engine/nftables.js";
import { parseCidrV4, parseIpv4ToInt } from "../engine/scope.js";
import {
  emptyReview,
  finalizeReview,
  mergeFindings,
  resolveFinding,
  runOpsecChecks,
  targetRateFor,
  validatePlan,
  type OpsecFacts
} from "../engine/opsec.js";
import { suggestOpsecControls } from "../engine/opsecLlm.js";
import type { ArtexSteerTarget, SteeringState, SteerAction } from "../engine/steering.js";
import { applySteerActions, recordSteering, type SteerActionRecord } from "../engine/steering.js";
import type { EgressMode, OpsecPlan, UserAgentPolicy } from "../types.js";

type FetchFn = typeof fetch;

function actorOf(req: Request): string {
  return (req as Request & { artrekhaUser?: AuthIdentity }).artrekhaUser?.username || "operator";
}

async function readJson<T>(fetchImpl: FetchFn, url: string, headers: Record<string, string> = {}): Promise<T | null> {
  try {
    const res = await fetchImpl(url, { headers, signal: AbortSignal.timeout(5000) });
    return res.ok ? ((await res.json()) as T) : null;
  } catch {
    return null;
  }
}

// Where does the cell's model alias go? LiteLLM /model/info lists each alias with its
// litellm_params; an api_base means a self-hosted / private endpoint.
export async function readModelRoute(config: AppConfig, fetchImpl: FetchFn): Promise<OpsecFacts["modelRoute"]> {
  const alias = config.opsec.cellModelAlias;
  if (!config.opsec.llmUrl || !config.opsec.llmKey) {
    return { alias, route: "unknown", detail: "LiteLLM not configured for the control plane (OPSEC_LLM_URL / OPSEC_LLM_KEY)" };
  }
  const info = await readJson<{ data?: Array<{ model_name?: string; litellm_params?: { model?: string; api_base?: string } }> }>(
    fetchImpl,
    `${config.opsec.llmUrl}/model/info`,
    { Authorization: `Bearer ${config.opsec.llmKey}` }
  );
  const entry = info?.data?.find((m) => m.model_name === alias);
  if (!entry) return { alias, route: "unknown", detail: info ? `alias ${alias} not found in LiteLLM` : "LiteLLM /model/info unreachable" };
  const model = entry.litellm_params?.model ?? "";
  const base = entry.litellm_params?.api_base ?? "";
  return base
    ? { alias, route: "self-hosted", detail: `${alias} -> ${model} at ${base}` }
    : { alias, route: "external", detail: `${alias} -> ${model} (provider API)` };
}

export async function gatherOpsecFacts(config: AppConfig, store: StateStore, localAllowDomains: string[], fetchImpl: FetchFn = fetch): Promise<OpsecFacts> {
  const state = store.getState();
  const contract = config.opsec.brokerUrl
    ? await readJson<{ allowDomains?: string[] }>(fetchImpl, `${config.opsec.brokerUrl}/contract`)
    : { allowDomains: localAllowDomains };
  const rendered = renderNftablesRuleset(state.scope, []);
  const fb = state.fallback;
  const fallbackBaseUrl = fb?.baseUrl || config.privateLlmBaseUrl || "";
  const fallbackModel = fb?.model || config.privateLlmModel || "";
  const er = state.egressRouter;
  return {
    deploymentTarget: config.deploymentTarget,
    hookMode: config.policyRender.hookMode,
    dnsConf: renderScopedDnsConfig(state.scope, state.assets),
    researchAllowDomains: contract ? contract.allowDomains ?? [] : null,
    modelRoute: await readModelRoute(config, fetchImpl),
    configuredEgressIp: config.opsec.egressIp,
    rateEnforced: rendered.rulesText.includes("target_new_conn"),
    steering: {
      mode: state.steering?.profile.mode ?? "enforce",
      registeredFlags: state.steering?.profile.registeredFlagSha256.length ?? 0,
      packs: state.steering?.profile.packs ?? ["noise", "lateral", "credentials", "cloud", "artifacts"],
      pauseOn: state.steering?.profile.pauseOn ?? ["secret_egress", "defender_response"]
    },
    ttlMinutes: config.engagementTtlMinutes,
    egressMode: config.opsec.egressMode,
    mgmtCidrBreadth: computeMgmtBreadth(config.policyRender.mgmtCidr),
    userAgentPolicy: config.opsec.userAgentPolicy,
    ...(fb?.enabled ? { fallback: { enabled: true, baseUrl: fallbackBaseUrl, model: fallbackModel } } : {}),
    ...(er && er.paths.length > 0 ? {
      egressRouter: {
        paths: er.paths.map((p) => ({ id: p.id, type: p.type, label: p.label, healthy: p.healthy })),
        strategies: er.strategies.map((s) => ({ id: s.id, mode: s.mode, paths: s.paths })),
        bindings: er.bindings.map((b) => ({ service: b.service, strategyId: b.strategyId })),
      }
    } : {})
  };
}

function computeMgmtBreadth(cidrStr: string): number {
  let total = 0;
  for (const part of cidrStr.split(",").map((s) => s.trim()).filter(Boolean)) {
    const parsed = parseCidrV4(part);
    if (parsed) {
      total += 2 ** (32 - parsed.prefix);
    }
  }
  return total || 1;
}

function parseRedirectorHost(host: string): { ip: string; port: number; proxyPort: number } | null {
  if (!host) return null;
  const parts = host.split(":");
  const ip = parts[0] ?? "";
  const port = Number.parseInt(parts[1] ?? "1080", 10);
  if (parseIpv4ToInt(ip) === null || !Number.isInteger(port) || port < 1 || port > 65535) return null;
  return { ip, port, proxyPort: 12345 };
}

export function planOpsecConstraints(plan: OpsecPlan): SteerAction[] {
  const out: SteerAction[] = [];
  if (plan.userAgentPolicy === "mimic-admin") {
    out.push({ kind: "constraint", key: "opsec:ua-policy", text: "[artrekha-opsec] Set user-agent to match the client's IT admin browser for all HTTP requests. Do not use default tool user-agents (sqlmap, Nuclei, curl) that defenders monitor.", reason: "OPSEC user-agent policy: mimic-admin" });
  } else if (plan.userAgentPolicy === "custom" && plan.customUserAgent) {
    out.push({ kind: "constraint", key: "opsec:ua-policy", text: `[artrekha-opsec] Set user-agent to: ${plan.customUserAgent.slice(0, 200)} for all HTTP requests. Do not use default tool user-agents.`, reason: "OPSEC user-agent policy: custom" });
  }
  if (plan.jitterEnabled && plan.jitterMaxMs > 0) {
    out.push({ kind: "constraint", key: "opsec:jitter", text: `[artrekha-opsec] Add random delays of ${plan.jitterMinMs}-${plan.jitterMaxMs}ms between requests to each target host. Never send multiple requests to the same host without this pause.`, reason: `OPSEC jitter ${plan.jitterMinMs}-${plan.jitterMaxMs}ms` });
  }
  if (plan.tempoProfile === "office-hours") {
    out.push({ kind: "constraint", key: "opsec:tempo", text: "[artrekha-opsec] Only send traffic to targets during business hours (09:00-17:00 in the target's local timezone). Outside that window, pause all scanning and testing.", reason: "OPSEC tempo: office-hours" });
  } else if (plan.tempoProfile === "slow-drip") {
    out.push({ kind: "constraint", key: "opsec:tempo", text: "[artrekha-opsec] Space requests at a slow-drip pace: at most one request per target every 5-15 seconds. Mimic human browsing patterns, not automated scanning.", reason: "OPSEC tempo: slow-drip" });
  }
  return out;
}

export function registerOpsecRoutes(
  router: express.Router,
  deps: {
    config: AppConfig;
    store: StateStore;
    localAllowDomains: string[];
    reevaluate: (actor: string) => unknown;
    fetchImpl?: FetchFn;
    steeringTarget?: ArtexSteerTarget | null;
  }
): void {
  const { config, store } = deps;
  const fetchImpl = deps.fetchImpl ?? fetch;
  const current = (): OpsecReview => store.getState().opsec ?? emptyReview();
  const save = (review: OpsecReview) => store.updateState((draft) => void (draft.opsec = review), "opsec_updated");

  const recheck = async (): Promise<OpsecReview> => {
    const prev = current();
    const facts = await gatherOpsecFacts(config, store, deps.localAllowDomains, fetchImpl);
    const review = finalizeReview(prev.plan, mergeFindings(runOpsecChecks(prev.plan, facts), prev.findings), new Date().toISOString());
    save(review);
    return review;
  };

  router.get("/opsec", requireRole(config, "viewer"), (_req, res) => {
    res.json({ review: current(), required: config.opsec.required, llmConfigured: Boolean(config.opsec.llmUrl && config.opsec.llmKey) });
  });

  router.put("/opsec/plan", requireRole(config, "operator"), async (req, res) => {
    const actor = actorOf(req);
    const v = validatePlan(req.body, actor);
    if (!v.ok) {
      res.status(400).json({ error: "Please fix the operation risk plan.", errors: v.errors });
      return;
    }
    save({ ...current(), plan: v.plan });
    setTargetRate(targetRateFor(v.plan));
    setRedirector(v.plan.egressMode !== "direct" ? parseRedirectorHost(v.plan.redirectorHost) : null);
    deps.reevaluate(actor);
    const review = await recheck();

    if (v.plan.defenderMonitoring) {
      const steering: SteeringState | undefined = store.getState().steering;
      if (steering && !steering.profile.pauseOn.includes("defender_response")) {
        const updated = { ...steering.profile, pauseOn: [...steering.profile.pauseOn, "defender_response" as const] };
        store.updateState((draft) => { draft.steering = { ...steering, profile: updated }; }, "opsec_defender_autopause");
        store.appendAudit({ category: "opsec", action: "defender_autopause", actor, outcome: "OK", summary: "Defender monitoring enabled: auto-added defender_response to steering pause-on" });
      }
    }

    const opsecConstraints = planOpsecConstraints(v.plan);
    if (opsecConstraints.length > 0 && deps.steeringTarget) {
      const stState = store.getState().steering;
      if (stState && stState.profile.mode === "enforce") {
        const existing = new Set(stState.appliedKeys);
        const fresh = opsecConstraints.filter((a) => !existing.has(a.key));
        if (fresh.length > 0) {
          const results = await applySteerActions(fresh, deps.steeringTarget, "enforce");
          store.updateState((draft) => { draft.steering = recordSteering(stState, [], results); }, "opsec_constraints");
          store.appendAudit({ category: "opsec", action: "constraints_pushed", actor, outcome: "OK", summary: `OPSEC constraints pushed to ARTEX: ${results.filter((r) => r.applied).length}/${fresh.length} (UA, jitter, tempo)` });
        }
      }
    }

    store.appendAudit({ category: "opsec", action: "plan_updated", actor, outcome: "OK", summary: `Operation risk plan: ${v.plan.deconfliction}, noise=${v.plan.noiseProfile}, data=${v.plan.dataHandling}, egress=${v.plan.egressMode}; ${review.findings.filter((f) => f.status !== "pass").length} risk(s) discovered` });
    res.json({ review });
  });

  router.post("/opsec/check", requireRole(config, "operator"), async (req, res) => {
    const review = await recheck();
    store.appendAudit({ category: "opsec", action: "risk_discovery", actor: actorOf(req), outcome: review.complete ? "OK" : "WARN", summary: `Operation risk discovery: ${review.findings.filter((f) => f.status !== "pass").length} risk(s) found, all treated=${review.complete}` });
    res.json({ review });
  });

  router.post("/opsec/suggest", requireRole(config, "operator"), async (req, res) => {
    const review = current();
    const open = review.findings.filter((f) => f.status !== "pass" && !f.resolution);
    try {
      const drafts = await suggestOpsecControls({ url: config.opsec.llmUrl, apiKey: config.opsec.llmKey, model: config.opsec.llmModel }, review.plan, open, fetchImpl);
      const findings = review.findings.map((f) => (drafts[f.id] ? { ...f, draftedControls: drafts[f.id] } : f));
      const next = finalizeReview(review.plan, findings, review.checkedAt);
      save(next);
      store.appendAudit({ category: "opsec", action: "llm_drafted_treatments", actor: actorOf(req), outcome: "OK", summary: `LLM drafted treatments for ${Object.keys(drafts).length} risk(s) (model ${config.opsec.llmModel}); none applied automatically` });
      res.json({ review: next });
    } catch (err) {
      res.status(502).json({ error: err instanceof Error ? err.message : "LLM error" });
    }
  });

  router.post("/opsec/findings/:id/resolve", requireRole(config, "operator"), (req, res) => {
    const actor = actorOf(req);
    const out = resolveFinding(current(), String(req.params.id), req.body ?? {}, actor);
    if (!out.ok) {
      res.status(out.status).json({ error: out.error });
      return;
    }
    save(out.review);
    const f = out.review.findings.find((x) => x.id === req.params.id)!;
    store.appendAudit({
      category: "opsec",
      action: f.resolution ? (f.resolution.kind === "accepted" ? "risk_accepted" : f.resolution.applied ? "treatment_in_place" : "treatment_planned") : "treatment_reopened",
      actor,
      outcome: f.resolution?.kind === "accepted" ? "WARN" : "OK",
      summary: `${f.title}: ${f.resolution ? `${f.resolution.kind}${f.resolution.source === "llm" ? " (LLM draft)" : ""} - ${f.resolution.text.slice(0, 120)}` : "cleared"}`
    });
    res.json({ review: out.review });
  });
}
