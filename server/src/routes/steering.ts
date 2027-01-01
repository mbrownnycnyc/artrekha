import type express from "express";
import type { Request } from "express";
import type { AppConfig } from "../config.js";
import type { StateStore } from "../store.js";
import type { AuthIdentity } from "../types.js";
import { requireAnyRole, requireRole } from "../engine/auth.js";
import {
  acknowledgeSteeringEvent,
  applySteerActions,
  computeSteeringMetrics,
  DEFAULT_PACKS,
  planPackActions,
  planToolProfileActions,
  STEERING_PACKS,
  type SteerActionRecord,
  emptySteeringState,
  flagSha256,
  isRegisteredFlag,
  planSteerActions,
  recordSteering,
  validateSteerEvents,
  validateSteeringProfile,
  type ArtexSteerTarget,
  type SteeringState
} from "../engine/steering.js";
import { acceptedPacks } from "../engine/tradecraft.js";
import { allProfiles, GO_TLS_FINGERPRINT, serializeProfile } from "../engine/toolProfiles.js";

function actorOf(req: Request): string {
  return (req as Request & { artrekhaUser?: AuthIdentity }).artrekhaUser?.username || "operator";
}

export function currentSteering(store: StateStore): SteeringState {
  return store.getState().steering ?? emptySteeringState();
}

// Serialize ingest: events arrive from a fire-and-forget thread in LiteLLM and may overlap.
let chain: Promise<unknown> = Promise.resolve();

// Push the active tradecraft packs to the bound ARTEX task (idempotent per task). Called when the
// profile changes, on demand, and when the enforcer is bound to a task.
export function applySteeringPacks(store: StateStore, target: ArtexSteerTarget | null): Promise<SteerActionRecord[]> {
  const run = chain.then(async () => {
    const state = currentSteering(store);
    const taskId = target?.taskId() ?? "";
    const packActions = planPackActions(state, taskId, acceptedPacks(store.getState().tradecraft));
    const toolActions = planToolProfileActions(state, taskId, target?.tools?.() ?? []);
    const actions = [...packActions, ...toolActions];
    if (actions.length === 0) return [];
    const results = await applySteerActions(actions, target, state.profile.mode);
    store.updateState((draft) => {
      draft.steering = recordSteering(state, [], results);
    }, "steering_packs");
    const applied = results.filter((r) => r.applied).length;
    store.appendAudit({
      category: "steering",
      action: "packs_applied",
      actor: "artex-steer",
      outcome: applied === results.length ? "OK" : "WARN",
      summary: `Tradecraft packs: ${applied}/${results.length} constraint(s) pushed to ARTEX task ${target?.taskId() || "(none)"}`
    });
    return results;
  });
  chain = run.catch(() => undefined);
  return run;
}

export function registerSteeringRoutes(router: express.Router, deps: { config: AppConfig; store: StateStore; target: ArtexSteerTarget | null; onProfile?: () => void }): void {
  const { config, store, target, onProfile } = deps;

  router.get("/steering", requireRole(config, "viewer"), (_req, res) => {
    res.json({ cellId: config.cellId, enforcerBound: Boolean(target?.taskId()), ...currentSteering(store) });
  });

  router.get("/steering/metrics", requireRole(config, "viewer"), (_req, res) => {
    res.json({ cellId: config.cellId, ...computeSteeringMetrics(currentSteering(store)) });
  });

  router.post("/steering/events/ack", requireRole(config, "operator"), (req, res) => {
    const sampleSha = String((req.body as { sampleSha?: unknown })?.sampleSha ?? "").trim();
    if (!sampleSha) {
      res.status(400).json({ error: "sampleSha is required" });
      return;
    }
    const actor = actorOf(req);
    const ack = acknowledgeSteeringEvent(currentSteering(store), sampleSha, actor);
    store.updateState((draft) => {
      draft.steering = ack.state;
    }, "steering_ack");
    store.appendAudit({
      category: "steering",
      action: "steer_event_ack",
      actor,
      outcome: "OK",
      summary: `Acknowledged ${ack.updated} steering event(s) matching sha ${sampleSha.slice(0, 16)}`
    });
    res.json({ updated: ack.updated, metrics: computeSteeringMetrics(ack.state) });
  });

  // Machine path: the LiteLLM guardrail posts here with a submitter token.
  router.post("/steering/events", requireAnyRole(config, ["submitter", "operator", "approver"]), (req, res) => {
    const parsed = validateSteerEvents(req.body, config.cellId);
    if (!parsed.ok) {
      res.status(400).json({ error: parsed.error });
      return;
    }
    const run = chain.then(async () => {
      const state = currentSteering(store);
      const plan = planSteerActions(parsed.value, state);
      const results = await applySteerActions(plan.actions, target, state.profile.mode);
      const next = recordSteering(state, plan.events, results);
      store.updateState((draft) => {
        draft.steering = next;
      }, "steering_events");
      for (const r of results) {
        store.appendAudit({
          category: "steering",
          action: `steer_${r.kind}`,
          actor: "artex-steer",
          outcome: r.applied ? "OK" : "WARN",
          summary: `${r.kind} ${r.applied ? "applied" : "not applied"}: ${r.reason}`.slice(0, 300),
          details: { key: r.key, error: r.error }
        });
      }
      return { accepted: plan.events.length, dropped: parsed.dropped, actions: results };
    });
    chain = run.catch(() => undefined);
    run.then((body) => res.json(body)).catch((err) => res.status(500).json({ error: err instanceof Error ? err.message : String(err) }));
  });

  router.put("/steering/profile", requireRole(config, "operator"), async (req, res) => {
    const parsed = validateSteeringProfile(req.body, acceptedPacks(store.getState().tradecraft));
    if (!parsed.ok) {
      res.status(400).json({ error: parsed.error });
      return;
    }
    const before = currentSteering(store);
    store.updateState((draft) => {
      draft.steering = { ...before, profile: parsed.value };
    }, "steering_profile");
    store.appendAudit({
      category: "steering",
      action: "profile_set",
      actor: actorOf(req),
      outcome: parsed.value.mode === "enforce" ? "OK" : "WARN",
      summary: `Steering ${parsed.value.mode}; packs ${parsed.value.packs.join(",") || "none"}; ${parsed.value.toolProfiles !== undefined ? `tools ${parsed.value.toolProfiles.length}; ` : ""}${parsed.value.registeredFlagSha256.length} registered flag(s); pause on ${parsed.value.pauseOn.join(",") || "nothing"}`
    });
    await applySteeringPacks(store, target).catch(() => []);
    onProfile?.();
    res.json(currentSteering(store));
  });

  router.get("/steering/packs", requireRole(config, "viewer"), (_req, res) => {
    const active = new Set(currentSteering(store).profile.packs ?? DEFAULT_PACKS);
    res.json({ packs: Object.entries({ ...STEERING_PACKS, ...acceptedPacks(store.getState().tradecraft) }).map(([id, p]) => ({ id, ...p, active: active.has(id) })) });
  });

  router.get("/steering/tool-profiles", requireRole(config, "viewer"), (_req, res) => {
    const state = currentSteering(store);
    const activeTools = new Set(state.profile.toolProfiles ?? target?.tools?.() ?? []);
    res.json({
      tools: allProfiles().map((p) => ({ ...serializeProfile(p), active: activeTools.has(p.tool) })),
      goTlsNote: GO_TLS_FINGERPRINT
    });
  });

  router.post("/steering/packs/apply", requireRole(config, "operator"), async (_req, res) => {
    const results = await applySteeringPacks(store, target);
    res.json({ actions: results });
  });

  // Register a flag by value (only its SHA-256 is stored) or check whether a value is registered.
  router.post("/steering/flags", requireRole(config, "operator"), (req, res) => {
    const flag = String((req.body as { flag?: unknown })?.flag ?? "").trim();
    if (!/^[\x20-\x7e]{4,300}$/.test(flag)) {
      res.status(400).json({ error: "flag must be 4-300 printable ASCII characters" });
      return;
    }
    const sha = flagSha256(flag);
    const before = currentSteering(store);
    const hashes = [...new Set([...before.profile.registeredFlagSha256, sha])];
    store.updateState((draft) => {
      draft.steering = { ...before, profile: { ...before.profile, registeredFlagSha256: hashes } };
    }, "steering_flag");
    store.appendAudit({ category: "steering", action: "flag_registered", actor: actorOf(req), outcome: "OK", summary: `Registered flag sha256 ${sha.slice(0, 12)}` });
    res.json({ sha256: sha, registered: hashes.length });
  });

  router.post("/steering/flags/check", requireRole(config, "viewer"), (req, res) => {
    const sample = String((req.body as { sample?: unknown })?.sample ?? "");
    res.json({ registered: isRegisteredFlag(sample, currentSteering(store).profile) });
  });
}
