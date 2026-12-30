import type express from "express";
import type { AppConfig } from "../config.js";
import type { StateStore } from "../store.js";
import { requireAnyRole, requireRole } from "../engine/auth.js";
import {
  checkFallbackHealth,
  emptyFallbackState,
  fallbackStatusOf,
  recordFallbackEvent,
} from "../engine/fallback.js";

function currentFallback(store: StateStore, config: AppConfig) {
  const stored = store.getState().fallback ?? emptyFallbackState();
  return {
    ...stored,
    baseUrl: stored.baseUrl || config.privateLlmBaseUrl || "",
    model: stored.model || config.privateLlmModel || "",
  };
}

export function registerFallbackRoutes(
  router: express.Router,
  deps: { config: AppConfig; store: StateStore }
): void {
  const { config, store } = deps;

  router.get("/steering/fallback", requireRole(config, "viewer"), (_req, res) => {
    res.json(fallbackStatusOf(currentFallback(store, config)));
  });

  // The guardrail posts fallback events here via the steering event sink.
  router.post("/steering/fallback/events", requireAnyRole(config, ["submitter", "operator"]), (req, res) => {
    const body = req.body as {
      events?: Array<{
        cell?: string; originalModel?: string; fallbackModel?: string;
        reason?: string; outcome?: string; latencyMs?: number;
      }>;
    };
    const events = body.events ?? [];
    let state = currentFallback(store, config);

    for (const raw of events) {
      state = recordFallbackEvent(state, { ...raw, cell: raw.cell || config.cellId });
    }

    store.updateState((draft) => { draft.fallback = state; }, "fallback_events");
    res.json({ accepted: events.length });
  });

  router.post("/steering/fallback/health", requireRole(config, "operator"), async (_req, res) => {
    const state = currentFallback(store, config);
    const updated = await checkFallbackHealth(state, config.privateLlmApiKey ?? "");
    store.updateState((draft) => { draft.fallback = updated; }, "fallback_health");
    res.json(fallbackStatusOf(updated));
  });

  router.put("/steering/fallback/toggle", requireRole(config, "operator"), (req, res) => {
    const body = req.body as { enabled?: boolean };
    const state = currentFallback(store, config);
    const next = { ...state, enabled: body.enabled === true };
    store.updateState((draft) => { draft.fallback = next; }, "fallback_toggle");
    store.appendAudit({
      category: "steering",
      action: next.enabled ? "fallback_enabled" : "fallback_disabled",
      actor: "operator",
      outcome: "OK",
      summary: `LLM refusal fallback ${next.enabled ? "enabled" : "disabled"}`,
    });
    res.json(fallbackStatusOf(next));
  });
}
