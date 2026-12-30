import crypto from "node:crypto";
import type { FallbackEvent, FallbackStatus } from "../types.js";

const MAX_EVENTS = 200;

export interface FallbackState {
  enabled: boolean;
  baseUrl: string;
  model: string;
  events: FallbackEvent[];
  lastHealthCheck: string | null;
  healthy: boolean;
}

export function emptyFallbackState(): FallbackState {
  return {
    enabled: false,
    baseUrl: "",
    model: "",
    events: [],
    lastHealthCheck: null,
    healthy: false,
  };
}

/** Record a refusal-fallback event from the guardrail sink. */
export function recordFallbackEvent(
  state: FallbackState,
  raw: { cell: string; originalModel?: string; fallbackModel?: string; reason?: string; outcome?: string; latencyMs?: number }
): FallbackState {
  const evt: FallbackEvent = {
    id: crypto.randomUUID().slice(0, 8),
    at: new Date().toISOString(),
    cell: raw.cell || "unknown",
    originalModel: raw.originalModel || "primary",
    fallbackModel: raw.fallbackModel || state.model || "artex-private",
    reason: raw.reason || "content_policy_refusal",
    outcome: (raw.outcome === "success" || raw.outcome === "refused" || raw.outcome === "error")
      ? raw.outcome : "success",
    latencyMs: raw.latencyMs ?? 0,
  };

  const events = [evt, ...state.events].slice(0, MAX_EVENTS);
  return { ...state, events };
}

/** Build the status summary for the API / UI. */
export function fallbackStatusOf(state: FallbackState): FallbackStatus {
  const totalFallbacks = state.events.length;
  const totalSuccess = state.events.filter((e) => e.outcome === "success").length;
  const totalRefused = state.events.filter((e) => e.outcome === "refused").length;

  return {
    enabled: state.enabled,
    healthy: state.healthy,
    lastCheckedAt: state.lastHealthCheck,
    baseUrl: state.baseUrl,
    model: state.model,
    recentEvents: state.events.slice(0, 20),
    totalFallbacks,
    totalSuccess,
    totalRefused,
  };
}

/** Probe the fallback endpoint's /v1/models. Returns whether it responded. */
export async function checkFallbackHealth(state: FallbackState, apiKey: string): Promise<FallbackState> {
  if (!state.enabled || !state.baseUrl) {
    return { ...state, healthy: false, lastHealthCheck: new Date().toISOString() };
  }

  const url = state.baseUrl.replace(/\/+$/, "");
  const target = url.endsWith("/v1") ? `${url}/models` : `${url}/v1/models`;

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    try {
      const res = await fetch(target, {
        headers: apiKey ? { Authorization: `Bearer ${apiKey}` } : {},
        signal: controller.signal,
      });
      return {
        ...state,
        healthy: res.ok,
        lastHealthCheck: new Date().toISOString(),
      };
    } finally {
      clearTimeout(timer);
    }
  } catch {
    return { ...state, healthy: false, lastHealthCheck: new Date().toISOString() };
  }
}
