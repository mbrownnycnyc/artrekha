import type { AuditEvent, CandidateEntry, FleetCellSummary } from "./types";
import { alpha, type ChartTheme } from "./chartTheme";

export type LaneState = "ENFORCING" | "LOCKDOWN" | "PENDING";
export type ActivityKind = "allowed" | "denied" | "candidate" | "signed" | "lockdown" | "drift";

export interface StateSegment { cellId: string; from: number; to: number; state: LaneState; note: string }
export interface ActivityPoint { cellId: string; at: number; kind: ActivityKind; label: string }
export interface FleetActivity { segments: StateSegment[]; points: ActivityPoint[]; windowStart: number; windowEnd: number; note?: string }

// Colours come from the red CSS tokens (see chartTheme.ts).
export function stateColors(t: ChartTheme): Record<LaneState, string> {
  return { ENFORCING: alpha(t.emerald, 0.55), LOCKDOWN: alpha(t.red, 0.35), PENDING: alpha(t.amber, 0.45) };
}

export type KindStyle = { label: string; color: string; symbol: string; size: number };
export function kindStyle(t: ChartTheme): Record<ActivityKind, KindStyle> {
  return {
    allowed: { label: "Target request allowed", color: t.emeraldBright, symbol: "circle", size: 7 },
    denied: { label: "Out-of-scope attempt blocked", color: t.redBright, symbol: "x-thin-open", size: 11 },
    candidate: { label: "New candidate for review", color: t.amberSoft, symbol: "diamond", size: 10 },
    signed: { label: "Scope signed (Gate 3)", color: t.cyanBright, symbol: "star", size: 14 },
    lockdown: { label: "Locked down", color: t.red, symbol: "square", size: 11 },
    drift: { label: "ARTEX scope drift", color: t.amber, symbol: "triangle-up", size: 11 }
  };
}

export function laneStateOf(c: FleetCellSummary): LaneState {
  if (c.gateStatus?.g3 === "PENDING_SIGNOFF") return "PENDING";
  return c.policy?.status === "ENFORCING" && (!c.gateway || c.gateway.state === "ENFORCING") ? "ENFORCING" : "LOCKDOWN";
}

// LIVE: history for the local cell comes from its audit log. Peers expose only their
// current state, so their lane is a single "now" segment (no fabricated history).
export function buildLiveActivity(cells: FleetCellSummary[], audit: AuditEvent[], candidates: CandidateEntry[], now = Date.now()): FleetActivity {
  const local = cells.find((c) => c.local);
  const times = audit.map((e) => Date.parse(e.timestamp)).filter((t) => Number.isFinite(t));
  const start = Math.min(now - 3_600_000, ...(times.length ? times : [now]));
  const segments: StateSegment[] = [];
  const points: ActivityPoint[] = [];

  if (local) {
    const changes = audit
      .filter((e) => e.category === "nftables" && (e.action === "gate3_approve_apply" || e.action === "emergency_lockdown"))
      .map((e) => ({ at: Date.parse(e.timestamp), state: (e.action === "gate3_approve_apply" ? "ENFORCING" : "LOCKDOWN") as LaneState, e }))
      .sort((a, b) => a.at - b.at);
    let cursor = start;
    let state: LaneState = "LOCKDOWN";
    for (const ch of changes) {
      segments.push({ cellId: local.cellId, from: cursor, to: ch.at, state, note: state });
      points.push({ cellId: local.cellId, at: ch.at, kind: ch.state === "ENFORCING" ? "signed" : "lockdown", label: ch.e.summary });
      cursor = ch.at;
      state = ch.state;
    }
    segments.push({ cellId: local.cellId, from: cursor, to: now, state: laneStateOf(local), note: "current" });
    for (const e of audit) {
      const at = Date.parse(e.timestamp);
      if (e.category === "fleet" && e.action.startsWith("artex_target_")) {
        points.push({ cellId: local.cellId, at, kind: e.action.endsWith("allowed") ? "allowed" : "denied", label: e.summary });
      } else if (e.category === "fleet" && e.action === "artex_scope_drift") {
        points.push({ cellId: local.cellId, at, kind: "drift", label: e.summary });
      }
    }
    for (const c of candidates) {
      if (!c.cellId || c.cellId === local.cellId) points.push({ cellId: local.cellId, at: Date.parse(c.submittedAt), kind: "candidate", label: `${c.value}: ${c.reason}` });
    }
  }
  for (const c of cells.filter((x) => !x.local)) {
    segments.push({ cellId: c.cellId, from: now - 600_000, to: now, state: laneStateOf(c), note: "current state (peer history not federated)" });
  }
  return {
    segments,
    points,
    windowStart: start,
    windowEnd: now,
    note: cells.length > 1 ? "Peer cells show current state only; their history lives in their own audit logs." : undefined
  };
}
