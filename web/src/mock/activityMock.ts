import type { FleetCellSummary } from "../types";
import { laneStateOf, type ActivityPoint, type FleetActivity, type LaneState, type StateSegment } from "../fleetActivity";

// Demo swimlane data for the MOCK feature only.
// Deterministic pseudo-random so the mock chart does not jump on every render.
function rng(seed: number) {
  let s = seed;
  return () => {
    s = (s * 1664525 + 1013904223) % 4294967296;
    return s / 4294967296;
  };
}

export function buildMockActivity(cells: FleetCellSummary[], now = Date.now()): FleetActivity {
  const H = 3_600_000;
  const start = now - 12 * H;
  const rand = rng(42);
  const segments: StateSegment[] = [];
  const points: ActivityPoint[] = [];
  const plans: Record<string, Array<[number, LaneState]>> = {
    "cell-01": [[0, "LOCKDOWN"], [1.5, "PENDING"], [2.2, "ENFORCING"], [10.6, "PENDING"]],
    "cell-02": [[0, "LOCKDOWN"], [7, "PENDING"]],
    "cell-03": [[0, "ENFORCING"], [8, "LOCKDOWN"]],
    "cell-04": [[0, "LOCKDOWN"], [3, "ENFORCING"]]
  };
  for (const c of cells) {
    const plan = plans[c.cellId] ?? [[0, laneStateOf(c)]];
    plan.forEach(([h, state], i) => {
      const from = start + h * H;
      const to = i + 1 < plan.length ? start + plan[i + 1][0] * H : now;
      segments.push({ cellId: c.cellId, from, to, state, note: state });
      if (state === "ENFORCING") {
        points.push({ cellId: c.cellId, at: from, kind: "signed", label: "Gate-3 signed, gateway loaded policy" });
        const n = Math.round(((to - from) / H) * 5);
        for (let k = 0; k < n; k += 1) {
          const at = from + rand() * (to - from);
          const denied = rand() < 0.14;
          points.push({ cellId: c.cellId, at, kind: denied ? "denied" : "allowed", label: denied ? "Agent tried an unsigned host: dropped + queued as candidate" : "In-scope tool traffic" });
          if (denied) points.push({ cellId: c.cellId, at: at + 60_000, kind: "candidate", label: "Refused host harvested into review queue" });
        }
      }
      if (state === "LOCKDOWN" && i > 0) points.push({ cellId: c.cellId, at: from, kind: "lockdown", label: c.cellId === "cell-03" ? "TTL expired: reverted to signed LOCKDOWN" : "Locked down" });
    });
    if ((c.enforcer?.driftRows.length ?? 0) > 0) points.push({ cellId: c.cellId, at: now - 0.8 * H, kind: "drift", label: `${c.enforcer?.driftRows.length} ARTEX scope rows outside signed policy` });
  }
  return { segments, points, windowStart: start, windowEnd: now };
}

