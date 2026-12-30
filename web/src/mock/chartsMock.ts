import type { AuditEvent, FleetCellSummary } from "../types";
import type { DecisionRow, SpendReport, SpendRow } from "../chartTypes";

// Demo data for the new drill-down charts (MOCK feature only). Deterministic: charts do not jump on re-render.
function rng(seed: number) {
  let s = seed;
  return () => {
    s = (s * 1664525 + 1013904223) % 4294967296;
    return s / 4294967296;
  };
}

const H = 3_600_000;
const HOSTS_OK = ["app.acme-lab.example", "api.acme-lab.example", "www.acme-lab.example", "198.51.100.20"];
const HOSTS_BAD = ["vpn.acme-partner.example", "staging-api.acme-lab.example", "198.51.100.77", "sso.globex-lab.example"];
const TOOLS = ["Bash", "WebFetch", "nuclei", "httpx"];

export function createMockDecisions(cells: FleetCellSummary[], now = Date.now()): DecisionRow[] {
  const rand = rng(7);
  const out: DecisionRow[] = [];
  let id = 100;
  for (const c of cells) {
    if (c.policy?.status !== "ENFORCING" && c.cellId !== "cell-03") continue;
    const n = c.cellId === "cell-01" ? 60 : c.cellId === "cell-04" ? 34 : 14;
    for (let i = 0; i < n; i += 1) {
      const at = now - rand() * 12 * H;
      const denied = rand() < (c.cellId === "cell-04" ? 0.3 : 0.14);
      const hosts = [(denied ? HOSTS_BAD : HOSTS_OK)[Math.floor(rand() * 4)]];
      out.push({
        id: `mock-d-${id}`,
        at: new Date(at).toISOString(),
        cellId: c.cellId,
        pendingId: (id += 1),
        tool: TOOLS[Math.floor(rand() * TOOLS.length)],
        hosts,
        decision: denied ? "denied" : "allowed",
        reason: denied ? `Outside signed scope: ${hosts[0]}` : "All targets in signed policy"
      });
    }
  }
  return out.sort((a, b) => b.at.localeCompare(a.at));
}

export function createMockSpend(cells: FleetCellSummary[], now = Date.now()): SpendReport {
  const rand = rng(11);
  const rows: SpendRow[] = [];
  const start = Math.floor((now - 24 * H) / H) * H;
  const models = [
    { id: "claude-sonnet", per: 0.05 },
    { id: "claude-haiku", per: 0.008 },
    { id: "artex-private", per: 0 }
  ];
  for (const c of cells) {
    const active = c.cellId !== "cell-03";
    for (let h = 0; h < 24; h += 1) {
      if (!active && h > 8) continue;
      for (const m of models) {
        if (m.id === "artex-private" && c.cellId !== "cell-02") continue;
        if (rand() < 0.25) continue;
        const requests = 3 + Math.floor(rand() * 40);
        rows.push({ bucket: new Date(start + h * H).toISOString(), cellId: c.cellId, model: m.id, usd: Math.round(requests * m.per * (0.6 + rand()) * 1e4) / 1e4, requests, tokens: requests * (900 + Math.floor(rand() * 2500)) });
      }
    }
  }
  return { configured: true, source: "litellm", hours: 24, bucketMs: H, rows, totalUsd: Math.round(rows.reduce((s, r) => s + r.usd, 0) * 100) / 100 };
}

const CATS: Array<[string, string[], number]> = [
  ["fleet", ["artex_target_allowed", "artex_target_denied", "artex_scope_drift"], 5],
  ["gates", ["evaluate", "override_warn", "gate3_approve"], 3],
  ["scope", ["update_scope", "candidate_decide"], 2],
  ["nftables", ["gate3_approve_apply", "emergency_lockdown"], 1],
  ["auth", ["login", "login_failed"], 2],
  ["research", ["argus_fetch_blocked", "argus_fetch_allowed"], 2],
  ["runpod", ["pod_created", "pod_stop"], 1]
];
const ACTORS = ["carol", "bob", "dave", "artex-enforcer", "artrekha-mock"];

// Audit events spread over the last 24h, so "events by category over time" has a shape.
export function createMockAuditHistory(now = Date.now()): AuditEvent[] {
  const rand = rng(23);
  const out: AuditEvent[] = [];
  let id = 0;
  for (let h = 0; h < 24; h += 1) {
    for (const [category, actions, weight] of CATS) {
      const n = Math.floor(rand() * weight * (h > 16 ? 1.4 : 1)) + (rand() < 0.4 ? 1 : 0);
      for (let i = 0; i < n; i += 1) {
        const action = actions[Math.floor(rand() * actions.length)];
        const blocked = /denied|blocked|failed|lockdown/.test(action);
        out.push({
          id: `mock-h-${id++}`,
          timestamp: new Date(now - h * H - rand() * H).toISOString(),
          category,
          action,
          actor: category === "fleet" ? "artex-enforcer" : ACTORS[Math.floor(rand() * ACTORS.length)],
          outcome: blocked ? "BLOCKED" : "OK",
          summary: `${category} ${action.replace(/_/g, " ")} (mock)`
        });
      }
    }
  }
  return out.sort((a, b) => b.timestamp.localeCompare(a.timestamp));
}
