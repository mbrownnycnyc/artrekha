import type { AuditEvent } from "../types.js";

export interface DecisionRow {
  id: string;
  at: string;
  cellId: string;
  pendingId: number | null;
  tool: string;
  hosts: string[];
  decision: "allowed" | "denied" | "escalated";
  reason: string;
}

const SUMMARY_RE = /^ARTEX #(\d+) (\S+) \[(.*?)\]: (.*)$/;

// The enforcer writes one audit event per decision (action artex_target_<decision>). Newer events carry
// structured details; older ones are parsed back out of the summary line.
export function decisionsFromAudit(events: AuditEvent[], cellId: string, sinceMs = 0): DecisionRow[] {
  const out: DecisionRow[] = [];
  for (const e of events) {
    if (e.category !== "fleet" || !e.action.startsWith("artex_target_")) continue;
    const at = Date.parse(e.timestamp);
    if (!Number.isFinite(at) || at < sinceMs) continue;
    const kind = e.action.slice("artex_target_".length);
    if (kind !== "allowed" && kind !== "denied" && kind !== "escalated") continue;
    const d = (e.details ?? {}) as { pendingId?: number; toolName?: string; hosts?: string[]; reason?: string };
    const m = SUMMARY_RE.exec(e.summary);
    out.push({
      id: e.id,
      at: e.timestamp,
      cellId,
      pendingId: typeof d.pendingId === "number" ? d.pendingId : m ? Number(m[1]) : null,
      tool: d.toolName ?? m?.[2] ?? "",
      hosts: Array.isArray(d.hosts) ? d.hosts : m ? m[3].split(/,\s*/).filter(Boolean) : [],
      decision: kind,
      reason: d.reason ?? m?.[4] ?? e.summary
    });
  }
  return out.sort((a, b) => b.at.localeCompare(a.at));
}
