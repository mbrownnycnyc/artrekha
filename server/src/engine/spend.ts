// LLM spend per cell and model over time, read from LiteLLM's spend logs (read-only).
// A cell is the virtual key's alias (fleet-tool registers key_alias = cell id); logs without an
// alias belong to this control plane's own cell.

export interface SpendRow {
  bucket: string; // ISO start of the hour (or day for long windows)
  cellId: string;
  model: string;
  usd: number;
  requests: number;
  tokens: number;
}

export interface SpendReport {
  configured: boolean;
  source: "litellm";
  hours: number;
  bucketMs: number;
  rows: SpendRow[];
  totalUsd: number;
  error?: string;
}

interface LiteLlmLog {
  startTime?: string;
  model?: string;
  spend?: number;
  total_tokens?: number;
  metadata?: { user_api_key_alias?: string | null } | null;
}

export function aggregateSpend(logs: LiteLlmLog[], defaultCell: string, bucketMs: number): SpendRow[] {
  const acc = new Map<string, SpendRow>();
  for (const l of logs) {
    const t = Date.parse(l.startTime ?? "");
    if (!Number.isFinite(t)) continue;
    const bucket = new Date(Math.floor(t / bucketMs) * bucketMs).toISOString();
    const cellId = (l.metadata?.user_api_key_alias || "").trim() || defaultCell;
    const model = (l.model || "unknown").trim();
    const key = `${bucket}|${cellId}|${model}`;
    const row = acc.get(key) ?? { bucket, cellId, model, usd: 0, requests: 0, tokens: 0 };
    row.usd += Number(l.spend) || 0;
    row.requests += 1;
    row.tokens += Number(l.total_tokens) || 0;
    acc.set(key, row);
  }
  return [...acc.values()]
    .map((r) => ({ ...r, usd: Math.round(r.usd * 1e6) / 1e6 }))
    .sort((a, b) => a.bucket.localeCompare(b.bucket) || a.cellId.localeCompare(b.cellId) || a.model.localeCompare(b.model));
}

// A4 -- ARTREKHA cost governor. Continuous governed red teaming burns tokens and compute; an attacker
// who induces expensive engagements (or ANTEX tarpits ARTREKHA then tests) can turn the red team into
// a cost sink. Budgets turn observed spend into an enforceable ceiling with alerting.
export interface SpendBudget {
  perEngagementUsd?: number; // ceiling for any single cell/engagement over the window
  globalUsd?: number; // ceiling for all cells combined over the window
  warnFraction?: number; // alert at this fraction of a ceiling (default 0.8)
}

export interface BudgetStatus {
  overBudget: boolean; // a hard ceiling has been crossed -- pause/deny further spend
  alerts: string[]; // human-readable warnings and breaches, most severe first
  globalUsd: number;
  perEngagementUsd: Record<string, number>;
}

// Evaluate a spend report against budgets. Pure and deterministic, so it unit-tests without LiteLLM.
export function budgetStatus(report: SpendReport, budget: SpendBudget): BudgetStatus {
  const warn = budget.warnFraction ?? 0.8;
  const perEngagementUsd: Record<string, number> = {};
  for (const r of report.rows) perEngagementUsd[r.cellId] = Math.round(((perEngagementUsd[r.cellId] ?? 0) + r.usd) * 1e6) / 1e6;
  const breaches: string[] = [];
  const warnings: string[] = [];
  let overBudget = false;
  if (budget.globalUsd !== undefined) {
    if (report.totalUsd >= budget.globalUsd) { overBudget = true; breaches.push(`global spend $${report.totalUsd} >= budget $${budget.globalUsd}`); }
    else if (report.totalUsd >= budget.globalUsd * warn) warnings.push(`global spend $${report.totalUsd} >= ${Math.round(warn * 100)}% of $${budget.globalUsd}`);
  }
  if (budget.perEngagementUsd !== undefined) {
    for (const [cell, usd] of Object.entries(perEngagementUsd)) {
      if (usd >= budget.perEngagementUsd) { overBudget = true; breaches.push(`cell ${cell} spend $${usd} >= budget $${budget.perEngagementUsd}`); }
      else if (usd >= budget.perEngagementUsd * warn) warnings.push(`cell ${cell} spend $${usd} >= ${Math.round(warn * 100)}% of $${budget.perEngagementUsd}`);
    }
  }
  return { overBudget, alerts: [...breaches, ...warnings], globalUsd: report.totalUsd, perEngagementUsd };
}

const ymd = (ms: number) => new Date(ms).toISOString().slice(0, 10);

export async function fetchSpend(opts: {
  url: string;
  key: string;
  defaultCell: string;
  hours: number;
  fetchImpl?: typeof fetch;
  now?: number;
}): Promise<SpendReport> {
  const hours = Math.min(Math.max(Math.trunc(opts.hours) || 24, 1), 720);
  const bucketMs = hours <= 72 ? 3_600_000 : 86_400_000;
  const empty: SpendReport = { configured: Boolean(opts.url && opts.key), source: "litellm", hours, bucketMs, rows: [], totalUsd: 0 };
  if (!empty.configured) {
    return { ...empty, error: "LiteLLM is not connected: set OPSEC_LLM_URL and OPSEC_LLM_KEY on this control plane." };
  }
  const now = opts.now ?? Date.now();
  const since = now - hours * 3_600_000;
  const qs = new URLSearchParams({ start_date: ymd(since), end_date: ymd(now + 86_400_000), summarize: "false" });
  try {
    const res = await (opts.fetchImpl ?? fetch)(`${opts.url}/spend/logs?${qs}`, {
      headers: { Authorization: `Bearer ${opts.key}` },
      signal: AbortSignal.timeout(8000)
    });
    if (!res.ok) return { ...empty, error: `LiteLLM refused the spend query (HTTP ${res.status}). The key needs permission to read /spend/logs.` };
    const body = (await res.json()) as unknown;
    const logs = (Array.isArray(body) ? body : []) as LiteLlmLog[];
    const inWindow = logs.filter((l) => {
      const t = Date.parse(l.startTime ?? "");
      return Number.isFinite(t) && t >= since && t <= now + 60_000;
    });
    const rows = aggregateSpend(inWindow, opts.defaultCell, bucketMs);
    return { ...empty, rows, totalUsd: Math.round(rows.reduce((s, r) => s + r.usd, 0) * 1e6) / 1e6 };
  } catch (err) {
    return { ...empty, error: `LiteLLM unreachable: ${err instanceof Error ? err.message : String(err)}` };
  }
}
