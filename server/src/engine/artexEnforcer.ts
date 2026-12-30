import type { EnforcerDecisionRecord, EnforcerStatus, PolicySnapshot } from "../types.js";
import { buildApprovedTargetSet, isTargetApproved, normalizeHost, type ApprovedTargetSet } from "./reviewQueue.js";
import { parseIpv4ToInt } from "./scope.js";

// Defense in depth INSIDE the ARTEX cell. The authoritative control is the signed
// nftables table in the cell gateway; this layer makes ARTEX's own target gate agree
// with it, so the agent gets an explicit refusal instead of a silent TCP timeout, and
// records drift when agents widen ARTEX's (advisory) task scope on their own.
//
// ARTEX facts this relies on (checked against ARTEX source, 2026-11-26):
//  - POST /api/auth/login {username,password} -> {token}; Bearer auth on /api/*
//  - GET  /api/intercept/pending -> {pending:[{id,task_id,tool_name,tool_input,decision_source,...}]}
//    target-gate rows carry decision_source = "target"
//  - POST /api/intercept/pending/{id}/decide {decision:"allowed"|"denied"}; "allowed" pins the shown IPs
//  - GET/POST /api/tasks/{id}/scope, DELETE /api/tasks/{id}/scope/{sid}
//  - task_scope is a coverage denominator, NOT an enforcement boundary (agent tool add_task_scope)

const FILE_EXT_TLDS = new Set([
  "txt", "json", "xml", "html", "htm", "php", "js", "py", "sh", "yaml", "yml", "log", "csv", "md",
  "conf", "out", "gz", "zip", "tar", "jsonl", "lst", "list", "nse", "rb", "pl", "go", "ts", "css", "pem", "key"
]);
const URL_RE = /\b[a-z][a-z0-9+.-]*:\/\/(\[[^\]]+\]|[^\s/:'"`?#]+)(?::(\d{1,5}))?/gi;
const HOST_TOKEN_RE = /(?<![a-z0-9_.@/-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}|(?:\d{1,3}\.){3}\d{1,3})(?::(\d{1,5}))?(?![a-z0-9_-])/gi;

export interface ArtexPendingRow {
  id: number;
  task_id: string | null;
  tool_name: string;
  tool_input: unknown;
  decision_source?: string;
  reason?: string;
  agent_name?: string;
}

function collectStrings(value: unknown, out: string[], depth = 0): void {
  if (depth > 6 || out.length > 200) return;
  if (typeof value === "string") {
    out.push(value);
  } else if (Array.isArray(value)) {
    for (const v of value) collectStrings(v, out, depth + 1);
  } else if (value && typeof value === "object") {
    for (const v of Object.values(value as Record<string, unknown>)) collectStrings(v, out, depth + 1);
  }
}

// Best-effort extraction of every network target a tool call names. Deliberately greedy:
// an extra token can only cause a refusal, never an approval.
export function extractNetworkTargets(toolInput: unknown): string[] {
  let parsed = toolInput;
  if (typeof parsed === "string") {
    try {
      parsed = JSON.parse(parsed);
    } catch {
      // keep raw string
    }
  }
  const strings: string[] = [];
  collectStrings(parsed, strings);
  const found = new Set<string>();
  for (const s of strings) {
    for (const m of s.matchAll(URL_RE)) {
      found.add(normalizeHost(m[1].replace(/^\[|\]$/g, "")));
    }
    for (const m of s.matchAll(HOST_TOKEN_RE)) {
      const host = normalizeHost(m[1]);
      const tld = host.split(".").pop() ?? "";
      if (parseIpv4ToInt(host) === null && FILE_EXT_TLDS.has(tld)) continue;
      if (parseIpv4ToInt(host) === null && /^\d/.test(tld)) continue;
      found.add(host);
    }
  }
  return [...found].sort();
}

export function decideTargetRequest(
  row: ArtexPendingRow,
  approved: ApprovedTargetSet,
  unknownAction: "deny" | "escalate"
): { decision: "allowed" | "denied" | "escalated"; hosts: string[]; outside: string[]; reason: string } {
  const hosts = extractNetworkTargets(row.tool_input);
  const outside = hosts.filter((h) => !isTargetApproved(h, approved));
  if (approved.tuples.size === 0) {
    return { decision: "denied", hosts, outside, reason: "No ENFORCING signed policy: cell is in LOCKDOWN" };
  }
  if (hosts.length === 0) {
    return { decision: unknownAction === "deny" ? "denied" : "escalated", hosts, outside, reason: "No target could be extracted from the tool call" };
  }
  if (outside.length === 0) {
    return { decision: "allowed", hosts, outside, reason: `All targets in signed policy ${approved.policySha256.slice(0, 12)}` };
  }
  return {
    decision: unknownAction === "deny" ? "denied" : "escalated",
    hosts,
    outside,
    reason: `Outside signed scope: ${outside.slice(0, 5).join(", ")}`
  };
}

export interface ArtexScopeRow {
  id: number;
  kind: string;
  domain?: string;
  net?: string;
  value?: string;
  source: string;
  reason?: string;
}

export function scopeRowTarget(row: ArtexScopeRow): string {
  const raw = row.domain || row.net || row.value || "";
  return normalizeHost(raw.replace(/\/32$/, ""));
}

// Rows ARTEX holds that the signed policy does not cover. company/icp/keyword rows are
// always drift: they expand to targets no human signed.
export function findDriftRows(rows: ArtexScopeRow[], approved: ApprovedTargetSet): ArtexScopeRow[] {
  return rows.filter((r) => {
    if (r.kind === "company" || r.kind === "icp" || r.kind === "keyword" || r.kind === "root_domain" || r.kind === "cidr") {
      return !(r.reason || "").startsWith("artrekha:");
    }
    return !isTargetApproved(scopeRowTarget(r), approved);
  });
}

export function desiredScopeRows(policy: PolicySnapshot): Array<{ kind: "subdomain" | "ip"; value: string }> {
  const set = buildApprovedTargetSet(policy);
  return [
    ...[...set.hosts].sort().map((h) => ({ kind: "subdomain" as const, value: h })),
    ...[...set.ips].sort().map((ip) => ({ kind: "ip" as const, value: ip }))
  ];
}

export interface ArtexEnforcerOptions {
  cellId: string;
  baseUrl: string;
  username: string;
  password: string;
  taskId: string;
  unknownTargetAction: "deny" | "escalate";
  removeDriftRows: boolean;
  getPolicy: () => PolicySnapshot;
  onDecision?: (rec: EnforcerDecisionRecord) => void;
  onDrift?: (rows: ArtexScopeRow[]) => void;
  // Hosts ARTEX tried to reach that the signed policy does not cover: fed to the review
  // queue as candidates, so a refusal still informs the OSINT loop.
  onOutOfScope?: (hosts: string[], row: ArtexPendingRow) => void;
  fetchImpl?: typeof fetch;
  tools?: string[];
}

export class ArtexEnforcer {
  private token: string | null = null;
  private timer: NodeJS.Timeout | null = null;
  private running = false;
  private readonly fetchImpl: typeof fetch;
  private status: EnforcerStatus;
  private lastPushedSha = "";

  constructor(private readonly opts: ArtexEnforcerOptions) {
    this.fetchImpl = opts.fetchImpl ?? fetch;
    this.status = {
      configured: Boolean(opts.baseUrl && opts.username && opts.password),
      cellId: opts.cellId,
      artexUrl: opts.baseUrl,
      taskId: opts.taskId,
      connected: false,
      approvedHostCount: 0,
      scopeRowsPushed: 0,
      driftRows: [],
      recentDecisions: []
    };
  }

  public getStatus(): EnforcerStatus {
    return JSON.parse(JSON.stringify(this.status)) as EnforcerStatus;
  }

  // Bind (or unbind, with "") the ARTEX task whose scope the enforcer keeps in sync. Set at
  // runtime by the operator because the task is created after the cell is deployed.
  public setTaskId(taskId: string): void {
    this.opts.taskId = taskId;
    this.status.taskId = taskId;
    this.lastPushedSha = "";
  }

  // ArtexSteerTarget (engine/steering.ts): steering applies its actions through this client.
  public taskId(): string {
    return this.status.configured ? this.opts.taskId : "";
  }

  public tools(): string[] {
    return this.opts.tools ?? [];
  }

  public async artexCall(method: string, path: string, body?: unknown): Promise<unknown> {
    return this.call<unknown>(method, path, body);
  }

  private async call<T>(method: string, path: string, body?: unknown, retried = false): Promise<T> {
    if (!this.token) await this.login();
    const res = await this.fetchImpl(`${this.opts.baseUrl}${path}`, {
      method,
      headers: { Authorization: `Bearer ${this.token}`, "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(10_000)
    });
    if (res.status === 401 && !retried) {
      this.token = null;
      return this.call<T>(method, path, body, true);
    }
    if (!res.ok) {
      throw new Error(`ARTEX ${method} ${path} -> HTTP ${res.status}`);
    }
    const text = await res.text();
    return (text ? JSON.parse(text) : {}) as T;
  }

  private async login(): Promise<void> {
    const res = await this.fetchImpl(`${this.opts.baseUrl}/api/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: this.opts.username, password: this.opts.password }),
      signal: AbortSignal.timeout(10_000)
    });
    if (!res.ok) throw new Error(`ARTEX login failed: HTTP ${res.status}`);
    const body = (await res.json()) as { token?: string };
    if (!body.token) throw new Error("ARTEX login returned no token");
    this.token = body.token;
  }

  private record(rec: EnforcerDecisionRecord): void {
    this.status.recentDecisions = [rec, ...this.status.recentDecisions].slice(0, 50);
    this.opts.onDecision?.(rec);
  }

  public async syncOnce(): Promise<EnforcerStatus> {
    if (!this.status.configured) return this.getStatus();
    const policy = this.opts.getPolicy();
    const approved = buildApprovedTargetSet(policy);
    this.status.approvedHostCount = approved.hosts.size + approved.ips.size;
    try {
      const pending = await this.call<{ pending: ArtexPendingRow[] }>("GET", "/api/intercept/pending");
      for (const row of pending.pending ?? []) {
        if (row.decision_source !== "target") continue;
        if (this.opts.taskId && row.task_id && row.task_id !== this.opts.taskId) continue;
        const verdict = decideTargetRequest(row, approved, this.opts.unknownTargetAction);
        if (verdict.decision !== "escalated") {
          await this.call("POST", `/api/intercept/pending/${row.id}/decide`, { decision: verdict.decision });
        }
        if (verdict.outside.length > 0) {
          this.opts.onOutOfScope?.(verdict.outside, row);
        }
        this.record({
          pendingId: row.id,
          taskId: row.task_id,
          toolName: row.tool_name,
          hosts: verdict.hosts,
          decision: verdict.decision,
          reason: verdict.reason,
          at: new Date().toISOString()
        });
      }

      if (this.opts.taskId) {
        const path = `/api/tasks/${encodeURIComponent(this.opts.taskId)}/scope`;
        const cur = await this.call<{ scope: ArtexScopeRow[] }>("GET", path);
        const rows = cur.scope ?? [];
        if (policy.status === "ENFORCING" && policy.sha256 !== this.lastPushedSha) {
          const present = new Set(rows.map(scopeRowTarget));
          let pushed = 0;
          for (const want of desiredScopeRows(policy)) {
            if (present.has(want.value)) continue;
            await this.call("POST", path, { ...want, reason: `artrekha:${policy.sha256.slice(0, 12)} signed by ${policy.approvedBy ?? "approver"}` });
            pushed += 1;
          }
          this.status.scopeRowsPushed += pushed;
          this.lastPushedSha = policy.sha256;
        }
        const drift = findDriftRows(rows, approved);
        this.status.driftRows = drift.map((d) => ({ id: d.id, kind: d.kind, value: scopeRowTarget(d) || d.kind, source: d.source }));
        if (drift.length > 0) {
          this.opts.onDrift?.(drift);
          if (this.opts.removeDriftRows) {
            for (const d of drift) {
              await this.call("DELETE", `${path}/${d.id}`);
            }
          }
        }
      }
      this.status.connected = true;
      this.status.lastError = undefined;
    } catch (err) {
      this.status.connected = false;
      this.status.lastError = err instanceof Error ? err.message : String(err);
    }
    this.status.lastSyncAt = new Date().toISOString();
    return this.getStatus();
  }

  public start(intervalMs: number): void {
    if (!this.status.configured || this.timer) return;
    this.timer = setInterval(() => {
      if (this.running) return;
      this.running = true;
      void this.syncOnce().finally(() => {
        this.running = false;
      });
    }, intervalMs);
    this.timer.unref();
  }

  public stop(): void {
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
  }
}
