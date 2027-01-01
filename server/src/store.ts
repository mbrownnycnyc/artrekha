import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { EventEmitter } from "node:events";
import type {
  AuditEvent,
  CandidateEntry,
  CanonicalAsset,
  EgressRouterState,
  EnrichmentRequest,
  GateEvaluationResult,
  IngestionReport,
  PolicySnapshot,
  ResearchAuditEntry,
  RouterDecision,
  ScanPlan,
  ScopePolicy,
  SpiderFootConnectionConfig,
  OpsecReview
} from "./types.js";
import type { SteeringState } from "./engine/steering.js";
import type { TradecraftState } from "./engine/tradecraft.js";
import type { FallbackState } from "./engine/fallback.js";

export interface PersistedState {
  scope: ScopePolicy;
  scopeYaml: string;
  lastScopeModifiedBy?: string;
  ingestion: IngestionReport | null;
  assets: CanonicalAsset[];
  warnAcknowledgedIds: string[];
  gates: GateEvaluationResult | null;
  activePolicy: PolicySnapshot;
  researchAudit: ResearchAuditEntry[];
  routerHistory: RouterDecision[];
  spiderfootConfig: SpiderFootConnectionConfig;
  candidateQueue: CandidateEntry[];
  // ARTEX task the enforcer keeps in sync (set at runtime by the operator; overrides ARTEX_ENFORCER_TASK_ID).
  enforcerTaskId?: string;
  // OPSEC review (plan, leakage findings, resolutions). Gate-3 signing requires it complete.
  opsec?: OpsecReview;
  // ARTEX steering: guardrail events, applied course corrections, operator profile.
  steering?: SteeringState;
  // Intel cycle with ANTEX and GTFO: drafts sent, drafts waiting for review.
  tradecraft?: TradecraftState;
  // LLM refusal-fallback through artex-private.
  fallback?: FallbackState;
  // Egress Router: service-to-network-path association + rotation.
  egressRouter?: EgressRouterState;
  // SpiderFoot scan plans (Phase 3).
  scanPlans?: ScanPlan[];
  // Post-attack enrichment requests.
  enrichmentRequests?: EnrichmentRequest[];
}

export const AUDIT_GENESIS_HASH = "GENESIS";

export function computeAuditEntryHash(
  entry: Omit<AuditEvent, "entryHash">
): string {
  const canonical = {
    prevHash: entry.prevHash ?? AUDIT_GENESIS_HASH,
    id: entry.id,
    timestamp: entry.timestamp,
    category: entry.category,
    action: entry.action,
    actor: entry.actor,
    outcome: entry.outcome,
    summary: entry.summary,
    details: entry.details ?? null
  };
  return crypto.createHash("sha256").update(JSON.stringify(canonical), "utf8").digest("hex");
}

export function verifyAuditChain(events: AuditEvent[]): {
  ok: boolean;
  checked: number;
  brokenAtIndex?: number;
  reason?: string;
} {
  let expectedPrev = AUDIT_GENESIS_HASH;
  let chainStarted = false;
  let checked = 0;

  for (let i = 0; i < events.length; i += 1) {
    const ev = events[i];
    if (!ev.entryHash && !ev.prevHash) {
      if (chainStarted) {
        return { ok: false, checked, brokenAtIndex: i, reason: "Missing hash chain fields after chain start" };
      }
      continue;
    }
    chainStarted = true;
    checked += 1;
    if (ev.prevHash !== expectedPrev) {
      return {
        ok: false,
        checked,
        brokenAtIndex: i,
        reason: `prevHash mismatch at index ${i} (expected ${expectedPrev.slice(0, 12)}, got ${String(ev.prevHash).slice(0, 12)})`
      };
    }
    const recomputed = computeAuditEntryHash({
      id: ev.id,
      timestamp: ev.timestamp,
      category: ev.category,
      action: ev.action,
      actor: ev.actor,
      outcome: ev.outcome,
      summary: ev.summary,
      details: ev.details,
      prevHash: ev.prevHash
    });
    if (ev.entryHash !== recomputed) {
      return {
        ok: false,
        checked,
        brokenAtIndex: i,
        reason: `entryHash mismatch at index ${i}`
      };
    }
    expectedPrev = ev.entryHash;
  }

  return { ok: true, checked };
}

export function toEcsEvent(
  ev: AuditEvent,
  meta: { cellId?: string; engagementId?: string } = {}
): Record<string, unknown> {
  return {
    "@timestamp": ev.timestamp,
    ecs: { version: "8.11.0" },
    event: {
      id: ev.id,
      category: [ev.category],
      action: ev.action,
      outcome: ev.outcome === "OK" ? "success" : "failure",
      kind: "event"
    },
    user: { name: ev.actor },
    message: ev.summary,
    artrekha: {
      cell_id: meta.cellId ?? null,
      engagement_id: meta.engagementId ?? null,
      outcome_raw: ev.outcome,
      prev_hash: ev.prevHash ?? null,
      entry_hash: ev.entryHash ?? null,
      ...(ev.details ? { details: ev.details } : {})
    }
  };
}

export class StateStore extends EventEmitter {
  private readonly stateFile: string;
  private readonly auditFile: string;
  private state: PersistedState;
  private auditEvents: AuditEvent[];
  private lastAuditHash: string;

  constructor(dataDir: string, initialState: PersistedState) {
    super();
    fs.mkdirSync(dataDir, { recursive: true });
    this.stateFile = path.join(dataDir, "state.json");
    this.auditFile = path.join(dataDir, "audit.jsonl");

    if (fs.existsSync(this.stateFile)) {
      try {
        const parsed = JSON.parse(fs.readFileSync(this.stateFile, "utf8")) as Partial<PersistedState>;
        this.state = {
          ...initialState,
          ...parsed,
          candidateQueue: Array.isArray(parsed.candidateQueue) ? parsed.candidateQueue : [],
          spiderfootConfig: {
            ...initialState.spiderfootConfig,
            ...(parsed.spiderfootConfig ?? {})
          }
        };
      } catch {
        this.state = initialState;
        this.saveState();
      }
    } else {
      this.state = initialState;
      this.saveState();
    }

    this.auditEvents = this.loadAuditEvents();
    const lastChained = [...this.auditEvents].reverse().find((e) => typeof e.entryHash === "string" && e.entryHash.length > 0);
    this.lastAuditHash = lastChained?.entryHash ?? AUDIT_GENESIS_HASH;
  }

  private loadAuditEvents(): AuditEvent[] {
    if (!fs.existsSync(this.auditFile)) {
      return [];
    }
    const lines = fs
      .readFileSync(this.auditFile, "utf8")
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.length > 0);
    const out: AuditEvent[] = [];
    for (const line of lines) {
      try {
        out.push(JSON.parse(line) as AuditEvent);
      } catch {
        // Ignore corrupted partial line
      }
    }
    return out.slice(-500);
  }

  private saveState(): void {
    const tmpPath = `${this.stateFile}.tmp`;
    fs.writeFileSync(tmpPath, JSON.stringify(this.state, null, 2), "utf8");
    fs.renameSync(tmpPath, this.stateFile);
  }

  public getState(): PersistedState {
    return this.state;
  }

  public updateState(mutator: (draft: PersistedState) => void, eventType = "state_updated"): PersistedState {
    mutator(this.state);
    this.saveState();
    this.emit("change", { type: eventType, timestamp: new Date().toISOString() });
    return this.state;
  }

  public appendAudit(entry: Omit<AuditEvent, "id" | "timestamp" | "prevHash" | "entryHash">): AuditEvent {
    const base: Omit<AuditEvent, "entryHash"> = {
      id: crypto.randomUUID(),
      timestamp: new Date().toISOString(),
      ...entry,
      prevHash: this.lastAuditHash
    };
    const entryHash = computeAuditEntryHash(base);
    const full: AuditEvent = { ...base, entryHash };
    this.lastAuditHash = entryHash;
    this.auditEvents.push(full);
    if (this.auditEvents.length > 500) {
      this.auditEvents = this.auditEvents.slice(-500);
    }
    fs.appendFileSync(this.auditFile, `${JSON.stringify(full)}\n`, "utf8");
    this.emit("audit", full);
    return full;
  }

  public getAuditEvents(limit = 150): AuditEvent[] {
    return this.auditEvents.slice(-limit).reverse();
  }

  public getRawAuditEvents(): AuditEvent[] {
    if (!fs.existsSync(this.auditFile)) {
      return [...this.auditEvents];
    }
    const out: AuditEvent[] = [];
    for (const line of fs.readFileSync(this.auditFile, "utf8").split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      try {
        out.push(JSON.parse(trimmed) as AuditEvent);
      } catch {
        // Skip malformed partial lines
      }
    }
    return out;
  }

  public getRawAuditJsonl(): string {
    if (!fs.existsSync(this.auditFile)) {
      return "";
    }
    return fs.readFileSync(this.auditFile, "utf8");
  }
}
