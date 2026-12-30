import crypto from "node:crypto";
import type {
  CandidateEntry,
  CandidateKind,
  PolicySnapshot,
  ScopePolicy
} from "../types.js";
import { domainMatchesRule, ipInCidrV4, parseIpv4ToInt } from "./scope.js";

// The review queue is the only door into scope. ARTEX agents (through the OSINT shim)
// and SpiderFoot ingests only ever add CANDIDATES. Promotion edits the scope draft and
// marks the operator as lastScopeModifiedBy, so Gate 3 then needs a different approver.

const HOST_RE = /^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?:\.(?!-)[a-z0-9-]{1,63})*\.[a-z]{2,63}$/;
export const MAX_PENDING_CANDIDATES = 500;

export interface CandidateInput {
  kind: CandidateKind;
  value: string;
  reason: string;
  source: CandidateEntry["source"];
  cellId?: string;
  taskId?: string;
}

export function normalizeHost(raw: string): string {
  return raw.trim().toLowerCase().replace(/\.$/, "");
}

export function validateCandidateInput(raw: unknown): { ok: true; value: CandidateInput } | { ok: false; error: string } {
  const body = (raw ?? {}) as Record<string, unknown>;
  const kind = String(body.kind ?? "").trim() as CandidateKind;
  if (kind !== "host" && kind !== "ip" && kind !== "scan_request") {
    return { ok: false, error: "kind must be host, ip or scan_request" };
  }
  const value = normalizeHost(String(body.value ?? ""));
  const reason = String(body.reason ?? "").trim().slice(0, 500);
  if (reason.length < 5) {
    return { ok: false, error: "reason (min 5 chars) is required for audit" };
  }
  const isIp = parseIpv4ToInt(value) !== null;
  if (kind === "ip" && !isIp) {
    return { ok: false, error: `'${value}' is not an IPv4 address` };
  }
  if (kind === "host" && !HOST_RE.test(value)) {
    return { ok: false, error: `'${value}' is not a valid hostname` };
  }
  if (kind === "scan_request" && !isIp && !HOST_RE.test(value)) {
    return { ok: false, error: `'${value}' is not a valid scan target` };
  }
  const sourceRaw = String(body.source ?? "artex-agent");
  const source: CandidateEntry["source"] =
    sourceRaw === "spiderfoot" || sourceRaw === "operator" ? sourceRaw : "artex-agent";
  const clip = (v: unknown) => (v === undefined || v === null ? undefined : String(v).trim().slice(0, 64) || undefined);
  return { ok: true, value: { kind, value, reason, source, cellId: clip(body.cellId), taskId: clip(body.taskId) } };
}

// Returns the queue with the candidate added, or the existing PENDING entry for the
// same kind+value (agents re-submit the same host many times).
export function submitCandidate(
  queue: CandidateEntry[],
  input: CandidateInput,
  submittedBy: string,
  now = new Date()
): { queue: CandidateEntry[]; entry: CandidateEntry; duplicate: boolean } {
  const existing = queue.find((c) => c.status === "PENDING" && c.kind === input.kind && c.value === input.value);
  if (existing) {
    return { queue, entry: existing, duplicate: true };
  }
  if (queue.filter((c) => c.status === "PENDING").length >= MAX_PENDING_CANDIDATES) {
    throw new Error(`REVIEW_QUEUE_FULL: ${MAX_PENDING_CANDIDATES} candidates already pending`);
  }
  const entry: CandidateEntry = {
    id: crypto.randomUUID(),
    ...input,
    submittedBy,
    submittedAt: now.toISOString(),
    status: "PENDING"
  };
  return { queue: [entry, ...queue].slice(0, 2000), entry, duplicate: false };
}

export function isValueAlreadyInScope(scope: ScopePolicy, kind: CandidateKind, value: string): boolean {
  if (kind === "ip") {
    return scope.l3.allowed_cidrs.some((c) => ipInCidrV4(value, c));
  }
  return scope.allowed_domains.some((rule) => domainMatchesRule(value, rule));
}

// Pure: returns the edited scope draft. Never touches the active (signed) policy.
export function promoteCandidateIntoScope(scope: ScopePolicy, candidate: CandidateEntry): ScopePolicy {
  if (candidate.kind === "scan_request" || isValueAlreadyInScope(scope, candidate.kind, candidate.value)) {
    return scope;
  }
  const next: ScopePolicy = JSON.parse(JSON.stringify(scope)) as ScopePolicy;
  if (candidate.kind === "ip") {
    next.l3.allowed_cidrs = [...next.l3.allowed_cidrs, `${candidate.value}/32`];
  } else {
    next.allowed_domains = [...next.allowed_domains, candidate.value];
  }
  return next;
}

export interface ApprovedTargetSet {
  policySha256: string;
  hosts: Set<string>;
  ips: Set<string>;
  tuples: Set<string>; // "ip|proto|port"
}

// Built ONLY from the signed, ENFORCING policy: this is the same list the gateway loaded.
export function buildApprovedTargetSet(policy: PolicySnapshot): ApprovedTargetSet {
  const set: ApprovedTargetSet = { policySha256: policy.sha256, hosts: new Set(), ips: new Set(), tuples: new Set() };
  if (policy.status !== "ENFORCING") {
    return set;
  }
  for (const ep of policy.endpoints) {
    set.ips.add(ep.ip);
    set.tuples.add(`${ep.ip}|${ep.proto}|${ep.port}`);
    if (ep.domain) {
      set.hosts.add(normalizeHost(ep.domain));
    }
  }
  return set;
}

export function isTargetApproved(target: string, set: ApprovedTargetSet): boolean {
  const t = normalizeHost(target);
  return parseIpv4ToInt(t) !== null ? set.ips.has(t) : set.hosts.has(t);
}
