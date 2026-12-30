import type {
  OpsecPlan,
  OpsecReview,
  OpsecState,
  AuditEvent,
  AuthIdentity,
  CandidateEntry,
  EnforcerStatus,
  FleetCellSummary,
  DeploymentArtifacts,
  GateEvaluationResult,
  IngestionReport,
  InventorySnapshot,
  NftablesDiff,
  PolicySnapshot,
  ResearchAuditEntry,
  ResearchContract,
  RouterDecision,
  RunPodActionName,
  RunPodPod,
  RunPodProvisionRequest,
  RunPodStatusResponse,
  ScopePolicy,
  SpiderFootConnectionConfig,
  VcsApproval,
  VcsCommit,
  VcsRemoteView,
  VcsStatus
} from "./types";

import type { DecisionRow, SpendReport } from "./chartTypes";
import type { DataAdapter, OcDataStatus } from "./shared/AuthUi";

let authBearerToken = "";

export function setApiBearerToken(token: string): void {
  authBearerToken = token.trim();
}

export function getApiBearerToken(): string {
  return authBearerToken;
}

async function apiJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...(authBearerToken ? { Authorization: `Bearer ${authBearerToken}` } : {}),
      ...(init?.headers ?? {})
    }
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw Object.assign(
      new Error((data as { error?: string }).error || `Request failed with HTTP ${res.status}`),
      { status: res.status }
    );
  }
  return data as T;
}

export const opsecApi = {
  get: () => apiJson<OpsecState>("/api/opsec"),
  savePlan: (plan: Omit<OpsecPlan, "updatedBy" | "updatedAt">) => apiJson<{ review: OpsecReview }>("/api/opsec/plan", { method: "PUT", body: JSON.stringify(plan) }),
  check: () => apiJson<{ review: OpsecReview }>("/api/opsec/check", { method: "POST", body: "{}" }),
  suggest: () => apiJson<{ review: OpsecReview }>("/api/opsec/suggest", { method: "POST", body: "{}" }),
  resolve: (id: string, body: { kind: "control" | "accepted" | "clear"; text?: string; applied?: boolean; source?: "llm" | "operator" }) =>
    apiJson<{ review: OpsecReview }>(`/api/opsec/findings/${encodeURIComponent(id)}/resolve`, { method: "POST", body: JSON.stringify(body) })
};

export interface SteeringProfileDto {
  mode: "off" | "audit" | "enforce";
  packs?: string[];
  toolProfiles?: string[];
  registeredFlagSha256: string[];
  pauseOn: string[];
  blockLureSources: boolean;
  injectionPauseThreshold: number;
}

export interface SteeringSnapshot {
  cellId: string;
  enforcerBound: boolean;
  profile: SteeringProfileDto;
  counts: Record<string, number>;
  appliedKeys: string[];
  events: Array<{ cell: string; at: string; direction: "input" | "output"; category: string; sample: string; sampleSha: string; source: string }>;
  actions: Array<{ kind: "constraint" | "intercept_block" | "pause"; key: string; text: string; reason: string; at: string; applied: boolean; error?: string }>;
}

export interface SteeringPack { id: string; title: string; constraints: string[]; active: boolean }

export interface ToolProfileDto {
  tool: string;
  defaultUa: string | null;
  uaPattern: string;
  interactshDomains?: string[];
  defaultRate: { rps: number; concurrency: number } | null;
  stealthRate: { rps: number; concurrency: number };
  detectionSignatures: string[];
  flags: Record<string, string>;
  notes: string;
  constraintText: string | null;
  active: boolean;
}

export const steeringApi = {
  get: () => apiJson<SteeringSnapshot>("/api/steering"),
  setProfile: (profile: SteeringProfileDto) => apiJson<SteeringSnapshot>("/api/steering/profile", { method: "PUT", body: JSON.stringify(profile) }),
  packs: () => apiJson<{ packs: SteeringPack[] }>("/api/steering/packs"),
  toolProfiles: () => apiJson<{ tools: ToolProfileDto[]; goTlsNote: string }>("/api/steering/tool-profiles"),
  applyPacks: () => apiJson<{ actions: unknown[] }>("/api/steering/packs/apply", { method: "POST", body: "{}" }),
  registerFlag: (flag: string) => apiJson<{ sha256: string; registered: number }>("/api/steering/flags", { method: "POST", body: JSON.stringify({ flag }) })
};

export interface ManagedCellInfo {
  cellId: string;
  target: "docker" | "kubernetes";
  deployed: boolean;
  operator: string | null;
  approver: string | null;
  index: number | null;
}

export interface ManagedCellsStatus {
  available: boolean;
  target: "docker" | "kubernetes" | null;
  iac: "tofu" | "terraform" | null;
  cells: ManagedCellInfo[];
  destroying: string[];
}

export interface DestroyCellResult {
  ok: boolean;
  cellId: string;
  target: "docker" | "kubernetes";
  removedVolumes: string[];
  log: string;
  error?: string;
}

// Console accounts (same contract as the ANTEX console). The session cookie is HttpOnly, so the
// browser carries it; the token in the login response is for scripts only and is not stored.
export type AccountRole = "viewer" | "operator" | "approver" | "admin";
export interface AccountUser { username: string; role: AccountRole; created_at: string; created_by: string }
export interface AuthStatus { mode: "off" | "token" | "accounts"; setupNeeded: boolean; loopback: boolean; features: { mock: boolean } }
export const accountsApi = {
  status: () => apiJson<AuthStatus>("/api/auth/status"),
  // setupToken: the one-time token from the container log; not needed from the host itself (loopback).
  setup: (username: string, password: string, setupToken = "") => apiJson<{ ok: true }>("/api/auth/setup", { method: "POST", body: JSON.stringify({ username, password, setupToken }) }),
  login: (username: string, password: string) => apiJson<AuthIdentity>("/api/auth/login", { method: "POST", body: JSON.stringify({ username, password }) }),
  loginToken: (token: string) => apiJson<AuthIdentity>("/api/auth/login", { method: "POST", body: JSON.stringify({ token }) }),
  logout: () => apiJson<{ ok: true }>("/api/auth/logout", { method: "POST", body: "{}" }),
  list: () => apiJson<AccountUser[]>("/api/users"),
  create: (username: string, password: string, role: AccountRole) => apiJson<{ ok: true }>("/api/users", { method: "POST", body: JSON.stringify({ username, password, role }) }),
  setRole: (username: string, role: AccountRole) => apiJson<{ ok: true }>(`/api/users/${encodeURIComponent(username)}/role`, { method: "PUT", body: JSON.stringify({ role }) }),
  remove: (username: string) => apiJson<{ ok: true }>(`/api/users/${encodeURIComponent(username)}`, { method: "DELETE" })
};

// Delete all data (Accounts view, admin). Shared panel: DataSafetyPanel in shared/AuthUi.tsx.
const postJson = <T,>(url: string, body: unknown) => apiJson<T>(url, { method: "POST", body: JSON.stringify(body) });
export const dataApi: DataAdapter = {
  status: () => apiJson<OcDataStatus>("/api/admin/data"),
  wipe: (password: string, confirm: string) => postJson("/api/admin/data/wipe", { password, confirm }),
  restore: (from: string, password: string, confirm: string) => postJson("/api/admin/data/restore", { from, password, confirm }),
  cancel: (password: string) => postJson("/api/admin/data/cancel", { password }),
  deleteBackup: (name: string, password: string) => postJson(`/api/admin/data/backups/${encodeURIComponent(name)}/delete`, { password }),
  ping: () => fetch("/api/auth/status", { credentials: "same-origin" }).then((r) => { if (!r.ok) throw new Error(String(r.status)); })
};

export const api = {
  getWhoami: () => apiJson<AuthIdentity>("/api/auth/whoami"),

  getInventory: () => apiJson<InventorySnapshot>("/api/inventory"),

  controlContainer: (id: string, action: "start" | "stop" | "restart") =>
    apiJson<{ ok: boolean; message: string; inventory: InventorySnapshot }>(
      `/api/inventory/containers/${encodeURIComponent(id)}/${action}`,
      { method: "POST" }
    ),

  controlStack: (action: "up" | "down") =>
    apiJson<{ ok: boolean; message: string; inventory: InventorySnapshot }>(
      `/api/inventory/stack/${action}`,
      { method: "POST" }
    ),

  getScope: () =>
    apiJson<{ scope: ScopePolicy; scopeYaml: string; scopeHash: string }>("/api/scope"),

  updateScopeYaml: (yamlText: string, actor = "operator") =>
    apiJson<{
      scope: ScopePolicy;
      scopeYaml: string;
      scopeHash: string;
      gates: GateEvaluationResult;
    }>("/api/scope", {
      method: "PUT",
      body: JSON.stringify({ yamlText, actor })
    }),

  getGates: () =>
    apiJson<{
      ingestion: IngestionReport | null;
      gates: GateEvaluationResult | null;
      activePolicy: PolicySnapshot;
      spiderfootConfig: SpiderFootConnectionConfig;
    }>("/api/gates"),

  corroborateDns: () =>
    apiJson<{
      checkedAt: string;
      results: Array<{
        assetId: string;
        domain: string;
        passiveIps: string[];
        liveIps: string[];
        matchesPassive: boolean;
        error?: string;
      }>;
    }>("/api/gates/corroborate-dns", { method: "POST" }),

  ingestSpiderFootText: (rawText: string) =>
    apiJson<{ ingestion: IngestionReport; gates: GateEvaluationResult }>(
      "/api/spiderfoot/ingest",
      {
        method: "POST",
        body: JSON.stringify({ rawText, sourceMode: "upload" })
      }
    ),

  connectSpiderFoot: (payload: {
    action: "test" | "pull";
    url: string;
    user: string;
    pass: string;
    scanId?: string;
  }) =>
    apiJson<{
      reachable?: boolean;
      authenticated?: boolean;
      scans?: Array<{ id: string; name: string; target: string; status: string }>;
      error?: string;
      ingestion?: IngestionReport;
      gates?: GateEvaluationResult;
    }>("/api/spiderfoot/connect", {
      method: "POST",
      body: JSON.stringify({ ...payload, allowActive: false })
    }),

  overrideWarnAsset: (assetId: string, acknowledged: boolean) =>
    apiJson<{ gates: GateEvaluationResult }>("/api/gates/override-warn", {
      method: "POST",
      body: JSON.stringify({ assetId, acknowledged, actor: "operator" })
    }),

  approveGate3: (payload: {
    expectedPolicyHash: string;
    approver: string;
    rationale: string;
  }) =>
    apiJson<{
      activePolicy: PolicySnapshot;
      gates: GateEvaluationResult;
      artifacts: DeploymentArtifacts;
      k8sReconciled: boolean;
    }>("/api/gates/approve", {
      method: "POST",
      body: JSON.stringify(payload)
    }),

  getNftables: () =>
    apiJson<{
      activePolicy: PolicySnapshot;
      diff: NftablesDiff | null;
      candidatePolicyHash: string | null;
      candidateRulesText: string | null;
    }>("/api/nftables"),

  getDeploymentArtifacts: () =>
    apiJson<{
      target: string;
      k8sNamespace: string;
      signingKeyFingerprint: string;
      artifacts: DeploymentArtifacts;
    }>("/api/deployment/artifacts"),

  triggerLockdown: (reason = "Emergency lockdown via SPA header") =>
    apiJson<{ activePolicy: PolicySnapshot; gates: GateEvaluationResult }>(
      "/api/nftables/lockdown",
      {
        method: "POST",
        body: JSON.stringify({ actor: "operator", reason })
      }
    ),

  getRunPodStatus: () => apiJson<RunPodStatusResponse>("/api/runpod/status"),

  createRunPodPod: async (
    payload: RunPodProvisionRequest
  ): Promise<{
    ok: boolean;
    validation: {
      ok: boolean;
      httpStatus: number;
      reasonCode: string;
      detail: string;
      estimatedPodHourlyUsd?: number;
      payload?: Record<string, unknown>;
    };
    pod?: RunPodPod | null;
  }> => {
    const res = await fetch("/api/runpod/pods", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...(authBearerToken ? { Authorization: `Bearer ${authBearerToken}` } : {})
      },
      body: JSON.stringify(payload)
    });
    const data = await res.json();
    if (!data.validation && !res.ok) {
      throw new Error(data.error || `RunPod API HTTP ${res.status}`);
    }
    return data;
  },

  triggerRunPodAction: (podId: string, action: RunPodActionName) =>
    apiJson<{ ok: boolean; pod: RunPodPod | null; action: RunPodActionName }>(
      `/api/runpod/pods/${encodeURIComponent(podId)}/action`,
      {
        method: "POST",
        body: JSON.stringify({ action })
      }
    ),

  killAllRunPods: () =>
    apiJson<{ stoppedIds: string[]; errors: string[] }>("/api/runpod/kill-all", {
      method: "POST"
    }),

  getResearchContract: () => apiJson<ResearchContract>("/api/research/contract"),

  getResearchAudit: () =>
    apiJson<{ entries: ResearchAuditEntry[] }>("/api/research/audit"),

  executeResearchFetch: async (payload: {
    url: string;
    method: "GET" | "HEAD";
    requester?: string;
    purpose?: string;
  }): Promise<{ ok: boolean; entry: ResearchAuditEntry }> => {
    const res = await fetch("/api/research/fetch", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...(authBearerToken ? { Authorization: `Bearer ${authBearerToken}` } : {})
      },
      body: JSON.stringify(payload)
    });
    const data = await res.json();
    if (!data.entry) {
      throw new Error(data.error || `Research broker HTTP ${res.status}`);
    }
    return data as { ok: boolean; entry: ResearchAuditEntry };
  },

  getRouterHistory: () =>
    apiJson<{ history: RouterDecision[] }>("/api/router/history"),

  classifyRoute: (prompt: string) =>
    apiJson<{ decision: RouterDecision; history: RouterDecision[] }>(
      "/api/router/classify",
      {
        method: "POST",
        body: JSON.stringify({ prompt })
      }
    ),

  getAudit: (limit = 150) =>
    apiJson<{ events: AuditEvent[] }>(`/api/audit?limit=${limit}`),

  // Read-only chart data (LIVE). Both return an explicit empty result when there is nothing to show.
  getDecisions: (hours = 24) => apiJson<{ cellId: string; hours: number; decisions: DecisionRow[] }>(`/api/fleet/decisions?hours=${hours}`),
  getSpend: (hours = 24) => apiJson<SpendReport>(`/api/fleet/spend?hours=${hours}`),

  getExportBundle: () => apiJson<Record<string, unknown>>("/api/export/bundle"),

  // ---- Fleet / scope lifecycle ----
  getFleetStatus: () => apiJson<{ cells: FleetCellSummary[] }>("/api/fleet/status"),

  getManagedCells: () => apiJson<ManagedCellsStatus>("/api/fleet/managed-cells"),

  destroyCell: (cellId: string, payload: { confirmCellId: string; removeVolumes?: boolean }) =>
    apiJson<DestroyCellResult>(`/api/fleet/cells/${encodeURIComponent(cellId)}/destroy`, {
      method: "POST",
      body: JSON.stringify(payload)
    }),

  getCandidates: () =>
    apiJson<{ candidates: CandidateEntry[]; pendingCount: number }>("/api/review/candidates"),

  decideCandidate: (id: string, action: "promote" | "reject", note: string) =>
    apiJson<{ candidate: CandidateEntry; scopeChanged: boolean; scan: { scanId?: string; error?: string } | null }>(
      `/api/review/candidates/${encodeURIComponent(id)}/decide`,
      { method: "POST", body: JSON.stringify({ action, note }) }
    ),

  getEnforcer: () => apiJson<EnforcerStatus>("/api/fleet/enforcer"),

  syncEnforcer: () => apiJson<EnforcerStatus>("/api/fleet/enforcer/sync", { method: "POST" }),

  startPassiveScan: (target: string) =>
    apiJson<{ scanId: string }>("/api/spiderfoot/scan", { method: "POST", body: JSON.stringify({ target }) })
};

const vcsJson = <T>(method: string, url: string, body?: unknown) => apiJson<T>(url, { method, ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
export const vcsApi = {
  status: () => apiJson<VcsStatus>("/api/vcs/status"),
  log: (limit = 100) => apiJson<{ available: boolean; commits: VcsCommit[] }>(`/api/vcs/log?limit=${limit}`),
  commit: (sha: string) => apiJson<{ commit: VcsCommit | null; diff: string }>(`/api/vcs/commits/${encodeURIComponent(sha)}`),
  diff: () => apiJson<{ available: boolean; diff: string }>("/api/vcs/diff"),
  commitChanges: (message: string) => vcsJson<{ sha: string; short: string }>("POST", "/api/vcs/commit", { message }),
  approve: (sha: string) => vcsJson<VcsApproval>("POST", `/api/vcs/commits/${encodeURIComponent(sha)}/approve`, {}),
  revert: (sha: string) => vcsJson<{ sha: string; short: string }>("POST", `/api/vcs/commits/${encodeURIComponent(sha)}/revert`, {}),
  markApplied: (sha: string, target: string) => vcsJson<{ tag: string; sha: string }>("POST", `/api/vcs/commits/${encodeURIComponent(sha)}/applied`, { target }),
  getRemote: () => apiJson<{ available: boolean } & Partial<VcsRemoteView>>("/api/vcs/remote"),
  setRemote: (body: { url: string; token?: string; clearToken?: boolean }) => vcsJson<{ available: boolean } & Partial<VcsRemoteView>>("PUT", "/api/vcs/remote", body),
  push: () => vcsJson<{ ok: boolean; pushed: number; detail: string }>("POST", "/api/vcs/push", {})
};

// ---------------------------------------------------------------------------
// Egress router
// ---------------------------------------------------------------------------

export type EgressPathType = "direct" | "vpn" | "tor" | "i2p" | "lokinet" | "mixnet" | "socks-proxy";
export type StrategyMode = "single" | "round-robin" | "waterfall" | "random" | "timed-rotate";
export type ServiceName =
  | "nmap"
  | "nuclei"
  | "bbot"
  | "spiderfoot"
  | "curl"
  | "httpx"
  | "ffuf"
  | "gobuster"
  | "artex"
  | "*";

export interface EgressPathDto {
  id: string;
  type: EgressPathType;
  label: string;
  healthy: boolean;
  lastHealthAt: string | null;
  redsocksPort?: number;
  vpn?: { provider: string; region: string; wireguardConfig?: string };
  tor?: { socksPort: number; controlPort?: number; exitCountry?: string };
  socks?: { host: string; port: number; authUser?: string };
  i2p?: { socksPort: number; outproxy?: string };
  lokinet?: { exitNode?: string; mode: "socks" | "tun" };
  mixnet?: { nymClientAddr: string; provider: string };
  healthCheck?: { method?: "tcp" | "http"; target: string; intervalSec?: number };
  // Optional live/demo telemetry fields rendered in the flow designer.
  exitIp?: string;
  country?: string;
  latencyMs?: number;
  requests?: number;
}

export interface PathStrategyDto {
  id: string;
  name: string;
  mode: StrategyMode;
  paths: string[];
  rotateAfter?: number;
}

export interface ServiceBindingDto {
  service: ServiceName;
  strategyId: string;
}

export interface EgressStateDto {
  paths: EgressPathDto[];
  strategies: PathStrategyDto[];
  bindings: ServiceBindingDto[];
  activePaths: Record<string, string>;
  revision: number;
  signedRevision?: number;
  updatedAt?: string;
  nftRulesPreview?: string;
  composePreview?: string;
}

export interface EgressPreviewDto {
  revision: number;
  signedRevision: number;
  unsigned: boolean;
  nftRules: string;
  composeOverlay: string;
}

export interface EgressDiffDto {
  addedPaths: EgressPathDto[];
  removedPaths: EgressPathDto[];
  addedBindings: ServiceBindingDto[];
  removedBindings: ServiceBindingDto[];
  strategyChanges: string[];
  revisionBefore: number;
  revisionAfter: number;
  hasChanges: boolean;
}

export const egressApi = {
  get: () => apiJson<EgressStateDto>("/api/egress"),
  addPath: (body: Record<string, unknown>) =>
    apiJson<{ path: EgressPathDto; warnings: string[] }>("/api/egress/paths", { method: "POST", body: JSON.stringify(body) }),
  removePath: (id: string) =>
    apiJson<{ ok: boolean }>(`/api/egress/paths/${encodeURIComponent(id)}`, { method: "DELETE" }),
  addStrategy: (body: { name: string; mode: StrategyMode; paths: string[]; rotateAfter?: number }) =>
    apiJson<{ strategy: PathStrategyDto }>("/api/egress/strategies", { method: "POST", body: JSON.stringify(body) }),
  updateStrategy: (id: string, body: { name?: string; mode?: StrategyMode; paths?: string[]; rotateAfter?: number }) =>
    apiJson<{ strategy: PathStrategyDto }>(`/api/egress/strategies/${encodeURIComponent(id)}`, { method: "PUT", body: JSON.stringify(body) }),
  removeStrategy: (id: string) =>
    apiJson<{ ok: boolean }>(`/api/egress/strategies/${encodeURIComponent(id)}`, { method: "DELETE" }),
  setBinding: (body: { service: ServiceName; strategyId: string }) =>
    apiJson<{ ok: boolean; warnings: string[] }>("/api/egress/bindings", { method: "POST", body: JSON.stringify(body) }),
  removeBinding: (svc: string) =>
    apiJson<{ ok: boolean }>(`/api/egress/bindings/${encodeURIComponent(svc)}`, { method: "DELETE" }),
  preview: () => apiJson<EgressPreviewDto>("/api/egress/preview"),
  diff: () => apiJson<EgressDiffDto>("/api/egress/diff"),
  signoff: () =>
    apiJson<{ ok: boolean; signedRevision: number; signedAt: string; signedBy: string }>("/api/egress/signoff", { method: "POST" }),
};

// ---------------------------------------------------------------------------
// Recon planner
// ---------------------------------------------------------------------------

export interface ScanPlanModuleDto {
  id: string;
  label: string;
  passive: boolean;
  requiresApiKey: boolean;
  apiKeyName?: string;
  estimatedMinutes: number;
}

export interface ScanPlanDto {
  id: string;
  target: string;
  modules: ScanPlanModuleDto[];
  estimatedMinutes: number;
  noiseLevel?: "zero" | "low";
  status: "draft" | "approved" | "running" | "complete" | "failed";
  createdAt: string;
  approvedBy?: string;
  approvedAt?: string;
  scanId?: string;
}

export interface EnrichmentRequestDto {
  id: string;
  source: "artex-report" | "operator";
  newTargets: string[];
  scopeChecked: boolean;
  status: "pending" | "approved" | "running" | "complete";
  createdAt: string;
  approvedBy?: string;
}

export const reconApi = {
  modules: () => apiJson<{ modules: ScanPlanModuleDto[] }>("/api/recon/modules"),
  plans: () => apiJson<{ plans: ScanPlanDto[] }>("/api/recon/plans"),
  createPlan: (target: string, apiKeys: string[]) =>
    apiJson<{ plan: ScanPlanDto }>("/api/recon/plan", { method: "POST", body: JSON.stringify({ target, apiKeys }) }),
  approvePlan: (id: string) =>
    apiJson<{ ok: boolean }>(`/api/recon/plan/${encodeURIComponent(id)}/approve`, { method: "POST" }),
  runPlan: (id: string) =>
    apiJson<{ scanId: string }>(`/api/recon/plan/${encodeURIComponent(id)}/run`, { method: "POST" }),
  enrichmentRequests: () => apiJson<{ requests: EnrichmentRequestDto[] }>("/api/recon/enrichment"),
  enrich: (hosts: string[], source: "artex-report" | "operator") =>
    apiJson<{ request?: EnrichmentRequestDto; newTargets: string[]; message?: string }>("/api/recon/enrich", { method: "POST", body: JSON.stringify({ hosts, source }) }),
  approveEnrichment: (id: string) =>
    apiJson<{ ok: boolean }>(`/api/recon/enrichment/${encodeURIComponent(id)}/approve`, { method: "POST" }),
};

// ---------------------------------------------------------------------------
// LLM fallback
// ---------------------------------------------------------------------------

export interface FallbackEventDto {
  id: string;
  at: string;
  cell: string;
  originalModel: string;
  fallbackModel: string;
  reason: string;
  outcome: "success" | "refused" | "error";
  latencyMs: number;
}

export interface FallbackStatusDto {
  enabled: boolean;
  healthy: boolean;
  lastCheckedAt: string | null;
  baseUrl: string;
  model: string;
  recentEvents: FallbackEventDto[];
  totalFallbacks: number;
  totalSuccess: number;
  totalRefused: number;
}

export const fallbackApi = {
  status: () => apiJson<FallbackStatusDto>("/api/steering/fallback"),
  health: () => apiJson<FallbackStatusDto>("/api/steering/fallback/health", { method: "POST" }),
  events: (events: unknown[]) =>
    apiJson<{ accepted: number }>("/api/steering/fallback/events", { method: "POST", body: JSON.stringify({ events }) }),
  toggle: (enabled: boolean) =>
    apiJson<FallbackStatusDto>("/api/steering/fallback/toggle", { method: "PUT", body: JSON.stringify({ enabled }) }),
};