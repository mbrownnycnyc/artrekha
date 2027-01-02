export type Protocol = "tcp" | "udp";
export type DeploymentTarget = "auto" | "docker" | "kubernetes";
export type AuthRole = "submitter" | "viewer" | "operator" | "approver" | "admin";

export type CandidateKind = "host" | "ip" | "scan_request";
export type CandidateStatus = "PENDING" | "PROMOTED" | "REJECTED";

export interface CandidateEntry {
  id: string;
  kind: CandidateKind;
  value: string;
  reason: string;
  source: "artex-agent" | "spiderfoot" | "operator";
  cellId?: string;
  taskId?: string;
  submittedBy: string;
  submittedAt: string;
  status: CandidateStatus;
  decidedBy?: string;
  decidedAt?: string;
  decisionNote?: string;
}

export interface EnforcerDecisionRecord {
  pendingId: number;
  taskId: string | null;
  toolName: string;
  hosts: string[];
  decision: "allowed" | "denied" | "escalated";
  reason: string;
  at: string;
}

export interface EnforcerStatus {
  configured: boolean;
  cellId: string;
  artexUrl: string;
  taskId: string;
  connected: boolean;
  lastSyncAt?: string;
  lastError?: string;
  approvedHostCount: number;
  scopeRowsPushed: number;
  driftRows: Array<{ id: number; kind: string; value: string; source: string }>;
  recentDecisions: EnforcerDecisionRecord[];
}

export type GateStatusCode = "PASS" | "WARN" | "BLOCKED" | "PENDING_SIGNOFF" | "IDLE";

export interface FleetCellSummary {
  // OPSEC review status (open = findings without an applied control or accepted risk; -1 = no review).
  opsec?: { complete: boolean; open: number };
  cellId: string;
  reachable: boolean;
  local?: boolean;
  error?: string;
  engagementId?: string;
  engagementName?: string;
  hookMode?: "forward" | "cell";
  policy?: {
    status: "LOCKDOWN" | "ENFORCING" | "UNAPPLIED";
    sha256: string;
    endpoints: number;
    approvedBy: string | null;
    expiresAt: string | null;
  };
  gateway?: { state: string; sha256: string; detail: string; updatedAt: string } | null;
  gateStatus?: { g1: GateStatusCode; g2: GateStatusCode; g3: GateStatusCode; g4: GateStatusCode } | null;
  pendingCandidates?: number;
  enforcer?: EnforcerStatus | null;
}

export interface L4PortRule {
  proto: Protocol;
  port: number;
}

export interface ScopePolicy {
  engagement_id: string;
  engagement_name: string;
  owner: string;
  signed_by: string;
  deployment_target?: DeploymentTarget;
  engagement_ttl_minutes?: number;
  l2: {
    enforce_l2: boolean;
    vlan_id: number;
    allowed_src_macs: string[];
  };
  l3: {
    allowed_cidrs: string[];
    excluded_cidrs: string[];
    private_target_cidrs?: string[];
    cdn_quarantine_asns: string[];
  };
  l4: {
    allowed_ports: L4PortRule[];
  };
  allowed_domains: string[];
  excluded_domains: string[];
  gates: {
    min_sources: number;
    max_stale_days: number;
    max_manifest_tokens: number;
    require_human_signoff: boolean;
    quarantine_shared_cdn: boolean;
  };
}

export interface CanonicalAsset {
  id: string;
  kind: string;
  value: string;
  resolvedIps: string[];
  domains: string[];
  ports: L4PortRule[];
  asn?: string;
  org?: string;
  sources: string[];
  eventTypes: string[];
  eventCount: number;
  fpCount: number;
  firstSeen: string;
  lastSeen: string;
  ageDays: number;
  gate1Status: "IN_SCOPE" | "QUARANTINED";
  gate1Reasons: string[];
  gate2Status: "ELIGIBLE" | "WARN_NEEDS_REVIEW" | "QUARANTINED";
  gate2Reasons: string[];
  finalStatus: "ELIGIBLE" | "WARN_NEEDS_REVIEW" | "QUARANTINED";
  warnAcknowledged: boolean;
}

export interface IngestionReport {
  sourceMode: "demo" | "upload" | "external";
  scanId: string;
  ingestedAt: string;
  rawEventCount: number;
  strippedBlobCount: number;
  deduplicatedAssetCount: number;
  rawBytes: number;
  estimatedRawTokens: number;
  canonicalBytes: number;
  estimatedCanonicalTokens: number;
  tokenReductionPct: number;
  modulesUsed: string[];
}

export interface ApprovedL4Endpoint {
  ip: string;
  proto: Protocol;
  port: number;
  domain?: string;
  assetId: string;
}

export interface NftablesDiff {
  added: ApprovedL4Endpoint[];
  removed: ApprovedL4Endpoint[];
  unchangedCount: number;
  l2Changed: boolean;
  summary: string;
}

export interface PolicySnapshot {
  status: "LOCKDOWN" | "ENFORCING" | "UNAPPLIED";
  sha256: string;
  signatureB64?: string;
  signingKeyFingerprint?: string;
  rulesText: string;
  endpoints: ApprovedL4Endpoint[];
  l2Signature: string;
  approvedBy?: string;
  rationale?: string;
  appliedAt: string;
  expiresAt?: string;
  engagementId: string;
}

export interface DeploymentArtifacts {
  nftablesConf: string;
  nftablesSha256: string;
  nftablesSigB64: string;
  publicKeyPem: string;
  scopedDnsConf: string;
  k8sNetworkPolicyYaml: string;
  ciliumNetworkPolicyYaml: string;
}

export interface CanonicalManifest {
  schemaVersion: "1.0";
  engagementId: string;
  generatedAt: string;
  policySha256: string;
  manifestSha256: string;
  estimatedTokens: number;
  tokenBudget: number;
  truncated: boolean;
  counts: {
    totalDiscovered: number;
    approved: number;
    warnPending: number;
    quarantined: number;
  };
  approvedAssets: Array<{
    id: string;
    kind: string;
    value: string;
    ips: string[];
    ports: string[];
    sources: number;
    ageDays: number;
  }>;
  quarantinedSummary: Array<{
    id: string;
    value: string;
    reasons: string[];
  }>;
}

export type GateStageStatus = "PASS" | "WARN" | "BLOCKED" | "PENDING_SIGNOFF" | "IDLE";

export interface GateEvaluationResult {
  evaluatedAt: string;
  scopeHash: string;
  gate1: {
    status: GateStageStatus;
    inScopeCount: number;
    quarantinedCount: number;
    reasonCounts: Record<string, number>;
  };
  gate2: {
    status: GateStageStatus;
    eligibleCount: number;
    warnCount: number;
    quarantinedCount: number;
    staleCount: number;
    fpCount: number;
  };
  gate3: {
    status: GateStageStatus;
    requiresHumanSignoff: boolean;
    signoffCompleted: boolean;
    candidatePolicyHash: string;
    candidateRulesText: string;
    candidateEndpoints: ApprovedL4Endpoint[];
    candidateL2Signature: string;
    diff: NftablesDiff;
    approvedBy?: string;
    approvedAt?: string;
    rationale?: string;
  };
  gate4: {
    status: GateStageStatus;
    manifest: CanonicalManifest;
  };
  assets: CanonicalAsset[];
}

export interface ContainerInventoryItem {
  id: string;
  name: string;
  role: string;
  zone: string;
  image: string;
  state: "running" | "stopped" | "paused" | "missing";
  statusText: string;
  networks: string[];
  ports: string[];
  hardening: {
    readOnlyRootfs: boolean;
    capDropAll: boolean;
    noNewPrivileges: boolean;
    memoryLimit?: string;
    cpus?: string;
  };
  uptimeSeconds?: number;
}

export interface NetworkInventoryItem {
  id: string;
  name: string;
  driver: string;
  internal: boolean;
  subnet: string;
  attachedContainers: string[];
  role: string;
}

export interface InventorySnapshot {
  targetKind: "docker" | "kubernetes" | "none" | "mock";
  runtimeMode: "docker" | "kubernetes" | "disconnected" | "mock";
  dockerSocketReachable: boolean;
  k8sReachable?: boolean;
  k8sNamespace?: string;
  dockerMessage: string;
  checkedAt: string;
  containers: ContainerInventoryItem[];
  networks: NetworkInventoryItem[];
  gatewayStatus?: {
    state: string;
    sha256: string;
    detail: string;
    updatedAt: string;
  };
}

export interface ResearchContract {
  agentPattern: string;
  allowedSchemes: string[];
  allowedPorts: number[];
  allowedMethods: string[];
  maxRedirects: number;
  maxBytes: number;
  timeoutMs: number;
  allowedContentTypes: string[];
  credentialsAllowed: boolean;
  ssrfBlocksPrivateAndMetadata: boolean;
  allowDomains: string[];
  upstreamBridgeUrl: string | null;
}

export interface ResearchAuditEntry {
  id: string;
  timestamp: string;
  requester: string;
  purpose: string;
  method: string;
  requestedUrl: string;
  finalUrl?: string;
  resolvedIp?: string;
  decision: "ALLOWED" | "BLOCKED";
  reasonCode: string;
  detail: string;
  httpStatus?: number;
  contentType?: string;
  bytesRead?: number;
  durationMs: number;
  extractedPreview?: string;
}

export interface RouterDecision {
  requestId: string;
  timestamp: string;
  promptSummary: string;
  targetHint?: string;
  noulUnsafeOrOutOfScope: boolean;
  choice: string;
  confidence: number;
  failClosed: boolean;
  reasonCode: string;
  rationale: string;
  classifierSource: string;
}

export interface AuditEvent {
  id: string;
  timestamp: string;
  category: string;
  action: string;
  actor: string;
  outcome: "OK" | "WARN" | "BLOCKED" | "ERROR";
  summary: string;
}

export interface SpiderFootConnectionConfig {
  mode: "demo" | "external" | "container";
  url: string;
  allowActive: boolean;
  configuredCredentials: boolean;
}

export interface AuthIdentity {
  username: string;
  role: AuthRole;
  authMode: "off" | "token" | "accounts";
  source: string;
}

export type RunPodLifecycleStatus =
  | "PROVISIONING"
  | "STARTING"
  | "RUNNING"
  | "EXITED"
  | "ERROR"
  | "TERMINATED";

export type RunPodActionName = "start" | "stop" | "restart" | "terminate";

export interface RunPodModelPreset {
  id: string;
  modelId: string;
  label: string;
  image: string;
  recommendedGpuId: string;
  estimatedHourlyUsd: number;
  maxModelLen: number;
  aligned: true;
}

export interface RunPodPod {
  id: string;
  name: string;
  status: RunPodLifecycleStatus;
  actions: RunPodActionName[];
  image: string;
  cloud: "SECURE" | "COMMUNITY";
  dataCenterId: string | null;
  cost: number;
  gpu: {
    id: string;
    count: number;
    vcpuCount?: number;
    memory?: number;
  } | null;
  createdAt: string;
  startedAt: string | null;
}

export interface RunPodBillingSummary {
  totalAmount: number;
  gpuAmount: number;
  cpuAmount: number;
  diskAmount: number;
  recordCount: number;
}

export interface RunPodStatusResponse {
  connected: boolean;
  apiBase: string;
  message: string;
  maxHourlyUsd: number;
  maxPods: number;
  activeHourlyUsd: number;
  runningCount: number;
  pods: RunPodPod[];
  billing: RunPodBillingSummary | null;
  allowedPresets: RunPodModelPreset[];
}

export interface RunPodProvisionRequest {
  name: string;
  presetId?: string;
  modelId?: string;
  image?: string;
  gpuTypeId?: string;
  gpuCount?: number;
  cloud?: "SECURE" | "COMMUNITY";
  diskGb?: number;
  volumeGb?: number;
  extraArgs?: string;
  dryRun?: boolean;
}

// ---- OPSEC review (mirrors server/src/types.ts) ----
export type NoiseProfile = "off" | "quiet" | "balanced" | "aggressive";
export type EgressMode = "direct" | "redirector" | "proxy-chain";
export type UserAgentPolicy = "default" | "mimic-admin" | "custom";
export type TempoProfile = "normal" | "office-hours" | "slow-drip";

export interface OpsecPlan {
  deconfliction: "notified" | "trusted-agent" | "blind";
  clientContact: string;
  emergencyContact: string;
  trustedAgent: string;
  declaredEgressIps: string[];
  noiseProfile: NoiseProfile;
  dataHandling: "provider" | "self-hosted";
  retentionDays: number;
  osintThirdParty: "allowed" | "minimise";
  egressMode: EgressMode;
  redirectorHost: string;
  infraHygiene: boolean;
  whoisPrivacy: boolean;
  minDomainAgeDays: number;
  userAgentPolicy: UserAgentPolicy;
  customUserAgent: string;
  jitterEnabled: boolean;
  jitterMinMs: number;
  jitterMaxMs: number;
  tempoProfile: TempoProfile;
  defenderMonitoring: boolean;
  // The reviewed ARTEX build the cell is pinned to (filled by the server from the reviewed default
  // when a plan does not name one).
  artexRepo?: string;
  artexCommit?: string;
  updatedBy: string;
  updatedAt: string;
}
export interface OpsecResolution {
  kind: "control" | "accepted";
  text: string;
  source: "llm" | "operator";
  applied: boolean;
  by: string;
  at: string;
}
export interface OpsecFinding {
  id: string;
  title: string;
  severity: "high" | "medium" | "low";
  status: "pass" | "warn" | "fail";
  detail: string;
  evidence: string;
  suggestedControls: string[];
  draftedControls: string[];
  resolution: OpsecResolution | null;
}
export interface OpsecReview {
  plan: OpsecPlan | null;
  findings: OpsecFinding[];
  checkedAt: string | null;
  complete: boolean;
  hash: string;
}
export interface OpsecState {
  review: OpsecReview;
  required: boolean;
  llmConfigured: boolean;
}
// Fleet version control (Fleet > Changes)
export interface VcsDirtyFile { path: string; status: string }
export interface VcsRemoteView {
  url: string;
  pushMode: "manual";
  hasToken: boolean;
  lastPush: { at: string; by: string; ok: boolean; detail: string } | null;
  ahead: number | null;
  behind: number | null;
}
export interface VcsStatus {
  available: boolean;
  reason?: string;
  initialized?: boolean;
  branch?: string;
  head?: string | null;
  shortHead?: string | null;
  dirty?: VcsDirtyFile[];
  applied?: Record<string, string>;
  unapproved?: boolean;
  remote?: VcsRemoteView;
}
export interface VcsApproval { sha: string; approver: string; signed_at: string; signature: string; key_fingerprint: string; verified: boolean }
export type VcsCommitState = "committed" | "approved" | "applied" | "reverted";
export interface VcsCommit {
  sha: string;
  short: string;
  author: string;
  authorEmail: string;
  date: string;
  subject: string;
  body: string;
  files: Array<{ path: string; added: number | null; deleted: number | null }>;
  approval: VcsApproval | null;
  applied: Array<{ tag: string; target: string; n: number }>;
  revertedBy: string | null;
  reverts: string | null;
  state: VcsCommitState;
}
