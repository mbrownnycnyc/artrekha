export type Protocol = "tcp" | "udp";
export type DeploymentTarget = "auto" | "docker" | "kubernetes";
// "submitter" is a machine identity (the OSINT/MCP shim used by ARTEX cells). It ranks
// below viewer: it may only POST review-queue candidates and can read nothing else.
export type AuthRole = "submitter" | "viewer" | "operator" | "approver" | "admin";

// "forward": legacy routed sandbox (gateway filters FORWARD).
// "cell": ARTEX shares the gateway network namespace, so its own sockets hit OUTPUT.
export type PolicyHookMode = "forward" | "cell";

export interface InfraEndpoint {
  ip: string;
  proto: Protocol;
  port: number;
  label: string;
}

export interface PolicyRenderOptions {
  hookMode: PolicyHookMode;
  // Fixed non-target services a cell may always reach (LiteLLM, OSINT shim).
  infraEndpoints: InfraEndpoint[];
  // Source CIDR(s), comma-joined, allowed to reach the ARTEX UI/API inside the cell.
  mgmtCidr: string;
  // TCP ports ARTEX listens on inside the cell netns.
  mgmtPorts: number[];
  // OPSEC noise ceiling enforced by the gateway: new connections per target IP (null = none).
  targetRate?: { perSecond: number; burst: number } | null;
  // OPSEC T9: transparent proxy for redirector/proxy-chain egress (null = direct).
  redirector?: { ip: string; port: number; proxyPort: number } | null;
}

export type CandidateKind = "host" | "ip" | "scan_request";
export type CandidateStatus = "PENDING" | "PROMOTED" | "REJECTED";

// A target that is NOT in scope yet. ARTEX agents and SpiderFoot only ever produce these;
// promotion edits the scope draft, which then needs a different approver at Gate 3.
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

export interface L4PortRule {
  proto: Protocol;
  port: number;
}

export interface ScopePolicy {
  engagement_id: string;
  engagement_name: string;
  owner: string;
  signed_by: string;
  deployment_target: DeploymentTarget;
  engagement_ttl_minutes: number;
  l2: {
    enforce_l2: boolean;
    vlan_id: number;
    allowed_src_macs: string[];
  };
  l3: {
    allowed_cidrs: string[];
    excluded_cidrs: string[];
    cdn_quarantine_asns: string[];
    // Opt-in for internal engagements: RFC1918 CIDRs (/24 or narrower, also inside allowed_cidrs)
    // that may be targets. Absent unless set, so existing scope hashes do not change.
    private_target_cidrs?: string[];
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

export interface SpiderFootRawEvent {
  id?: string;
  scanId?: string;
  module: string;
  type: string;
  data: string;
  source?: string;
  fp?: number;
  lastSeen?: string;
  host?: string;
  ip?: string;
  asn?: string;
  org?: string;
  port?: number;
  proto?: Protocol;
}

export type AssetKind = "domain" | "subdomain" | "ip" | "service" | "email";
export type Gate1Status = "IN_SCOPE" | "QUARANTINED";
export type AssetStatus = "ELIGIBLE" | "WARN_NEEDS_REVIEW" | "QUARANTINED";

export interface CanonicalAsset {
  id: string;
  kind: AssetKind;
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
  gate1Status: Gate1Status;
  gate1Reasons: string[];
  gate2Status: AssetStatus;
  gate2Reasons: string[];
  finalStatus: AssetStatus;
  warnAcknowledged: boolean;
  // Extended fields from SpiderFoot tool-call enrichment (Phase 3).
  technologies?: string[];
  emailAddresses?: string[];
  certificates?: Array<{ issuer: string; expiry: string; san: string[] }>;
  httpHeaders?: Record<string, string>;
  linkedAssets?: string[];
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
  approverSignatureB64?: string;
  approverKeyFingerprint?: string;
  rulesText: string;
  endpoints: ApprovedL4Endpoint[];
  l2Signature: string;
  approvedBy?: string;
  rationale?: string;
  appliedAt: string;
  expiresAt?: string;
  engagementId: string;
  // Hash of the OPSEC review the approver signed against.
  opsecHash?: string;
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

export interface ResearchContract {
  agentPattern: "argus-egress-rail";
  allowedSchemes: ["https"];
  allowedPorts: [443];
  allowedMethods: ["GET", "HEAD"];
  maxRedirects: 3;
  maxBytes: number;
  timeoutMs: number;
  allowedContentTypes: string[];
  credentialsAllowed: false;
  ssrfBlocksPrivateAndMetadata: true;
  allowDomains: string[];
  upstreamBridgeUrl: string | null;
}

export interface ResearchFetchRequest {
  url: string;
  method?: "GET" | "HEAD";
  requester?: string;
  purpose?: string;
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
  targetKind: "docker" | "kubernetes" | "none";
  runtimeMode: "docker" | "kubernetes" | "disconnected";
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

export type RouterChoice =
  | "deterministic_osint"
  | "public_research_broker"
  | "fast_summary_tier"
  | "deep_analysis_tier"
  | "human_review"
  | "policy_block";

export interface RouterDecision {
  requestId: string;
  timestamp: string;
  promptSummary: string;
  targetHint?: string;
  noulUnsafeOrOutOfScope: boolean;
  choice: RouterChoice;
  confidence: number;
  failClosed: boolean;
  reasonCode: string;
  rationale: string;
  classifierSource: "local_policy_classifier" | "external_endpoint";
}

export interface AuditEvent {
  id: string;
  timestamp: string;
  category:
    | "scope"
    | "opsec"
    | "spiderfoot"
    | "gates"
    | "nftables"
    | "research"
    | "container"
    | "router"
    | "runpod"
    | "auth"
    | "k8s"
    | "review"
    | "fleet"
    | "vcs"
    | "steering";
  action: string;
  actor: string;
  outcome: "OK" | "WARN" | "BLOCKED" | "ERROR";
  summary: string;
  details?: Record<string, unknown>;
  prevHash?: string;
  entryHash?: string;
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

// ---------------------------------------------------------------------------
// OPSEC review: plan, leakage checks, and how each finding was resolved
// ---------------------------------------------------------------------------

export type NoiseProfile = "off" | "quiet" | "balanced" | "aggressive";

export type EgressMode = "direct" | "redirector" | "proxy-chain";
export type UserAgentPolicy = "default" | "mimic-admin" | "custom";
export type TempoProfile = "normal" | "office-hours" | "slow-drip";

export interface OpsecPlan {
  // How the client's defenders know about the test.
  deconfliction: "notified" | "trusted-agent" | "blind";
  clientContact: string;
  emergencyContact: string;
  trustedAgent: string;
  // Source IPs the client was told to expect (declared in the RoE).
  declaredEgressIps: string[];
  noiseProfile: NoiseProfile;
  // provider: tool output may go to the model provider. self-hosted: only to a private model.
  dataHandling: "provider" | "self-hosted";
  retentionDays: number;
  // allowed: SpiderFoot passive modules may query third-party APIs. minimise: avoid them.
  osintThirdParty: "allowed" | "minimise";

  // --- OPSEC: attribution hiding (T9, ARTREKHA infrastructure) ---
  egressMode: EgressMode;
  redirectorHost: string;
  infraHygiene: boolean;
  whoisPrivacy: boolean;
  minDomainAgeDays: number;
  // --- OPSEC: defender evasion (T10, ARTREKHA infrastructure) ---
  userAgentPolicy: UserAgentPolicy;
  customUserAgent: string;
  jitterEnabled: boolean;
  jitterMinMs: number;
  jitterMaxMs: number;
  tempoProfile: TempoProfile;
  defenderMonitoring: boolean;

  // --- Supply chain: the reviewed ARTEX build a cell is pinned to (N9). artexCommit is recorded in
  // the signed plan and checked against the reviewed set (engine/artexProvenance.ts). ---
  artexRepo: string;
  artexCommit: string;

  updatedBy: string;
  updatedAt: string;
}

export type OpsecCheckStatus = "pass" | "warn" | "fail";

export interface OpsecResolution {
  kind: "control" | "accepted";
  text: string;
  // control: drafted by the LLM or written by the operator; applied once someone confirms it is in place.
  source: "llm" | "operator";
  applied: boolean;
  by: string;
  at: string;
}

export interface OpsecFinding {
  id: string;
  title: string;
  severity: "high" | "medium" | "low";
  status: OpsecCheckStatus;
  detail: string;
  evidence: string;
  suggestedControls: string[];
  // Drafted by the LLM on request; the operator still chooses, edits and applies.
  draftedControls: string[];
  resolution: OpsecResolution | null;
}

export interface OpsecReview {
  plan: OpsecPlan | null;
  findings: OpsecFinding[];
  checkedAt: string | null;
  // True when every non-pass finding has an applied control or an accepted risk.
  complete: boolean;
  // sha256 over plan + findings + resolutions; recorded with the Gate-3 signature.
  hash: string;
}

// ---------------------------------------------------------------------------
// LLM Fallback: refusal-retry through artex-private
// ---------------------------------------------------------------------------

export interface FallbackEvent {
  id: string;
  at: string;
  cell: string;
  originalModel: string;
  fallbackModel: string;
  reason: string;
  outcome: "success" | "refused" | "error";
  latencyMs: number;
}

export interface FallbackStatus {
  enabled: boolean;
  healthy: boolean;
  lastCheckedAt: string | null;
  baseUrl: string;
  model: string;
  recentEvents: FallbackEvent[];
  totalFallbacks: number;
  totalSuccess: number;
  totalRefused: number;
}

// ---------------------------------------------------------------------------
// Egress Router: service-to-network-path association + rotation
// ---------------------------------------------------------------------------

export type EgressPathType = "direct" | "vpn" | "tor" | "i2p" | "lokinet" | "mixnet" | "socks-proxy";

export type StrategyMode = "single" | "round-robin" | "waterfall" | "random" | "timed-rotate";

export interface EgressPath {
  id: string;
  type: EgressPathType;
  label: string;
  // Connection details vary by type.
  vpn?: { provider: string; region: string; wireguardConfig: string };
  tor?: { socksPort: number; controlPort: number; exitCountry?: string };
  socks?: { host: string; port: number; authUser?: string };
  i2p?: { socksPort: number; outproxy?: string };
  lokinet?: { exitNode?: string; mode: "socks" | "tun" };
  mixnet?: { nymClientAddr: string; provider: string };
  // Health check: path is marked unhealthy when this fails.
  healthCheck: { method: "tcp" | "http"; target: string; intervalSec: number };
  healthy: boolean;
  lastHealthAt: string | null;
  // Assigned redsocks port inside the cell-gateway netns.
  redsocksPort?: number;
}

export interface PathStrategy {
  id: string;
  name: string;
  mode: StrategyMode;
  // Ordered EgressPath ids. Waterfall: first healthy wins. Round-robin: iterate.
  paths: string[];
  // Requests (round-robin) or seconds (timed-rotate) before switching.
  rotateAfter?: number;
}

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
  | "hexstrike"
  | "*";

export interface ServiceBinding {
  service: ServiceName;
  strategyId: string;
}

export interface EgressRouterState {
  paths: EgressPath[];
  strategies: PathStrategy[];
  bindings: ServiceBinding[];
  // The active path each service is currently using (set by the rotator).
  activePaths: Record<string, string>;
  // Incremented on every configuration change; included in the signed policy.
  revision: number;
  updatedAt: string;
  updatedBy: string;
  // The last revision that was signed off (approved) by an approver.
  signedRevision: number;
  // Snapshot of the state at the moment it was last signed off.
  signedSnapshot: EgressSignedSnapshot | null;
}

export interface EgressSignedSnapshot {
  revision: number;
  paths: EgressPath[];
  strategies: PathStrategy[];
  bindings: ServiceBinding[];
  signedAt: string;
  signedBy: string;
  nftRules: string;
  composeOverlay: string;
}

// ---------------------------------------------------------------------------
// SpiderFoot scan planner
// ---------------------------------------------------------------------------

export interface ScanPlanModule {
  id: string;
  label: string;
  passive: boolean;
  requiresApiKey: boolean;
  apiKeyName?: string;
  estimatedMinutes: number;
}

export interface ScanPlan {
  id: string;
  target: string;
  modules: ScanPlanModule[];
  estimatedMinutes: number;
  noiseLevel: "zero" | "low";
  status: "draft" | "approved" | "running" | "complete" | "failed";
  createdAt: string;
  approvedBy?: string;
  approvedAt?: string;
  scanId?: string;
}

export interface EnrichmentRequest {
  id: string;
  source: "artex-report" | "operator";
  newTargets: string[];
  scopeChecked: boolean;
  status: "pending" | "approved" | "running" | "complete";
  createdAt: string;
  approvedBy?: string;
}