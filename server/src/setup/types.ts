// First-run setup wizard: types shared by the plan builder, runner and routes.

export type SetupTarget = "docker" | "kubernetes";
export type IacBinary = "terraform" | "tofu";
export type SetupStatus = "UNCONFIGURED" | "IN_PROGRESS" | "COMPLETE" | "SKIPPED";
export type StepStatus = "pending" | "running" | "ok" | "failed";
export type LlmProvider = "anthropic" | "openai" | "openai-compatible";

// What the user types into the wizard. Secrets entered by the user (model API keys,
// SpiderFoot password) are split out into WizardSecrets before anything is persisted.
export interface WizardAnswers {
  target: SetupTarget;
  iac: IacBinary;
  artexSrc: string;
  docker: {
    context: string;
    // Cell network range in CIDR notation (e.g. 10.78.0.0/24). Three consecutive /24 subnets
    // per cell: base (db), base+1 (svc), base+2 (wan). Must not overlap Docker's default pool.
    cellSubnetBase: string;
  };
  kubernetes: {
    kubeconfigPath: string;
    context: string;
    serviceCidr: string;
    storageClass: string;
    imageRegistry: string;
    imageTag: string;
    buildAndPush: boolean;
  };
  // bundled: deploy LiteLLM in the shared stack and configure which provider it proxies to.
  // external: point cells at a LiteLLM the operator already runs (provider/model config lives there).
  models: {
    source: "bundled" | "external";
    // --- external mode: the operator's existing LiteLLM ---
    externalUrl: string;
    // --- bundled mode: which provider does the bundled LiteLLM proxy to? ---
    provider: LlmProvider;
    // Empty = the provider's public endpoint. Required for openai-compatible.
    baseUrl: string;
    // Provider model ids (without a LiteLLM prefix). model is required; planner/fast default to it.
    model: string;
    plannerModel: string;
    fastModel: string;
    // The alias ARTEX tasks use by default.
    workerModel: "artex-planner" | "artex-worker" | "artex-fast" | "artex-private";
    // Optional OpenAI-compatible private model behind the artex-private alias.
    privateModel: string;
    privateBaseUrl: string;
  };
  // Refusal-fallback: when the primary model returns a content-policy refusal, LiteLLM
  // retries through the artex-private endpoint. Only fires on content-policy errors.
  fallback: {
    enabled: boolean;
    // OpenAI-compatible only: vLLM, llama.cpp, etc. Maps to PRIVATE_LLM_*.
    baseUrl: string;
    model: string;
    maxRetries: number;  // 1-3
  };
  // bundled: deploy SpiderFoot in the shared stack. external: use an existing SpiderFoot server at address.
  spiderfoot: { mode: "bundled" | "external"; address: string; adminUser: string };
  // bundled: Tyk and its Redis run in the shared stack. external: an existing Tyk OSS gateway
  // (Docker target only). Cells call it by IP (their firewall is IP-based), ARTREKHA pushes each
  // cell's API definition through its control API, and Tyk reaches the cell's shim on this host.
  tyk: {
    mode: "bundled" | "external";
    // Address cells call: IPv4[:port] with optional http(s):// (port defaults to 8080).
    gatewayAddress: string;
    // Control API base URL, e.g. http://192.0.2.50:9696.
    adminUrl: string;
    // IPv4 of this Docker host as that Tyk reaches it; each cell's shim is published there.
    shimHost: string;
  };
  cell: {
    cellId: string;
    index: number;
    operator: string;
    approver: string;
    llmBudgetUsd: number;
    ttlMinutes: number;
    // Declared source IP for target traffic (Docker SNATs the cell network to it). Empty = host default.
    egressIp: string;
  };
  hexstrike: {
    enabled: boolean;
    image: string;
  };
}

// Secrets live only in DATA_DIR/setup/secrets.json (0600) and the generated tfvars.
export interface WizardSecrets {
  // The key LiteLLM presents to the configured provider (empty when the endpoint needs none).
  modelApiKey: string;
  spiderfootPassword: string;
  privateLlmApiKey: string;
  litellmMasterKey: string;
  litellmDbPassword: string;
  tykGwSecret: string;
  tykRedisPassword: string;
  // The external Tyk's control API secret (entered by the owner; empty with a bundled Tyk).
  tykExternalSecret: string;
  fleetConsoleToken: string;
  cell: {
    artexDbPassword: string;
    artexSecretKey: string;
    artexAdminPassword: string;
    cellLitellmKey: string;
    cellTykKey: string;
    shimCellToken: string;
    submitterToken: string;
    operatorToken: string;
    approverToken: string;
    viewerToken: string;
  };
  pinnedPubkeySha256: string;
  hexstrikeAuthToken: string;
}

export interface PlannedCommand {
  argv: string[];
  // Shown in the preview instead of the real stdin (which may hold secrets).
  stdinPreview?: string;
  stdin?: string;
  // Fill stdin from the outputs of earlier commands in the same step (e.g. a setup token read from logs).
  stdinFromPrevious?: (outputs: string[]) => string;
  timeoutMs: number;
  // verify: the step passes when this command FAILS (proves something is blocked).
  expectFailure?: boolean;
  // Best-effort: log the result but never fail the step. Used for cleanup before a deploy.
  bestEffort?: boolean;
  // Retry until the predicate accepts stdout (e.g. waiting for the gateway to load a signed policy).
  retry?: { attempts: number; delayMs: number; until: (stdout: string) => boolean; describe: string; soft?: boolean };
  // soft retry: after the last attempt, continue with the last output instead of failing.
  label: string;
  // Judge a successful command's output: return a reason to fail, or null. checkDescribe is shown in the preview.
  check?: (stdout: string) => string | null;
  checkDescribe?: string;
}

export interface PlannedFile {
  path: string;
  content: string;
  secret: boolean;
}

export interface PlannedStep {
  id: string;
  title: string;
  description: string;
  // What the user should see happen; rendered in the wizard next to the step.
  expect: string;
  commands: PlannedCommand[];
  files: PlannedFile[];
  // Internal action run after files are written and commands succeed (state updates only).
  internal?: "write-config" | "pin-key" | "record-pubkey";
  env: Record<string, string>;
}

export interface StepResult {
  status: StepStatus;
  startedAt?: string;
  finishedAt?: string;
  log: string;
  previewHash?: string;
  // write-config only: fingerprint of the deploy inputs (compose files, IaC module) it ran with.
  release?: string;
}

export interface SetupState {
  status: SetupStatus;
  answers: WizardAnswers | null;
  steps: Record<string, StepResult>;
  observedPubkeySha256: string;
  updatedAt: string;
  completedAt?: string;
}
