// Client for /api/setup. The setup token lives only in this tab's memory (sessionStorage),
// never in localStorage: closing the tab forgets it.

export type SetupTarget = "docker" | "kubernetes";
export type LlmProvider = "anthropic" | "openai" | "openai-compatible";

export interface SetupAnswers {
  target: SetupTarget;
  iac: "terraform" | "tofu";
  artexSrc: string;
  docker: { context: string; cellSubnetBase: string };
  kubernetes: {
    kubeconfigPath: string;
    context: string;
    serviceCidr: string;
    storageClass: string;
    imageRegistry: string;
    imageTag: string;
    buildAndPush: boolean;
  };
  models: {
    source: "bundled" | "external";
    externalUrl: string;
    provider: LlmProvider;
    baseUrl: string;
    model: string;
    plannerModel: string;
    fastModel: string;
    workerModel: "artex-planner" | "artex-worker" | "artex-fast" | "artex-private";
    privateModel: string;
    privateBaseUrl: string;
  };
  fallback: { enabled: boolean; baseUrl: string; model: string; maxRetries: number };
  spiderfoot: { mode: "bundled" | "external"; address: string; adminUser: string };
  tyk: { mode: "bundled" | "external"; gatewayAddress: string; adminUrl: string; shimHost: string };
  cell: { cellId: string; index: number; operator: string; approver: string; llmBudgetUsd: number; ttlMinutes: number; egressIp: string };
}

export interface SetupStepView {
  id: string;
  title: string;
  description: string;
  expect: string;
  status: "pending" | "running" | "ok" | "failed";
  startedAt?: string;
  finishedAt?: string;
  log: string;
}

export interface SetupHandoff {
  cellId: string;
  consoleUrl: string;
  artexUrl: string;
  operator: { name: string; token: string };
  approver: { name: string; token: string };
  viewerToken: string;
  artexLogin: { username: string; password: string };
}

export interface SetupView {
  mode: string;
  status: "UNCONFIGURED" | "IN_PROGRESS" | "COMPLETE" | "SKIPPED";
  active: boolean;
  answers: SetupAnswers;
  hasModelKey: boolean;
  hasSpiderfootPassword: boolean;
  hasPrivateLlmKey: boolean;
  hasTykAdminSecret?: boolean;
  vaultSecretsVolume: string;
  pinnedPubkeySha256: string;
  observedPubkeySha256: string;
  running: string | null;
  // The deploy inputs changed since 'Write configuration' ran: the steps from there are pending again.
  releaseChanged?: boolean;
  steps: SetupStepView[];
  handoff: SetupHandoff | null;
}

export interface StepPreview {
  id: string;
  title: string;
  description: string;
  expect: string;
  env: Record<string, string>;
  commands: Array<{ label: string; argv: string[]; stdin: string | null; expectFailure: boolean; retry: string | null; check: string | null }>;
  files: Array<{ path: string; content: string }>;
  internal: string | null;
  blockedBy: string | null;
  previewHash: string;
}

export class SetupApiError extends Error {
  constructor(message: string, public readonly status: number, public readonly errors: string[] = []) {
    super(message);
  }
}

const TOKEN_KEY = "artrekha.setupToken";

export function getSetupToken(): string {
  try {
    return sessionStorage.getItem(TOKEN_KEY) ?? "";
  } catch {
    return "";
  }
}

export function setSetupToken(token: string): void {
  try {
    if (token) sessionStorage.setItem(TOKEN_KEY, token);
    else sessionStorage.removeItem(TOKEN_KEY);
  } catch {
    // Private mode: the token stays in memory for this page only.
  }
}

async function call<T>(method: string, url: string, body?: unknown, token = getSetupToken()): Promise<T> {
  const res = await fetch(url, {
    method,
    headers: { "Content-Type": "application/json", ...(token ? { "x-setup-token": token } : {}) },
    body: body === undefined ? undefined : JSON.stringify(body)
  });
  let data: { error?: string; errors?: string[] } & Record<string, unknown> = {};
  try {
    data = await res.json();
  } catch {
    // Non-JSON (e.g. static hosting without the API).
  }
  if (!res.ok) throw new SetupApiError(data.error || `HTTP ${res.status}`, res.status, data.errors ?? []);
  return data as T;
}

export const setupApi = {
  status: () => call<{ mode: string; status: SetupView["status"]; active: boolean; loopback?: boolean; tokenFile?: string | null; hostTokenFile?: string | null; container?: boolean }>("GET", "/api/setup/status"),
  verify: (token: string) => call<{ ok: boolean }>("POST", "/api/setup/verify-token", {}, token),
  state: () => call<SetupView>("GET", "/api/setup/state"),
  saveAnswers: (answers: SetupAnswers, secrets: { modelApiKey?: string; spiderfootPassword?: string; privateLlmApiKey?: string; tykAdminSecret?: string }) =>
    call<SetupView>("PUT", "/api/setup/answers", { answers, secrets }),
  listModels: (provider: LlmProvider, baseUrl: string, apiKey?: string) =>
    call<{ models: string[] }>("POST", "/api/setup/models", { provider, baseUrl, apiKey: apiKey || undefined }),
  preview: (id: string) => call<StepPreview>("GET", `/api/setup/steps/${encodeURIComponent(id)}/preview`),
  run: (id: string, previewHash: string) => call<{ started: string }>("POST", `/api/setup/steps/${encodeURIComponent(id)}/run`, { previewHash }),
  cancel: () => call<{ cancelling: string }>("POST", "/api/setup/cancel", {}),
  complete: () => call<{ status: string }>("POST", "/api/setup/complete", {}),
  skip: () => call<{ status: string }>("POST", "/api/setup/skip", {})
};
