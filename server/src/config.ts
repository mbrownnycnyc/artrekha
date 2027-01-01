import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { AuthRole, DeploymentTarget, EgressMode, InfraEndpoint, PolicyRenderOptions, UserAgentPolicy } from "./types.js";
import { parseCidrV4, parseIpv4ToInt } from "./engine/scope.js";
import { tlsPathsFromEnv, type TlsPaths } from "./tls.js";

export interface AuthTokenEntry {
  token: string;
  role: AuthRole;
  username: string;
}

export interface AppConfig {
  port: number;
  bindAddr: string;
  // Native HTTPS (ARTREKHA_TLS_CERT / ARTREKHA_TLS_KEY); absent = plain HTTP behind the LAN or a reverse proxy.
  tls?: TlsPaths | null;
  deploymentTarget: DeploymentTarget;
  dockerHost: string;
  k8s: {
    namespace: string;
    apiServer: string;
    bearerToken: string;
    allowInsecureTls: boolean;
  };
  auth: {
    mode: "off" | "token" | "accounts";
    allowUnauthNonLoopback: boolean;
    trustProxyHeaders: boolean;
    tokens: AuthTokenEntry[];
  };
  keysDir: string;
  signingPrivateKeyB64: string | null;
  policyOutputDir: string;
  dataDir: string;
  scopePolicyFile: string;
  webDistDir: string;
  gatewayStatusFile: string;
  // Kubernetes cells: poll the gateway's status over HTTP instead of a shared file.
  gatewayStatusUrl: string;
  // Kubernetes cells: publish the signed bundle to this ConfigMap in K8S_NAMESPACE.
  policyConfigMap: string;
  // First-run setup wizard: auto (until COMPLETE), off (cells, fleet console), reopen.
  setupWizard: { mode: "auto" | "off" | "reopen"; repoRoot: string };
  // Opt-in console features (ARTREKHA_FEATURES, comma list, default empty). "mock" = demo data + MOCK/LIVE toggle.
  features: { mock: boolean };
  engagementTtlMinutes: number;
  runpod: {
    apiBase: string;
    apiKey: string;
    maxHourlyUsd: number;
    maxPods: number;
    autoStopOnLockdown: boolean;
  };
  spiderfoot: {
    mode: "demo" | "external" | "container";
    url: string;
    user: string;
    pass: string;
    allowActive: boolean;
  };
  researchBroker: {
    port: number;
    maxBytes: number;
    timeoutMs: number;
    allowDomains: string[];
    upstreamBridgeUrl: string | null;
  };
  classifierEndpointUrl: string | null;
  // Private LLM settings (for fallback status and health checks).
  privateLlmBaseUrl: string | null;
  privateLlmModel: string | null;
  privateLlmApiKey: string | null;
  policyRender: PolicyRenderOptions;
  cellId: string;
  // Other cell controllers this console aggregates (read-only viewer tokens).
  fleetPeers: Array<{ cellId: string; url: string; token: string }>;
  // Intel cycle: who receives drafts of what is in use here (docs/INTEL-CYCLE.md). Unset: nothing is sent.
  tradecraftPeers?: { antex?: { url: string; token: string }; gtfo?: { url: string; token: string } };
  artexEnforcer: {
    url: string;
    username: string;
    password: string;
    taskId: string;
    intervalMs: number;
    // deny: refuse target requests outside the signed manifest. escalate: leave them for a human in ARTEX.
    unknownTargetAction: "deny" | "escalate";
    removeDriftRows: boolean;
  };
  opsec: {
    // Gate-3 signing requires a complete OPSEC review (default true).
    required: boolean;
    // LiteLLM (OpenAI-compatible) used to draft compensating controls, and to read model routing.
    llmUrl: string;
    llmKey: string;
    llmModel: string;
    // Model alias the cell's ARTEX uses (checked against the plan's data handling).
    cellModelAlias: string;
    // Research broker base URL (its /contract carries the domain allowlist).
    brokerUrl: string;
    // Egress IP the cell's outbound NAT is pinned to (empty = host default).
    egressIp: string;
    // OPSEC T9/T10: attribution hiding and defender evasion at ARTREKHA level.
    egressMode: EgressMode;
    redirectorHost: string;
    userAgentPolicy: UserAgentPolicy;
    customUserAgent: string;
    jitterEnabled: boolean;
    jitterMinMs: number;
    jitterMaxMs: number;
  };
  osintShim: {
    port: number;
    controlPlaneUrl: string;
    submitterToken: string;
    brokerUrl: string;
  };
}

function loadDotEnv(rootDir: string): void {
  const envPath = path.join(rootDir, ".env");
  if (!fs.existsSync(envPath)) {
    return;
  }
  const raw = fs.readFileSync(envPath, "utf8");
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) {
      continue;
    }
    const eq = trimmed.indexOf("=");
    if (eq <= 0) {
      continue;
    }
    const key = trimmed.slice(0, eq).trim();
    let val = trimmed.slice(eq + 1).trim();
    if (
      (val.startsWith("\"") && val.endsWith("\"")) ||
      (val.startsWith("'") && val.endsWith("'"))
    ) {
      val = val.slice(1, -1);
    }
    if (process.env[key] === undefined) {
      process.env[key] = val;
    }
  }
}

export function findWorkspaceRoot(): string {
  const currentFile = fileURLToPath(import.meta.url);
  const serverDir = path.resolve(path.dirname(currentFile), "..");
  const parent = path.resolve(serverDir, "..");
  if (
    fs.existsSync(path.join(parent, "scope.example.yaml")) ||
    fs.existsSync(path.join(parent, "package.json"))
  ) {
    return parent;
  }
  return process.cwd();
}

export function normalizeRole(raw: unknown): AuthRole {
  const roleRaw = String(raw ?? "").trim().toLowerCase();
  return roleRaw === "approver" || roleRaw === "operator" || roleRaw === "submitter"
    ? roleRaw
    : "viewer";
}

// "ip:proto:port:label,..." e.g. "172.31.10.10:tcp:4000:litellm,172.31.20.10:tcp:8792:osint-shim"
export function parseInfraEndpoints(raw: string): InfraEndpoint[] {
  const out: InfraEndpoint[] = [];
  for (const item of raw.split(",").map((s) => s.trim()).filter(Boolean)) {
    const [ip, protoRaw, portRaw, label] = item.split(":");
    const port = Number.parseInt(portRaw ?? "", 10);
    if (parseIpv4ToInt(ip ?? "") === null || !Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error(`Invalid CELL_INFRA_ENDPOINTS entry '${item}' (want ip:proto:port:label)`);
    }
    out.push({ ip, proto: protoRaw === "udp" ? "udp" : "tcp", port, label: (label || "infra").trim() });
  }
  return out;
}

// "cell-02=http://cp-cell-02:8790|viewerToken,cell-03=http://cp-cell-03:8790|tok"
export function tradecraftPeer(prefix: string, env: NodeJS.ProcessEnv): { url: string; token: string } | undefined {
  const url = (env[`${prefix}_URL`] || "").trim().replace(/\/+$/, "");
  const token = (env[`${prefix}_TRADECRAFT_TOKEN`] || "").trim();
  if (!url && !token) return undefined;
  if (!/^https?:\/\//.test(url) || !token) throw new Error(`${prefix}_URL (http or https) and ${prefix}_TRADECRAFT_TOKEN must be set together`);
  return { url, token };
}

export function parseFleetPeers(raw: string): Array<{ cellId: string; url: string; token: string }> {
  return raw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean)
    .map((item) => {
      const eq = item.indexOf("=");
      const cellId = eq > 0 ? item.slice(0, eq).trim() : "";
      const [url, token = ""] = (eq > 0 ? item.slice(eq + 1) : "").split("|");
      if (!cellId || !/^https?:\/\//.test(url ?? "")) {
        throw new Error(`Invalid FLEET_PEERS entry '${item}' (want cellId=http://host:port|token)`);
      }
      return { cellId, url: url.trim().replace(/\/$/, ""), token: token.trim() };
    });
}

export function parseAuthTokensEnv(raw: string): AuthTokenEntry[] {
  const trimmed = raw.trim();
  if (!trimmed) {
    return [];
  }
  if (trimmed.startsWith("[")) {
    const parsed = JSON.parse(trimmed) as Array<{
      token?: string;
      role?: string;
      username?: string;
    }>;
    return parsed
      .filter((p) => p.token && p.role)
      .map((p) => ({
        token: String(p.token),
        role: normalizeRole(p.role),
        username: String(p.username || p.role)
      }));
  }
  const entries: AuthTokenEntry[] = [];
  for (const item of trimmed.split(",")) {
    const parts = item.trim().split(":");
    if (parts.length >= 2 && parts[0]) {
      const role = normalizeRole(parts[1]);
      entries.push({
        token: parts[0].trim(),
        role,
        username: (parts[2] || role).trim()
      });
    }
  }
  return entries;
}

export function assertBindAuthSafe(config: AppConfig): void {
  const loopback = config.bindAddr === "127.0.0.1" || config.bindAddr === "::1" || config.bindAddr === "localhost";
  if (!loopback && config.auth.mode === "off" && !config.auth.allowUnauthNonLoopback) {
    throw new Error(
      `REFUSING UNPROTECTED BIND: CONTROL_PLANE_BIND='${config.bindAddr}' requires ARTREKHA_AUTH_MODE=token (or explicit ARTREKHA_ALLOW_UNAUTH_NONLOOPBACK=true)`
    );
  }
}

export function loadConfig(): AppConfig {
  const workspaceRoot = findWorkspaceRoot();
  loadDotEnv(workspaceRoot);

  const resolveRel = (raw: string | undefined, fallback: string): string => {
    const chosen = raw && raw.trim().length > 0 ? raw.trim() : fallback;
    return path.isAbsolute(chosen) ? chosen : path.resolve(workspaceRoot, chosen);
  };

  const sfModeRaw = (process.env.SPIDERFOOT_MODE || "external").trim().toLowerCase();
  const sfMode =
    sfModeRaw === "demo" || sfModeRaw === "container" ? sfModeRaw : "external";

  const targetRaw = (process.env.DEPLOYMENT_TARGET || "auto").trim().toLowerCase();
  const deploymentTarget: DeploymentTarget =
    targetRaw === "docker" || targetRaw === "kubernetes" ? targetRaw : "auto";

  const allowDomains = (process.env.RESEARCH_BROKER_ALLOW_DOMAINS || "")
    .split(",")
    .map((d) => d.trim().toLowerCase())
    .filter((d) => d.length > 0);

  const upstreamRaw = (process.env.RESEARCH_BROKER_UPSTREAM_URL || "").trim();
  const classifierRaw = (process.env.CLASSIFIER_ENDPOINT_URL || "").trim();
  const signingKeyRaw = (process.env.ARTREKHA_SIGNING_PRIVATE_KEY || "").trim();

  const port = Number.parseInt(process.env.CONTROL_PLANE_PORT || "8790", 10);
  const brokerPort = Number.parseInt(process.env.RESEARCH_BROKER_PORT || "8791", 10);
  const maxBytes = Number.parseInt(
    process.env.RESEARCH_BROKER_MAX_BYTES || String(2 * 1024 * 1024),
    10
  );
  const timeoutMs = Number.parseInt(process.env.RESEARCH_BROKER_TIMEOUT_MS || "15000", 10);
  const ttlMinutes = Number.parseInt(process.env.ENGAGEMENT_TTL_MINUTES || "240", 10);
  const maxHourlyUsd = Number.parseFloat(process.env.RUNPOD_MAX_HOURLY_USD || "3.50");
  const maxPods = Number.parseInt(process.env.RUNPOD_MAX_PODS || "2", 10);

  // RBAC is on by default: local accounts (login, sessions, admin/approver/operator/viewer).
  // "token" = machine/static bearer tokens only; "off" = loopback demo without identities.
  const authModeRaw = (process.env.ARTREKHA_AUTH_MODE || "accounts").trim().toLowerCase();
  const authMode = authModeRaw === "token" || authModeRaw === "off" ? authModeRaw : "accounts";

  return {
    port: Number.isFinite(port) && port > 0 ? port : 8790,
    bindAddr: (process.env.CONTROL_PLANE_BIND || "127.0.0.1").trim(),
    tls: tlsPathsFromEnv(process.env),
    deploymentTarget,
    dockerHost: (process.env.DOCKER_HOST || "").trim(),
    k8s: {
      namespace: (process.env.K8S_NAMESPACE || "artrekha-system").trim(),
      apiServer: (process.env.K8S_API_SERVER || "").trim(),
      bearerToken: (process.env.K8S_BEARER_TOKEN || "").trim(),
      allowInsecureTls: (process.env.K8S_ALLOW_INSECURE_TLS || "false").toLowerCase() === "true"
    },
    auth: {
      mode: authMode,
      allowUnauthNonLoopback:
        (process.env.ARTREKHA_ALLOW_UNAUTH_NONLOOPBACK || "false").toLowerCase() === "true",
      trustProxyHeaders:
        (process.env.ARTREKHA_TRUST_PROXY_HEADERS || "false").toLowerCase() === "true",
      tokens: parseAuthTokensEnv(process.env.ARTREKHA_AUTH_TOKENS || "")
    },
    keysDir: resolveRel(process.env.ARTREKHA_KEYS_DIR, "./runtime/keys"),
    signingPrivateKeyB64: signingKeyRaw.length > 0 ? signingKeyRaw : null,
    policyOutputDir: resolveRel(process.env.POLICY_OUTPUT_DIR, "./runtime/policy"),
    dataDir: resolveRel(process.env.DATA_DIR, "./data"),
    scopePolicyFile: resolveRel(process.env.SCOPE_POLICY_FILE, "./scope.example.yaml"),
    webDistDir: resolveRel(process.env.WEB_DIST_DIR, "./web/dist"),
    gatewayStatusFile: resolveRel(
      process.env.GATEWAY_STATUS_FILE,
      "/var/run/artrekha/gateway-status.json"
    ),
    gatewayStatusUrl: (process.env.GATEWAY_STATUS_URL || "").trim(),
    policyConfigMap: (process.env.POLICY_CONFIGMAP || "").trim(),
    setupWizard: {
      mode: parseWizardMode(process.env.ARTREKHA_SETUP_WIZARD),
      // Container: ARTREKHA_STAGE_DIR is a copy of the deploy tree placed on a bind mount that has
      // the same absolute path on the host, so compose bind-mounts resolve on the Docker host.
      repoRoot: resolveStageDir(process.env.ARTREKHA_STAGE_DIR) ?? workspaceRoot
    },
    features: parseFeatures(process.env.ARTREKHA_FEATURES),
    engagementTtlMinutes: Number.isFinite(ttlMinutes) && ttlMinutes >= 0 ? ttlMinutes : 240,
    runpod: {
      apiBase: (process.env.RUNPOD_API_BASE || "https://api.runpod.io/v2").trim().replace(/\/$/, ""),
      apiKey: (process.env.RUNPOD_API_KEY || "").trim(),
      maxHourlyUsd: Number.isFinite(maxHourlyUsd) && maxHourlyUsd > 0 ? maxHourlyUsd : 3.5,
      maxPods: Number.isFinite(maxPods) && maxPods >= 1 ? maxPods : 2,
      autoStopOnLockdown:
        (process.env.RUNPOD_AUTO_STOP_ON_LOCKDOWN || "true").toLowerCase() !== "false"
    },
    spiderfoot: {
      mode: sfMode,
      url: (process.env.SPIDERFOOT_URL || "").trim(),
      user: (process.env.SPIDERFOOT_USER || "").trim(),
      pass: (process.env.SPIDERFOOT_PASS || "").trim(),
      allowActive: (process.env.SPIDERFOOT_ALLOW_ACTIVE || "false").toLowerCase() === "true"
    },
    researchBroker: {
      port: Number.isFinite(brokerPort) && brokerPort > 0 ? brokerPort : 8791,
      maxBytes: Number.isFinite(maxBytes) && maxBytes > 0 ? maxBytes : 2 * 1024 * 1024,
      timeoutMs: Number.isFinite(timeoutMs) && timeoutMs >= 1000 ? timeoutMs : 15000,
      allowDomains,
      upstreamBridgeUrl: upstreamRaw.length > 0 ? upstreamRaw : null
    },
    classifierEndpointUrl: classifierRaw.length > 0 ? classifierRaw : null,
    privateLlmBaseUrl: (process.env.PRIVATE_LLM_BASE_URL || "").trim().replace(/\/+$/, "") || null,
    privateLlmModel: (process.env.PRIVATE_LLM_MODEL || "").trim() || null,
    privateLlmApiKey: (process.env.PRIVATE_LLM_API_KEY || "").trim() || null,
    policyRender: loadPolicyRenderOptions(),
    cellId: (process.env.CELL_ID || "cell-01").trim(),
    fleetPeers: parseFleetPeers(process.env.FLEET_PEERS || ""),
    tradecraftPeers: {
      antex: tradecraftPeer("ARTREKHA_ANTEX", process.env),
      gtfo: tradecraftPeer("ARTREKHA_GTFO", process.env)
    },
    artexEnforcer: {
      url: (process.env.ARTEX_ENFORCER_URL || "").trim().replace(/\/$/, ""),
      username: (process.env.ARTEX_ENFORCER_USER || "").trim(),
      password: process.env.ARTEX_ENFORCER_PASSWORD || "",
      taskId: (process.env.ARTEX_ENFORCER_TASK_ID || "").trim(),
      intervalMs: Math.max(2000, Number.parseInt(process.env.ARTEX_ENFORCER_INTERVAL_MS || "5000", 10) || 5000),
      unknownTargetAction:
        (process.env.ARTEX_ENFORCER_UNKNOWN_TARGET || "deny").trim().toLowerCase() === "escalate"
          ? "escalate"
          : "deny",
      removeDriftRows: (process.env.ARTEX_ENFORCER_REMOVE_DRIFT || "false").toLowerCase() === "true"
    },
    opsec: {
      required: (process.env.OPSEC_REQUIRED || "true").toLowerCase() !== "false",
      llmUrl: (process.env.OPSEC_LLM_URL || "").trim().replace(/\/$/, ""),
      llmKey: (process.env.OPSEC_LLM_KEY || "").trim(),
      llmModel: (process.env.OPSEC_LLM_MODEL || "artex-fast").trim(),
      cellModelAlias: (process.env.CELL_MODEL_ALIAS || process.env.ARTEX_LLM_MODEL || "artex-worker").trim(),
      brokerUrl: (process.env.OPSEC_BROKER_URL || "").trim().replace(/\/$/, ""),
      egressIp: (process.env.CELL_EGRESS_IP || "").trim(),
      egressMode: parseEgressMode(process.env.CELL_EGRESS_MODE),
      redirectorHost: (process.env.CELL_REDIRECTOR_HOST || "").trim(),
      userAgentPolicy: parseUaPolicy(process.env.CELL_UA_POLICY),
      customUserAgent: (process.env.CELL_CUSTOM_UA || "").trim(),
      jitterEnabled: (process.env.CELL_JITTER_ENABLED || "false").toLowerCase() === "true",
      jitterMinMs: Math.max(0, Number.parseInt(process.env.CELL_JITTER_MIN_MS || "0", 10) || 0),
      jitterMaxMs: Math.max(0, Number.parseInt(process.env.CELL_JITTER_MAX_MS || "0", 10) || 0)
    },
    osintShim: {
      port: Number.parseInt(process.env.OSINT_SHIM_PORT || "8792", 10) || 8792,
      controlPlaneUrl: (process.env.OSINT_SHIM_CONTROL_PLANE_URL || "http://control-plane:8790").trim().replace(/\/$/, ""),
      submitterToken: (process.env.OSINT_SHIM_SUBMITTER_TOKEN || "").trim(),
      brokerUrl: (process.env.OSINT_SHIM_BROKER_URL || "http://research-broker:8791").trim().replace(/\/$/, "")
    }
  };
}

function resolveStageDir(raw: string | undefined): string | null {
  const dir = (raw || "").trim();
  return dir && path.isAbsolute(dir) && fs.existsSync(path.join(dir, "deploy", "iac")) ? dir : null;
}

function loadPolicyRenderOptions(): PolicyRenderOptions {
  const hookMode = (process.env.POLICY_HOOK_MODE || "forward").trim().toLowerCase() === "cell" ? "cell" : "forward";
  const mgmtList = (process.env.CELL_MGMT_CIDR || "172.31.0.0/24")
    .split(",")
    .map((c) => c.trim())
    .filter(Boolean);
  for (const c of mgmtList) {
    if (!parseCidrV4(c)) {
      throw new Error(`Invalid CELL_MGMT_CIDR entry '${c}'`);
    }
  }
  const mgmtCidr = mgmtList.join(", ");
  const mgmtPorts = (process.env.CELL_MGMT_PORTS || "8787")
    .split(",")
    .map((p) => Number.parseInt(p.trim(), 10))
    .filter((p) => Number.isInteger(p) && p > 0 && p < 65536);
  const redirector = parseRedirector(
    parseEgressMode(process.env.CELL_EGRESS_MODE),
    (process.env.CELL_REDIRECTOR_HOST || "").trim()
  );
  return {
    hookMode,
    infraEndpoints: parseInfraEndpoints(process.env.CELL_INFRA_ENDPOINTS || ""),
    mgmtCidr,
    mgmtPorts,
    redirector
  };
}

function parseRedirector(mode: EgressMode, host: string): PolicyRenderOptions["redirector"] {
  if (mode === "direct" || !host) return null;
  const parts = host.split(":");
  const ip = parts[0] ?? "";
  const port = Number.parseInt(parts[1] ?? "1080", 10);
  if (parseIpv4ToInt(ip) === null || !Number.isInteger(port) || port < 1 || port > 65535) return null;
  return { ip, port, proxyPort: 12345 };
}

function parseEgressMode(raw: string | undefined): EgressMode {
  const v = (raw || "direct").trim().toLowerCase();
  return v === "redirector" || v === "proxy-chain" ? v : "direct";
}

function parseUaPolicy(raw: string | undefined): UserAgentPolicy {
  const v = (raw || "default").trim().toLowerCase();
  return v === "mimic-admin" || v === "custom" ? v : "default";
}

// ARTREKHA_FEATURES="mock": the only feature. Unknown names are ignored.
export function parseFeatures(raw: string | undefined): { mock: boolean } {
  const names = (raw || "").split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
  return { mock: names.includes("mock") };
}

export function parseWizardMode(raw: string | undefined): "auto" | "off" | "reopen" {
  const v = (raw || "auto").trim().toLowerCase();
  return v === "off" || v === "false" || v === "0" ? "off" : v === "reopen" ? "reopen" : "auto";
}
