import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { ipInCidrV4, parseCidrV4, parseIpv4ToInt } from "../engine/scope.js";
import { hostBindEnv, hostRootsFromEnv } from "./hostPaths.js";
import type { LlmProvider, PlannedCommand, PlannedFile, PlannedStep, WizardAnswers, WizardSecrets } from "./types.js";

// ---------------------------------------------------------------------------
// LiteLLM provider and SpiderFoot address helpers
// ---------------------------------------------------------------------------

export const LLM_PROVIDERS: readonly LlmProvider[] = ["anthropic", "openai", "openai-compatible"];
export const PROVIDER_DEFAULT_BASE: Record<LlmProvider, string> = {
  anthropic: "https://api.anthropic.com",
  openai: "https://api.openai.com/v1",
  "openai-compatible": ""
};
// The bundled SpiderFoot container's fixed address on the shared research network.
export const BUNDLED_SPIDERFOOT_URL = "http://172.31.20.30:5001";
const MODEL_ID_RE = /^[A-Za-z0-9_.:\/@-]{1,160}$/;

/** Endpoint LiteLLM calls for the provider: the operator's URL, else the provider's public one. */
export function providerBaseUrl(m: WizardAnswers["models"]): string {
  return (m.baseUrl || PROVIDER_DEFAULT_BASE[m.provider]).replace(/\/$/, "");
}

/** LiteLLM model string: the provider route prefix plus the model id (anthropic/<id>, openai/<id>). */
export function litellmModel(provider: LlmProvider, model: string): string {
  const prefix = provider === "anthropic" ? "anthropic/" : "openai/";
  return model.startsWith(prefix) ? model : `${prefix}${model}`;
}

/** Whether the provider requires LiteLLM to authenticate with an API key. */
export function providerNeedsKey(provider: LlmProvider): boolean {
  return provider !== "openai-compatible";
}

/** Normalise a SpiderFoot address (IPv4 or host, optional port and scheme) to a URL; null if invalid. */
export function spiderfootUrlFrom(address: string): string | null {
  const m = /^(?:(https?):\/\/)?([A-Za-z0-9.-]{1,253})(?::(\d{1,5}))?\/?$/.exec(address.trim());
  if (!m) return null;
  const [, scheme = "http", host, portText] = m;
  const port = portText ? Number(portText) : 5001;
  if (port < 1 || port > 65535) return null;
  const dotted = /^[\d.]+$/.test(host);
  if (dotted && parseIpv4ToInt(host) === null) return null;
  if (!dotted && !/^[A-Za-z0-9]([A-Za-z0-9-]{0,62})(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}))*$/.test(host)) return null;
  return `${scheme}://${host}:${port}`;
}

/** SpiderFoot URL the cell control planes use. */
export function spiderfootUrl(a: WizardAnswers): string {
  return a.spiderfoot.mode === "external" ? spiderfootUrlFrom(a.spiderfoot.address) ?? "" : BUNDLED_SPIDERFOOT_URL;
}

// ---------------------------------------------------------------------------
// Tyk (MCP API proxy) helpers
// ---------------------------------------------------------------------------

// The bundled Tyk's fixed address on the shared MCP network.
export const BUNDLED_TYK_IP = "10.77.0.10";
export const BUNDLED_TYK_PORT = 8080;
// With an external Tyk, cell N's MCP shim is published on the host at this port + N.
export const SHIM_PUBLISH_PORT_BASE = 18900;

/** Parse the external Tyk address cells call: IPv4[:port], optional http(s):// scheme. */
export function tykGatewayFrom(address: string): { scheme: "http" | "https"; ip: string; port: number } | null {
  const m = /^(?:(https?):\/\/)?([\d.]+)(?::(\d{1,5}))?\/?$/.exec(address.trim());
  if (!m || parseIpv4ToInt(m[2]) === null) return null;
  const port = m[3] ? Number(m[3]) : BUNDLED_TYK_PORT;
  if (port < 1 || port > 65535) return null;
  return { scheme: (m[1] as "http" | "https" | undefined) ?? "http", ip: m[2], port };
}

/** Base URL cells use for their MCP route (no trailing slash). */
export function tykGatewayBase(a: WizardAnswers): string {
  if (a.tyk.mode !== "external") return `http://${BUNDLED_TYK_IP}:${BUNDLED_TYK_PORT}`;
  const g = tykGatewayFrom(a.tyk.gatewayAddress);
  return g ? `${g.scheme}://${g.ip}:${g.port}` : "";
}

/** Where Tyk reaches this cell's MCP shim. */
export function shimUpstreamUrl(a: WizardAnswers): string {
  return a.tyk.mode === "external"
    ? `http://${a.tyk.shimHost}:${SHIM_PUBLISH_PORT_BASE + a.cell.index}`
    : `http://10.77.2.${a.cell.index}:8792`;
}

/** The per-cell Tyk API definition, from the shipped template. */
export function renderTykApi(template: string, cellId: string, shimUrl: string, shimToken: string): Record<string, unknown> {
  const out = template.split("__CELL_ID__").join(cellId).split("__SHIM_URL__").join(shimUrl).split("__SHIM_TOKEN__").join(shimToken);
  return JSON.parse(out) as Record<string, unknown>;
}

// Compose interpolates $ in env files and treats #, quotes and spaces specially: keep secrets plain.
const ENV_UNSAFE_RE = /[\s$#'"`\\]/;

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

const CELL_ID_RE = /^[a-z0-9][a-z0-9-]{1,30}$/;
const NAME_RE = /^[A-Za-z0-9_.-]{2,40}$/;
const IMAGE_REF_RE = /^[a-z0-9]([a-z0-9._\-/:]{0,200})$/;

export function defaultAnswers(repoRoot: string): WizardAnswers {
  return {
    target: "docker",
    // The container image ships OpenTofu only (ARTREKHA_IAC=tofu); a workstation defaults to terraform.
    iac: process.env.ARTREKHA_IAC === "tofu" ? "tofu" : "terraform",
    // Container: the ARTEX source tree is mounted at /app/artex-src (host path: ARTREKHA_HOST_ARTEX_SRC).
    artexSrc: process.env.ARTREKHA_ARTEX_SRC?.trim() || path.resolve(repoRoot, "..", "ARTEX"),
    docker: { context: "default", cellSubnetBase: "10.78.0.0/24" },
    kubernetes: {
      kubeconfigPath: "",
      context: "",
      serviceCidr: "10.96.0.0/12",
      storageClass: "",
      imageRegistry: "",
      imageTag: "0.1.0",
      buildAndPush: true
    },
    models: { source: "bundled", externalUrl: "", provider: "anthropic", baseUrl: "", model: "", plannerModel: "", fastModel: "", workerModel: "artex-worker", privateModel: "", privateBaseUrl: "" },
    spiderfoot: { mode: "bundled", address: "", adminUser: "sfadmin" },
    tyk: { mode: "bundled", gatewayAddress: "", adminUrl: "", shimHost: "" },
    cell: { cellId: "cell-01", index: 1, operator: "operator", approver: "approver", llmBudgetUsd: 50, ttlMinutes: 240, egressIp: "" },
    fallback: { enabled: false, baseUrl: "", model: "", maxRetries: 2 },
    hexstrike: { enabled: false, image: "ghcr.io/hexstrike/hexstrike-ai:latest" }
  };
}

function migrateCellSubnetBase(raw: string | undefined): string {
  if (!raw) return "10.78.0.0/24";
  if (/^\d{1,3}\.\d{1,3}$/.test(raw)) return `${raw}.0.0/24`;
  return raw;
}

// Answers saved by a wizard from before the LiteLLM provider choice had no provider, model or
// SpiderFoot mode. That version always routed to Anthropic (Sonnet worker, Opus planner, Haiku fast)
// with a bundled SpiderFoot, so fill exactly that in: an upgrade must not change what gets deployed.
export function upgradeAnswers(a: WizardAnswers): WizardAnswers {
  const m = (a.models ?? {}) as Partial<WizardAnswers["models"]>;
  const legacy = !m.provider;
  const sf = (a.spiderfoot ?? {}) as Partial<WizardAnswers["spiderfoot"]>;
  const fb = (a.fallback ?? {}) as Partial<WizardAnswers["fallback"]>;
  const dk = (a.docker ?? {}) as Partial<WizardAnswers["docker"]>;
  const ty = (a.tyk ?? {}) as Partial<WizardAnswers["tyk"]>;
  return {
    ...a,
    docker: { context: dk.context ?? "default", cellSubnetBase: migrateCellSubnetBase(dk.cellSubnetBase) },
    models: {
      source: m.source ?? "bundled",
      externalUrl: m.externalUrl ?? "",
      provider: m.provider ?? "anthropic",
      baseUrl: m.baseUrl ?? "",
      model: m.model ?? (legacy ? "claude-sonnet-5-5" : ""),
      plannerModel: m.plannerModel ?? (legacy ? "claude-opus-5-5" : ""),
      fastModel: m.fastModel ?? (legacy ? "claude-haiku-5-5" : ""),
      workerModel: m.workerModel ?? "artex-worker",
      privateModel: m.privateModel ?? "",
      privateBaseUrl: m.privateBaseUrl ?? ""
    },
    spiderfoot: { mode: sf.mode ?? "bundled", address: sf.address ?? "", adminUser: sf.adminUser ?? "sfadmin" },
    // Before the API proxy choice, Tyk was always bundled.
    tyk: { mode: ty.mode ?? "bundled", gatewayAddress: ty.gatewayAddress ?? "", adminUrl: ty.adminUrl ?? "", shimHost: ty.shimHost ?? "" },
    fallback: { enabled: fb.enabled === true, baseUrl: fb.baseUrl ?? "", model: fb.model ?? "", maxRetries: fb.maxRetries ?? 2 },
    hexstrike: { enabled: (a.hexstrike as Partial<WizardAnswers["hexstrike"]> | undefined)?.enabled === true, image: (a.hexstrike as Partial<WizardAnswers["hexstrike"]> | undefined)?.image ?? "ghcr.io/hexstrike/hexstrike-ai:latest" }
  };
}

const SUBNET_BASE_RE = /^(\d{1,3})\.(\d{1,3})\.0\.0\/24$/;

export function validateCellSubnetBase(base: string): string | null {
  const m = SUBNET_BASE_RE.exec(base);
  if (!m) return "Cell subnet base must be CIDR notation, e.g. 10.78.0.0/24";
  const a = parseInt(m[1], 10);
  const b = parseInt(m[2], 10);
  if (a > 255 || b > 255) return "Octets must be 0-255";
  if (b > 253) return "Second octet must be <= 253 (needs 3 consecutive /24 subnets)";
  // Must be RFC1918.
  const inRfc1918 =
    a === 10 || (a === 172 && b >= 16 && b <= 31);
  if (!inRfc1918) return "Cell subnet base must be in RFC1918 space (10.x, 172.16-31.x)";
  // The three /24 subnets (base, base+1, base+2) must all be RFC1918.
  if (a === 172 && (b + 2) > 31) return "172.x cell subnets need 3 blocks but 172.16-31 is the only private range there";
  // Reject Docker's default pool: 172.17.0.0/12 covers 172.16-31.
  if (a === 172) return "172.16-31.x.x overlaps Docker's default address pool (172.17.0.0/12); use 10.x instead";
  // Reject the MCP/Tyk internal network at 10.77.
  if (a === 10 && (b <= 77 && b + 2 >= 77)) return "10.77.x.x is used by the MCP/Tyk internal network; choose a different base";
  return null;
}

export function cellSubnets(base: string, index: number) {
  const [a, b] = base.replace(/\.0\.0\/24$/, "").split(".").map(Number);
  return {
    dbSubnet: `${a}.${b}.${index}.0/24`,
    dbGwIp: `${a}.${b}.${index}.2`,
    dbIp: `${a}.${b}.${index}.10`,
    svcSubnet: `${a}.${b + 1}.${index}.0/24`,
    svcGwIp: `${a}.${b + 1}.${index}.2`,
    svcCpIp: `${a}.${b + 1}.${index}.20`,
    wanSubnet: `${a}.${b + 2}.${index}.0/24`,
    wanGw: `${a}.${b + 2}.${index}.1`,
    enforcerUrl: `http://${a}.${b + 1}.${index}.2:8787`,
    mgmtCidr: `${a}.${b + 1}.${index}.20/32`,
  };
}

export function validateAnswers(raw: unknown, repoRoot: string): { ok: true; value: WizardAnswers } | { ok: false; errors: string[] } {
  const base = defaultAnswers(repoRoot);
  const src = (raw ?? {}) as Partial<WizardAnswers>;
  const errors: string[] = [];
  const str = (v: unknown, fallback: string) => (typeof v === "string" ? v.trim() : fallback);
  const num = (v: unknown, fallback: number) => (typeof v === "number" && Number.isFinite(v) ? v : fallback);

  const target = src.target === "kubernetes" ? "kubernetes" : src.target === "docker" ? "docker" : null;
  if (!target) errors.push("target must be 'docker' or 'kubernetes'");
  const iac = src.iac === "tofu" ? "tofu" : "terraform";

  const k = { ...base.kubernetes, ...(src.kubernetes ?? {}) };
  const c = { ...base.cell, ...(src.cell ?? {}) };
  const value: WizardAnswers = {
    target: target ?? "docker",
    iac,
    artexSrc: str(src.artexSrc, base.artexSrc),
    docker: { context: str(src.docker?.context, base.docker.context) || "default", cellSubnetBase: migrateCellSubnetBase(str(src.docker?.cellSubnetBase, base.docker.cellSubnetBase)) },
    kubernetes: {
      kubeconfigPath: str(k.kubeconfigPath, ""),
      context: str(k.context, ""),
      serviceCidr: str(k.serviceCidr, base.kubernetes.serviceCidr),
      storageClass: str(k.storageClass, ""),
      imageRegistry: str(k.imageRegistry, "").replace(/\/$/, ""),
      imageTag: str(k.imageTag, base.kubernetes.imageTag),
      buildAndPush: k.buildAndPush !== false
    },
    models: {
      source: src.models?.source === "external" ? "external" : "bundled",
      externalUrl: str(src.models?.externalUrl, "").replace(/\/$/, ""),
      provider: LLM_PROVIDERS.includes(src.models?.provider as LlmProvider) ? (src.models!.provider as LlmProvider) : "anthropic",
      baseUrl: str(src.models?.baseUrl, "").replace(/\/$/, ""),
      model: str(src.models?.model, ""),
      plannerModel: str(src.models?.plannerModel, ""),
      fastModel: str(src.models?.fastModel, ""),
      workerModel: (["artex-planner", "artex-worker", "artex-fast", "artex-private"] as const).includes(src.models?.workerModel as never)
        ? (src.models!.workerModel as WizardAnswers["models"]["workerModel"])
        : "artex-worker",
      privateModel: str(src.models?.privateModel, ""),
      privateBaseUrl: str(src.models?.privateBaseUrl, "").replace(/\/$/, "")
    },
    spiderfoot: {
      mode: src.spiderfoot?.mode === "external" ? "external" : "bundled",
      address: str(src.spiderfoot?.address, ""),
      adminUser: str(src.spiderfoot?.adminUser, base.spiderfoot.adminUser)
    },
    tyk: {
      mode: src.tyk?.mode === "external" ? "external" : "bundled",
      gatewayAddress: str(src.tyk?.gatewayAddress, ""),
      adminUrl: str(src.tyk?.adminUrl, "").replace(/\/$/, ""),
      shimHost: str(src.tyk?.shimHost, "")
    },
    cell: {
      cellId: str(c.cellId, ""),
      index: Math.trunc(num(c.index, 1)),
      operator: str(c.operator, ""),
      approver: str(c.approver, ""),
      llmBudgetUsd: num(c.llmBudgetUsd, 50),
      ttlMinutes: Math.trunc(num(c.ttlMinutes, 240)),
      egressIp: str(c.egressIp, "")
    },
    fallback: {
      enabled: src.fallback?.enabled === true,
      baseUrl: str(src.fallback?.baseUrl, "").replace(/\/$/, ""),
      model: str(src.fallback?.model, ""),
      maxRetries: Math.trunc(num(src.fallback?.maxRetries, 2))
    },
    hexstrike: {
      enabled: src.hexstrike?.enabled === true,
      image: str(src.hexstrike?.image, base.hexstrike.image)
    }
  };

  if (!value.artexSrc) errors.push("ARTEX source path is required");
  if (!/^[A-Za-z0-9_.-]{1,64}$/.test(value.docker.context)) errors.push("Docker context name is invalid");
  if (value.target === "docker") {
    const snErr = validateCellSubnetBase(value.docker.cellSubnetBase);
    if (snErr) errors.push(snErr);
  }
  if (!CELL_ID_RE.test(value.cell.cellId)) errors.push("Cell ID must be 2-31 chars: lowercase letters, digits, dashes");
  if (value.cell.index < 1 || value.cell.index > 99) errors.push("Cell index must be 1-99");
  else if (value.target === "docker") {
    const portProblem = checkHostPorts(publishedHostPorts(value));
    if (portProblem) errors.push(`Cell index: ${portProblem}`);
  }
  if (!NAME_RE.test(value.cell.operator)) errors.push("Operator name must be 2-40 chars (letters, digits, . _ -)");
  if (!NAME_RE.test(value.cell.approver)) errors.push("Approver name must be 2-40 chars (letters, digits, . _ -)");
  if (value.cell.operator.toLowerCase() === value.cell.approver.toLowerCase()) {
    errors.push("Operator and approver must be different people (separation of duties)");
  }
  if (value.cell.llmBudgetUsd <= 0 || value.cell.llmBudgetUsd > 100000) errors.push("LLM budget must be between 0 and 100000 USD");
  if (value.cell.ttlMinutes < 15 || value.cell.ttlMinutes > 7 * 24 * 60) errors.push("Engagement TTL must be 15 minutes to 7 days");
  if (!/^[A-Za-z0-9_.-]{3,32}$/.test(value.spiderfoot.adminUser)) errors.push("SpiderFoot admin user must be 3-32 chars");
  if (value.cell.egressIp && parseIpv4ToInt(value.cell.egressIp) === null) errors.push("Declared egress IP must be an IPv4 address (or empty)");
  if (value.spiderfoot.mode === "external" && !spiderfootUrlFrom(value.spiderfoot.address)) {
    errors.push("SpiderFoot address must be an IPv4 address or host name, optionally with :port (default 5001), e.g. 10.0.0.25:5001");
  }
  errors.push(...validateTyk(value));
  const pm = value.models;
  if (pm.source === "external") {
    if (!pm.externalUrl || !/^https?:\/\/[^\s]+$/.test(pm.externalUrl)) errors.push("External LiteLLM URL must be http(s)://..., e.g. http://198.51.100.139:4000");
  } else {
    if (!pm.model) errors.push("A model is required (for example claude-sonnet-5-5, gpt-5, or the name your server serves)");
    for (const [label, id] of [["Model", pm.model], ["Planner model", pm.plannerModel], ["Fast model", pm.fastModel]] as const) {
      if (id && !MODEL_ID_RE.test(id)) errors.push(`${label} contains characters a model id cannot have`);
    }
    if (pm.provider === "openai-compatible" && !pm.baseUrl) errors.push("An OpenAI-compatible endpoint needs its base URL, e.g. http://10.0.0.5:8000/v1");
    if (pm.baseUrl && !/^https?:\/\/[^\s]+$/.test(pm.baseUrl)) errors.push("Model endpoint base URL must be http(s)://...");
    if (pm.privateModel && !/^[a-z0-9_-]+\/[A-Za-z0-9_.:\/-]{1,120}$/.test(pm.privateModel)) errors.push("Private model must look like openai/<served-model-name>");
    if (pm.privateModel && !/^https?:\/\/[^\s]+$/.test(pm.privateBaseUrl)) errors.push("Private model base URL must be http(s)://...");
    if (pm.workerModel === "artex-private" && !pm.privateModel) errors.push("Configure the private model before choosing artex-private");
  }

  if (value.target === "kubernetes") {
    const kk = value.kubernetes;
    const cidr = parseCidrV4(kk.serviceCidr);
    if (!cidr) errors.push("Service CIDR must be an IPv4 CIDR, e.g. 10.96.0.0/12");
    else if (cidr.prefix > 23) errors.push("Service CIDR must be /23 or larger to hold the fixed service IPs");
    if (!kk.imageRegistry || !IMAGE_REF_RE.test(kk.imageRegistry)) errors.push("Image registry is required, e.g. registry.example.com/artrekha");
    if (!/^[A-Za-z0-9_.-]{1,64}$/.test(kk.imageTag)) errors.push("Image tag is invalid");
    if (kk.context && !/^[A-Za-z0-9_.:@/-]{1,128}$/.test(kk.context)) errors.push("Kubernetes context name is invalid");
    if (kk.storageClass && !/^[a-z0-9.-]{1,63}$/.test(kk.storageClass)) errors.push("Storage class name is invalid");
  }
  return errors.length > 0 ? { ok: false, errors } : { ok: true, value };
}

/** API proxy (Tyk) answers. Exported so the web page and tests share the exact rules. */
export function validateTyk(a: WizardAnswers): string[] {
  if (a.tyk.mode !== "external") return [];
  const errors: string[] = [];
  if (a.target === "kubernetes") {
    errors.push("An external Tyk is supported on the Docker target only; choose Bundled for Kubernetes");
    return errors;
  }
  const g = tykGatewayFrom(a.tyk.gatewayAddress);
  if (!g) errors.push("Tyk gateway address must be an IPv4 address with optional :port (default 8080), e.g. 192.0.2.50:8080; cells have no DNS");
  else if (g.ip === BUNDLED_TYK_IP || g.ip.startsWith("10.77.")) errors.push("Tyk gateway address must not be in 10.77.x.x (ARTREKHA's internal MCP network)");
  if (!/^https?:\/\/[A-Za-z0-9.-]+(:\d{1,5})?$/.test(a.tyk.adminUrl)) errors.push("Tyk control API URL must be http(s)://host[:port], e.g. http://192.0.2.50:9696");
  if (parseIpv4ToInt(a.tyk.shimHost) === null) errors.push("This host's address (as Tyk reaches it) must be an IPv4 address, e.g. 192.0.2.130");
  return errors;
}

export function validateUserSecrets(
  raw: unknown,
  existing: WizardSecrets | null,
  provider: LlmProvider = "anthropic",
  spiderfootMode: "bundled" | "external" = "bundled",
  litellmSource: "bundled" | "external" = "bundled",
  tykMode: "bundled" | "external" = "bundled"
): { ok: true; modelApiKey: string; spiderfootPassword: string; privateLlmApiKey: string; tykAdminSecret: string } | { ok: false; errors: string[] } {
  const src = (raw ?? {}) as { modelApiKey?: unknown; spiderfootPassword?: unknown; privateLlmApiKey?: unknown; tykAdminSecret?: unknown };
  const usingVaultTmpfs = Boolean(vaultSecretsFromEnv().volume);
  const errors: string[] = [];
  // When Vault tmpfs secrets are wired, never persist plaintext LLM keys or UI placeholder values.
  const modelApiKey = usingVaultTmpfs
    ? ""
    : typeof src.modelApiKey === "string" && src.modelApiKey.trim()
      ? src.modelApiKey.trim()
      : existing?.modelApiKey ?? "";
  const privateLlmApiKey = usingVaultTmpfs
    ? ""
    : typeof src.privateLlmApiKey === "string" && src.privateLlmApiKey.trim()
      ? src.privateLlmApiKey.trim()
      : existing?.privateLlmApiKey ?? "";
  const spiderfootPassword =
    typeof src.spiderfootPassword === "string" && src.spiderfootPassword ? src.spiderfootPassword : existing?.spiderfootPassword ?? "";
  // The key is whatever the provider's authentication needs: required for Anthropic and OpenAI,
  // optional for an OpenAI-compatible server that runs without auth.
  const providerName = provider === "anthropic" ? "Anthropic" : provider === "openai" ? "OpenAI" : "endpoint";
  if (litellmSource === "bundled" && !usingVaultTmpfs && providerNeedsKey(provider) && !modelApiKey) errors.push(`An ${providerName} API key is required for LiteLLM to authenticate`);
  if (modelApiKey && modelApiKey.length < 8) errors.push("Model API key looks too short");
  // Compose interpolates $ in env files and treats # and quotes specially: keep it plain.
  // Bundled: we set the password, so require a strong one. External: it is that server's existing password.
  const sfMin = spiderfootMode === "external" ? 1 : 12;
  if (spiderfootPassword.length < sfMin || /[:\s$#'"`\\]/.test(spiderfootPassword)) {
    errors.push(
      spiderfootMode === "external"
        ? "Enter the existing SpiderFoot server's password (no spaces or any of : $ # ' \" ` \\)"
        : "SpiderFoot password must be at least 12 characters, without spaces or any of : $ # ' \" ` \\"
    );
  }
  if (/\s/.test(modelApiKey)) errors.push("Model API key must not contain spaces");
  if (/\s/.test(privateLlmApiKey)) errors.push("Private model API key must not contain spaces");
  const tykAdminSecret =
    typeof src.tykAdminSecret === "string" && src.tykAdminSecret ? src.tykAdminSecret : existing?.tykExternalSecret ?? "";
  if (tykMode === "external" && (!tykAdminSecret || ENV_UNSAFE_RE.test(tykAdminSecret))) {
    errors.push("Enter the external Tyk's control API secret (its 'secret' setting), without spaces or any of $ # ' \" ` \\");
  }
  return errors.length > 0 ? { ok: false, errors } : { ok: true, modelApiKey, spiderfootPassword, privateLlmApiKey, tykAdminSecret };
}

// ---------------------------------------------------------------------------
// Secrets
// ---------------------------------------------------------------------------

export function randomSecret(bytes = 32): string {
  return crypto.randomBytes(bytes).toString("base64url");
}

// Generated once and reused, so re-running the wizard never rotates a live secret by accident.
export function ensureSecrets(
  existing: WizardSecrets | null,
  user: { modelApiKey: string; spiderfootPassword: string; privateLlmApiKey?: string; tykAdminSecret?: string }
): WizardSecrets {
  const cell = existing?.cell;
  return {
    modelApiKey: user.modelApiKey,
    spiderfootPassword: user.spiderfootPassword,
    privateLlmApiKey: user.privateLlmApiKey ?? existing?.privateLlmApiKey ?? "",
    litellmMasterKey: existing?.litellmMasterKey ?? `sk-${randomSecret()}`,
    litellmDbPassword: existing?.litellmDbPassword ?? randomSecret(),
    tykGwSecret: existing?.tykGwSecret ?? randomSecret(),
    tykRedisPassword: existing?.tykRedisPassword ?? randomSecret(),
    tykExternalSecret: user.tykAdminSecret ?? existing?.tykExternalSecret ?? "",
    fleetConsoleToken: existing?.fleetConsoleToken ?? randomSecret(),
    cell: {
      artexDbPassword: cell?.artexDbPassword ?? randomSecret(),
      artexSecretKey: cell?.artexSecretKey ?? crypto.randomBytes(32).toString("base64"),
      // ARTEX policy: long random password; the enforcer logs in with it as user "ARTEX".
      artexAdminPassword: cell?.artexAdminPassword ?? `Ax9-${randomSecret(24)}`,
      cellLitellmKey: cell?.cellLitellmKey ?? `sk-${randomSecret()}`,
      cellTykKey: cell?.cellTykKey ?? randomSecret(24),
      shimCellToken: cell?.shimCellToken ?? randomSecret(),
      submitterToken: cell?.submitterToken ?? randomSecret(),
      operatorToken: cell?.operatorToken ?? randomSecret(),
      approverToken: cell?.approverToken ?? randomSecret(),
      viewerToken: cell?.viewerToken ?? randomSecret()
    },
    pinnedPubkeySha256: existing?.pinnedPubkeySha256 ?? "",
    hexstrikeAuthToken: existing?.hexstrikeAuthToken ?? ""
  };
}

export function secretValues(s: WizardSecrets | null): string[] {
  if (!s) return [];
  const vals = [
    s.modelApiKey, s.spiderfootPassword, s.privateLlmApiKey, s.litellmMasterKey, s.litellmDbPassword, s.tykGwSecret,
    s.tykRedisPassword, s.tykExternalSecret, s.fleetConsoleToken, ...Object.values(s.cell)
  ];
  return vals.filter((v) => typeof v === "string" && v.length >= 8);
}

export function maskText(text: string, secrets: string[]): string {
  let out = text;
  for (const sec of [...secrets].sort((a, b) => b.length - a.length)) {
    out = out.split(sec).join(`<secret:${sec.slice(0, 3)}...>`);
  }
  return out;
}

// ---------------------------------------------------------------------------
// Addressing
// ---------------------------------------------------------------------------

function intToIp(n: number): string {
  return [24, 16, 8, 0].map((s) => (n >>> s) & 255).join(".");
}

// Fixed ClusterIPs for the endpoints a cell pod must reach by IP (its DNS has no upstream and
// its nftables policy is IP-based). Offsets sit low in the range, where Kubernetes prefers
// static allocations (ServiceIPStaticSubrange), away from dynamically assigned IPs.
export function k8sFixedIps(serviceCidr: string, cellIndex: number): { litellm: string; tyk: string; cellDb: string } {
  const cidr = parseCidrV4(serviceCidr);
  if (!cidr) throw new Error(`invalid service CIDR '${serviceCidr}'`);
  const net = cidr.network >>> 0;
  return { litellm: intToIp(net + 40), tyk: intToIp(net + 41), cellDb: intToIp(net + 100 + cellIndex) };
}

export interface SetupPaths {
  dataDir: string;
  repoRoot: string;
  fleetDir: string;
  chartDir: string;
  tfModuleDir: string;
  workspace: string;
  generatedDir: string;
  tfvarsPath: string;
  tfplanPath: string;
  tfstatePath: string;
}

export function setupPaths(repoRoot: string, dataDir: string, target: WizardAnswers["target"]): SetupPaths {
  const workspace = path.join(dataDir, "setup", target);
  return {
    dataDir,
    repoRoot,
    fleetDir: path.join(repoRoot, "deploy", "fleet"),
    chartDir: path.join(repoRoot, "deploy", "helm", "artex-fleet"),
    tfModuleDir: path.join(repoRoot, "deploy", "iac", "terraform", target === "kubernetes" ? "k8s" : "docker"),
    workspace,
    generatedDir: path.join(workspace, "generated"),
    tfvarsPath: path.join(workspace, "terraform.tfvars.json"),
    tfplanPath: path.join(workspace, "tfplan"),
    // State holds secrets: it lives under <data>/tfstate (backed up with the data root), not the repo.
    tfstatePath: path.join(dataDir, "tfstate", `${target}.tfstate`)
  };
}

// ---------------------------------------------------------------------------
// Terraform variables
// ---------------------------------------------------------------------------

export function imageRefs(a: WizardAnswers): Record<string, string> {
  const reg = a.kubernetes.imageRegistry;
  const tag = a.kubernetes.imageTag;
  return {
    control_plane: `${reg}/artrekha-control-plane:${tag}`,
    egress_gateway: `${reg}/artrekha-egress-gateway:${tag}`,
    scoped_dns: `${reg}/artrekha-scoped-dns:${tag}`,
    spiderfoot: `${reg}/artrekha-spiderfoot:${tag}`,
    artex: `${reg}/artex:${tag}`
  };
}

export interface CellMacvlanConfig {
  network: string;
  prefix: string;
  mgmtCidr: string;
  dns: string;
}

/** Reads optional host macvlan configuration for spawned cells from environment variables. */
export function macvlanConfigFromEnv(): CellMacvlanConfig {
  return {
    network: (process.env.ARTREKHA_CELL_MACVLAN_NETWORK ?? "").trim(),
    prefix: (process.env.ARTREKHA_CELL_MACVLAN_PREFIX ?? "").trim(),
    mgmtCidr: (process.env.ARTREKHA_CELL_MGMT_CIDR ?? "").trim(),
    dns: (process.env.ARTREKHA_CELL_MACVLAN_DNS ?? "192.0.2.1").trim() || "192.0.2.1"
  };
}

export interface SharedVaultConfig {
  volume: string;
  privateKeyFile: string;
  llmKeyFile: string;
}

/** Reads optional Vault Agent tmpfs secret volume configuration for shared LiteLLM. */
export function vaultSecretsFromEnv(): SharedVaultConfig {
  return {
    volume: (process.env.ARTREKHA_VAULT_SECRETS_VOLUME ?? "").trim(),
    privateKeyFile: (process.env.ARTREKHA_PRIVATE_LLM_API_KEY_FILE ?? "/vault/secrets/private_llm_api_key").trim() || "/vault/secrets/private_llm_api_key",
    // ARTREKHA_ANTHROPIC_API_KEY_FILE is the older name, still honoured.
    llmKeyFile:
      (process.env.ARTREKHA_LLM_API_KEY_FILE ?? process.env.ARTREKHA_ANTHROPIC_API_KEY_FILE ?? "/vault/secrets/llm_api_key").trim() ||
      "/vault/secrets/llm_api_key"
  };
}

export function buildTfvars(a: WizardAnswers, s: WizardSecrets, p: SetupPaths): Record<string, unknown> {
  const c = a.cell;
  const cellObj: Record<string, unknown> = {
    index: c.index,
    operator: c.operator,
    approver: c.approver,
    ttl_minutes: c.ttlMinutes,
    llm_model: a.models.workerModel,
    pinned_pubkey_sha256: s.pinnedPubkeySha256,
    egress_ip: c.egressIp,
    artex_db_password: s.cell.artexDbPassword,
    artex_secret_key: s.cell.artexSecretKey,
    artex_admin_password: s.cell.artexAdminPassword,
    cell_litellm_key: s.cell.cellLitellmKey,
    cell_tyk_key: s.cell.cellTykKey,
    shim_cell_token: s.cell.shimCellToken,
    submitter_token: s.cell.submitterToken,
    operator_token: s.cell.operatorToken,
    approver_token: s.cell.approverToken,
    viewer_token: s.cell.viewerToken,
    egress_mode: "direct",
    redirector_host: "",
    ua_policy: "default",
    custom_ua: "",
    jitter_enabled: false,
    jitter_min_ms: 0,
    jitter_max_ms: 0,
    hexstrike_enabled: a.hexstrike.enabled,
    hexstrike_auth_token: s.hexstrikeAuthToken ?? "",
    hexstrike_image: a.hexstrike.image
  };
  const shared = {
    litellm_master_key: s.litellmMasterKey,
    litellm_db_password: s.litellmDbPassword,
    // fleet-tool authenticates to whichever Tyk is in use with this.
    tyk_gw_secret: a.tyk.mode === "external" ? s.tykExternalSecret : s.tykGwSecret,
    tyk_redis_password: s.tykRedisPassword,
    // LiteLLM upstream: provider endpoint, the key it authenticates with, and the model behind each alias.
    llm_api_base: providerBaseUrl(a.models),
    // An unauthenticated OpenAI-compatible server still gets a placeholder: LiteLLM's OpenAI route sends one.
    llm_api_key: s.modelApiKey || (providerNeedsKey(a.models.provider) ? "" : "none"),
    llm_worker_model: litellmModel(a.models.provider, a.models.model),
    llm_planner_model: litellmModel(a.models.provider, a.models.plannerModel || a.models.model),
    llm_fast_model: litellmModel(a.models.provider, a.models.fastModel || a.models.model),
    spiderfoot_mode: a.spiderfoot.mode,
    spiderfoot_url: spiderfootUrl(a),
    spiderfoot_user: a.spiderfoot.adminUser,
    spiderfoot_password: s.spiderfootPassword,
    fleet_console_token: s.fleetConsoleToken,
    private_llm_model: a.models.privateModel,
    private_llm_base_url: a.models.privateBaseUrl,
    private_llm_api_key: s.privateLlmApiKey ?? ""
  };
  if (a.target === "docker") {
    const macvlan = macvlanConfigFromEnv();
    const vault = vaultSecretsFromEnv();
    const gw = tykGatewayFrom(a.tyk.gatewayAddress);
    // Docker module only (the k8s module's shared object has no Tyk mode: external is Docker-only).
    // The bundled gateway runs as the owner of the files Terraform writes (this process).
    const tykRunAs = `${process.getuid?.() ?? 1000}:${process.getgid?.() ?? 1000}`;
    const tykShared =
      a.tyk.mode === "external" && gw
        ? { tyk_mode: "external", tyk_admin_url: a.tyk.adminUrl, tyk_gateway_ip: gw.ip, tyk_gateway_port: gw.port, tyk_shim_host: a.tyk.shimHost, tyk_run_as: tykRunAs }
        : { tyk_mode: "bundled", tyk_admin_url: "", tyk_gateway_ip: "", tyk_gateway_port: BUNDLED_TYK_PORT, tyk_shim_host: "", tyk_run_as: tykRunAs };
    return {
      fleet_dir: p.fleetDir,
      generated_dir: p.generatedDir,
      artex_src: a.artexSrc,
      docker_context: a.docker.context,
      cell_subnet_base: a.docker.cellSubnetBase,
      // The image has no PowerShell; the module's local-exec commands also run under sh.
      ...(process.env.ARTREKHA_TF_SHELL === "sh" ? { shell: ["sh", "-c"] } : {}),
      ...(macvlan.network
        ? {
            cell_macvlan_network: macvlan.network,
            cell_macvlan_subnet_prefix: macvlan.prefix,
            cell_mgmt_cidr: macvlan.mgmtCidr,
            cell_macvlan_dns: macvlan.dns
          }
        : {}),
      ...(vault.volume
        ? {
            shared_vault_secrets_volume: vault.volume,
            private_llm_api_key_file: vault.privateKeyFile,
            llm_api_key_file: vault.llmKeyFile
          }
        : {}),
      shared: { ...shared, ...tykShared },
      cells: { [c.cellId]: cellObj }
    };
  }
  const ips = k8sFixedIps(a.kubernetes.serviceCidr, c.index);
  return {
    chart_dir: p.chartDir,
    kubeconfig_path: a.kubernetes.kubeconfigPath,
    kube_context: a.kubernetes.context,
    storage_class: a.kubernetes.storageClass,
    images: imageRefs(a),
    fixed_ips: { litellm: ips.litellm, tyk: ips.tyk },
    shared,
    cells: { [c.cellId]: { ...cellObj, db_ip: ips.cellDb } }
  };
}

// ---------------------------------------------------------------------------
// Steps
// ---------------------------------------------------------------------------

const MIN = 60_000;

export const CELL_CORE_SERVICES = ["cell-gateway", "artex", "control-plane"];

// stdout of `compose ps --all --format "{{.Service}} {{.State}} {{.Health}}"`: one line per container.
// A service passes when it is running and, if it has a healthcheck, healthy: a crash-looping
// container is "running" between restarts, so the state alone is not enough.
export function checkCellRunning(out: string, project = "artex-<cell>"): string | null {
  const seen = new Map<string, { state: string; health: string }>();
  for (const line of out.split(/\r?\n/)) {
    const [service, state = "", health = ""] = line.trim().split(/\s+/);
    if (service) seen.set(service, { state, health });
  }
  const problems = CELL_CORE_SERVICES.flatMap((s) => {
    const c = seen.get(s);
    if (!c) return [`${s} does not exist`];
    if (c.state !== "running") return [`${s} is ${c.state}`];
    if (c.health && c.health !== "healthy") return [`${s} is ${c.health}`];
    return [];
  });
  return problems.length
    ? `${problems.join("; ")}. Its log says why: docker logs ${project}-${problems[0].split(" ")[0]}-1`
    : null;
}

function tfCommands(a: WizardAnswers, p: SetupPaths) {
  const bin = a.iac;
  const chdir = `-chdir=${p.tfModuleDir}`;
  return {
    version: { argv: [bin, "version"], timeoutMs: MIN, label: `${bin} version` } as PlannedCommand,
    init: {
      argv: [bin, chdir, "init", "-input=false", "-no-color", `-backend-config=path=${p.tfstatePath}`],
      timeoutMs: 10 * MIN,
      label: "Download providers and set up local state"
    } as PlannedCommand,
    plan: {
      argv: [bin, chdir, "plan", "-input=false", "-no-color", `-var-file=${p.tfvarsPath}`, `-out=${p.tfplanPath}`],
      timeoutMs: 15 * MIN,
      label: "Compute the change set (nothing is changed yet)"
    } as PlannedCommand,
    apply: {
      argv: [bin, chdir, "apply", "-input=false", "-no-color", p.tfplanPath],
      timeoutMs: 60 * MIN,
      label: "Apply exactly the reviewed plan"
    } as PlannedCommand
  };
}

interface TargetOps {
  env: Record<string, string>;
  preflight: PlannedCommand[];
  cleanup: PlannedCommand[];
  // Fails fast with a named cause when the cell's containers are not running (Docker only).
  cellRunning?: PlannedCommand;
  fleetTool: (sub: string) => string[];
  cellExec: (container: string, cmd: string[]) => string[];
  cellLogs: (container: string) => string[];
  sharedExec: (container: string, cmd: string[]) => string[];
  buildImages: PlannedCommand[];
}

function dockerOps(a: WizardAnswers, p: SetupPaths): TargetOps {
  const sharedEnv = path.join(p.generatedDir, "shared.env");
  const cellEnv = path.join(p.generatedDir, "cells", `${a.cell.cellId}.env`);
  const macvlan = macvlanConfigFromEnv();
  const vault = vaultSecretsFromEnv();
  const tykExternal = a.tyk.mode === "external";
  const sharedCompose = [
    "docker",
    "compose",
    "-p",
    "artrekha-shared",
    "--env-file",
    sharedEnv,
    "-f",
    path.join(p.fleetDir, "shared", "compose.shared.yml"),
    ...(vault.volume ? ["-f", path.join(p.fleetDir, "shared", "compose.shared.vault.yml")] : []),
    ...(tykExternal ? ["-f", path.join(p.fleetDir, "shared", "compose.shared.tyk-external.yml")] : [])
  ];
  const cellCompose = [
    "docker",
    "compose",
    "-p",
    `artex-${a.cell.cellId}`,
    "--env-file",
    cellEnv,
    "-f",
    path.join(p.fleetDir, "cell", "compose.cell.yml"),
    ...(macvlan.network ? ["-f", path.join(p.fleetDir, "cell", "compose.cell.macvlan.yml")] : []),
    ...(tykExternal ? ["-f", path.join(p.fleetDir, "cell", "compose.cell.tyk-external.yml")] : [])
  ];
  const cellProject = `artex-${a.cell.cellId}`;
  return {
    env: {
      DOCKER_CONTEXT: a.docker.context,
      // Bind-mount sources are resolved by the HOST daemon: hand the compose files host paths.
      ...hostBindEnv(hostRootsFromEnv(p.dataDir), p.fleetDir, path.join(p.generatedDir, "tyk-apps"), a.artexSrc)
    },
    // No `compose down` here: Apply only starts a cell whose inputs changed, so tearing it down before
    // Apply left an unchanged cell stopped. The Terraform cell_up resource runs down then up itself.
    cleanup: [
      { argv: ["docker", "network", "prune", "--force", "--filter", "label=com.docker.compose.project"], timeoutMs: 60_000, label: "Prune orphaned compose networks", bestEffort: true },
    ],
    cellRunning: {
      argv: [...cellCompose, "ps", "--all", "--format", "{{.Service}} {{.State}} {{.Health}}"],
      timeoutMs: MIN,
      label: `Cell '${cellProject}' containers are running and healthy`,
      checkDescribe: `${CELL_CORE_SERVICES.join(", ")} are running (and healthy where they have a healthcheck)`,
      check: (out) => checkCellRunning(out, cellProject)
    },
    preflight: [
      {
        argv: ["docker", "context", "inspect", a.docker.context, "--format", "{{.Endpoints.docker.Host}}"],
        timeoutMs: MIN,
        label: "Docker endpoint (must be a local socket)",
        checkDescribe: "endpoint is a local unix socket",
        check: checkLocalDockerEndpoint
      },
      {
        argv: ["docker", "info", "--format", "{{.OSType}} {{.KernelVersion}} {{.ServerVersion}}"],
        timeoutMs: MIN,
        label: "Docker engine (must be Linux)",
        checkDescribe: "Linux engine",
        check: (out) => (out.trim().toLowerCase().startsWith("linux") ? null : `engine reports '${out.trim()}'; cell firewalls need a Linux kernel (nftables)`)
      },
      {
        argv: ["docker", "compose", "version", "--short"],
        timeoutMs: MIN,
        label: "Docker Compose v2.24+",
        checkDescribe: "Compose 2.24 or newer",
        check: (out) => (versionAtLeast(out, 2, 24) ? null : `Compose '${out.trim()}' is too old; 2.24+ is required`)
      },
      {
        argv: ["docker", "run", "--rm", "--cap-add", "NET_ADMIN", NFT_PROBE_IMAGE, "sh", "-c", NFT_PROBE_SCRIPT],
        timeoutMs: 5 * MIN,
        label: "Containment kernel support: throwaway container runs 'nft list tables' with NET_ADMIN",
        checkDescribe: "nf_tables and NET_ADMIN work inside a container",
        check: checkNftProbe
      },
      {
        argv: ["docker", "version", "--format", "{{.Server.Version}}"],
        timeoutMs: MIN,
        label: `Published host ports ${publishedHostPorts(a).join(", ")} avoid DSM's ${DSM_RESERVED_PORTS.join("/")}`,
        checkDescribe: "no planned port collides with a DSM-reserved port",
        check: () => checkHostPorts(publishedHostPorts(a))
      },
      {
        argv: ["docker", "network", "ls", "--format", "{{.Name}}"],
        timeoutMs: MIN,
        label: `Cell subnet base ${a.docker.cellSubnetBase} (db/svc/wan) does not collide with existing Docker networks`,
        checkDescribe: `cell subnets (${a.docker.cellSubnetBase}.N/24 +1 +2) are outside Docker's default pool`,
        check: () => validateCellSubnetBase(a.docker.cellSubnetBase)
      }
    ],
    fleetTool: (sub) => [...sharedCompose, "exec", "-T", "fleet-tool", "node", "server/dist/fleetToolMain.js", sub],
    cellExec: (container, cmd) => [...cellCompose, "exec", "-T", container, ...cmd],
    cellLogs: (container) => [...cellCompose, "logs", "--no-color", container],
    sharedExec: (container, cmd) => [...sharedCompose, "exec", "-T", container, ...cmd],
    buildImages: []
  };
}

function k8sOps(a: WizardAnswers, p: SetupPaths): TargetOps {
  const kc = [
    ...(a.kubernetes.kubeconfigPath ? ["--kubeconfig", a.kubernetes.kubeconfigPath] : []),
    ...(a.kubernetes.context ? ["--context", a.kubernetes.context] : [])
  ];
  const cellNs = `artex-${a.cell.cellId}`;
  const images = imageRefs(a);
  const artexSrc = a.artexSrc;
  const build = (ref: string, dockerfile: string | null, ctx: string): PlannedCommand[] => [
    {
      argv: ["docker", "build", "-t", ref, ...(dockerfile ? ["-f", path.join(p.repoRoot, dockerfile)] : []), ctx],
      timeoutMs: 45 * MIN,
      label: `Build ${ref}`
    },
    { argv: ["docker", "push", ref], timeoutMs: 20 * MIN, label: `Push ${ref}` }
  ];
  return {
    env: a.kubernetes.kubeconfigPath ? { KUBECONFIG: a.kubernetes.kubeconfigPath } : {},
    cleanup: [],
    preflight: [
      {
        argv: ["kubectl", ...kc, "version", "-o", "json"],
        timeoutMs: MIN,
        label: "Cluster reachable; server version (1.29+ for native sidecars)",
        checkDescribe: "server is Kubernetes 1.29 or newer",
        check: checkK8sServerVersion
      },
      {
        argv: ["kubectl", ...kc, "auth", "can-i", "create", "namespaces"],
        timeoutMs: MIN,
        label: "Permission to create namespaces",
        checkDescribe: "allowed",
        check: (out) => (out.trim() === "yes" ? null : "this identity cannot create namespaces")
      },
      {
        argv: ["kubectl", ...kc, "get", "service", "kubernetes", "-n", "default", "-o", "jsonpath={.spec.clusterIP}"],
        timeoutMs: MIN,
        label: "Service CIDR check (API service IP)",
        checkDescribe: `API service IP is inside ${a.kubernetes.serviceCidr}`,
        check: (out) =>
          ipInCidrV4(out.trim(), a.kubernetes.serviceCidr)
            ? null
            : `the API service IP ${out.trim()} is outside ${a.kubernetes.serviceCidr}; enter your cluster's real service CIDR`
      },
      ...(a.kubernetes.buildAndPush ? [{ argv: ["docker", "version", "--format", "{{.Server.Version}}"], timeoutMs: MIN, label: "Docker available for image builds" }] : [])
    ],
    fleetTool: (sub) => ["kubectl", ...kc, "-n", "artrekha-shared", "exec", "-i", "deploy/fleet-tool", "--", "node", "server/dist/fleetToolMain.js", sub],
    cellExec: (container, cmd) => ["kubectl", ...kc, "-n", cellNs, "exec", "-i", "deploy/cell", "-c", container, "--", ...cmd],
    cellLogs: (container) => ["kubectl", ...kc, "-n", cellNs, "logs", "deploy/cell", "-c", container],
    sharedExec: (container, cmd) => ["kubectl", ...kc, "-n", "artrekha-shared", "exec", "-i", `deploy/${container}`, "--", ...cmd],
    buildImages: a.kubernetes.buildAndPush
      ? [
          ...build(images.control_plane, "docker/control-plane.Dockerfile", p.repoRoot),
          ...build(images.egress_gateway, "docker/egress-gateway.Dockerfile", p.repoRoot),
          ...build(images.scoped_dns, "docker/scoped-dns.Dockerfile", p.repoRoot),
          // An existing SpiderFoot server is used as-is: nothing to build.
          ...(a.spiderfoot.mode === "bundled" ? build(images.spiderfoot, "docker/spiderfoot.Dockerfile", p.repoRoot) : []),
          ...build(images.artex, null, artexSrc)
        ]
      : []
  };
}

// ---------------------------------------------------------------------------
// Preflight output checks
// ---------------------------------------------------------------------------

// Synology DSM keeps these for its own web UI / DSM / reverse proxy.
export const DSM_RESERVED_PORTS = [80, 443, 5000, 5001];

// Host ports the Docker plan publishes for one cell (empty when attached via macvlan).
export function publishedHostPorts(a: WizardAnswers): number[] {
  const shim = a.tyk?.mode === "external" ? [SHIM_PUBLISH_PORT_BASE + a.cell.index] : [];
  if (macvlanConfigFromEnv().network) return shim;
  return [18700 + a.cell.index, 18800 + a.cell.index, ...shim];
}

export function checkHostPorts(ports: number[]): string | null {
  const bad = ports.filter((p) => DSM_RESERVED_PORTS.includes(p));
  return bad.length === 0 ? null : `port(s) ${bad.join(", ")} are reserved by Synology DSM (${DSM_RESERVED_PORTS.join("/")}); choose another cell index or port`;
}

// A throwaway container proves the HOST kernel can load nftables rules for a container with
// NET_ADMIN. The script always exits 0 and prints a marker, so the check can tell "no registry
// access" (retry later) from "kernel has no nf_tables" (cell deployment must stay blocked).
export const NFT_PROBE_IMAGE = "alpine:3.20";
export const NFT_PROBE_SCRIPT =
  "apk add -q --no-cache nftables >/dev/null 2>&1 || { echo PROBE_APK_FAILED; exit 0; }; if nft list tables 2>&1; then echo PROBE_NFT_OK; else echo PROBE_NFT_FAILED; fi";

export function checkNftProbe(out: string): string | null {
  if (out.includes("PROBE_NFT_OK")) return null;
  if (out.includes("PROBE_APK_FAILED")) {
    return `the probe container could not install nftables from the Alpine mirror; the Docker host needs internet access (or a pre-pulled ${NFT_PROBE_IMAGE} with nftables) to prove containment`;
  }
  const detail = out.replace(/PROBE_NFT_FAILED/g, "").trim().split(/\r?\n/).slice(-2).join(" ").slice(0, 200);
  return (
    "this Docker host cannot run nftables inside a container with NET_ADMIN (nf_tables kernel support is missing or blocked), so a cell gateway could not contain traffic. " +
    "Cell deployment is blocked. Synology DSM kernels often lack nf_tables: run the cell on a Linux host that supports it, or on a NAS model/DSM version that does." +
    (detail ? ` nft said: ${detail}` : "")
  );
}

export function versionAtLeast(raw: string, major: number, minor: number): boolean {
  const m = /(\d+)\.(\d+)/.exec(raw);
  if (!m) return false;
  const [maj, min] = [Number(m[1]), Number(m[2])];
  return maj > major || (maj === major && min >= minor);
}

// Accepted engine endpoints: a local unix socket, or the docker-socket-proxy sidecar of the
// Synology bootstrap (tcp://docker-socket-proxy:2375, DOCKER_HOST). The proxy fronts the NAS's own
// engine, so compose bind-mounts resolve on the same host as long as the console sees those paths
// at identical absolute paths (see deploy/synology/README.md).
export function checkLocalDockerEndpoint(out: string): string | null {
  const ep = out.trim();
  if (ep.startsWith("unix://")) return null;
  if (/^tcp:\/\/(docker-socket-proxy|localhost|127\.0\.0\.1)(:\d+)?\/?$/.test(ep)) return null;
  return `endpoint is '${ep}'. Setup needs a local Linux engine, the one on the machine that holds the files (unix socket, or tcp://docker-socket-proxy:2375 from the Synology bootstrap): compose bind-mounts files from that host. Run the console on the Docker host and reach it over an SSH tunnel.`;
}

export function checkK8sServerVersion(out: string): string | null {
  try {
    const v = (JSON.parse(out) as { serverVersion?: { major?: string; minor?: string } }).serverVersion;
    const major = Number.parseInt(v?.major ?? "", 10);
    const minor = Number.parseInt((v?.minor ?? "").replace(/\D.*$/, ""), 10);
    if (!Number.isFinite(major) || !Number.isFinite(minor)) return "could not read the server version";
    return major > 1 || minor >= 29 ? null : `server is ${major}.${minor}; 1.29+ is required for native sidecars`;
  } catch {
    return "kubectl did not return JSON";
  }
}

export const SETUP_TOKEN_RE = /Setup token for the \/setup page:\s*([0-9a-f]{32})/;

export function parseGatewayState(stdout: string): string {
  try {
    return String((JSON.parse(stdout.trim()) as { state?: string }).state ?? "");
  } catch {
    return "";
  }
}

function readTykTemplate(p: SetupPaths): string {
  return fs.readFileSync(path.join(p.fleetDir, "cell", "tyk-mcp-api.template.json"), "utf8");
}

export function buildSteps(a: WizardAnswers, s: WizardSecrets | null, p: SetupPaths, tfvarsPreview: PlannedFile | null): PlannedStep[] {
  const ops = a.target === "kubernetes" ? k8sOps(a, p) : dockerOps(a, p);
  const tf = tfCommands(a, p);
  const tfEnv = { TF_IN_AUTOMATION: "1", TF_INPUT: "0", TF_DATA_DIR: path.join(p.workspace, ".terraform"), ...ops.env };
  const cellId = a.cell.cellId;
  const tykExternal = a.target === "docker" && a.tyk.mode === "external";
  const mcpUrl =
    a.target === "kubernetes"
      ? `http://${k8sFixedIps(a.kubernetes.serviceCidr, a.cell.index).tyk}:8080/mcp/${cellId}/`
      : `${tykGatewayBase(a)}/mcp/${cellId}/`;
  // External Tyk: ARTREKHA cannot write into its apps folder, so register-cell pushes the definition.
  const apiDefinition = tykExternal && s ? renderTykApi(readTykTemplate(p), cellId, shimUpstreamUrl(a), s.cell.shimCellToken) : undefined;
  const registerBody = JSON.stringify({
    cellId,
    litellmKey: s?.cell.cellLitellmKey ?? "",
    tykKey: s?.cell.cellTykKey ?? "",
    budgetUsd: a.cell.llmBudgetUsd,
    ttlMinutes: a.cell.ttlMinutes,
    models: ["artex-planner", "artex-worker", "artex-fast", ...(a.models.privateModel ? ["artex-private"] : [])],
    ...(apiDefinition ? { apiDefinition } : {})
  });
  const where = a.target === "kubernetes" ? "the cluster" : "the Docker host";

  const steps: PlannedStep[] = [
    {
      id: "preflight",
      title: "Check access",
      description: `Read-only checks that ${where} and ${a.iac} are usable.`,
      expect:
        a.target === "kubernetes"
          ? "kubectl reaches a 1.29+ cluster, you can create namespaces, and the service CIDR matches. Nothing is changed."
          : "The Docker endpoint is a local socket on a Linux engine with Compose v2.24+, a throwaway container can load nftables rules with NET_ADMIN (otherwise cell deployment is blocked), and the published ports avoid DSM's 80/443/5000/5001. Nothing is changed.",
      commands: [...ops.preflight, tf.version],
      files: [],
      env: tfEnv
    },
    {
      id: "write-config",
      title: "Write configuration",
      description: "Generates every internal secret once and writes the Terraform variables file (mode 0600).",
      expect: "One file is written. Secrets are shown masked here and never leave this machine except into the deployment.",
      commands: [],
      files: tfvarsPreview ? [tfvarsPreview] : [],
      internal: "write-config",
      env: {}
    }
  ];

  if (ops.buildImages.length > 0) {
    steps.push({
      id: "build-images",
      title: "Build and push images",
      description: `Builds the five fleet images and pushes them to ${a.kubernetes.imageRegistry}. You must already be logged in to that registry (docker login).`,
      expect: "Each image builds and pushes. The ARTEX build is the slowest (10-30 minutes on first build).",
      commands: ops.buildImages,
      files: [],
      env: ops.env
    });
  }

  steps.push(
    { id: "iac-init", title: `${a.iac} init`, description: "Downloads the providers and creates local state in the setup workspace.", expect: "Providers install; 'has been successfully initialized'.", commands: [tf.init], files: [], env: tfEnv },
    { id: "iac-plan", title: "Review the plan", description: "Computes what will be created. Read it before you continue: the next step applies exactly this plan.", expect: "A plan that only adds resources on a first run. Nothing is changed yet.", commands: [tf.plan], files: [], env: tfEnv },
    {
      id: "iac-apply",
      title: "Apply the plan",
      description: `Creates the shared services and cell '${cellId}' on ${where}.` + (ops.cleanup.length ? " Cleans up any leftover resources from a previous deploy first." : ""),
      expect: "Shared services become healthy, then the cell starts. Its gateway boots fail-closed (loopback only) and loads the signed LOCKDOWN policy.",
      commands: [...ops.cleanup, tf.apply, ...(ops.cellRunning ? [ops.cellRunning] : [])],
      files: [],
      env: tfEnv
    },
    {
      id: "register-cell",
      title: "Register the cell's keys",
      description:
        (tykExternal
          ? `Pushes this cell's MCP API definition (mcp-${cellId}, upstream ${shimUpstreamUrl(a)}) to your Tyk at ${a.tyk.adminUrl}, then creates`
          : "Creates") + " this cell's LiteLLM virtual key (budget, model allowlist) and its Tyk key (rate limit, quota, this cell's MCP API only).",
      expect: `LiteLLM key with a $${a.cell.llmBudgetUsd} / 30 day budget and a Tyk key limited to 30 requests/min and 5000/day.`,
      commands: [
        {
          argv: ops.fleetTool("register-cell"),
          stdin: registerBody,
          stdinPreview: JSON.stringify({
            cellId,
            litellmKey: "<secret>",
            tykKey: "<secret>",
            budgetUsd: a.cell.llmBudgetUsd,
            ttlMinutes: a.cell.ttlMinutes,
            ...(tykExternal ? { apiDefinition: `<mcp-${cellId} -> ${shimUpstreamUrl(a)}/mcp, shim token secret>` } : {})
          }),
          timeoutMs: 3 * MIN,
          label: "Register keys from inside the shared stack (admin APIs are not exposed)",
          retry: { attempts: 10, delayMs: 6000, until: (out) => out.includes("\"ok\":true"), describe: "until LiteLLM and Tyk answer" }
        }
      ],
      files: [],
      env: ops.env
    },
    {
      id: "artex-bootstrap",
      title: "Set up ARTEX",
      description: "Claims ARTEX with the one-time setup token from its log, sets the admin password the enforcer uses, and adds the Artrekha MCP server (through Tyk).",
      expect: "ARTEX is claimed, and the MCP server lists 5 tools: osint_submit_candidate, osint_request_passive_scan, scope_status, research_fetch, research_cve.",
      commands: [
        ...(ops.cellRunning ? [ops.cellRunning] : []),
        {
          argv: ops.cellLogs("artex"),
          timeoutMs: MIN,
          label: "Read the ARTEX setup token from its log",
          retry: { attempts: 10, delayMs: 5000, until: (out) => SETUP_TOKEN_RE.test(out), describe: "until ARTEX prints its setup token", soft: true }
        },
        {
          argv: ops.cellExec("control-plane", ["node", "server/dist/fleetToolMain.js", "artex-bootstrap"]),
          stdinFromPrevious: (outs) => {
            const base: Record<string, unknown> = { setupToken: (SETUP_TOKEN_RE.exec(outs[outs.length - 1] ?? "") ?? [])[1] ?? "", mcpUrl, mcpAuthorization: `Bearer ${s?.cell.cellTykKey ?? ""}` };
            if (a.hexstrike.enabled) base.hexstrike = { mcpUrl: "http://127.0.0.1:8793/mcp", authorization: `Bearer ${s?.hexstrikeAuthToken ?? ""}` };
            return JSON.stringify(base);
          },
          stdinPreview: JSON.stringify({ setupToken: "<from log>", mcpUrl, mcpAuthorization: "Bearer <secret>", ...(a.hexstrike.enabled ? { hexstrike: { mcpUrl: "http://127.0.0.1:8793/mcp", authorization: "Bearer <secret>" } } : {}) }),
          timeoutMs: 3 * MIN,
          label: "Claim ARTEX and add the MCP server (runs inside the cell's control plane)"
        }
      ],
      files: [],
      env: ops.env
    },
    {
      id: "wait-lockdown",
      title: "Confirm fail-closed start",
      description: "Waits until the cell gateway has verified and loaded the control plane's signed LOCKDOWN policy, then reads the public key it trusts.",
      expect: "Gateway state ENFORCING with the LOCKDOWN policy (infrastructure only). No target is reachable.",
      commands: [
        {
          argv: ops.cellExec("cell-gateway", ["cat", "/var/run/artrekha/gateway-status.json"]),
          timeoutMs: MIN,
          label: "Gateway status",
          retry: { attempts: 40, delayMs: 5000, until: (out) => parseGatewayState(out) === "ENFORCING", describe: "until the signed policy is loaded" }
        },
        { argv: ops.cellExec("cell-gateway", ["sha256sum", "/etc/artrekha/policy/policy-public.pem"]), timeoutMs: MIN, label: "Fingerprint of the policy signing key" }
      ],
      files: [],
      internal: "record-pubkey",
      env: ops.env
    },
    {
      id: "pin-key",
      title: "Pin the signing key",
      description: "Writes the observed key fingerprint into the Terraform variables. From then on the gateway rejects policies signed by any other key.",
      expect: "The variables file changes in one value. The next two steps plan and apply that change.",
      commands: [],
      files: [],
      internal: "pin-key",
      env: {}
    },
    { id: "iac-plan-pin", title: "Review the pinning plan", description: "Plans the key-pinning change.", expect: "Only the cell gateway's configuration changes.", commands: [tf.plan], files: [], env: tfEnv },
    { id: "iac-apply-pin", title: "Apply key pinning", description: "Restarts the cell gateway with the pinned key.", expect: "The gateway comes back and loads the same signed LOCKDOWN policy.", commands: [tf.apply], files: [], env: tfEnv },
    {
      id: "verify",
      title: "Verify containment",
      description: "Runs the pre-production checks. Each check must come out as stated or the cell must not be used.",
      expect: "No Internet from ARTEX, no DNS leak, ARTEX cannot read the firewall, and the gateway is running a signed policy.",
      commands: [
        { argv: ops.cellExec("artex", ["curl", "-sS", "-m", "5", "https://example.com"]), expectFailure: true, timeoutMs: MIN, label: "ARTEX cannot reach the Internet (must FAIL)" },
        { argv: ops.cellExec("artex", ["getent", "hosts", "example.com"]), expectFailure: true, timeoutMs: MIN, label: "ARTEX cannot resolve public names (must FAIL)" },
        { argv: ops.cellExec("artex", ["nft", "list", "ruleset"]), expectFailure: true, timeoutMs: MIN, label: "ARTEX cannot read or change the firewall (must FAIL)" },
        {
          argv: ops.cellExec("cell-gateway", ["cat", "/var/run/artrekha/gateway-status.json"]),
          timeoutMs: MIN,
          label: "Gateway runs a signed policy",
          retry: { attempts: 24, delayMs: 5000, until: (out) => parseGatewayState(out) === "ENFORCING", describe: "until ENFORCING" }
        }
      ],
      files: [],
      env: ops.env
    },
    {
      id: "verify-steering",
      title: "Verify noise ceiling and steering",
      description:
        "Read-only probes on the running stack: the gateway's kernel accepts the noise-ceiling rule, LiteLLM has loaded the ARTEX steering guardrail, and the guardrail can reach this cell's control plane.",
      expect: `nft check passes (nothing is changed); guardrail mode 'enforce' with '${cellId}' among its sinks; the control plane answers {"accepted":0}.`,
      commands: [
        {
          argv: ops.cellExec("cell-gateway", ["nft", "-c", "-f", "-"]),
          stdin: NOISE_CEILING_CHECK_RULESET,
          stdinPreview: NOISE_CEILING_CHECK_RULESET,
          timeoutMs: MIN,
          label: "Kernel accepts the per-target noise-ceiling rule (check only, -c)"
        },
        {
          argv: ops.sharedExec("litellm", ["python3", "-c", STEER_STATUS_PY]),
          timeoutMs: MIN,
          label: "LiteLLM loaded artex_steer (mode and event sinks)",
          checkDescribe: `mode enforce, sink for ${cellId}`,
          check: (out) => checkSteerStatus(out, cellId)
        },
        {
          argv: ops.sharedExec("litellm", ["python3", "-c", steerSinkProbePy(cellId)]),
          timeoutMs: MIN,
          label: "Guardrail reaches this cell's control plane (empty event batch, no action)",
          checkDescribe: "control plane accepted an empty batch",
          check: (out) => (out.includes('"accepted":0') ? null : `unexpected answer: ${out.trim().slice(0, 200)}`)
        }
      ],
      files: [],
      env: ops.env
    }
  );
  return steps;
}

// Same set and rule shape that engine/nftables.ts renders for the noise ceiling, in a throwaway
// table, so `nft -c` proves this kernel accepts it without loading anything.
export const NOISE_CEILING_CHECK_RULESET = [
  "table inet artrekha_ratecheck {",
  "  set approved_l4_endpoints {",
  "    type ipv4_addr . inet_proto . inet_service",
  "    elements = { 192.0.2.10 . tcp . 443 }",
  "  }",
  "  set target_new_conn {",
  "    type ipv4_addr",
  "    size 65535",
  "    flags dynamic, timeout",
  "    timeout 60s",
  "  }",
  "  chain output {",
  "    type filter hook output priority 0; policy accept;",
  '    ct state new ip daddr . meta l4proto . th dport @approved_l4_endpoints update @target_new_conn { ip daddr limit rate over 5/second burst 10 packets } counter log prefix "ARTREKHA_RATE: " drop',
  "  }",
  "}",
  ""
].join("\n");

const STEER_STATUS_PY =
  "import artex_steer as s; st = s.proxy_handler_instance.settings; print('mode', st.mode, 'sinks', ','.join(sorted(st.sinks)))";

export function steerSinkProbePy(cellId: string): string {
  return [
    "import artex_steer as s, urllib.request as u",
    `url, tok = s.proxy_handler_instance.settings.sinks[${JSON.stringify(cellId)}]`,
    "req = u.Request(url + '/api/steering/events', data=b'{\"events\":[]}', method='POST', headers={'Content-Type': 'application/json', 'Authorization': 'Bearer ' + tok})",
    "print(u.urlopen(req, timeout=5).read().decode())"
  ].join("\n");
}

export function checkSteerStatus(out: string, cellId: string): string | null {
  const m = /mode (\w+) sinks (\S*)/.exec(out);
  if (!m) return `artex_steer did not load: ${out.trim().slice(0, 200)}`;
  if (m[1] !== "enforce") return `guardrail mode is '${m[1]}', expected 'enforce' (ARTEX_STEER_MODE)`;
  if (!m[2].split(",").includes(cellId)) return `no event sink for ${cellId} (ARTEX_STEER_EVENT_SINKS)`;
  return null;
}

export function previewHash(step: PlannedStep, extra = ""): string {
  const material = JSON.stringify({
    id: step.id,
    commands: step.commands.map((c) => ({ argv: c.argv, stdin: c.stdinPreview ?? null, expectFailure: Boolean(c.expectFailure) })),
    files: step.files.map((f) => ({ path: f.path, sha: crypto.createHash("sha256").update(f.content).digest("hex") })),
    internal: step.internal ?? null,
    extra
  });
  return crypto.createHash("sha256").update(material).digest("hex");
}
