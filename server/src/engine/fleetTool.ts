// fleet-tool: one-shot admin actions that must run INSIDE the deployment, because the admin
// APIs they call (LiteLLM key management, Tyk control API, ARTEX first-run claim) are not
// published to the operator's machine. The setup wizard invokes them through
// `docker compose exec` / `kubectl exec` and passes secrets on stdin, never in argv.

type FetchFn = typeof fetch;

export interface RegisterCellInput {
  cellId: string;
  litellmKey: string;
  tykKey: string;
  budgetUsd: number;
  models: string[];
  ttlMinutes?: number;
  // External Tyk only: the cell's API definition, pushed through the control API.
  // A bundled Tyk reads it from its apps folder (written by Terraform) instead.
  apiDefinition?: Record<string, unknown>;
}

export interface RegisterCellEnv {
  litellmUrl: string;
  litellmMasterKey: string;
  tykUrl: string;
  tykSecret: string;
}

async function call(fetchImpl: FetchFn, url: string, init: RequestInit): Promise<{ status: number; body: string }> {
  const res = await fetchImpl(url, { ...init, signal: AbortSignal.timeout(15_000) });
  return { status: res.status, body: await res.text() };
}

export function validateRegisterInput(raw: unknown): RegisterCellInput {
  const r = (raw ?? {}) as Partial<RegisterCellInput>;
  if (!r.cellId || !/^[a-z0-9][a-z0-9-]{1,30}$/.test(r.cellId)) throw new Error("cellId is invalid");
  if (!r.litellmKey || !r.litellmKey.startsWith("sk-") || r.litellmKey.length < 20) throw new Error("litellmKey must start with sk- and be at least 20 chars");
  if (!r.tykKey || r.tykKey.length < 16 || !/^[A-Za-z0-9_-]+$/.test(r.tykKey)) throw new Error("tykKey must be at least 16 URL-safe chars");
  const budgetUsd = Number(r.budgetUsd);
  if (!Number.isFinite(budgetUsd) || budgetUsd <= 0) throw new Error("budgetUsd must be positive");
  const models = Array.isArray(r.models) && r.models.length > 0 ? r.models.map(String) : ["artex-planner", "artex-worker", "artex-fast"];
  let ttlMinutes: number | undefined;
  if (r.ttlMinutes !== undefined && r.ttlMinutes !== null) {
    const t = Number(r.ttlMinutes);
    if (!Number.isInteger(t) || t < 15 || t > 7 * 24 * 60) {
      throw new Error("ttlMinutes must be an integer between 15 and 10080");
    }
    ttlMinutes = t;
  }
  let apiDefinition: Record<string, unknown> | undefined;
  if (r.apiDefinition !== undefined && r.apiDefinition !== null) {
    const d = r.apiDefinition as Record<string, unknown>;
    if (typeof d !== "object" || Array.isArray(d) || d.api_id !== `mcp-${r.cellId}`) {
      throw new Error(`apiDefinition must be an object with api_id 'mcp-${r.cellId}'`);
    }
    apiDefinition = d;
  }
  return {
    cellId: r.cellId,
    litellmKey: r.litellmKey,
    tykKey: r.tykKey,
    budgetUsd,
    models,
    ...(ttlMinutes !== undefined ? { ttlMinutes } : {}),
    ...(apiDefinition ? { apiDefinition } : {})
  };
}

/** Create or update an API definition through the Tyk control API (file-based gateways write it to app_path). */
async function pushApiDefinition(fetchImpl: FetchFn, tykUrl: string, headers: Record<string, string>, apiId: string, def: Record<string, unknown>) {
  const one = `${tykUrl}/tyk/apis/${encodeURIComponent(apiId)}`;
  const existing = await call(fetchImpl, one, { method: "GET", headers });
  const res =
    existing.status === 200
      ? await call(fetchImpl, one, { method: "PUT", headers, body: JSON.stringify(def) })
      : await call(fetchImpl, `${tykUrl}/tyk/apis`, { method: "POST", headers, body: JSON.stringify(def) });
  if (res.status !== 200) {
    throw new Error(`Tyk refused API definition '${apiId}' (HTTP ${res.status}): ${res.body.slice(0, 200)}. The gateway must be Tyk OSS with use_db_app_configs off.`);
  }
}

/** Derive LiteLLM duration and Tyk unix expiry timestamp from an engagement TTL (Zero Trust G4). */
export function buildKeyExpiryPayload(
  ttlMinutes?: number,
  nowSec = Math.floor(Date.now() / 1000)
): { litellmDuration?: string; tykExpires?: number } {
  if (!ttlMinutes || ttlMinutes <= 0) return {};
  return {
    litellmDuration: `${ttlMinutes}m`,
    tykExpires: nowSec + ttlMinutes * 60
  };
}

// Idempotent: creating an existing key falls back to updating it.
export async function registerCell(input: RegisterCellInput, env: RegisterCellEnv, fetchImpl: FetchFn = fetch) {
  const tykHeaders = { "x-tyk-authorization": env.tykSecret, "Content-Type": "application/json" };
  const apiId = `mcp-${input.cellId}`;
  const expiry = buildKeyExpiryPayload(input.ttlMinutes);

  if (input.apiDefinition) await pushApiDefinition(fetchImpl, env.tykUrl, tykHeaders, apiId, input.apiDefinition);

  // Pick up API definitions written since Tyk started (one per cell).
  const reload = await call(fetchImpl, `${env.tykUrl}/tyk/reload/group`, { method: "GET", headers: tykHeaders });
  if (reload.status !== 200) throw new Error(`Tyk reload failed (HTTP ${reload.status}): ${reload.body.slice(0, 200)}`);
  // Reload is async: poll until Tyk has loaded the API definition.
  let apis: { status: number; body: string } = { status: 0, body: "" };
  for (let i = 0; i < 10; i++) {
    if (i > 0) await new Promise((r) => setTimeout(r, 2000));
    apis = await call(fetchImpl, `${env.tykUrl}/tyk/apis/${encodeURIComponent(apiId)}`, { method: "GET", headers: tykHeaders });
    if (apis.status === 200) break;
  }
  if (apis.status !== 200) {
    throw new Error(
      `Tyk does not have API '${apiId}' loaded (HTTP ${apis.status}). If the gateway log says "Detected 0 APIs", it cannot read its apps directory ` +
        `(it must run as the owner of tyk-apps/: TYK_RUN_AS); otherwise check the generated API definition`
    );
  }

  const session = {
    alias: input.cellId,
    org_id: "artrekha",
    rate: 30,
    per: 60,
    quota_max: 5000,
    quota_renewal_rate: 86400,
    expires: expiry.tykExpires ?? 0,
    access_rights: { [apiId]: { api_id: apiId, api_name: apiId, versions: ["Default"] } },
    meta_data: { cell: input.cellId }
  };
  const keyUrl = `${env.tykUrl}/tyk/keys/${encodeURIComponent(input.tykKey)}`;
  let tyk = await call(fetchImpl, keyUrl, { method: "POST", headers: tykHeaders, body: JSON.stringify(session) });
  if (tyk.status !== 200) {
    tyk = await call(fetchImpl, keyUrl, { method: "PUT", headers: tykHeaders, body: JSON.stringify(session) });
  }
  if (tyk.status !== 200) throw new Error(`Tyk key registration failed (HTTP ${tyk.status}): ${tyk.body.slice(0, 200)}`);

  const llmHeaders = { Authorization: `Bearer ${env.litellmMasterKey}`, "Content-Type": "application/json" };
  const keyBody = {
    key: input.litellmKey,
    key_alias: input.cellId,
    models: input.models,
    max_budget: input.budgetUsd,
    budget_duration: "30d",
    ...(expiry.litellmDuration ? { duration: expiry.litellmDuration } : {}),
    rpm_limit: 60,
    metadata: { cell: input.cellId }
  };
  let llm = await call(fetchImpl, `${env.litellmUrl}/key/generate`, { method: "POST", headers: llmHeaders, body: JSON.stringify(keyBody) });
  let llmAction = "created";
  if (llm.status !== 200) {
    const { key_alias: _alias, ...updateBody } = keyBody;
    llm = await call(fetchImpl, `${env.litellmUrl}/key/update`, { method: "POST", headers: llmHeaders, body: JSON.stringify(updateBody) });
    llmAction = "updated";
  }
  if (llm.status !== 200) throw new Error(`LiteLLM key registration failed (HTTP ${llm.status}): ${llm.body.slice(0, 200)}`);

  return { ok: true, cellId: input.cellId, tyk: "registered", litellm: llmAction };
}

export interface ArtexBootstrapInput {
  setupToken: string;
  mcpUrl: string;
  mcpAuthorization: string;
  hexstrike?: { mcpUrl: string; authorization: string };
}

export interface ArtexBootstrapEnv {
  artexUrl: string;
  adminPassword: string;
}

const MCP_NAME = "artrekha";
const HEXSTRIKE_MCP_NAME = "hexstrike";

export async function bootstrapArtex(input: ArtexBootstrapInput, env: ArtexBootstrapEnv, fetchImpl: FetchFn = fetch) {
  if (!env.artexUrl || env.adminPassword.length < 12) throw new Error("ARTEX_ENFORCER_URL and ARTEX_ENFORCER_PASSWORD must be set in the control plane");
  // Bundled Tyk: http://10.77.0.10:8080/...; an external one is any IPv4 and port (cells have no DNS).
  if (!/^https?:\/\/[0-9.]+:\d{1,5}\/mcp\/[a-z0-9-]+\/$/.test(input.mcpUrl)) throw new Error("mcpUrl must be the cell's Tyk MCP URL");
  const json = { "Content-Type": "application/json" };

  const status = await call(fetchImpl, `${env.artexUrl}/api/auth/status`, { method: "GET" });
  if (status.status !== 200) throw new Error(`ARTEX is not ready (HTTP ${status.status})`);
  const initialized = Boolean((JSON.parse(status.body) as { initialized?: boolean }).initialized);

  let token = "";
  let claimed = false;
  if (!initialized) {
    if (!/^[0-9a-f]{32}$/.test(input.setupToken)) throw new Error("ARTEX is unclaimed but no setup token was found in its log");
    const init = await call(fetchImpl, `${env.artexUrl}/api/auth/init`, {
      method: "POST",
      headers: json,
      body: JSON.stringify({ password: env.adminPassword, setup_token: input.setupToken })
    });
    if (init.status !== 200) throw new Error(`ARTEX claim failed (HTTP ${init.status}): ${init.body.slice(0, 200)}`);
    token = String((JSON.parse(init.body) as { token?: string }).token ?? "");
    claimed = true;
  } else {
    const login = await call(fetchImpl, `${env.artexUrl}/api/auth/login`, {
      method: "POST",
      headers: json,
      body: JSON.stringify({ username: "ARTEX", password: env.adminPassword })
    });
    if (login.status !== 200) {
      throw new Error(`ARTEX is already claimed and the wizard's admin password does not work (HTTP ${login.status}). Someone claimed it by hand.`);
    }
    token = String((JSON.parse(login.body) as { token?: string }).token ?? "");
  }
  if (!token) throw new Error("ARTEX returned no session token");
  const auth = { ...json, Authorization: `Bearer ${token}` };

  const list = await call(fetchImpl, `${env.artexUrl}/api/mcp`, { method: "GET", headers: auth });
  if (list.status !== 200) throw new Error(`ARTEX MCP list failed (HTTP ${list.status})`);
  const servers = ((JSON.parse(list.body) as { servers?: Array<{ id: number; name: string }> }).servers ?? []);
  const existing = servers.find((m) => m.name === MCP_NAME);
  const save = await call(fetchImpl, `${env.artexUrl}/api/mcp`, {
    method: "POST",
    headers: auth,
    body: JSON.stringify({
      ...(existing ? { id: existing.id } : {}),
      name: MCP_NAME,
      transport: "http",
      url: input.mcpUrl,
      args: [],
      env: { Authorization: input.mcpAuthorization },
      enabled: true,
      insecure: false,
      timeout_seconds: 120
    })
  });
  if (save.status !== 200) throw new Error(`ARTEX MCP save failed (HTTP ${save.status}): ${save.body.slice(0, 200)}`);
  const id = Number((JSON.parse(save.body) as { id?: number }).id ?? existing?.id ?? 0);

  // Re-discover tools explicitly: on an update ARTEX does not refresh the cache by itself.
  const refresh = await call(fetchImpl, `${env.artexUrl}/api/mcp/${id}/refresh`, { method: "POST", headers: auth });
  const tools =
    refresh.status === 200
      ? ((JSON.parse(refresh.body) as { tools?: Array<{ name?: string } | string> }).tools ?? []).map((t) => (typeof t === "string" ? t : String(t.name ?? "")))
      : [];

  let hexstrikeResult: { mcpServerId: number; tools: string[] } | undefined;
  if (input.hexstrike) {
    const hsList = await call(fetchImpl, `${env.artexUrl}/api/mcp`, { method: "GET", headers: auth });
    const hsServers = hsList.status === 200
      ? ((JSON.parse(hsList.body) as { servers?: Array<{ id: number; name: string }> }).servers ?? [])
      : servers;
    const hsExisting = hsServers.find((m) => m.name === HEXSTRIKE_MCP_NAME);
    const hsSave = await call(fetchImpl, `${env.artexUrl}/api/mcp`, {
      method: "POST",
      headers: auth,
      body: JSON.stringify({
        ...(hsExisting ? { id: hsExisting.id } : {}),
        name: HEXSTRIKE_MCP_NAME,
        transport: "http",
        url: input.hexstrike.mcpUrl,
        args: [],
        env: { Authorization: input.hexstrike.authorization },
        enabled: true,
        insecure: false,
        timeout_seconds: 120
      })
    });
    if (hsSave.status === 200) {
      const hsId = Number((JSON.parse(hsSave.body) as { id?: number }).id ?? hsExisting?.id ?? 0);
      const hsRefresh = await call(fetchImpl, `${env.artexUrl}/api/mcp/${hsId}/refresh`, { method: "POST", headers: auth });
      const hsTools = hsRefresh.status === 200
        ? ((JSON.parse(hsRefresh.body) as { tools?: Array<{ name?: string } | string> }).tools ?? []).map((t) => (typeof t === "string" ? t : String(t.name ?? "")))
        : [];
      hexstrikeResult = { mcpServerId: hsId, tools: hsTools };
    }
  }

  return { ok: refresh.status === 200, claimed, mcpServerId: id, tools, hexstrike: hexstrikeResult, refreshStatus: refresh.status, refreshError: refresh.status === 200 ? undefined : refresh.body.slice(0, 200) };
}
