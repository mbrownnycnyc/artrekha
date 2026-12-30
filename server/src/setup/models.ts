// Lists the models an upstream offers, so the wizard can show a pick list instead of free text only.
// Provider-neutral on purpose: LiteLLM is the integration, this only asks the endpoint what it serves.
import { LLM_PROVIDERS, PROVIDER_DEFAULT_BASE } from "./plan.js";
import type { LlmProvider } from "./types.js";

export type ModelListResult = { ok: true; models: string[] } | { ok: false; status: number; error: string };

const TIMEOUT_MS = 10_000;
const MAX_PAGES = 10;

function trimBase(u: string): string {
  return u.replace(/\/+$/, "");
}

async function getJson(url: string, headers: Record<string, string>): Promise<{ status: number; body: unknown }> {
  const res = await fetch(url, { headers, redirect: "error", signal: AbortSignal.timeout(TIMEOUT_MS) });
  let body: unknown = null;
  try {
    body = await res.json();
  } catch {
    body = null;
  }
  return { status: res.status, body };
}

function ids(body: unknown): string[] {
  const data = (body as { data?: unknown })?.data;
  if (!Array.isArray(data)) return [];
  return data.map((m) => (m as { id?: unknown })?.id).filter((v): v is string => typeof v === "string" && v.length > 0);
}

export async function listModels(provider: string, baseUrl: string, apiKey: string): Promise<ModelListResult> {
  if (!(LLM_PROVIDERS as readonly string[]).includes(provider)) return { ok: false, status: 400, error: "Unknown provider." };
  const p = provider as LlmProvider;
  const base = trimBase(baseUrl.trim() || PROVIDER_DEFAULT_BASE[p]);
  if (!/^https?:\/\/[^\s]+$/i.test(base)) return { ok: false, status: 400, error: "Enter the provider base URL (http or https) first." };
  if (p !== "openai-compatible" && !apiKey) return { ok: false, status: 400, error: "Enter the API key first; this provider needs it to list models." };

  const found: string[] = [];
  try {
    if (p === "anthropic") {
      // GET /v1/models, paged with limit + after_id; response { data: [{ id }], has_more, last_id }.
      const headers = { "x-api-key": apiKey, "anthropic-version": "2023-06-01" };
      let after = "";
      for (let page = 0; page < MAX_PAGES; page++) {
        const q = new URLSearchParams({ limit: "1000" });
        if (after) q.set("after_id", after);
        const r = await getJson(`${base}/v1/models?${q}`, headers);
        if (r.status !== 200) return { ok: false, status: 502, error: `The provider answered HTTP ${r.status} (check the key and base URL).` };
        found.push(...ids(r.body));
        const b = r.body as { has_more?: unknown; last_id?: unknown };
        if (b?.has_more !== true || typeof b.last_id !== "string") break;
        after = b.last_id;
      }
    } else {
      // OpenAI and compatible servers: GET {base}/models, { data: [{ id }] }. Key optional for compatible.
      const headers: Record<string, string> = apiKey ? { Authorization: `Bearer ${apiKey}` } : {};
      const r = await getJson(`${base}/models`, headers);
      if (r.status !== 200) return { ok: false, status: 502, error: `The endpoint answered HTTP ${r.status} (check the key and base URL).` };
      found.push(...ids(r.body));
    }
  } catch (e) {
    const msg = e instanceof Error && e.name === "TimeoutError" ? "timed out" : "could not be reached";
    return { ok: false, status: 502, error: `The model endpoint ${msg}.` };
  }
  return { ok: true, models: [...new Set(found)].sort() };
}
