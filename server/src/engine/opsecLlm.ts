import type { OpsecFinding, OpsecPlan } from "../types.js";

// Drafts compensating controls for open OPSEC findings through LiteLLM. Output is a DRAFT:
// the operator edits it and marks a control applied; nothing here changes a policy.
// The prompt carries check metadata only: contacts are never sent.

export interface OpsecLlmConfig {
  url: string;
  apiKey: string;
  model: string;
}

const SYSTEM = [
  "You help a penetration-testing team close operational-security gaps on an AUTHORIZED engagement.",
  "For each open finding, propose concrete compensating controls the team can put in place or verify.",
  "Controls must keep the test authorized, attributable and deconflicted with the client.",
  "Never propose hiding the tester's identity from the client, anti-forensics, deleting logs, or evading the client's defenders.",
  'Answer with JSON only: {"controls": {"<finding id>": ["control", ...]}}. At most 3 controls per finding, each under 240 characters.'
].join(" ");

export function buildOpsecPrompt(plan: OpsecPlan | null, open: OpsecFinding[]): string {
  const planSummary = plan
    ? {
        deconfliction: plan.deconfliction,
        declaredEgressIpCount: plan.declaredEgressIps.length,
        noiseProfile: plan.noiseProfile,
        dataHandling: plan.dataHandling,
        retentionDays: plan.retentionDays,
        osintThirdParty: plan.osintThirdParty
      }
    : null;
  return JSON.stringify({
    plan: planSummary,
    openFindings: open.map((f) => ({ id: f.id, title: f.title, severity: f.severity, status: f.status, detail: f.detail, existingSuggestions: f.suggestedControls }))
  });
}

export function parseControls(raw: string, ids: string[]): Record<string, string[]> {
  const start = raw.indexOf("{");
  const end = raw.lastIndexOf("}");
  if (start < 0 || end <= start) throw new Error("model did not return JSON");
  const parsed = JSON.parse(raw.slice(start, end + 1)) as { controls?: Record<string, unknown> };
  const out: Record<string, string[]> = {};
  for (const id of ids) {
    const list = parsed.controls?.[id];
    if (!Array.isArray(list)) continue;
    out[id] = list
      .map((c) => String(c).replace(/[^\x20-\x7e]/g, " ").replace(/\s+/g, " ").trim())
      .filter((c) => c.length >= 10)
      .map((c) => c.slice(0, 240))
      .slice(0, 3);
  }
  return out;
}

export async function suggestOpsecControls(
  cfg: OpsecLlmConfig,
  plan: OpsecPlan | null,
  open: OpsecFinding[],
  fetchImpl: typeof fetch = fetch
): Promise<Record<string, string[]>> {
  if (!cfg.url || !cfg.apiKey) throw new Error("OPSEC_LLM_UNCONFIGURED: set OPSEC_LLM_URL and OPSEC_LLM_KEY");
  if (open.length === 0) return {};
  const res = await fetchImpl(`${cfg.url.replace(/\/$/, "")}/v1/chat/completions`, {
    method: "POST",
    headers: { Authorization: `Bearer ${cfg.apiKey}`, "Content-Type": "application/json" },
    body: JSON.stringify({
      model: cfg.model,
      temperature: 0.2,
      max_tokens: 1200,
      messages: [
        { role: "system", content: SYSTEM },
        { role: "user", content: buildOpsecPrompt(plan, open) }
      ]
    }),
    signal: AbortSignal.timeout(60_000)
  });
  const body = (await res.json().catch(() => ({}))) as { choices?: Array<{ message?: { content?: string } }>; error?: { message?: string } };
  if (!res.ok) throw new Error(`LLM request failed (HTTP ${res.status}): ${body.error?.message ?? "no detail"}`);
  return parseControls(body.choices?.[0]?.message?.content ?? "", open.map((f) => f.id));
}
