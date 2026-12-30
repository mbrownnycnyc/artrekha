import crypto from "node:crypto";

// Minimal MCP (JSON-RPC 2.0 over HTTP POST, JSON replies) as spoken by ARTEX's
// mcphttp client: initialize -> notifications/initialized -> tools/list -> tools/call.

export interface ShimDeps {
  controlPlaneUrl: string;
  submitterToken: string;
  brokerUrl: string;
  fetchImpl: typeof fetch;
}

export interface ShimContext {
  cellId: string;
}

interface RpcMessage {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
}

const SUPPORTED_VERSIONS = ["2025-11-25", "2025-06-18", "2025-03-26"];
const CVE_RE = /^CVE-\d{4}-\d{4,7}$/i;

export const SHIM_TOOLS = [
  {
    name: "osint_submit_candidate",
    description:
      "Report a host or IP you discovered that is NOT in the signed scope. It goes to a human review queue. " +
      "It is NOT added to scope and you must NOT test it. Only a human can promote it, and a different human must re-sign the policy.",
    inputSchema: {
      type: "object",
      properties: {
        kind: { type: "string", enum: ["host", "ip"] },
        value: { type: "string", description: "hostname or IPv4 address" },
        reason: { type: "string", description: "where you saw it and why it may belong to the client (required, audited)" }
      },
      required: ["kind", "value", "reason"]
    }
  },
  {
    name: "osint_request_passive_scan",
    description:
      "Ask the operator to run a PASSIVE SpiderFoot scan on a target under the engagement's declared roots. " +
      "Queued for human review; results arrive later through the scope pipeline, not to you directly.",
    inputSchema: {
      type: "object",
      properties: {
        target: { type: "string" },
        reason: { type: "string" }
      },
      required: ["target", "reason"]
    }
  },
  {
    name: "scope_status",
    description: "Return the signed, enforced scope of this cell (hosts, IPs, policy hash, expiry). Anything else is unreachable.",
    inputSchema: { type: "object", properties: {} }
  },
  {
    name: "research_fetch",
    description:
      "Read-only public research through the Argus rail: HTTPS GET of a public reference page (docs, advisories). " +
      "Never use it against targets. Text/JSON/XML only, size capped, no credentials.",
    inputSchema: {
      type: "object",
      properties: {
        url: { type: "string" },
        purpose: { type: "string" }
      },
      required: ["url", "purpose"]
    }
  },
  {
    name: "research_cve",
    description: "Look up a CVE record (NVD) through the Argus rail. Input is the CVE id only.",
    inputSchema: {
      type: "object",
      properties: { cve_id: { type: "string", description: "e.g. CVE-2024-3400" } },
      required: ["cve_id"]
    }
  }
] as const;

export function parseCellTokens(raw: string): Map<string, string> {
  const out = new Map<string, string>();
  for (const item of raw.split(",").map((s) => s.trim()).filter(Boolean)) {
    const idx = item.indexOf(":");
    const cellId = item.slice(0, idx).trim();
    const token = item.slice(idx + 1).trim();
    if (idx > 0 && cellId && token.length >= 24) {
      out.set(token, cellId);
    }
  }
  return out;
}

function textResult(payload: unknown, isError = false) {
  return {
    content: [{ type: "text", text: typeof payload === "string" ? payload : JSON.stringify(payload, null, 2) }],
    isError
  };
}

async function postJson(deps: ShimDeps, url: string, body: unknown, bearer?: string) {
  const res = await deps.fetchImpl(url, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...(bearer ? { Authorization: `Bearer ${bearer}` } : {}) },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(20_000)
  });
  const json = (await res.json().catch(() => ({}))) as Record<string, unknown>;
  return { status: res.status, json };
}

async function callTool(name: string, args: Record<string, unknown>, ctx: ShimContext, deps: ShimDeps) {
  const str = (k: string) => String(args[k] ?? "").trim();
  switch (name) {
    case "osint_submit_candidate":
    case "osint_request_passive_scan": {
      const isScan = name === "osint_request_passive_scan";
      const { status, json } = await postJson(
        deps,
        `${deps.controlPlaneUrl}/api/review/candidates`,
        {
          kind: isScan ? "scan_request" : str("kind"),
          value: isScan ? str("target") : str("value"),
          reason: str("reason"),
          source: "artex-agent",
          cellId: ctx.cellId
        },
        deps.submitterToken
      );
      if (status >= 400) return textResult({ queued: false, error: json.error ?? `HTTP ${status}` }, true);
      return textResult({
        queued: true,
        duplicate: json.duplicate,
        alreadyInScope: json.alreadyInScope,
        enforced: false,
        note: "Queued for human review. Do not test this target; it is unreachable until a signed policy includes it."
      });
    }
    case "scope_status": {
      const res = await deps.fetchImpl(`${deps.controlPlaneUrl}/api/review/signed-scope`, {
        headers: { Authorization: `Bearer ${deps.submitterToken}` },
        signal: AbortSignal.timeout(10_000)
      });
      const json = await res.json().catch(() => ({}));
      return textResult(json, !res.ok);
    }
    case "research_fetch":
    case "research_cve": {
      let url = str("url");
      let purpose = str("purpose") || "public_research_lookup";
      if (name === "research_cve") {
        const cve = str("cve_id").toUpperCase();
        if (!CVE_RE.test(cve)) return textResult({ error: "cve_id must look like CVE-YYYY-NNNN" }, true);
        url = `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(cve)}`;
        purpose = `cve_lookup:${cve}`;
      }
      const { status, json } = await postJson(deps, `${deps.brokerUrl}/fetch`, {
        url,
        method: "GET",
        requester: `artex:${ctx.cellId}`,
        purpose: purpose.slice(0, 200)
      });
      const entry = (json.entry ?? {}) as Record<string, unknown>;
      if (status >= 400 || entry.decision !== "ALLOWED") {
        return textResult({ allowed: false, reasonCode: entry.reasonCode, detail: entry.detail }, true);
      }
      return textResult({
        allowed: true,
        finalUrl: entry.finalUrl,
        httpStatus: entry.httpStatus,
        contentType: entry.contentType,
        preview: entry.extractedPreview
      });
    }
    default:
      return null;
  }
}

export async function handleMcpMessage(raw: unknown, ctx: ShimContext, deps: ShimDeps): Promise<Record<string, unknown> | null> {
  const msg = (raw ?? {}) as RpcMessage;
  const id = msg.id ?? null;
  const err = (code: number, message: string) => ({ jsonrpc: "2.0", id, error: { code, message } });

  if (msg.jsonrpc !== "2.0" || typeof msg.method !== "string") {
    return err(-32600, "invalid JSON-RPC request");
  }
  if (msg.id === undefined) {
    return null; // notification (notifications/initialized, cancelled, ...)
  }
  switch (msg.method) {
    case "initialize": {
      const asked = String(msg.params?.protocolVersion ?? "");
      if (!SUPPORTED_VERSIONS.includes(asked)) {
        return err(-32602, `Unsupported protocol version: ${asked}; supported ${SUPPORTED_VERSIONS.join(", ")}`);
      }
      return {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: asked,
          capabilities: { tools: { listChanged: false } },
          serverInfo: { name: "artrekha-osint-shim", version: "1.0.0" },
          instructions:
            "Scope is fixed by a signed policy outside this cell. Use osint_submit_candidate for anything new; never test it."
        }
      };
    }
    case "ping":
      return { jsonrpc: "2.0", id, result: {} };
    case "tools/list":
      return { jsonrpc: "2.0", id, result: { tools: SHIM_TOOLS } };
    case "tools/call": {
      const name = String(msg.params?.name ?? "");
      const args = (msg.params?.arguments ?? {}) as Record<string, unknown>;
      try {
        const result = await callTool(name, args, ctx, deps);
        if (result === null) return err(-32602, `unknown tool '${name}'`);
        return { jsonrpc: "2.0", id, result };
      } catch (e) {
        return { jsonrpc: "2.0", id, result: textResult({ error: e instanceof Error ? e.message : "shim error" }, true) };
      }
    }
    default:
      return err(-32601, `method '${msg.method}' not found`);
  }
}

export function newCellToken(): string {
  return crypto.randomBytes(24).toString("base64url");
}
