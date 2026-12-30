import crypto from "node:crypto";
import dns from "node:dns/promises";
import https from "node:https";
import type { LookupAddress } from "node:dns";
import type {
  ResearchAuditEntry,
  ResearchContract,
  ResearchFetchRequest
} from "../types.js";
import { domainMatchesRule, isPrivateOrReservedIp, parseIpv4ToInt } from "./scope.js";

export const ALLOWED_CONTENT_TYPE_PREFIXES = [
  "text/",
  "application/json",
  "application/xml",
  "application/xhtml+xml"
];

export interface BrokerValidationResult {
  ok: boolean;
  reasonCode: string;
  detail: string;
  parsedUrl?: URL;
  method: "GET" | "HEAD";
}

export interface TargetDataFilter {
  hostnames?: string[];
  ips?: string[];
  extraTerms?: string[];
  maxQueryLength?: number;
}

const PRIVATE_IPV4_TEXT_RE = /\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|169\.254\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b/;
const B64_PARAM_RE = /[A-Za-z0-9+/_-]{48,}={0,2}/;
const HEX_BLOB_RE = /\b[0-9a-fA-F]{48,}\b/;

/** Block target-derived data or high-entropy exfiltration blobs smuggled inside research URLs (Zero Trust G2). */
export function checkResearchTargetDataExfil(
  parsed: URL,
  filter?: TargetDataFilter
): { ok: true } | { ok: false; reasonCode: string; detail: string } {
  const maxQueryLength = filter?.maxQueryLength ?? 256;
  if (parsed.search.length > maxQueryLength) {
    return {
      ok: false,
      reasonCode: "ARGUS_TARGET_DATA_EXFIL",
      detail: `Query string length (${parsed.search.length}) exceeds ${maxQueryLength} byte limit`
    };
  }

  let surface = `${parsed.pathname}${parsed.search}${parsed.hash}`;
  try {
    surface = `${surface} ${decodeURIComponent(surface)}`;
  } catch {
    // Keep raw surface if malformed percent-encoding.
  }

  if (PRIVATE_IPV4_TEXT_RE.test(surface)) {
    return {
      ok: false,
      reasonCode: "ARGUS_TARGET_DATA_EXFIL",
      detail: "Research URL contains private/RFC1918/link-local IPv4 address"
    };
  }

  for (const [, val] of parsed.searchParams.entries()) {
    if (B64_PARAM_RE.test(val) || HEX_BLOB_RE.test(val)) {
      return {
        ok: false,
        reasonCode: "ARGUS_TARGET_DATA_EXFIL",
        detail: "Research query parameter contains suspected encoded exfiltration blob"
      };
    }
  }

  const lowered = surface.toLowerCase();
  const terms = [
    ...(filter?.hostnames ?? []),
    ...(filter?.ips ?? []),
    ...(filter?.extraTerms ?? [])
  ]
    .map((t) => t.trim().toLowerCase())
    .filter((t) => t.length >= 4);

  for (const term of terms) {
    if (lowered.includes(term)) {
      return {
        ok: false,
        reasonCode: "ARGUS_TARGET_DATA_EXFIL",
        detail: `Research URL references scoped target identifier '${term}'`
      };
    }
  }

  return { ok: true };
}

export function buildResearchContract(opts: {
  maxBytes: number;
  timeoutMs: number;
  allowDomains: string[];
  upstreamBridgeUrl: string | null;
}): ResearchContract {
  return {
    agentPattern: "argus-egress-rail",
    allowedSchemes: ["https"],
    allowedPorts: [443],
    allowedMethods: ["GET", "HEAD"],
    maxRedirects: 3,
    maxBytes: opts.maxBytes,
    timeoutMs: opts.timeoutMs,
    allowedContentTypes: [...ALLOWED_CONTENT_TYPE_PREFIXES],
    credentialsAllowed: false,
    ssrfBlocksPrivateAndMetadata: true,
    allowDomains: [...opts.allowDomains],
    upstreamBridgeUrl: opts.upstreamBridgeUrl
  };
}

export function validateBrokerRequestStructure(
  req: ResearchFetchRequest,
  contract: ResearchContract,
  targetFilter?: TargetDataFilter
): BrokerValidationResult {
  const methodRaw = (req.method ?? "GET").toUpperCase();
  if (methodRaw !== "GET" && methodRaw !== "HEAD") {
    return {
      ok: false,
      reasonCode: "ARGUS_METHOD_DENIED",
      detail: `Method '${methodRaw}' violates Argus contract (GET/HEAD only)`,
      method: "GET"
    };
  }
  const method = methodRaw as "GET" | "HEAD";

  let parsed: URL;
  try {
    parsed = new URL(req.url.trim());
  } catch {
    return {
      ok: false,
      reasonCode: "ARGUS_INVALID_URL",
      detail: "Malformed URL",
      method
    };
  }

  if (parsed.protocol !== "https:") {
    return {
      ok: false,
      reasonCode: "ARGUS_SCHEME_DENIED",
      detail: `Scheme '${parsed.protocol}' rejected; HTTPS is mandatory`,
      parsedUrl: parsed,
      method
    };
  }

  if (parsed.username || parsed.password) {
    return {
      ok: false,
      reasonCode: "ARGUS_CREDENTIALS_DENIED",
      detail: "URLs containing user:pass credentials are strictly prohibited",
      parsedUrl: parsed,
      method
    };
  }

  const effectivePort = parsed.port === "" ? 443 : Number(parsed.port);
  if (effectivePort !== 443) {
    return {
      ok: false,
      reasonCode: "ARGUS_PORT_DENIED",
      detail: `Port ${effectivePort} rejected; TCP/443 only`,
      parsedUrl: parsed,
      method
    };
  }

  const hostLower = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (!hostLower || hostLower === "localhost" || hostLower.endsWith(".local")) {
    return {
      ok: false,
      reasonCode: "ARGUS_SSRF_RESERVED_HOST",
      detail: `Host '${hostLower}' rejected (local/reserved hostname)`,
      parsedUrl: parsed,
      method
    };
  }

  if (parseIpv4ToInt(hostLower) !== null || hostLower.includes(":")) {
    if (isPrivateOrReservedIp(hostLower)) {
      return {
        ok: false,
        reasonCode: "ARGUS_SSRF_PRIVATE_OR_METADATA_IP",
        detail: `Literal IP '${hostLower}' is private, loopback, link-local, or cloud metadata`,
        parsedUrl: parsed,
        method
      };
    }
  }

  if (
    contract.allowDomains.length > 0 &&
    !contract.allowDomains.some((rule) => domainMatchesRule(hostLower, rule))
  ) {
    return {
      ok: false,
      reasonCode: "ARGUS_DOMAIN_NOT_ALLOWLISTED",
      detail: `Domain '${hostLower}' is not on RESEARCH_BROKER_ALLOW_DOMAINS rail`,
      parsedUrl: parsed,
      method
    };
  }

  const exfilCheck = checkResearchTargetDataExfil(parsed, targetFilter);
  if (!exfilCheck.ok) {
    return {
      ok: false,
      reasonCode: exfilCheck.reasonCode,
      detail: exfilCheck.detail,
      parsedUrl: parsed,
      method
    };
  }

  return {
    ok: true,
    reasonCode: "STRUCTURE_OK",
    detail: "Passed static Argus URL/method/port check",
    parsedUrl: parsed,
    method
  };
}

export function validateResolvedAddresses(addresses: string[]): {
  ok: boolean;
  reasonCode: string;
  detail: string;
  selectedIp?: string;
} {
  if (addresses.length === 0) {
    return {
      ok: false,
      reasonCode: "ARGUS_DNS_EMPTY",
      detail: "DNS resolution returned zero addresses"
    };
  }

  for (const ip of addresses) {
    if (isPrivateOrReservedIp(ip)) {
      return {
        ok: false,
        reasonCode: "ARGUS_SSRF_DNS_REBIND_BLOCKED",
        detail: `Resolved IP '${ip}' falls inside private, loopback, CGNAT, or metadata ranges`
      };
    }
  }

  return {
    ok: true,
    reasonCode: "DNS_PINNED",
    detail: `Pinned validated public IP ${addresses[0]}`,
    selectedIp: addresses[0]
  };
}

export function isAllowedContentType(rawHeader: string | undefined): boolean {
  if (!rawHeader) {
    return false;
  }
  const mediaType = rawHeader.split(";")[0].trim().toLowerCase();
  return ALLOWED_CONTENT_TYPE_PREFIXES.some((prefix) =>
    prefix.endsWith("/") ? mediaType.startsWith(prefix) : mediaType === prefix
  );
}

export function extractProseSnippet(rawBody: string, contentType: string): string {
  const lowerCt = contentType.toLowerCase();
  if (lowerCt.includes("html")) {
    const stripped = rawBody
      .replace(/<(script|style|noscript|svg|nav|header|footer)[^>]*>[\s\S]*?<\/\1>/gi, " ")
      .replace(/<[^>]+>/g, " ")
      .replace(/&nbsp;/gi, " ")
      .replace(/&lt;/gi, "<")
      .replace(/&gt;/gi, ">")
      .replace(/&amp;/gi, "&")
      .replace(/\s+/g, " ")
      .trim();
    return stripped.slice(0, 3000);
  }
  return rawBody.replace(/\s+/g, " ").trim().slice(0, 3000);
}

async function performPinnedHttpsHop(params: {
  url: URL;
  method: "GET" | "HEAD";
  pinnedIp: string;
  maxBytes: number;
  timeoutMs: number;
}): Promise<{
  statusCode: number;
  headers: Record<string, string | string[] | undefined>;
  bodyText: string;
  bytesRead: number;
}> {
  const { url, method, pinnedIp, maxBytes, timeoutMs } = params;
  const family = pinnedIp.includes(":") ? 6 : 4;

  return new Promise((resolve, reject) => {
    const req = https.request(
      {
        protocol: "https:",
        hostname: url.hostname,
        port: 443,
        path: `${url.pathname}${url.search}`,
        method,
        servername: url.hostname,
        headers: {
          Host: url.hostname,
          "User-Agent": "ScopeGate-Argus-Rail/1.0",
          Accept: "text/html, text/plain, application/json, application/xml;q=0.9"
        },
        lookup: (_hostname, _options, callback) => {
          callback(null, [{ address: pinnedIp, family }] as LookupAddress[]);
        }
      },
      (res) => {
        const statusCode = res.statusCode ?? 0;
        const clHeader = res.headers["content-length"];
        if (clHeader && Number(clHeader) > maxBytes) {
          req.destroy(new Error(`ARGUS_SIZE_CAP_EXCEEDED: Content-Length ${clHeader} > ${maxBytes}`));
          return;
        }

        const chunks: Buffer[] = [];
        let total = 0;

        res.on("data", (chunk: Buffer) => {
          total += chunk.length;
          if (total > maxBytes) {
            req.destroy(new Error(`ARGUS_SIZE_CAP_EXCEEDED: response exceeded ${maxBytes} bytes`));
            return;
          }
          chunks.push(chunk);
        });

        res.on("end", () => {
          resolve({
            statusCode,
            headers: res.headers,
            bodyText: Buffer.concat(chunks).toString("utf8"),
            bytesRead: total
          });
        });

        res.on("error", (err) => reject(err));
      }
    );

    req.setTimeout(timeoutMs, () => {
      req.destroy(new Error(`ARGUS_TIMEOUT: exceeded ${timeoutMs}ms`));
    });
    req.on("error", (err) => reject(err));
    req.end();
  });
}

export async function executeArgusFetch(
  req: ResearchFetchRequest,
  contract: ResearchContract,
  targetFilter?: TargetDataFilter
): Promise<ResearchAuditEntry> {
  const started = Date.now();
  const baseAudit = {
    id: crypto.randomUUID(),
    timestamp: new Date().toISOString(),
    requester: (req.requester || "operator").trim(),
    purpose: (req.purpose || "public_research_lookup").trim(),
    method: (req.method || "GET").toUpperCase(),
    requestedUrl: req.url
  };

  let currentUrlStr = req.url;
  let lastIp: string | undefined;

  for (let hop = 0; hop <= contract.maxRedirects; hop += 1) {
    const check = validateBrokerRequestStructure(
      { ...req, url: currentUrlStr },
      contract,
      targetFilter
    );
    if (!check.ok || !check.parsedUrl) {
      return {
        ...baseAudit,
        finalUrl: currentUrlStr,
        resolvedIp: lastIp,
        decision: "BLOCKED",
        reasonCode: check.reasonCode,
        detail: hop > 0 ? `Redirect hop ${hop} blocked: ${check.detail}` : check.detail,
        durationMs: Date.now() - started
      };
    }

    const host = check.parsedUrl.hostname.toLowerCase().replace(/^\[|\]$/g, "");
    let ips: string[];
    if (parseIpv4ToInt(host) !== null || host.includes(":")) {
      ips = [host];
    } else {
      try {
        const records = await dns.lookup(host, { all: true });
        ips = records.map((r) => r.address);
      } catch (err) {
        return {
          ...baseAudit,
          finalUrl: currentUrlStr,
          decision: "BLOCKED",
          reasonCode: "ARGUS_DNS_FAILED",
          detail: err instanceof Error ? err.message : "DNS resolution error",
          durationMs: Date.now() - started
        };
      }
    }

    const dnsCheck = validateResolvedAddresses(ips);
    if (!dnsCheck.ok || !dnsCheck.selectedIp) {
      return {
        ...baseAudit,
        finalUrl: currentUrlStr,
        decision: "BLOCKED",
        reasonCode: dnsCheck.reasonCode,
        detail: dnsCheck.detail,
        durationMs: Date.now() - started
      };
    }
    lastIp = dnsCheck.selectedIp;

    try {
      const hopResp = await performPinnedHttpsHop({
        url: check.parsedUrl,
        method: check.method,
        pinnedIp: lastIp,
        maxBytes: contract.maxBytes,
        timeoutMs: contract.timeoutMs
      });

      if (
        hopResp.statusCode >= 300 &&
        hopResp.statusCode < 400 &&
        hopResp.headers.location
      ) {
        if (hop === contract.maxRedirects) {
          return {
            ...baseAudit,
            finalUrl: currentUrlStr,
            resolvedIp: lastIp,
            decision: "BLOCKED",
            reasonCode: "ARGUS_MAX_REDIRECTS",
            detail: `Exceeded max redirect limit (${contract.maxRedirects})`,
            httpStatus: hopResp.statusCode,
            durationMs: Date.now() - started
          };
        }
        const loc = Array.isArray(hopResp.headers.location)
          ? hopResp.headers.location[0]
          : hopResp.headers.location;
        currentUrlStr = new URL(loc, check.parsedUrl).toString();
        continue;
      }

      const rawCt = Array.isArray(hopResp.headers["content-type"])
        ? hopResp.headers["content-type"][0]
        : hopResp.headers["content-type"];
      if (check.method === "GET" && !isAllowedContentType(rawCt)) {
        return {
          ...baseAudit,
          finalUrl: currentUrlStr,
          resolvedIp: lastIp,
          decision: "BLOCKED",
          reasonCode: "ARGUS_CONTENT_TYPE_DENIED",
          detail: `Content-Type '${rawCt || "missing"}' is outside Argus text/json/xml allowlist`,
          httpStatus: hopResp.statusCode,
          contentType: rawCt,
          bytesRead: hopResp.bytesRead,
          durationMs: Date.now() - started
        };
      }

      return {
        ...baseAudit,
        finalUrl: currentUrlStr,
        resolvedIp: lastIp,
        decision: "ALLOWED",
        reasonCode: "ARGUS_FETCH_OK",
        detail: `Fetched ${hopResp.bytesRead} bytes via pinned TLS (${lastIp})`,
        httpStatus: hopResp.statusCode,
        contentType: rawCt,
        bytesRead: hopResp.bytesRead,
        durationMs: Date.now() - started,
        extractedPreview:
          check.method === "GET"
            ? extractProseSnippet(hopResp.bodyText, rawCt || "text/plain")
            : undefined
      };
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Upstream fetch error";
      const code = msg.startsWith("ARGUS_SIZE_CAP_EXCEEDED")
        ? "ARGUS_SIZE_CAP_EXCEEDED"
        : msg.startsWith("ARGUS_TIMEOUT")
          ? "ARGUS_TIMEOUT"
          : "ARGUS_FETCH_FAILED";
      return {
        ...baseAudit,
        finalUrl: currentUrlStr,
        resolvedIp: lastIp,
        decision: "BLOCKED",
        reasonCode: code,
        detail: msg,
        durationMs: Date.now() - started
      };
    }
  }

  return {
    ...baseAudit,
    finalUrl: currentUrlStr,
    resolvedIp: lastIp,
    decision: "BLOCKED",
    reasonCode: "ARGUS_MAX_REDIRECTS",
    detail: "Exceeded redirect limit",
    durationMs: Date.now() - started
  };
}
