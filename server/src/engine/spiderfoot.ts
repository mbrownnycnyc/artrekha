import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type {
  AssetKind,
  CanonicalAsset,
  IngestionReport,
  L4PortRule,
  ScopePolicy,
  SpiderFootRawEvent
} from "../types.js";
import { domainMatchesRule, ipInCidrV4, parseIpv4ToInt } from "./scope.js";

const VERBOSE_BLOB_TYPES = new Set([
  "RAW_RIR_DATA",
  "SSL_CERTIFICATE_RAW",
  "RAW_DNS_RECORDS",
  "DOMAIN_WHOIS",
  "NETBLOCK_WHOIS",
  "RAW_FILE_META_DATA"
]);

function resolveDemoFixturePath(): string {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const candidate1 = path.resolve(here, "../demo/sample-spiderfoot.json");
  if (fs.existsSync(candidate1)) {
    return candidate1;
  }
  const candidate2 = path.resolve(process.cwd(), "server/src/demo/sample-spiderfoot.json");
  if (fs.existsSync(candidate2)) {
    return candidate2;
  }
  return path.resolve(process.cwd(), "src/demo/sample-spiderfoot.json");
}

function resolvePlaceholderDate(raw: string | undefined, nowMs: number): string {
  if (!raw) {
    return new Date(nowMs).toISOString();
  }
  const match = /^__DAYS_AGO_(\d+)__$/.exec(raw.trim());
  if (match) {
    const days = Number(match[1]);
    return new Date(nowMs - days * 86_400_000).toISOString();
  }
  const parsed = Date.parse(raw);
  if (Number.isFinite(parsed)) {
    return new Date(parsed).toISOString();
  }
  return new Date(nowMs).toISOString();
}

export function loadDemoSpiderFootEvents(nowMs = Date.now()): SpiderFootRawEvent[] {
  const fixturePath = resolveDemoFixturePath();
  const parsed = JSON.parse(fs.readFileSync(fixturePath, "utf8")) as SpiderFootRawEvent[];
  return parsed.map((evt) => ({
    ...evt,
    lastSeen: resolvePlaceholderDate(evt.lastSeen, nowMs)
  }));
}

export function estimateTokens(textOrBytes: string | number): number {
  const bytes = typeof textOrBytes === "number" ? textOrBytes : Buffer.byteLength(textOrBytes, "utf8");
  return Math.max(1, Math.ceil(bytes / 4));
}

function inferEntityFromEvent(evt: SpiderFootRawEvent): {
  kind: AssetKind;
  key: string;
  value: string;
  domain?: string;
  ip?: string;
  portRule?: L4PortRule;
} {
  const rawData = String(evt.data ?? "").trim();
  const host = evt.host?.trim().toLowerCase();
  const explicitIp = evt.ip?.trim();

  if (evt.type === "TCP_PORT_OPEN" || evt.type === "UDP_PORT_OPEN") {
    const proto = evt.type === "UDP_PORT_OPEN" ? "udp" : (evt.proto ?? "tcp");
    const hpMatch = /^(\d+\.\d+\.\d+\.\d+):(\d+)$/.exec(rawData);
    const ip = explicitIp ?? (hpMatch ? hpMatch[1] : undefined);
    const port = evt.port ?? (hpMatch ? Number(hpMatch[2]) : undefined);
    if (host) {
      return {
        kind: host.split(".").length > 2 ? "subdomain" : "domain",
        key: `host:${host}`,
        value: host,
        domain: host,
        ip,
        portRule: port ? { proto, port } : undefined
      };
    }
    if (ip) {
      return {
        kind: "ip",
        key: `ip:${ip}`,
        value: ip,
        ip,
        portRule: port ? { proto, port } : undefined
      };
    }
  }

  if (evt.type === "IP_ADDRESS" || evt.type === "INTERNAL_IP_ADDRESS" || parseIpv4ToInt(rawData) !== null) {
    const ip = explicitIp ?? rawData;
    if (host) {
      return {
        kind: host.split(".").length > 2 ? "subdomain" : "domain",
        key: `host:${host}`,
        value: host,
        domain: host,
        ip,
        portRule: evt.port ? { proto: evt.proto ?? "tcp", port: evt.port } : undefined
      };
    }
    return {
      kind: "ip",
      key: `ip:${ip}`,
      value: ip,
      ip,
      portRule: evt.port ? { proto: evt.proto ?? "tcp", port: evt.port } : undefined
    };
  }

  if (host) {
    return {
      kind: host.split(".").length > 2 ? "subdomain" : "domain",
      key: `host:${host}`,
      value: host,
      domain: host,
      ip: explicitIp,
      portRule: evt.port ? { proto: evt.proto ?? "tcp", port: evt.port } : undefined
    };
  }

  const normalizedData = rawData.toLowerCase();
  if (/^[a-z0-9.-]+\.[a-z]{2,}$/.test(normalizedData)) {
    return {
      kind: normalizedData.split(".").length > 2 ? "subdomain" : "domain",
      key: `host:${normalizedData}`,
      value: normalizedData,
      domain: normalizedData,
      ip: explicitIp,
      portRule: evt.port ? { proto: evt.proto ?? "tcp", port: evt.port } : undefined
    };
  }

  return {
    kind: "service",
    key: `raw:${evt.type}:${normalizedData.slice(0, 64)}`,
    value: normalizedData.slice(0, 128),
    ip: explicitIp,
    portRule: evt.port ? { proto: evt.proto ?? "tcp", port: evt.port } : undefined
  };
}

export function ingestSpiderFootEvents(
  events: SpiderFootRawEvent[],
  sourceMode: "demo" | "upload" | "external",
  nowMs = Date.now()
): { assets: CanonicalAsset[]; report: IngestionReport } {
  const rawPayloadBytes = Buffer.byteLength(JSON.stringify(events), "utf8");
  const estimatedRawTokens = estimateTokens(rawPayloadBytes);

  let strippedBlobCount = 0;
  const modulesUsed = new Set<string>();
  const scanId = events[0]?.scanId || `${sourceMode}-${new Date(nowMs).toISOString().slice(0, 10)}`;

  interface MutableBucket {
    kind: AssetKind;
    value: string;
    ips: Set<string>;
    domains: Set<string>;
    ports: Map<string, L4PortRule>;
    asn?: string;
    org?: string;
    sources: Set<string>;
    eventTypes: Set<string>;
    eventCount: number;
    fpCount: number;
    firstSeenMs: number;
    lastSeenMs: number;
  }

  const buckets = new Map<string, MutableBucket>();

  for (const evt of events) {
    const mod = (evt.module || "unknown").trim();
    modulesUsed.add(mod);

    if (VERBOSE_BLOB_TYPES.has(evt.type)) {
      strippedBlobCount += 1;
      // Only attach metadata provenance if a host is named; discard the verbose blob body
      if (!evt.host) {
        continue;
      }
    }

    const inferred = inferEntityFromEvent(evt);
    const seenIso = resolvePlaceholderDate(evt.lastSeen, nowMs);
    const seenMs = Date.parse(seenIso);

    let bucket = buckets.get(inferred.key);
    if (!bucket) {
      bucket = {
        kind: inferred.kind,
        value: inferred.value,
        ips: new Set<string>(),
        domains: new Set<string>(),
        ports: new Map<string, L4PortRule>(),
        sources: new Set<string>(),
        eventTypes: new Set<string>(),
        eventCount: 0,
        fpCount: 0,
        firstSeenMs: seenMs,
        lastSeenMs: seenMs
      };
      buckets.set(inferred.key, bucket);
    }

    if (inferred.ip && parseIpv4ToInt(inferred.ip) !== null) {
      bucket.ips.add(inferred.ip);
    }
    if (inferred.domain) {
      bucket.domains.add(inferred.domain);
    }
    if (inferred.portRule) {
      bucket.ports.set(`${inferred.portRule.proto}:${inferred.portRule.port}`, inferred.portRule);
    }
    if (evt.asn && !bucket.asn) {
      bucket.asn = evt.asn.trim().toUpperCase();
    }
    if (evt.org && !bucket.org) {
      bucket.org = evt.org.trim();
    }
    bucket.sources.add(mod);
    bucket.eventTypes.add(evt.type);
    bucket.eventCount += 1;
    if (Number(evt.fp ?? 0) > 0) {
      bucket.fpCount += 1;
    }
    if (seenMs < bucket.firstSeenMs) {
      bucket.firstSeenMs = seenMs;
    }
    if (seenMs > bucket.lastSeenMs) {
      bucket.lastSeenMs = seenMs;
    }
  }

  const assets: CanonicalAsset[] = [];
  for (const [key, b] of buckets.entries()) {
    const id = crypto.createHash("sha256").update(key).digest("hex").slice(0, 12);
    const ageDays = Math.max(0, Math.floor((nowMs - b.lastSeenMs) / 86_400_000));
    assets.push({
      id,
      kind: b.kind,
      value: b.value,
      resolvedIps: Array.from(b.ips).sort(),
      domains: Array.from(b.domains).sort(),
      ports: Array.from(b.ports.values()).sort((a, c) => a.port - c.port),
      asn: b.asn,
      org: b.org,
      sources: Array.from(b.sources).sort(),
      eventTypes: Array.from(b.eventTypes).sort(),
      eventCount: b.eventCount,
      fpCount: b.fpCount,
      firstSeen: new Date(b.firstSeenMs).toISOString(),
      lastSeen: new Date(b.lastSeenMs).toISOString(),
      ageDays,
      gate1Status: "QUARANTINED",
      gate1Reasons: [],
      gate2Status: "QUARANTINED",
      gate2Reasons: [],
      finalStatus: "QUARANTINED",
      warnAcknowledged: false
    });
  }

  assets.sort((a, b) => a.value.localeCompare(b.value));

  const compactCanonicalPayload = assets.map((a) => ({
    id: a.id,
    kind: a.kind,
    value: a.value,
    ips: a.resolvedIps,
    ports: a.ports.map((p) => `${p.proto}/${p.port}`),
    sources: a.sources.length,
    ageDays: a.ageDays
  }));
  const canonicalBytes = Buffer.byteLength(JSON.stringify(compactCanonicalPayload), "utf8");
  const estimatedCanonicalTokens = estimateTokens(canonicalBytes);
  const tokenReductionPct =
    estimatedRawTokens > 0
      ? Math.max(0, Math.round(((estimatedRawTokens - estimatedCanonicalTokens) / estimatedRawTokens) * 1000) / 10)
      : 0;

  return {
    assets,
    report: {
      sourceMode,
      scanId,
      ingestedAt: new Date(nowMs).toISOString(),
      rawEventCount: events.length,
      strippedBlobCount,
      deduplicatedAssetCount: assets.length,
      rawBytes: rawPayloadBytes,
      estimatedRawTokens,
      canonicalBytes,
      estimatedCanonicalTokens,
      tokenReductionPct,
      modulesUsed: Array.from(modulesUsed).sort()
    }
  };
}

export function parseSpiderFootExport(rawText: string): SpiderFootRawEvent[] {
  const trimmed = rawText.trim();
  if (!trimmed) {
    return [];
  }
  if (trimmed.startsWith("[") || trimmed.startsWith("{")) {
    const parsed = JSON.parse(trimmed) as unknown;
    const rows = Array.isArray(parsed)
      ? parsed
      : typeof parsed === "object" && parsed !== null && Array.isArray((parsed as { results?: unknown }).results)
        ? (parsed as { results: unknown[] }).results
        : [];
    return rows.map((row, idx) => {
      if (Array.isArray(row)) {
        // SpiderFoot /scanexportjson-style tuple: [lastSeen, data, sourceData, module, ..., fp, type]
        return {
          id: `ext-${idx}`,
          lastSeen: String(row[0] ?? ""),
          data: String(row[1] ?? ""),
          source: String(row[2] ?? ""),
          module: String(row[3] ?? "unknown"),
          fp: Number(row[8] ?? 0),
          type: String(row[10] ?? row[4] ?? "INTERNET_NAME")
        };
      }
      const obj = row as Record<string, unknown>;
      return {
        id: String(obj.id ?? `ext-${idx}`),
        scanId: obj.scanId ? String(obj.scanId) : undefined,
        module: String(obj.module ?? obj.Module ?? "unknown"),
        type: String(obj.type ?? obj.Type ?? "INTERNET_NAME"),
        data: String(obj.data ?? obj.Data ?? ""),
        host: obj.host ? String(obj.host) : undefined,
        ip: obj.ip ? String(obj.ip) : undefined,
        asn: obj.asn ? String(obj.asn) : undefined,
        org: obj.org ? String(obj.org) : undefined,
        port: obj.port !== undefined ? Number(obj.port) : undefined,
        proto: obj.proto === "udp" ? "udp" : obj.proto === "tcp" ? "tcp" : undefined,
        fp: Number(obj.fp ?? obj["F/P"] ?? 0),
        lastSeen: obj.lastSeen ? String(obj.lastSeen) : obj.Updated ? String(obj.Updated) : undefined
      };
    });
  }

  // Fallback CSV parser (SpiderFoot CSV export)
  const lines = trimmed.split(/\r?\n/).filter((l) => l.trim().length > 0);
  if (lines.length < 2) {
    return [];
  }
  const splitCsvLine = (line: string): string[] => {
    const cols: string[] = [];
    let cur = "";
    let inQuotes = false;
    for (let i = 0; i < line.length; i += 1) {
      const ch = line[i];
      if (ch === "\"") {
        inQuotes = !inQuotes;
      } else if (ch === "," && !inQuotes) {
        cols.push(cur.trim());
        cur = "";
      } else {
        cur += ch;
      }
    }
    cols.push(cur.trim());
    return cols;
  };

  const headers = splitCsvLine(lines[0]).map((h) => h.toLowerCase());
  const idxOf = (names: string[]): number => headers.findIndex((h) => names.includes(h));
  const iScan = idxOf(["scan name", "scan id", "scanid"]);
  const iUpdated = idxOf(["updated", "lastseen"]);
  const iType = idxOf(["type"]);
  const iMod = idxOf(["module"]);
  const iFp = idxOf(["f/p", "fp"]);
  const iData = idxOf(["data"]);

  const out: SpiderFootRawEvent[] = [];
  for (let r = 1; r < lines.length; r += 1) {
    const cols = splitCsvLine(lines[r]);
    out.push({
      id: `csv-${r}`,
      scanId: iScan >= 0 ? cols[iScan] : undefined,
      lastSeen: iUpdated >= 0 ? cols[iUpdated] : undefined,
      type: iType >= 0 ? cols[iType] : "INTERNET_NAME",
      module: iMod >= 0 ? cols[iMod] : "unknown",
      fp: iFp >= 0 ? Number(cols[iFp] || 0) : 0,
      data: iData >= 0 ? cols[iData] : cols[cols.length - 1] ?? ""
    });
  }
  return out;
}

function parseDigestChallenge(headerValue: string): Record<string, string> {
  const out: Record<string, string> = {};
  const cleaned = headerValue.replace(/^Digest\s+/i, "");
  const regex = /([a-zA-Z0-9_-]+)=("([^"]*)"|([^,\s]+))/g;
  let match: RegExpExecArray | null;
  while ((match = regex.exec(cleaned)) !== null) {
    out[match[1]] = match[3] !== undefined ? match[3] : match[4];
  }
  return out;
}

function buildDigestAuthHeader(
  method: string,
  uriPath: string,
  username: string,
  password: string,
  challenge: Record<string, string>
): string {
  const realm = challenge.realm ?? "";
  const nonce = challenge.nonce ?? "";
  const qop = (challenge.qop ?? "auth").split(",")[0].trim();
  const algorithm = (challenge.algorithm ?? "MD5").toUpperCase();
  const hashFn = algorithm.startsWith("SHA-256") ? "sha256" : "md5";
  const digest = (s: string) => crypto.createHash(hashFn).update(s).digest("hex");

  const nc = "00000001";
  const cnonce = crypto.randomBytes(8).toString("hex");
  const ha1 = digest(`${username}:${realm}:${password}`);
  const ha2 = digest(`${method.toUpperCase()}:${uriPath}`);
  const response = challenge.qop
    ? digest(`${ha1}:${nonce}:${nc}:${cnonce}:${qop}:${ha2}`)
    : digest(`${ha1}:${nonce}:${ha2}`);

  const parts = [
    `username="${username}"`,
    `realm="${realm}"`,
    `nonce="${nonce}"`,
    `uri="${uriPath}"`,
    `response="${response}"`
  ];
  if (challenge.opaque) {
    parts.push(`opaque="${challenge.opaque}"`);
  }
  if (challenge.qop) {
    parts.push(`qop=${qop}`, `nc=${nc}`, `cnonce="${cnonce}"`);
  }
  return `Digest ${parts.join(", ")}`;
}

async function fetchSpiderFootWithDigest(
  baseUrl: string,
  pathAndQuery: string,
  user: string,
  pass: string,
  method = "GET",
  formBody?: URLSearchParams
): Promise<Response> {
  const target = new URL(pathAndQuery, baseUrl.endsWith("/") ? baseUrl : `${baseUrl}/`);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 10000);
  const baseHeaders: Record<string, string> = { Accept: "application/json, text/plain" };
  if (formBody) {
    baseHeaders["Content-Type"] = "application/x-www-form-urlencoded";
  }
  try {
    const first = await fetch(target, {
      method,
      headers: baseHeaders,
      body: formBody ? formBody.toString() : undefined,
      signal: controller.signal
    });
    if (first.status !== 401 || !user || !pass) {
      return first;
    }
    const authHeader = first.headers.get("www-authenticate") ?? "";
    if (!/^Digest\s+/i.test(authHeader)) {
      return first;
    }
    const challenge = parseDigestChallenge(authHeader);
    const authorization = buildDigestAuthHeader(
      method,
      `${target.pathname}${target.search}`,
      user,
      pass,
      challenge
    );
    return await fetch(target, {
      method,
      headers: { ...baseHeaders, Authorization: authorization },
      body: formBody ? formBody.toString() : undefined,
      signal: controller.signal
    });
  } finally {
    clearTimeout(timer);
  }
}

export async function testAndListSpiderFootScans(params: {
  url: string;
  user: string;
  pass: string;
  allowActive: boolean;
}): Promise<{
  reachable: boolean;
  authenticated: boolean;
  passiveOnlyEnforced: boolean;
  scans: Array<{ id: string; name: string; target: string; status: string }>;
  error?: string;
}> {
  if (params.allowActive) {
    throw new Error("Active SpiderFoot module execution is locked off by control-plane policy");
  }
  try {
    const res = await fetchSpiderFootWithDigest(params.url, "/scanlist", params.user, params.pass);
    if (res.status === 401) {
      return {
        reachable: true,
        authenticated: false,
        passiveOnlyEnforced: true,
        scans: [],
        error: "HTTP 401 Unauthorized from SpiderFoot digest auth"
      };
    }
    if (!res.ok) {
      return {
        reachable: true,
        authenticated: false,
        passiveOnlyEnforced: true,
        scans: [],
        error: `HTTP ${res.status} from SpiderFoot /scanlist`
      };
    }
    const raw = (await res.json()) as unknown[];
    const scans = Array.isArray(raw)
      ? raw.map((row) => {
          const cols = Array.isArray(row) ? row : [];
          return {
            id: String(cols[0] ?? ""),
            name: String(cols[1] ?? "Unnamed Scan"),
            target: String(cols[2] ?? ""),
            status: String(cols[6] ?? "UNKNOWN")
          };
        })
      : [];
    return {
      reachable: true,
      authenticated: true,
      passiveOnlyEnforced: true,
      scans
    };
  } catch (err) {
    return {
      reachable: false,
      authenticated: false,
      passiveOnlyEnforced: true,
      scans: [],
      error: err instanceof Error ? err.message : "Failed to reach SpiderFoot"
    };
  }
}

export async function pullExternalSpiderFootScan(params: {
  url: string;
  user: string;
  pass: string;
  scanId: string;
}): Promise<SpiderFootRawEvent[]> {
  // /scaneventresultexport returns the scan's EVENTS (Updated,Type,Module,Source,F/P,Data),
  // which is what parseSpiderFootExport expects. /scanexportlogs returns the scan LOG.
  const res = await fetchSpiderFootWithDigest(
    params.url,
    `/scaneventresultexport?id=${encodeURIComponent(params.scanId)}&type=ALL&filetype=csv`,
    params.user,
    params.pass
  );
  if (!res.ok) {
    throw new Error(`SpiderFoot export failed with HTTP ${res.status}`);
  }
  const text = await res.text();
  return parseSpiderFootExport(text);
}

export function isScanTargetWithinEngagement(target: string, scope: ScopePolicy): boolean {
  const t = target.trim().toLowerCase().replace(/\.$/, "");
  if (!t) {
    return false;
  }
  if (parseIpv4ToInt(t) !== null) {
    return scope.l3.allowed_cidrs.some((c) => ipInCidrV4(t, c)) &&
      !scope.l3.excluded_cidrs.some((c) => ipInCidrV4(t, c));
  }
  if (scope.excluded_domains.some((rule) => domainMatchesRule(t, rule))) {
    return false;
  }
  return scope.allowed_domains.some((rule) => domainMatchesRule(t, rule));
}

// Starts a SpiderFoot scan with the built-in "passive" use case only. The target must
// already sit inside the engagement's declared roots: SpiderFoot is used to enumerate
// what belongs to the client, never to research arbitrary third parties.
export async function startPassiveSpiderFootScan(params: {
  url: string;
  user: string;
  pass: string;
  target: string;
  scanName: string;
  scope: ScopePolicy;
}): Promise<{ scanId: string }> {
  if (!isScanTargetWithinEngagement(params.target, params.scope)) {
    throw new Error(`SF_TARGET_OUT_OF_ENGAGEMENT: '${params.target}' is not under allowed_domains/allowed_cidrs`);
  }
  const form = new URLSearchParams({
    scanname: params.scanName.slice(0, 100),
    scantarget: params.target.trim(),
    usecase: "passive",
    modulelist: "",
    typelist: ""
  });
  const res = await fetchSpiderFootWithDigest(params.url, "/startscan", params.user, params.pass, "POST", form);
  if (!res.ok) {
    throw new Error(`SpiderFoot startscan failed with HTTP ${res.status}`);
  }
  const body = (await res.json().catch(() => null)) as unknown;
  // SpiderFoot answers ["SUCCESS", "<scanId>"] or ["ERROR", "<message>"] when JSON is accepted.
  if (Array.isArray(body) && body[0] === "SUCCESS" && typeof body[1] === "string") {
    return { scanId: body[1] };
  }
  throw new Error(`SpiderFoot startscan rejected: ${JSON.stringify(body).slice(0, 200)}`);
}
