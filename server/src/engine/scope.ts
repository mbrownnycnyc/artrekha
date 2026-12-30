import crypto from "node:crypto";
import yaml from "js-yaml";
import type { L4PortRule, ScopePolicy } from "../types.js";

export interface ParsedCidrV4 {
  raw: string;
  network: number;
  mask: number;
  prefix: number;
}

const KNOWN_SHARED_CDN_CIDRS: string[] = [
  "104.16.0.0/13",
  "104.24.0.0/14",
  "172.64.0.0/13",
  "131.0.72.0/22",
  "151.101.0.0/16",
  "199.232.0.0/16",
  "23.32.0.0/11",
  "13.32.0.0/15"
];

const KNOWN_CDN_ORG_PATTERNS = [
  "cloudflare",
  "fastly",
  "akamai",
  "cloudfront",
  "imperva",
  "incapsula"
];

export function parseIpv4ToInt(ip: string): number | null {
  const parts = ip.trim().split(".");
  if (parts.length !== 4) {
    return null;
  }
  let acc = 0;
  for (const part of parts) {
    if (!/^\d+$/.test(part)) {
      return null;
    }
    const n = Number(part);
    if (n < 0 || n > 255) {
      return null;
    }
    acc = ((acc << 8) | n) >>> 0;
  }
  return acc >>> 0;
}

export function parseCidrV4(cidr: string): ParsedCidrV4 | null {
  const trimmed = cidr.trim();
  const slash = trimmed.indexOf("/");
  if (slash <= 0) {
    return null;
  }
  const ipStr = trimmed.slice(0, slash);
  const prefixStr = trimmed.slice(slash + 1);
  if (!/^\d+$/.test(prefixStr)) {
    return null;
  }
  const prefix = Number(prefixStr);
  if (prefix < 0 || prefix > 32) {
    return null;
  }
  const ipInt = parseIpv4ToInt(ipStr);
  if (ipInt === null) {
    return null;
  }
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return {
    raw: trimmed,
    network: (ipInt & mask) >>> 0,
    mask,
    prefix
  };
}

export function ipInCidrV4(ip: string, cidr: string): boolean {
  const ipInt = parseIpv4ToInt(ip);
  const parsed = parseCidrV4(cidr);
  if (ipInt === null || parsed === null) {
    return false;
  }
  return ((ipInt & parsed.mask) >>> 0) === parsed.network;
}

export function isPrivateOrReservedIpV4(ip: string): boolean {
  const n = parseIpv4ToInt(ip);
  if (n === null) {
    return false;
  }
  const o1 = (n >>> 24) & 0xff;
  const o2 = (n >>> 16) & 0xff;
  const o3 = (n >>> 8) & 0xff;

  if (o1 === 0) return true; // 0.0.0.0/8
  if (o1 === 10) return true; // 10.0.0.0/8 RFC1918
  if (o1 === 100 && o2 >= 64 && o2 <= 127) return true; // 100.64.0.0/10 CGNAT
  if (o1 === 127) return true; // 127.0.0.0/8 loopback
  if (o1 === 169 && o2 === 254) return true; // 169.254.0.0/16 link-local + cloud metadata
  if (o1 === 172 && o2 >= 16 && o2 <= 31) return true; // 172.16.0.0/12 RFC1918
  if (o1 === 192 && o2 === 0 && o3 === 0) return true; // 192.0.0.0/24 IETF protocol
  if (o1 === 192 && o2 === 168) return true; // RFC1918 class-C private space
  if (o1 === 198 && (o2 === 18 || o2 === 19)) return true; // 198.18.0.0/15 benchmarking
  if (o1 >= 224) return true; // multicast + reserved 240.0.0.0/4
  return false;
}

export function isPrivateOrReservedIpV6(ip: string): boolean {
  const norm = ip.trim().toLowerCase();
  if (norm === "::" || norm === "::1") {
    return true;
  }
  if (norm.startsWith("::ffff:")) {
    const v4 = norm.slice(7);
    if (parseIpv4ToInt(v4) !== null) {
      return isPrivateOrReservedIpV4(v4);
    }
  }
  // ULA fc00::/7 (fc.. or fd..)
  if (/^f[cd][0-9a-f]{0,2}:/.test(norm)) {
    return true;
  }
  // Link-local fe80::/10 (fe80..febf)
  if (/^fe[89ab][0-9a-f]:/.test(norm)) {
    return true;
  }
  // Multicast ff00::/8
  if (norm.startsWith("ff")) {
    return true;
  }
  return false;
}

export function isPrivateOrReservedIp(ip: string): boolean {
  if (ip.includes(":")) {
    return isPrivateOrReservedIpV6(ip);
  }
  return isPrivateOrReservedIpV4(ip);
}

// Internal engagements (l3.private_target_cidrs). Only RFC1918 space can be opted in; loopback,
// link-local/metadata, CGNAT and multicast stay hard-denied. The cell's own Docker networks
// (cell bridges, shared LLM/research, gateway pins, MCP) can never be targets.
const RFC1918_CIDRS = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"];
const CELL_INTERNAL_CIDRS = ["10.77.0.0/16", "10.78.0.0/16", "10.79.0.0/16", "10.80.0.0/16", "172.30.0.0/16", "172.31.0.0/16"];
const PRIVATE_TARGET_MIN_PREFIX = 24;

export function isAuthorizedPrivateTarget(ip: string, scope: ScopePolicy): boolean {
  const list = scope.l3.private_target_cidrs ?? [];
  return (
    list.length > 0 &&
    RFC1918_CIDRS.some((c) => ipInCidrV4(ip, c)) &&
    !CELL_INTERNAL_CIDRS.some((c) => ipInCidrV4(ip, c)) &&
    list.some((c) => ipInCidrV4(ip, c))
  );
}

function validatePrivateTargetCidrs(list: string[], allowedCidrs: string[]): void {
  for (const cidr of list) {
    const p = parseCidrV4(cidr);
    if (!p) {
      throw new Error(`Invalid IPv4 CIDR in l3.private_target_cidrs: ${cidr}`);
    }
    if (p.prefix < PRIVATE_TARGET_MIN_PREFIX) {
      throw new Error(`l3.private_target_cidrs entry ${cidr} is wider than /${PRIVATE_TARGET_MIN_PREFIX}; list the target hosts or subnet narrowly`);
    }
    const net = [p.network >>> 24, (p.network >>> 16) & 0xff, (p.network >>> 8) & 0xff, p.network & 0xff].join(".");
    if (!RFC1918_CIDRS.some((c) => ipInCidrV4(net, c))) {
      throw new Error(`l3.private_target_cidrs entry ${cidr} is not RFC1918 space (loopback, link-local, CGNAT and metadata ranges are never targets)`);
    }
    if (CELL_INTERNAL_CIDRS.some((c) => ipInCidrV4(net, c))) {
      throw new Error(`l3.private_target_cidrs entry ${cidr} overlaps the cell's internal networks (${CELL_INTERNAL_CIDRS.join(", ")})`);
    }
    if (!allowedCidrs.some((c) => ipInCidrV4(net, c) && (parseCidrV4(c)?.prefix ?? 33) <= p.prefix)) {
      throw new Error(`l3.private_target_cidrs entry ${cidr} must also be inside l3.allowed_cidrs`);
    }
  }
}

export function domainMatchesRule(hostname: string, rule: string): boolean {
  const host = hostname.trim().toLowerCase().replace(/\.$/, "");
  const r = rule.trim().toLowerCase().replace(/\.$/, "");
  if (!host || !r) {
    return false;
  }
  if (r.startsWith("*.")) {
    const base = r.slice(2);
    return host === base || host.endsWith(`.${base}`);
  }
  return host === r;
}

export function isSharedCdnAsset(
  ips: string[],
  asn: string | undefined,
  org: string | undefined,
  scope: ScopePolicy
): boolean {
  if (asn) {
    const normalizedAsn = asn.trim().toUpperCase();
    if (scope.l3.cdn_quarantine_asns.some((a) => a.trim().toUpperCase() === normalizedAsn)) {
      return true;
    }
  }
  if (org) {
    const lowerOrg = org.toLowerCase();
    if (KNOWN_CDN_ORG_PATTERNS.some((p) => lowerOrg.includes(p))) {
      return true;
    }
  }
  for (const ip of ips) {
    if (KNOWN_SHARED_CDN_CIDRS.some((cidr) => ipInCidrV4(ip, cidr))) {
      return true;
    }
  }
  return false;
}

export function isPortAllowed(rule: L4PortRule, scope: ScopePolicy): boolean {
  return scope.l4.allowed_ports.some(
    (allowed) => allowed.proto === rule.proto && allowed.port === rule.port
  );
}

export function computeScopeHash(scope: ScopePolicy): string {
  return crypto.createHash("sha256").update(JSON.stringify(scope)).digest("hex");
}

function asStringArray(value: unknown, field: string): string[] {
  if (!Array.isArray(value)) {
    throw new Error(`Scope field '${field}' must be an array`);
  }
  return value.map((v) => String(v).trim()).filter((v) => v.length > 0);
}

export function validateScopePolicy(raw: unknown): ScopePolicy {
  if (!raw || typeof raw !== "object") {
    throw new Error("Scope policy must be a YAML/JSON object");
  }
  const obj = raw as Record<string, unknown>;
  const l2 = (obj.l2 ?? {}) as Record<string, unknown>;
  const l3 = (obj.l3 ?? {}) as Record<string, unknown>;
  const l4 = (obj.l4 ?? {}) as Record<string, unknown>;
  const gates = (obj.gates ?? {}) as Record<string, unknown>;

  const allowedCidrs = asStringArray(l3.allowed_cidrs ?? [], "l3.allowed_cidrs");
  const excludedCidrs = asStringArray(l3.excluded_cidrs ?? [], "l3.excluded_cidrs");

  for (const cidr of [...allowedCidrs, ...excludedCidrs]) {
    if (!parseCidrV4(cidr)) {
      throw new Error(`Invalid IPv4 CIDR in scope policy: ${cidr}`);
    }
  }
  const privateTargetCidrs = asStringArray(l3.private_target_cidrs ?? [], "l3.private_target_cidrs");
  validatePrivateTargetCidrs(privateTargetCidrs, allowedCidrs);

  const macList = asStringArray(l2.allowed_src_macs ?? [], "l2.allowed_src_macs");
  for (const mac of macList) {
    if (!/^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$/.test(mac)) {
      throw new Error(`Invalid MAC address in l2.allowed_src_macs: ${mac}`);
    }
  }

  const rawPorts = Array.isArray(l4.allowed_ports) ? l4.allowed_ports : [];
  const allowedPorts: L4PortRule[] = rawPorts.map((entry) => {
    const rec = entry as Record<string, unknown>;
    const proto = String(rec.proto ?? "tcp").toLowerCase();
    const port = Number(rec.port);
    if (proto !== "tcp" && proto !== "udp") {
      throw new Error(`Unsupported L4 protocol: ${proto}`);
    }
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error(`Invalid L4 port number: ${String(rec.port)}`);
    }
    return { proto, port };
  });

  const vlanId = Number(l2.vlan_id ?? 0);
  if (!Number.isInteger(vlanId) || vlanId < 0 || vlanId > 4094) {
    throw new Error(`Invalid L2 VLAN ID: ${String(l2.vlan_id)}`);
  }

  const minSources = Number(gates.min_sources ?? 2);
  const maxStaleDays = Number(gates.max_stale_days ?? 90);
  const maxManifestTokens = Number(gates.max_manifest_tokens ?? 4000);
  const rawTarget = String(obj.deployment_target ?? "auto").trim().toLowerCase();
  const deploymentTarget =
    rawTarget === "docker" || rawTarget === "kubernetes" ? rawTarget : "auto";
  const rawTtl = Number(obj.engagement_ttl_minutes ?? 240);

  return {
    engagement_id: String(obj.engagement_id ?? "unnamed-engagement").trim(),
    engagement_name: String(obj.engagement_name ?? "Contained Assessment").trim(),
    owner: String(obj.owner ?? "security-architecture").trim(),
    signed_by: String(obj.signed_by ?? "unassigned").trim(),
    deployment_target: deploymentTarget,
    engagement_ttl_minutes: Number.isFinite(rawTtl) && rawTtl >= 0 ? rawTtl : 240,
    l2: {
      enforce_l2: Boolean(l2.enforce_l2 ?? false),
      vlan_id: vlanId,
      allowed_src_macs: macList.map((m) => m.toLowerCase())
    },
    l3: {
      allowed_cidrs: allowedCidrs,
      excluded_cidrs: excludedCidrs,
      cdn_quarantine_asns: asStringArray(
        l3.cdn_quarantine_asns ?? [],
        "l3.cdn_quarantine_asns"
      ).map((a) => a.toUpperCase()),
      ...(privateTargetCidrs.length > 0 ? { private_target_cidrs: privateTargetCidrs } : {})
    },
    l4: {
      allowed_ports: allowedPorts
    },
    allowed_domains: asStringArray(obj.allowed_domains ?? [], "allowed_domains").map((d) =>
      d.toLowerCase()
    ),
    excluded_domains: asStringArray(obj.excluded_domains ?? [], "excluded_domains").map((d) =>
      d.toLowerCase()
    ),
    gates: {
      min_sources: Number.isInteger(minSources) && minSources >= 1 ? minSources : 2,
      max_stale_days: Number.isInteger(maxStaleDays) && maxStaleDays >= 1 ? maxStaleDays : 90,
      max_manifest_tokens:
        Number.isInteger(maxManifestTokens) && maxManifestTokens >= 200
          ? maxManifestTokens
          : 4000,
      require_human_signoff: Boolean(gates.require_human_signoff ?? true),
      quarantine_shared_cdn: Boolean(gates.quarantine_shared_cdn ?? true)
    }
  };
}

export function parseScopeYaml(yamlText: string): ScopePolicy {
  const parsed = yaml.load(yamlText);
  return validateScopePolicy(parsed);
}

export function serializeScopeYaml(scope: ScopePolicy): string {
  return yaml.dump(scope, { lineWidth: 100, noRefs: true });
}
