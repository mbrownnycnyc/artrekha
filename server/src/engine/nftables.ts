import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type {
  ApprovedL4Endpoint,
  CanonicalAsset,
  NftablesDiff,
  PolicyRenderOptions,
  PolicySnapshot,
  ScopePolicy
} from "../types.js";
import { computeScopeHash, ipInCidrV4, isAuthorizedPrivateTarget, isPortAllowed, parseIpv4ToInt } from "./scope.js";

const BASE_DENIED_CIDRS = [
  "0.0.0.0/8",
  "10.0.0.0/8",
  "100.64.0.0/10",
  "127.0.0.0/8",
  "169.254.0.0/16",
  "172.16.0.0/12",
  "192.168.0.0/16",
  "192.0.0.0/24",
  "224.0.0.0/4",
  "240.0.0.0/4"
];

// Signed endpoints inside l3.private_target_cidrs. They need their own set because they are
// accepted BEFORE the private-range deny; everything else private stays dropped. Empty (and the
// rendered ruleset unchanged) unless the scope opts in.
function privateTargetEndpoints(scope: ScopePolicy, endpoints: ApprovedL4Endpoint[]): ApprovedL4Endpoint[] {
  return endpoints.filter(
    (e) => isAuthorizedPrivateTarget(e.ip, scope) && !scope.l3.excluded_cidrs.some((c) => ipInCidrV4(e.ip, c))
  );
}

function privateTargetSet(eps: ApprovedL4Endpoint[]): string[] {
  if (eps.length === 0) return [];
  return [
    `  set approved_private_l4_endpoints {`,
    `    type ipv4_addr . inet_proto . inet_service`,
    `    elements = {\n${eps.map((e) => `      ${e.ip} . ${e.proto} . ${e.port}`).join(",\n")}\n    }`,
    `  }`,
    ``
  ];
}

export function computeL2Signature(scope: ScopePolicy): string {
  return JSON.stringify({
    enforce: scope.l2.enforce_l2,
    vlan: scope.l2.vlan_id,
    macs: [...scope.l2.allowed_src_macs].sort()
  });
}

export function extractCandidateEndpoints(
  scope: ScopePolicy,
  assets: CanonicalAsset[]
): ApprovedL4Endpoint[] {
  const dedup = new Map<string, ApprovedL4Endpoint>();

  for (const asset of assets) {
    const isAdmitted =
      asset.finalStatus === "ELIGIBLE" ||
      (asset.finalStatus === "WARN_NEEDS_REVIEW" && asset.warnAcknowledged);
    if (!isAdmitted) {
      continue;
    }

    const portsToUse =
      asset.ports.length > 0
        ? asset.ports.filter((p) => isPortAllowed(p, scope))
        : scope.l4.allowed_ports.filter((p) => p.port === 443 && p.proto === "tcp");

    for (const ip of asset.resolvedIps) {
      if (parseIpv4ToInt(ip) === null) {
        continue;
      }
      for (const p of portsToUse) {
        const key = `${ip}|${p.proto}|${p.port}`;
        if (!dedup.has(key)) {
          dedup.set(key, {
            ip,
            proto: p.proto,
            port: p.port,
            domain: asset.domains[0] ?? (asset.kind !== "ip" ? asset.value : undefined),
            assetId: asset.id
          });
        }
      }
    }
  }

  return Array.from(dedup.values()).sort((a, b) => {
    const ipCmp = a.ip.localeCompare(b.ip);
    if (ipCmp !== 0) return ipCmp;
    const protoCmp = a.proto.localeCompare(b.proto);
    if (protoCmp !== 0) return protoCmp;
    return a.port - b.port;
  });
}

const BUILTIN_RENDER_OPTIONS: PolicyRenderOptions = {
  hookMode: "forward",
  infraEndpoints: [],
  mgmtCidr: "172.31.0.0/24",
  mgmtPorts: [8787]
};

// One render configuration per process. Gate evaluation (which produces the hash a
// human signs) and Gate-3 apply must render byte-identical text, so neither takes
// options from its caller; createApp sets them once from config.
let activeRenderOptions: PolicyRenderOptions = BUILTIN_RENDER_OPTIONS;

export function setPolicyRenderOptions(opts: PolicyRenderOptions | null): void {
  activeRenderOptions = opts ?? BUILTIN_RENDER_OPTIONS;
}

export function getPolicyRenderOptions(): PolicyRenderOptions {
  return activeRenderOptions;
}

// The OPSEC plan's noise profile becomes a gateway rate ceiling in every policy rendered after this.
export function setTargetRate(rate: { perSecond: number; burst: number } | null): void {
  activeRenderOptions = { ...activeRenderOptions, targetRate: rate };
}

export function setRedirector(redirector: { ip: string; port: number; proxyPort: number } | null): void {
  activeRenderOptions = { ...activeRenderOptions, redirector };
}

function sha256Hex(text: string): string {
  return crypto.createHash("sha256").update(text, "utf8").digest("hex");
}

// Cell mode: ARTEX runs with network_mode "service:cell-gateway", so every socket ARTEX,
// its Bash children, nmap or bbot open is a LOCAL socket of the gateway netns and passes
// the OUTPUT hook. ARTEX has no NET_ADMIN, so it cannot alter or bypass this table.
export function renderCellNftablesRuleset(
  scope: ScopePolicy,
  endpoints: ApprovedL4Endpoint[],
  opts: PolicyRenderOptions
): { rulesText: string; sha256: string; l2Signature: string } {
  const deniedCidrs = Array.from(new Set([...BASE_DENIED_CIDRS, ...scope.l3.excluded_cidrs])).sort();
  const endpointLines = endpoints.map((e) => `      ${e.ip} . ${e.proto} . ${e.port}`);
  const redir = opts.redirector ?? null;
  const allInfra = [...opts.infraEndpoints];
  if (redir) {
    allInfra.push({ ip: redir.ip, proto: "tcp", port: redir.port, label: "redirector-proxy" });
  }
  const infra = allInfra.sort((a, b) => a.ip.localeCompare(b.ip) || a.port - b.port);
  const mgmtPorts = [...new Set(opts.mgmtPorts)].sort((a, b) => a - b).join(", ");
  const scopeHash = computeScopeHash(scope).slice(0, 16);
  const rate = opts.targetRate ?? null;
  const privateEps = privateTargetEndpoints(scope, endpoints);

  const rulesText = [
    `#!/usr/sbin/nft -f`,
    `# Artrekha ARTEX Cell Policy (hook=output, shared netns)`,
    `# Engagement: ${scope.engagement_id} | Scope SHA256 Prefix: ${scopeHash}`,
    ``,
    ...(redir
      ? [
          `table ip artrekha_redir {}`,
          `flush table ip artrekha_redir`,
          `delete table ip artrekha_redir`,
          ``
        ]
      : []),
    `table inet artrekha {}`,
    `flush table inet artrekha`,
    `delete table inet artrekha`,
    ``,
    ...(redir
      ? [
          `# OPSEC T9: transparent redirector proxy (redsocks on port ${redir.proxyPort})`,
          `table ip artrekha_redir {`,
          `  chain output {`,
          `    type nat hook output priority -100; policy accept;`,
          `    oif "lo" accept`,
          `    ip daddr ${redir.ip} accept`,
          ...infra.map((e) => `    ip daddr ${e.ip} accept`),
          `    meta l4proto tcp redirect to :${redir.proxyPort}`,
          `  }`,
          `}`,
          ``
        ]
      : []),
    `table inet artrekha {`,
    `  set denied_cidrs {`,
    `    type ipv4_addr`,
    `    flags interval`,
    `    auto-merge`,
    `    elements = {`,
    deniedCidrs.map((c) => `      ${c}`).join(",\n"),
    `    }`,
    `  }`,
    ``,
    `  set approved_l4_endpoints {`,
    `    type ipv4_addr . inet_proto . inet_service`,
    endpointLines.length > 0
      ? `    elements = {\n${endpointLines.join(",\n")}\n    }`
      : `    # Empty allowlist (fail-closed default deny)`,
    `  }`,
    ``,
    ...privateTargetSet(privateEps),
    ...(rate
      ? [
          `  set target_new_conn {`,
          `    type ipv4_addr`,
          `    size 65535`,
          `    flags dynamic, timeout`,
          `    timeout 60s`,
          `  }`,
          ``
        ]
      : []),
    `  chain output {`,
    `    type filter hook output priority 0; policy drop;`,
    `    oif "lo" accept`,
    `    ct state established,related accept`,
    `    ct state invalid drop`,
    `    meta nfproto ipv6 counter log prefix "ARTREKHA_DENY_V6: " drop`,
    ``,
    `    # Fixed cell infrastructure (evaluated before the private-range deny on purpose)`,
    ...infra.map((e) => `    ip daddr ${e.ip} ${e.proto} dport ${e.port} counter accept comment "${e.label}"`),
    ``,
    ...(privateEps.length > 0
      ? [
          `    # Signed internal targets (l3.private_target_cidrs): only these exact tuples pass the private-range deny`,
          ...(rate
            ? [`    ct state new ip daddr . meta l4proto . th dport @approved_private_l4_endpoints update @target_new_conn { ip daddr limit rate over ${rate.perSecond}/second burst ${rate.burst} packets } counter log prefix "ARTREKHA_RATE: " drop`]
            : []),
          `    ip daddr . meta l4proto . th dport @approved_private_l4_endpoints counter accept`,
          ``
        ]
      : []),
    `    # Hard-deny private, loopback, CGNAT, link-local, metadata, and excluded CIDRs`,
    `    ip daddr @denied_cidrs counter log prefix "ARTREKHA_DENY_RESERVED: " drop`,
    ``,
    ...(rate
      ? [
          `    # Operation risk treatment (noise ceiling): new connections per target IP, for every tool in the cell`,
          `    ct state new ip daddr . meta l4proto . th dport @approved_l4_endpoints update @target_new_conn { ip daddr limit rate over ${rate.perSecond}/second burst ${rate.burst} packets } counter log prefix "ARTREKHA_RATE: " drop`,
          ``
        ]
      : []),
    `    # Gate-3 approved L3+L4 target tuples`,
    `    ip daddr . meta l4proto . th dport @approved_l4_endpoints counter accept`,
    ``,
    `    counter log prefix "ARTREKHA_DENY: " drop`,
    `  }`,
    ``,
    `  chain input {`,
    `    type filter hook input priority 0; policy drop;`,
    `    iif "lo" accept`,
    `    ct state established,related accept`,
    `    ct state invalid drop`,
    `    ip saddr { ${opts.mgmtCidr} } tcp dport { ${mgmtPorts} } counter accept comment "artex-ui-api"`,
    `    counter drop`,
    `  }`,
    ``,
    `  chain forward {`,
    `    type filter hook forward priority 0; policy drop;`,
    `  }`,
    `}`,
    ``
  ].join("\n");

  return { rulesText, sha256: sha256Hex(rulesText), l2Signature: computeL2Signature(scope) };
}

export function renderNftablesRuleset(
  scope: ScopePolicy,
  endpoints: ApprovedL4Endpoint[],
  opts: PolicyRenderOptions = activeRenderOptions
): { rulesText: string; sha256: string; l2Signature: string } {
  if (opts.hookMode === "cell") {
    return renderCellNftablesRuleset(scope, endpoints, opts);
  }
  const deniedCidrs = Array.from(new Set([...BASE_DENIED_CIDRS, ...scope.l3.excluded_cidrs])).sort();
  const deniedElements = deniedCidrs.map((c) => `      ${c}`).join(",\n");

  const endpointLines = endpoints.map((e) => `      ${e.ip} . ${e.proto} . ${e.port}`);
  const endpointBlock =
    endpointLines.length > 0
      ? `    elements = {\n${endpointLines.join(",\n")}\n    }`
      : `    # Empty allowlist (fail-closed default deny)`;

  const l2Lines: string[] = [];
  if (scope.l2.enforce_l2) {
    l2Lines.push(`    # L2 enforcement enabled: pin source VLAN and approved container MACs`);
    if (scope.l2.vlan_id > 0) {
      l2Lines.push(`    meta protocol 8021q vlan id != ${scope.l2.vlan_id} counter log prefix "ARTREKHA_DENY_L2_VLAN: " drop`);
    }
    if (scope.l2.allowed_src_macs.length > 0) {
      const macs = scope.l2.allowed_src_macs.map((m) => m.toLowerCase()).join(", ");
      l2Lines.push(`    ether saddr != { ${macs} } counter log prefix "ARTREKHA_DENY_L2_MAC: " drop`);
    }
  } else {
    l2Lines.push(`    # L2 enforcement advisory only (docker bridge mode); set l2.enforce_l2=true for trunked macvlan/VLAN hosts`);
  }

  const scopeHash = computeScopeHash(scope).slice(0, 16);
  const privateEps = privateTargetEndpoints(scope, endpoints);
  const rulesText = [
    `#!/usr/sbin/nft -f`,
    `# Artrekha Deterministic Low-OSI Policy`,
    `# Engagement: ${scope.engagement_id} | Scope SHA256 Prefix: ${scopeHash}`,
    ``,
    `table inet artrekha {}`,
    `flush table inet artrekha`,
    `delete table inet artrekha`,
    `table ip artrekha_nat {}`,
    `flush table ip artrekha_nat`,
    `delete table ip artrekha_nat`,
    ``,
    `table inet artrekha {`,
    `  set denied_cidrs {`,
    `    type ipv4_addr`,
    `    flags interval`,
    `    auto-merge`,
    `    elements = {`,
    deniedElements,
    `    }`,
    `  }`,
    ``,
    `  set approved_l4_endpoints {`,
    `    type ipv4_addr . inet_proto . inet_service`,
    endpointBlock,
    `  }`,
    ``,
    `  # A3 (isolation depth): well-known public DNS-over-HTTPS/TLS resolvers. A compromised cell could`,
    `  # tunnel DNS out over 443/853 to one of these to exfiltrate or resolve off-scope, bypassing the`,
    `  # scoped split-horizon resolver. Denied below before the allowlist, even for a signed 443 target.`,
    `  set doh_dot_resolvers {`,
    `    type ipv4_addr`,
    `    flags interval`,
    `    auto-merge`,
    `    elements = { 1.1.1.1, 1.0.0.1, 8.8.8.8, 8.8.4.4, 9.9.9.9, 149.112.112.112, 94.140.14.14, 94.140.15.15, 208.67.222.222, 208.67.220.220 }`,
    `  }`,
    ``,
    ...privateTargetSet(privateEps),
    `  chain forward {`,
    `    type filter hook forward priority 0; policy drop;`,
    ``,
    ...l2Lines,
    `    ct state established,related accept`,
    `    ct state invalid drop`,
    ``,
    `    # Pinned internal path to split-horizon scoped-dns resolver only`,
    `    ip daddr 172.30.1.53 udp dport 53 counter accept`,
    `    ip daddr 172.30.1.53 tcp dport 53 counter accept`,
    ``,
    `    # Pinned internal path to Argus-contract research broker only`,
    `    ip daddr 172.30.2.10 tcp dport 8791 counter accept`,
    ``,
    ...(privateEps.length > 0
      ? [
          `    # Signed internal targets (l3.private_target_cidrs): only these exact tuples pass the private-range deny`,
          `    ip daddr . meta l4proto . th dport @approved_private_l4_endpoints counter accept`,
          ``
        ]
      : []),
    `    # A3: deny DNS-over-TLS/QUIC (853) and DNS-over-HTTPS to known public resolvers, before allowlist`,
    `    tcp dport 853 counter log prefix "ARTREKHA_DENY_DOT: " drop`,
    `    udp dport 853 counter log prefix "ARTREKHA_DENY_DOQ: " drop`,
    `    ip daddr @doh_dot_resolvers tcp dport 443 counter log prefix "ARTREKHA_DENY_DOH: " drop`,
    ``,
    `    # Hard-deny private, loopback, CGNAT, link-local, metadata, and excluded CIDRs before allowlist`,
    `    ip daddr @denied_cidrs counter log prefix "ARTREKHA_DENY_RESERVED: " drop`,
    ``,
    `    # Gate-3 approved L3+L4 target tuples`,
    `    ip daddr . meta l4proto . th dport @approved_l4_endpoints counter accept`,
    ``,
    `    counter log prefix "ARTREKHA_DENY: " drop`,
    `  }`,
    ``,
    `  chain input {`,
    `    type filter hook input priority 0; policy drop;`,
    `    iif "lo" accept`,
    `    ct state established,related accept`,
    `    ct state invalid drop`,
    `    drop`,
    `  }`,
    ``,
    `  chain output {`,
    `    type filter hook output priority 0; policy accept;`,
    `  }`,
    `}`,
    ``,
    `table ip artrekha_nat {`,
    `  chain postrouting {`,
    `    type nat hook postrouting priority srcnat; policy accept;`,
    `    oifname != "lo" ip saddr 172.30.1.0/24 masquerade`,
    `  }`,
    `}`,
    ``
  ].join("\n");

  const sha256 = crypto.createHash("sha256").update(rulesText, "utf8").digest("hex");
  return {
    rulesText,
    sha256,
    l2Signature: computeL2Signature(scope)
  };
}

export function renderScopedDnsConfig(
  scope: ScopePolicy,
  assets: CanonicalAsset[]
): string {
  const lines = [
    `# Artrekha Split-Horizon Scoped DNS (dnsmasq)`,
    `# Resolves ONLY Gate-3 admitted FQDNs; all other domains return NXDOMAIN.`,
    `# Engagement: ${scope.engagement_id}`,
    `no-resolv`,
    `no-hosts`,
    `domain-needed`,
    `bogus-priv`,
    `cache-size=256`,
    `host-record=research-broker.artrekha.internal,172.30.2.10`
  ];

  const seen = new Set<string>();
  for (const asset of assets) {
    const admitted =
      asset.finalStatus === "ELIGIBLE" ||
      (asset.finalStatus === "WARN_NEEDS_REVIEW" && asset.warnAcknowledged);
    if (!admitted) {
      continue;
    }
    const primaryIp = asset.resolvedIps.find((ip) => parseIpv4ToInt(ip) !== null);
    if (!primaryIp) {
      continue;
    }
    const hostnames = asset.domains.length > 0 ? asset.domains : asset.kind !== "ip" ? [asset.value] : [];
    for (const h of hostnames) {
      const clean = h.trim().toLowerCase().replace(/\.$/, "");
      if (clean && !seen.has(clean)) {
        seen.add(clean);
        lines.push(`host-record=${clean},${primaryIp}`);
      }
    }
  }

  // Default NXDOMAIN sink for any non-approved domain (blocks DNS exfiltration)
  lines.push(`address=/#/`);
  lines.push(``);
  return lines.join("\n");
}

export function renderLockdownRuleset(
  scope: ScopePolicy,
  opts: PolicyRenderOptions = activeRenderOptions
): PolicySnapshot {
  const rendered = renderNftablesRuleset(scope, [], opts);
  return {
    status: "LOCKDOWN",
    sha256: rendered.sha256,
    rulesText: rendered.rulesText,
    endpoints: [],
    l2Signature: rendered.l2Signature,
    appliedAt: new Date().toISOString(),
    engagementId: scope.engagement_id
  };
}

export function diffPolicies(
  active: PolicySnapshot,
  candidateEndpoints: ApprovedL4Endpoint[],
  candidateL2Signature: string
): NftablesDiff {
  const keyOf = (e: ApprovedL4Endpoint) => `${e.ip}|${e.proto}|${e.port}`;
  const activeMap = new Map(active.endpoints.map((e) => [keyOf(e), e]));
  const candMap = new Map(candidateEndpoints.map((e) => [keyOf(e), e]));

  const added: ApprovedL4Endpoint[] = [];
  const removed: ApprovedL4Endpoint[] = [];
  let unchangedCount = 0;

  for (const [k, ep] of candMap.entries()) {
    if (activeMap.has(k)) {
      unchangedCount += 1;
    } else {
      added.push(ep);
    }
  }
  for (const [k, ep] of activeMap.entries()) {
    if (!candMap.has(k)) {
      removed.push(ep);
    }
  }

  const l2Changed = active.l2Signature !== candidateL2Signature;
  const summary = `+${added.length} / -${removed.length} L4 endpoints (${unchangedCount} unchanged${l2Changed ? ", L2 policy changed" : ""})`;
  return {
    added,
    removed,
    unchangedCount,
    l2Changed,
    summary
  };
}

export function writePolicyFiles(policyDir: string, snapshot: PolicySnapshot): void {
  fs.mkdirSync(policyDir, { recursive: true });
  const nftPath = path.join(policyDir, "active.nft");
  const shaPath = path.join(policyDir, "active.nft.sha256");

  const tmpNft = `${nftPath}.tmp`;
  fs.writeFileSync(tmpNft, snapshot.rulesText, "utf8");
  fs.renameSync(tmpNft, nftPath);

  const tmpSha = `${shaPath}.tmp`;
  fs.writeFileSync(tmpSha, `${snapshot.sha256}  active.nft\n`, "utf8");
  fs.renameSync(tmpSha, shaPath);
}
