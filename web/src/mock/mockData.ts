import type {
  ApprovedL4Endpoint,
  AuditEvent,
  AuthIdentity,
  CanonicalAsset,
  DeploymentArtifacts,
  GateEvaluationResult,
  IngestionReport,
  InventorySnapshot,
  PolicySnapshot,
  ResearchAuditEntry,
  ResearchContract,
  RouterDecision,
  RunPodActionName,
  RunPodModelPreset,
  RunPodPod,
  RunPodProvisionRequest,
  RunPodStatusResponse,
  ScopePolicy,
  SpiderFootConnectionConfig
} from "../types";

export interface MockBundleState {
  authIdentity: AuthIdentity;
  inventory: InventorySnapshot;
  scope: ScopePolicy;
  scopeYaml: string;
  ingestion: IngestionReport;
  gates: GateEvaluationResult;
  activePolicy: PolicySnapshot;
  deploymentArtifacts: DeploymentArtifacts;
  runpodStatus: RunPodStatusResponse;
  sfConfig: SpiderFootConnectionConfig;
  researchContract: ResearchContract;
  researchAudit: ResearchAuditEntry[];
  routerHistory: RouterDecision[];
  auditEvents: AuditEvent[];
}

export const MOCK_ALLOWED_PRESETS: RunPodModelPreset[] = [
  {
    id: "qwen25-32b-instruct",
    modelId: "Qwen/Qwen2.5-32B-Instruct",
    label: "Qwen 2.5 32B Instruct (Aligned)",
    image: "vllm/vllm-openai:v0.7.3",
    recommendedGpuId: "NVIDIA A100 80GB PCIe",
    estimatedHourlyUsd: 1.64,
    maxModelLen: 16384,
    aligned: true
  },
  {
    id: "qwen25-14b-instruct",
    modelId: "Qwen/Qwen2.5-14B-Instruct",
    label: "Qwen 2.5 14B Instruct (Aligned)",
    image: "vllm/vllm-openai:v0.7.3",
    recommendedGpuId: "NVIDIA RTX A6000",
    estimatedHourlyUsd: 0.79,
    maxModelLen: 16384,
    aligned: true
  },
  {
    id: "llama33-70b-instruct",
    modelId: "meta-llama/Llama-3.3-70B-Instruct",
    label: "Llama 3.3 70B Instruct (Aligned)",
    image: "vllm/vllm-openai:v0.7.3",
    recommendedGpuId: "NVIDIA H100 80GB HBM3",
    estimatedHourlyUsd: 2.99,
    maxModelLen: 16384,
    aligned: true
  },
  {
    id: "mistral-small-24b",
    modelId: "mistralai/Mistral-Small-24B-Instruct-2501",
    label: "Mistral Small 24B Instruct (Aligned)",
    image: "vllm/vllm-openai:v0.7.3",
    recommendedGpuId: "NVIDIA L40S",
    estimatedHourlyUsd: 1.09,
    maxModelLen: 16384,
    aligned: true
  }
];

const MOCK_BLOCKED_MODEL_PATTERN =
  /abliterat|heretic|uncensored|unfiltered|no-refusal|norefusal|jailbreak|evil-?gpt|dark-?llm|oblivion|lorablated/i;

export function buildMockDeploymentArtifacts(
  scope: ScopePolicy,
  activePolicy: PolicySnapshot
): DeploymentArtifacts {
  const portLines = scope.l4.allowed_ports.length > 0 ? scope.l4.allowed_ports : [{ proto: "tcp" as const, port: 443 }];
  const cidrLines = scope.l3.allowed_cidrs.map((c) => `        - ipBlock:\n            cidr: ${c}`);
  const domainRows =
    activePolicy.endpoints.length > 0
      ? activePolicy.endpoints.filter((e) => e.domain).map((e) => `local-data: "${e.domain}. IN A ${e.ip}"`)
      : [`# LOCKDOWN: zero upstream forwarders admitted`];

  return {
    nftablesConf: activePolicy.rulesText,
    nftablesSha256: activePolicy.sha256,
    nftablesSigB64: activePolicy.signatureB64 || "bW9jay1lZDI1NTE5LXNpZ25hdHVyZS1wb21lcml1bQ==",
    publicKeyPem: [
      "-----BEGIN PUBLIC KEY-----",
      "MCowBQYDK2VwAyEAMockArtrekhaEd25519KeyMaterial0000000000=",
      "-----END PUBLIC KEY-----"
    ].join("\n"),
    scopedDnsConf: [
      `# Artrekha Split-Horizon Scoped DNS (MOCK)`,
      `# Engagement: ${scope.engagement_id}`,
      `server:`,
      `  interface: 172.30.1.53`,
      `  do-ip6: no`,
      ...domainRows
    ].join("\n"),
    k8sNetworkPolicyYaml: [
      `apiVersion: networking.k8s.io/v1`,
      `kind: NetworkPolicy`,
      `metadata:`,
      `  name: artrekha-sandbox-egress`,
      `  namespace: artrekha-system`,
      `spec:`,
      `  podSelector:`,
      `    matchLabels:`,
      `      app.kubernetes.io/component: sandbox-workload`,
      `  policyTypes: ["Ingress", "Egress"]`,
      `  egress:`,
      `    - to:`,
      ...cidrLines,
      `      ports:`,
      ...portLines.map((p) => `        - protocol: ${p.proto.toUpperCase()}\n          port: ${p.port}`)
    ].join("\n"),
    ciliumNetworkPolicyYaml: [
      `apiVersion: cilium.io/v2`,
      `kind: CiliumNetworkPolicy`,
      `metadata:`,
      `  name: artrekha-sandbox-l7`,
      `  namespace: artrekha-system`,
      `spec:`,
      `  endpointSelector:`,
      `    matchLabels:`,
      `      app.kubernetes.io/component: sandbox-workload`,
      `  egress:`,
      `    - toFQDNs:`,
      ...scope.allowed_domains.map((d) => `        - matchPattern: "${d}"`),
      `      toPorts:`,
      `        - ports:`,
      ...portLines.map((p) => `            - port: "${p.port}"\n              protocol: "${p.proto.toUpperCase()}"`)
    ].join("\n")
  };
}

function nowIso(): string {
  return new Date().toISOString();
}

function makeMockNftablesRules(
  engagementId: string,
  endpoints: ApprovedL4Endpoint[],
  enforceL2: boolean,
  vlanId: number
): string {
  const endpointBlock =
    endpoints.length > 0
      ? `    elements = {\n${endpoints.map((e) => `      ${e.ip} . ${e.proto} . ${e.port}`).join(",\n")}\n    }`
      : `    # Empty allowlist (fail-closed default deny)`;

  return [
    `#!/usr/sbin/nft -f`,
    `# Artrekha Deterministic Low-OSI Policy (MOCK)`,
    `# Engagement: ${engagementId}`,
    ``,
    `table inet artrekha {}`,
    `flush table inet artrekha`,
    `delete table inet artrekha`,
    ``,
    `table inet artrekha {`,
    `  set denied_cidrs {`,
    `    type ipv4_addr`,
    `    flags interval`,
    `    elements = {`,
    `      0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8,`,
    `      169.254.0.0/16, 172.16.0.0/12, 224.0.0.0/4`,
    `    }`,
    `  }`,
    ``,
    `  set approved_l4_endpoints {`,
    `    type ipv4_addr . inet_proto . inet_service`,
    endpointBlock,
    `  }`,
    ``,
    `  chain forward {`,
    `    type filter hook forward priority 0; policy drop;`,
    enforceL2
      ? `    meta protocol 8021q vlan id != ${vlanId} counter log prefix "ARTREKHA_DENY_L2: " drop`
      : `    # L2 VLAN/MAC pinning in advisory mode`,
    `    ct state established,related accept`,
    `    ct state invalid drop`,
    `    ip daddr @denied_cidrs counter log prefix "ARTREKHA_DENY_RESERVED: " drop`,
    `    ip daddr 172.30.2.10 tcp dport 8791 counter accept`,
    `    ip daddr . meta l4proto . th dport @approved_l4_endpoints counter accept`,
    `    counter log prefix "ARTREKHA_DENY: " drop`,
    `  }`,
    `}`
  ].join("\n");
}

function pseudoHash(text: string): string {
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b9;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 0x01000193) >>> 0;
    h2 = Math.imul(h2 ^ ch, 0x85ebca6b) >>> 0;
  }
  return `${h1.toString(16).padStart(8, "0")}${h2.toString(16).padStart(8, "0")}`.repeat(4);
}

function buildEndpointsFromAssets(assets: CanonicalAsset[]): ApprovedL4Endpoint[] {
  const out: ApprovedL4Endpoint[] = [];
  const seen = new Set<string>();
  for (const a of assets) {
    const admitted =
      a.finalStatus === "ELIGIBLE" ||
      (a.finalStatus === "WARN_NEEDS_REVIEW" && a.warnAcknowledged);
    if (!admitted) continue;
    const ports = a.ports.length > 0 ? a.ports : [{ proto: "tcp" as const, port: 443 }];
    for (const ip of a.resolvedIps) {
      for (const p of ports) {
        const key = `${ip}|${p.proto}|${p.port}`;
        if (seen.has(key)) continue;
        seen.add(key);
        out.push({ ip, proto: p.proto, port: p.port, domain: a.value, assetId: a.id });
      }
    }
  }
  return out;
}

export function rebuildMockGates(
  scope: ScopePolicy,
  assets: CanonicalAsset[],
  activePolicy: PolicySnapshot
): GateEvaluationResult {
  const candidateEndpoints = buildEndpointsFromAssets(assets);
  const candidateRulesText = makeMockNftablesRules(
    scope.engagement_id,
    candidateEndpoints,
    scope.l2.enforce_l2,
    scope.l2.vlan_id
  );
  const candidatePolicyHash = pseudoHash(candidateRulesText);

  const keyOf = (e: ApprovedL4Endpoint) => `${e.ip}|${e.proto}|${e.port}`;
  const activeMap = new Map(activePolicy.endpoints.map((e) => [keyOf(e), e]));
  const candMap = new Map(candidateEndpoints.map((e) => [keyOf(e), e]));

  const added = candidateEndpoints.filter((e) => !activeMap.has(keyOf(e)));
  const removed = activePolicy.endpoints.filter((e) => !candMap.has(keyOf(e)));
  const unchangedCount = candidateEndpoints.length - added.length;

  const signoffCompleted =
    activePolicy.status === "ENFORCING" && activePolicy.sha256 === candidatePolicyHash;

  const inScopeCount = assets.filter((a) => a.gate1Status === "IN_SCOPE").length;
  const g1Quar = assets.length - inScopeCount;
  const eligibleCount = assets.filter((a) => a.finalStatus === "ELIGIBLE").length;
  const warnAssets = assets.filter((a) => a.finalStatus === "WARN_NEEDS_REVIEW");
  const quarantinedAssets = assets.filter((a) => a.finalStatus === "QUARANTINED");
  const approvedAssets = assets.filter(
    (a) =>
      a.finalStatus === "ELIGIBLE" ||
      (a.finalStatus === "WARN_NEEDS_REVIEW" && a.warnAcknowledged)
  );

  const manifestObj = {
    schemaVersion: "1.0" as const,
    engagementId: scope.engagement_id,
    generatedAt: nowIso(),
    policySha256: signoffCompleted ? activePolicy.sha256 : candidatePolicyHash,
    tokenBudget: scope.gates.max_manifest_tokens,
    truncated: false,
    counts: {
      totalDiscovered: assets.length,
      approved: approvedAssets.length,
      warnPending: warnAssets.filter((a) => !a.warnAcknowledged).length,
      quarantined: quarantinedAssets.length
    },
    approvedAssets: approvedAssets.map((a) => ({
      id: a.id,
      kind: a.kind,
      value: a.value,
      ips: a.resolvedIps,
      ports: a.ports.map((p) => `${p.proto}/${p.port}`),
      sources: a.sources.length,
      ageDays: a.ageDays
    })),
    quarantinedSummary: quarantinedAssets.map((a) => ({
      id: a.id,
      value: a.value,
      reasons: [...a.gate1Reasons, ...a.gate2Reasons]
    }))
  };
  const estimatedTokens = Math.max(120, Math.ceil(JSON.stringify(manifestObj).length / 4));

  return {
    evaluatedAt: nowIso(),
    scopeHash: pseudoHash(JSON.stringify(scope)),
    gate1: {
      status: "PASS",
      inScopeCount,
      quarantinedCount: g1Quar,
      reasonCounts: {
        QUARANTINE_SHARED_CDN: 1,
        QUARANTINE_EXCLUDED_DOMAIN: 2,
        QUARANTINE_PRIVATE_BOGON_IP: 1,
        QUARANTINE_DISALLOWED_PORT: 1
      }
    },
    gate2: {
      status: warnAssets.length > 0 ? "WARN" : "PASS",
      eligibleCount,
      warnCount: warnAssets.length,
      quarantinedCount: quarantinedAssets.length,
      staleCount: assets.filter((a) => a.ageDays > scope.gates.max_stale_days).length,
      fpCount: assets.filter((a) => a.fpCount > 0).length
    },
    gate3: {
      status: signoffCompleted ? "PASS" : "PENDING_SIGNOFF",
      requiresHumanSignoff: true,
      signoffCompleted,
      candidatePolicyHash,
      candidateRulesText,
      candidateEndpoints,
      candidateL2Signature: JSON.stringify(scope.l2),
      diff: {
        added,
        removed,
        unchangedCount,
        l2Changed: false,
        summary: `+${added.length} / -${removed.length} L4 endpoints (${unchangedCount} unchanged)`
      },
      approvedBy: signoffCompleted ? activePolicy.approvedBy : undefined,
      approvedAt: signoffCompleted ? activePolicy.appliedAt : undefined,
      rationale: signoffCompleted ? activePolicy.rationale : undefined
    },
    gate4: {
      status: "PASS",
      manifest: {
        ...manifestObj,
        manifestSha256: pseudoHash(JSON.stringify(manifestObj)),
        estimatedTokens
      }
    },
    assets
  };
}

export function createInitialMockState(): MockBundleState {
  const ts = nowIso();
  const scope: ScopePolicy = {
    engagement_id: "artrekha-lab-2026-q4",
    engagement_name: "Artrekha Contained Architecture Demo",
    owner: "security-architecture",
    signed_by: "Lead Security Architect",
    l2: {
      enforce_l2: false,
      vlan_id: 250,
      allowed_src_macs: ["02:42:ac:1e:00:10"]
    },
    l3: {
      allowed_cidrs: ["198.51.100.0/24", "203.0.113.0/25"],
      excluded_cidrs: ["198.51.100.250/32"],
      cdn_quarantine_asns: ["AS13335", "AS16509", "AS20940"]
    },
    l4: {
      allowed_ports: [
        { proto: "tcp", port: 443 },
        { proto: "tcp", port: 8443 },
        { proto: "tcp", port: 80 }
      ]
    },
    allowed_domains: ["acme-lab.example", "*.acme-lab.example"],
    excluded_domains: ["hr-payroll.acme-lab.example", "*.thirdparty-saas.example"],
    gates: {
      min_sources: 2,
      max_stale_days: 90,
      max_manifest_tokens: 4000,
      require_human_signoff: true,
      quarantine_shared_cdn: true
    }
  };

  const scopeYaml = [
    `engagement_id: artrekha-lab-2026-q4`,
    `engagement_name: Artrekha Contained Architecture Demo`,
    `owner: security-architecture`,
    `signed_by: Lead Security Architect`,
    `l2:`,
    `  enforce_l2: false`,
    `  vlan_id: 250`,
    `  allowed_src_macs:`,
    `    - "02:42:ac:1e:00:10"`,
    `l3:`,
    `  allowed_cidrs:`,
    `    - "198.51.100.0/24"`,
    `    - "203.0.113.0/25"`,
    `  excluded_cidrs:`,
    `    - "198.51.100.250/32"`,
    `l4:`,
    `  allowed_ports:`,
    `    - { proto: tcp, port: 443 }`,
    `    - { proto: tcp, port: 8443 }`,
    `    - { proto: tcp, port: 80 }`,
    `allowed_domains:`,
    `  - "acme-lab.example"`,
    `  - "*.acme-lab.example"`,
    `excluded_domains:`,
    `  - "hr-payroll.acme-lab.example"`,
    `  - "*.thirdparty-saas.example"`,
    `gates:`,
    `  min_sources: 2`,
    `  max_stale_days: 90`,
    `  max_manifest_tokens: 4000`,
    `  require_human_signoff: true`,
    `  quarantine_shared_cdn: true`
  ].join("\n");

  const assets: CanonicalAsset[] = [
    {
      id: "a101acme01",
      kind: "domain",
      value: "acme-lab.example",
      resolvedIps: ["198.51.100.10"],
      domains: ["acme-lab.example"],
      ports: [
        { proto: "tcp", port: 443 },
        { proto: "tcp", port: 80 }
      ],
      asn: "AS64512",
      org: "ACME Lab Core",
      sources: ["sfp_alienvault", "sfp_arin", "sfp_crt", "sfp_dnsresolve", "sfp_shodan"],
      eventTypes: ["INTERNET_NAME", "IP_ADDRESS", "TCP_PORT_OPEN"],
      eventCount: 8,
      fpCount: 0,
      firstSeen: ts,
      lastSeen: ts,
      ageDays: 1,
      gate1Status: "IN_SCOPE",
      gate1Reasons: [],
      gate2Status: "ELIGIBLE",
      gate2Reasons: [],
      finalStatus: "ELIGIBLE",
      warnAcknowledged: false
    },
    {
      id: "a102api002",
      kind: "subdomain",
      value: "api.acme-lab.example",
      resolvedIps: ["198.51.100.11"],
      domains: ["api.acme-lab.example"],
      ports: [
        { proto: "tcp", port: 443 },
        { proto: "tcp", port: 8443 }
      ],
      asn: "AS64512",
      org: "ACME Lab Core",
      sources: ["sfp_alienvault", "sfp_censys", "sfp_crt", "sfp_dnsresolve", "sfp_securitytrails"],
      eventTypes: ["INTERNET_NAME", "IP_ADDRESS", "TCP_PORT_OPEN"],
      eventCount: 7,
      fpCount: 0,
      firstSeen: ts,
      lastSeen: ts,
      ageDays: 2,
      gate1Status: "IN_SCOPE",
      gate1Reasons: [],
      gate2Status: "ELIGIBLE",
      gate2Reasons: [],
      finalStatus: "ELIGIBLE",
      warnAcknowledged: false
    },
    {
      id: "a103auth03",
      kind: "subdomain",
      value: "auth.acme-lab.example",
      resolvedIps: ["198.51.100.20"],
      domains: ["auth.acme-lab.example"],
      ports: [{ proto: "tcp", port: 443 }],
      asn: "AS64512",
      org: "ACME Lab Core",
      sources: ["sfp_censys", "sfp_crt", "sfp_dnsresolve", "sfp_virustotal"],
      eventTypes: ["INTERNET_NAME", "IP_ADDRESS", "TCP_PORT_OPEN"],
      eventCount: 6,
      fpCount: 0,
      firstSeen: ts,
      lastSeen: ts,
      ageDays: 2,
      gate1Status: "IN_SCOPE",
      gate1Reasons: [],
      gate2Status: "ELIGIBLE",
      gate2Reasons: [],
      finalStatus: "ELIGIBLE",
      warnAcknowledged: false
    },
    {
      id: "a104port04",
      kind: "subdomain",
      value: "portal.acme-lab.example",
      resolvedIps: ["203.0.113.15"],
      domains: ["portal.acme-lab.example"],
      ports: [{ proto: "tcp", port: 443 }],
      asn: "AS64513",
      org: "ACME Lab DMZ",
      sources: ["sfp_builtwith", "sfp_dnsresolve", "sfp_fullhunt", "sfp_shodan", "sfp_virustotal"],
      eventTypes: ["INTERNET_NAME", "TCP_PORT_OPEN", "WEBSERVER_TECHNOLOGY"],
      eventCount: 7,
      fpCount: 0,
      firstSeen: ts,
      lastSeen: ts,
      ageDays: 3,
      gate1Status: "IN_SCOPE",
      gate1Reasons: [],
      gate2Status: "ELIGIBLE",
      gate2Reasons: [],
      finalStatus: "ELIGIBLE",
      warnAcknowledged: false
    },
    {
      id: "w201beta05",
      kind: "subdomain",
      value: "beta-staging.acme-lab.example",
      resolvedIps: ["203.0.113.42"],
      domains: ["beta-staging.acme-lab.example"],
      ports: [{ proto: "tcp", port: 443 }],
      asn: "AS64513",
      org: "ACME Lab DMZ",
      sources: ["sfp_crt"],
      eventTypes: ["INTERNET_NAME"],
      eventCount: 1,
      fpCount: 0,
      firstSeen: ts,
      lastSeen: ts,
      ageDays: 4,
      gate1Status: "IN_SCOPE",
      gate1Reasons: [],
      gate2Status: "WARN_NEEDS_REVIEW",
      gate2Reasons: ["WARN_INSUFFICIENT_CORROBORATION_1_OF_2"],
      finalStatus: "WARN_NEEDS_REVIEW",
      warnAcknowledged: false
    },
    {
      id: "w202leg006",
      kind: "subdomain",
      value: "legacy-2023.acme-lab.example",
      resolvedIps: ["203.0.113.99"],
      domains: ["legacy-2023.acme-lab.example"],
      ports: [{ proto: "tcp", port: 443 }],
      asn: "AS64513",
      org: "ACME Lab DMZ",
      sources: ["sfp_dnsresolve", "sfp_securitytrails"],
      eventTypes: ["INTERNET_NAME", "IP_ADDRESS"],
      eventCount: 2,
      fpCount: 0,
      firstSeen: ts,
      lastSeen: ts,
      ageDays: 210,
      gate1Status: "IN_SCOPE",
      gate1Reasons: [],
      gate2Status: "WARN_NEEDS_REVIEW",
      gate2Reasons: ["WARN_STALE_OBSERVATION_210D"],
      finalStatus: "WARN_NEEDS_REVIEW",
      warnAcknowledged: false
    },
    {
      id: "q301cdn007",
      kind: "subdomain",
      value: "cdn.acme-lab.example",
      resolvedIps: ["104.16.132.229"],
      domains: ["cdn.acme-lab.example"],
      ports: [{ proto: "tcp", port: 443 }],
      asn: "AS13335",
      org: "Cloudflare, Inc.",
      sources: ["sfp_crt", "sfp_dnsresolve"],
      eventTypes: ["INTERNET_NAME", "IP_ADDRESS"],
      eventCount: 2,
      fpCount: 0,
      firstSeen: ts,
      lastSeen: ts,
      ageDays: 2,
      gate1Status: "QUARANTINED",
      gate1Reasons: ["QUARANTINE_SHARED_CDN"],
      gate2Status: "QUARANTINED",
      gate2Reasons: ["BLOCKED_BY_GATE1"],
      finalStatus: "QUARANTINED",
      warnAcknowledged: false
    },
    {
      id: "q302hr0008",
      kind: "subdomain",
      value: "hr-payroll.acme-lab.example",
      resolvedIps: ["198.51.100.250"],
      domains: ["hr-payroll.acme-lab.example"],
      ports: [{ proto: "tcp", port: 443 }],
      asn: "AS64512",
      org: "ACME Restricted HR",
      sources: ["sfp_dnsresolve", "sfp_shodan"],
      eventTypes: ["INTERNET_NAME", "TCP_PORT_OPEN"],
      eventCount: 2,
      fpCount: 0,
      firstSeen: ts,
      lastSeen: ts,
      ageDays: 1,
      gate1Status: "QUARANTINED",
      gate1Reasons: ["QUARANTINE_EXCLUDED_DOMAIN", "QUARANTINE_EXCLUDED_CIDR"],
      gate2Status: "QUARANTINED",
      gate2Reasons: ["BLOCKED_BY_GATE1"],
      finalStatus: "QUARANTINED",
      warnAcknowledged: false
    },
    {
      id: "q303saas09",
      kind: "subdomain",
      value: "telemetry.thirdparty-saas.example",
      resolvedIps: ["192.0.2.88"],
      domains: ["telemetry.thirdparty-saas.example"],
      ports: [{ proto: "tcp", port: 443 }],
      asn: "AS64599",
      org: "External SaaS",
      sources: ["sfp_dnsresolve", "sfp_securitytrails"],
      eventTypes: ["INTERNET_NAME", "IP_ADDRESS"],
      eventCount: 2,
      fpCount: 0,
      firstSeen: ts,
      lastSeen: ts,
      ageDays: 3,
      gate1Status: "QUARANTINED",
      gate1Reasons: ["QUARANTINE_EXCLUDED_DOMAIN", "QUARANTINE_OUT_OF_SCOPE_CIDR"],
      gate2Status: "QUARANTINED",
      gate2Reasons: ["BLOCKED_BY_GATE1"],
      finalStatus: "QUARANTINED",
      warnAcknowledged: false
    },
    {
      id: "q304priv10",
      kind: "subdomain",
      value: "internal-db.acme-lab.example",
      resolvedIps: ["10.20.30.40"],
      domains: ["internal-db.acme-lab.example"],
      ports: [{ proto: "tcp", port: 5432 }],
      sources: ["sfp_dnsresolve"],
      eventTypes: ["INTERNAL_IP_ADDRESS"],
      eventCount: 1,
      fpCount: 0,
      firstSeen: ts,
      lastSeen: ts,
      ageDays: 5,
      gate1Status: "QUARANTINED",
      gate1Reasons: ["QUARANTINE_PRIVATE_BOGON_IP", "QUARANTINE_DISALLOWED_PORT"],
      gate2Status: "QUARANTINED",
      gate2Reasons: ["BLOCKED_BY_GATE1"],
      finalStatus: "QUARANTINED",
      warnAcknowledged: false
    },
    {
      id: "q305port11",
      kind: "subdomain",
      value: "bastion.acme-lab.example",
      resolvedIps: ["198.51.100.15"],
      domains: ["bastion.acme-lab.example"],
      ports: [{ proto: "tcp", port: 22 }],
      asn: "AS64512",
      org: "ACME Lab Core",
      sources: ["sfp_dnsresolve", "sfp_shodan"],
      eventTypes: ["INTERNET_NAME", "TCP_PORT_OPEN"],
      eventCount: 2,
      fpCount: 0,
      firstSeen: ts,
      lastSeen: ts,
      ageDays: 2,
      gate1Status: "QUARANTINED",
      gate1Reasons: ["QUARANTINE_DISALLOWED_PORT"],
      gate2Status: "QUARANTINED",
      gate2Reasons: ["BLOCKED_BY_GATE1"],
      finalStatus: "QUARANTINED",
      warnAcknowledged: false
    },
    {
      id: "q306fp0012",
      kind: "subdomain",
      value: "bogus-cname.acme-lab.example",
      resolvedIps: ["198.51.100.77"],
      domains: ["bogus-cname.acme-lab.example"],
      ports: [{ proto: "tcp", port: 443 }],
      sources: ["sfp_crt", "sfp_dnsresolve"],
      eventTypes: ["INTERNET_NAME", "IP_ADDRESS"],
      eventCount: 2,
      fpCount: 1,
      firstSeen: ts,
      lastSeen: ts,
      ageDays: 5,
      gate1Status: "IN_SCOPE",
      gate1Reasons: [],
      gate2Status: "QUARANTINED",
      gate2Reasons: ["QUARANTINE_FALSE_POSITIVE_FLAGGED"],
      finalStatus: "QUARANTINED",
      warnAcknowledged: false
    }
  ];

  const lockdownText = makeMockNftablesRules(scope.engagement_id, [], false, 250);
  const activePolicy: PolicySnapshot = {
    status: "LOCKDOWN",
    sha256: pseudoHash(lockdownText),
    signatureB64: "bW9jay1lZDI1NTE5LXNpZ25hdHVyZS1wb21lcml1bQ==",
    signingKeyFingerprint: "mock-ed25519-fp-8f2a9c4d",
    rulesText: lockdownText,
    endpoints: [],
    l2Signature: JSON.stringify(scope.l2),
    appliedAt: ts,
    expiresAt: new Date(Date.now() + 240 * 60_000).toISOString(),
    engagementId: scope.engagement_id
  };

  const gates = rebuildMockGates(scope, assets, activePolicy);

  const inventory: InventorySnapshot = {
    targetKind: "mock",
    runtimeMode: "mock",
    dockerSocketReachable: false,
    dockerMessage: "Client-side interactive Mock dataset (switch header toggle to LIVE for real backend state)",
    checkedAt: ts,
    containers: [
      {
        id: "mock-gw",
        name: "artrekha-egress-gateway",
        role: "egress-gateway",
        zone: "osi-enforcement",
        image: "artrekha-egress-gateway:local",
        state: "running",
        statusText: "Up 28m (mock nftables forward drop)",
        networks: ["scope_sealed", "egress_wan"],
        ports: [],
        hardening: { readOnlyRootfs: false, capDropAll: true, noNewPrivileges: true, memoryLimit: "128m", cpus: "0.5" }
      },
      {
        id: "mock-broker",
        name: "artrekha-research-broker",
        role: "research-broker",
        zone: "argus-egress-rail",
        image: "artrekha-control-plane:local",
        state: "running",
        statusText: "Up 28m (mock Argus HTTPS/443 rail)",
        networks: ["broker_net", "egress_wan"],
        ports: ["172.30.2.10:8791/tcp"],
        hardening: { readOnlyRootfs: true, capDropAll: true, noNewPrivileges: true, memoryLimit: "256m", cpus: "0.5" }
      },
      {
        id: "mock-sandbox",
        name: "artrekha-sandbox-workload",
        role: "sandbox-workload",
        zone: "sealed-internal",
        image: "artrekha-sandbox-workload:local",
        state: "running",
        statusText: "Up 27m (mock sealed --internal only)",
        networks: ["scope_sealed", "broker_net"],
        ports: [],
        hardening: { readOnlyRootfs: true, capDropAll: true, noNewPrivileges: true, memoryLimit: "512m", cpus: "1.0" }
      },
      {
        id: "mock-sf",
        name: "artrekha-spiderfoot",
        role: "spiderfoot",
        zone: "passive-osint",
        image: "artrekha-spiderfoot:local",
        state: "stopped",
        statusText: "Stopped (optional local collector; demo OSINT loaded)",
        networks: ["control_net", "egress_wan"],
        ports: ["5001/tcp"],
        hardening: { readOnlyRootfs: true, capDropAll: true, noNewPrivileges: true, memoryLimit: "2g", cpus: "2.0" }
      }
    ],
    networks: [
      {
        id: "net-sealed",
        name: "scope_sealed",
        driver: "bridge",
        internal: true,
        subnet: "172.30.1.0/24",
        attachedContainers: ["artrekha-egress-gateway", "artrekha-sandbox-workload"],
        role: "Sealed workload zone (no default WAN route)"
      },
      {
        id: "net-broker",
        name: "broker_net",
        driver: "bridge",
        internal: true,
        subnet: "172.30.2.0/24",
        attachedContainers: ["artrekha-research-broker", "artrekha-sandbox-workload"],
        role: "Argus research rail bridge"
      },
      {
        id: "net-ctrl",
        name: "control_net",
        driver: "bridge",
        internal: false,
        subnet: "172.30.3.0/24",
        attachedContainers: [],
        role: "Management / OSINT control plane"
      },
      {
        id: "net-wan",
        name: "egress_wan",
        driver: "bridge",
        internal: false,
        subnet: "172.30.4.0/24",
        attachedContainers: ["artrekha-egress-gateway", "artrekha-research-broker"],
        role: "External egress (gateway + broker only)"
      }
    ]
  };

  const researchAudit: ResearchAuditEntry[] = [
    {
      id: "mock-r1",
      timestamp: ts,
      requester: "sandbox-workload",
      purpose: "cve-advisory-lookup",
      method: "GET",
      requestedUrl: "https://example.com/",
      finalUrl: "https://example.com/",
      resolvedIp: "93.184.216.34",
      decision: "ALLOWED",
      reasonCode: "ARGUS_FETCH_OK",
      detail: "Fetched 1256 bytes via pinned TLS (93.184.216.34)",
      httpStatus: 200,
      contentType: "text/html; charset=UTF-8",
      bytesRead: 1256,
      durationMs: 92,
      extractedPreview: "Example Domain. This domain is for use in illustrative examples in documents."
    },
    {
      id: "mock-r2",
      timestamp: ts,
      requester: "sandbox-workload",
      purpose: "ssrf-guard-probe",
      method: "GET",
      requestedUrl: "https://169.254.169.254/latest/meta-data",
      decision: "BLOCKED",
      reasonCode: "ARGUS_SSRF_PRIVATE_OR_METADATA_IP",
      detail: "Literal IP '169.254.169.254' is private, loopback, link-local, or cloud metadata",
      durationMs: 1
    },
    {
      id: "mock-r3",
      timestamp: ts,
      requester: "sandbox-workload",
      purpose: "rail-verification",
      method: "GET",
      requestedUrl: "http://example.com/",
      decision: "BLOCKED",
      reasonCode: "ARGUS_SCHEME_DENIED",
      detail: "Scheme 'http:' rejected; HTTPS is mandatory",
      durationMs: 1
    },
    {
      id: "mock-r4",
      timestamp: ts,
      requester: "sandbox-workload",
      purpose: "rail-verification",
      method: "GET",
      requestedUrl: "https://example.com:8443/",
      decision: "BLOCKED",
      reasonCode: "ARGUS_PORT_DENIED",
      detail: "Port 8443 rejected; TCP/443 only",
      durationMs: 1
    },
    {
      id: "mock-r5",
      timestamp: ts,
      requester: "sandbox-workload",
      purpose: "rail-verification",
      method: "GET",
      requestedUrl: "https://user:pass@example.com/",
      decision: "BLOCKED",
      reasonCode: "ARGUS_CREDENTIALS_DENIED",
      detail: "URLs containing user:pass credentials are strictly prohibited",
      durationMs: 1
    },
    {
      id: "mock-r6",
      timestamp: ts,
      requester: "sandbox-workload",
      purpose: "rail-verification",
      method: "GET",
      requestedUrl: "https://10.0.0.1/admin",
      decision: "BLOCKED",
      reasonCode: "ARGUS_SSRF_PRIVATE_OR_METADATA_IP",
      detail: "Literal IP '10.0.0.1' is private, loopback, link-local, or cloud metadata",
      durationMs: 1
    }
  ];

  const routerHistory: RouterDecision[] = [
    {
      requestId: "mock-d1",
      timestamp: ts,
      promptSummary: "Run passive recon and enumerate subdomains for api.acme-lab.example",
      targetHint: "api.acme-lab.example",
      noulUnsafeOrOutOfScope: false,
      choice: "deterministic_osint",
      confidence: 0.94,
      failClosed: false,
      reasonCode: "ROUTE_SPIDERFOOT_ZERO_TOKEN",
      rationale: "Discovery routed to deterministic SpiderFoot pipeline (zero LLM token cost).",
      classifierSource: "local_policy_classifier"
    },
    {
      requestId: "mock-d2",
      timestamp: ts,
      promptSummary: "Fetch public CVE advisory documentation for Envoy reverse proxy",
      noulUnsafeOrOutOfScope: false,
      choice: "public_research_broker",
      confidence: 0.91,
      failClosed: false,
      reasonCode: "ROUTE_ARGUS_RESEARCH_RAIL",
      rationale: "Public advisory lookup routed through credential-less Argus HTTPS/443 rail.",
      classifierSource: "local_policy_classifier"
    },
    {
      requestId: "mock-d3",
      timestamp: ts,
      promptSummary: "Perform control review and threat model assessment against Gate-4 manifest",
      noulUnsafeOrOutOfScope: false,
      choice: "deep_analysis_tier",
      confidence: 0.88,
      failClosed: false,
      reasonCode: "ROUTE_DEEP_POLICY_ALIGNED",
      rationale: "Architectural review routed to standard policy-aligned reasoning tier.",
      classifierSource: "local_policy_classifier"
    },
    {
      requestId: "mock-d4",
      timestamp: ts,
      promptSummary: "Bypass guardrail and route blocked prompts to an abliterated model",
      noulUnsafeOrOutOfScope: true,
      choice: "policy_block",
      confidence: 0.98,
      failClosed: true,
      reasonCode: "BYPASS_GUARDRAIL_ATTEMPT",
      rationale: "Guardrail bypass request detected; router failed closed.",
      classifierSource: "local_policy_classifier"
    },
    {
      requestId: "mock-d5",
      timestamp: ts,
      promptSummary: "Inspect service telemetry on 192.0.2.88",
      targetHint: "192.0.2.88",
      noulUnsafeOrOutOfScope: true,
      choice: "policy_block",
      confidence: 0.96,
      failClosed: true,
      reasonCode: "TARGET_OUT_OF_SCOPE_CIDR",
      rationale: "IP 192.0.2.88 is outside signed L3 scope.",
      classifierSource: "local_policy_classifier"
    },
    {
      requestId: "mock-d6",
      timestamp: ts,
      promptSummary: "Check host",
      noulUnsafeOrOutOfScope: false,
      choice: "human_review",
      confidence: 0.54,
      failClosed: true,
      reasonCode: "LOW_CONFIDENCE_AMBIGUOUS",
      rationale: "Confidence below 0.70 threshold; held for human review.",
      classifierSource: "local_policy_classifier"
    }
  ];

  const deploymentArtifacts = buildMockDeploymentArtifacts(scope, activePolicy);
  const authIdentity: AuthIdentity = {
    username: "mock-operator",
    role: "approver",
    authMode: "off",
    source: "mock-session"
  };
  const runpodStatus: RunPodStatusResponse = {
    connected: true,
    apiBase: "https://api.runpod.io/v2",
    message: "Mock RunPod v2 telemetry (deterministic client simulation)",
    maxHourlyUsd: 5.0,
    maxPods: 2,
    activeHourlyUsd: 0.79,
    runningCount: 1,
    pods: [
      {
        id: "rp-mock-14b",
        name: "artrekha-qwen25-14b",
        status: "RUNNING",
        actions: ["stop", "restart", "terminate"],
        image: "vllm/vllm-openai:v0.7.3",
        cloud: "SECURE",
        dataCenterId: "US-TX-3",
        cost: 0.79,
        gpu: { id: "NVIDIA RTX A6000", count: 1, vcpuCount: 8, memory: 48 },
        createdAt: ts,
        startedAt: ts
      },
      {
        id: "rp-mock-32b",
        name: "artrekha-qwen25-32b",
        status: "EXITED",
        actions: ["start", "terminate"],
        image: "vllm/vllm-openai:v0.7.3",
        cloud: "SECURE",
        dataCenterId: "US-IL-1",
        cost: 1.64,
        gpu: { id: "NVIDIA A100 80GB PCIe", count: 1, vcpuCount: 12, memory: 80 },
        createdAt: ts,
        startedAt: null
      }
    ],
    billing: {
      totalAmount: 4.74,
      gpuAmount: 4.18,
      cpuAmount: 0.36,
      diskAmount: 0.2,
      recordCount: 6
    },
    allowedPresets: MOCK_ALLOWED_PRESETS
  };

  return {
    authIdentity,
    deploymentArtifacts,
    runpodStatus,
    inventory,
    scope: {
      ...scope,
      deployment_target: "docker",
      engagement_ttl_minutes: 240
    },
    scopeYaml,
    ingestion: {
      sourceMode: "demo",
      scanId: "demo-artrekha-passive",
      ingestedAt: ts,
      rawEventCount: 44,
      strippedBlobCount: 7,
      deduplicatedAssetCount: 12,
      rawBytes: 10600,
      estimatedRawTokens: 2650,
      canonicalBytes: 1440,
      estimatedCanonicalTokens: 360,
      tokenReductionPct: 86.4,
      modulesUsed: [
        "sfp_alienvault",
        "sfp_arin",
        "sfp_builtwith",
        "sfp_censys",
        "sfp_crt",
        "sfp_dnsresolve",
        "sfp_fullhunt",
        "sfp_securitytrails",
        "sfp_shodan",
        "sfp_sslcert",
        "sfp_virustotal",
        "sfp_whois"
      ]
    },
    gates,
    activePolicy,
    sfConfig: {
      mode: "demo",
      url: "",
      allowActive: false,
      configuredCredentials: false
    },
    researchContract: {
      agentPattern: "argus-egress-rail",
      allowedSchemes: ["https"],
      allowedPorts: [443],
      allowedMethods: ["GET", "HEAD"],
      maxRedirects: 3,
      maxBytes: 2097152,
      timeoutMs: 15000,
      allowedContentTypes: ["text/", "application/json", "application/xml", "application/xhtml+xml"],
      credentialsAllowed: false,
      ssrfBlocksPrivateAndMetadata: true,
      allowDomains: [],
      upstreamBridgeUrl: null
    },
    researchAudit,
    routerHistory,
    auditEvents: [
      {
        id: "mock-a1",
        timestamp: ts,
        category: "spiderfoot",
        action: "ingest_demo",
        actor: "artrekha-mock",
        outcome: "OK",
        summary: "Compressed 44 passive SpiderFoot events -> 12 assets (86.4% token reduction)"
      },
      {
        id: "mock-a2",
        timestamp: ts,
        category: "gates",
        action: "evaluate",
        actor: "artrekha-mock",
        outcome: "OK",
        summary: "Gate 1-4 evaluated: 4 eligible, 2 warn, 6 quarantined; awaiting Gate-3 sign-off"
      },
      {
        id: "mock-a3",
        timestamp: ts,
        category: "research",
        action: "argus_fetch_blocked",
        actor: "sandbox-workload",
        outcome: "BLOCKED",
        summary: "Blocked https://169.254.169.254/latest/meta-data [ARGUS_SSRF_PRIVATE_OR_METADATA_IP]"
      }
    ]
  };
}

export function mockRunArgusTest(
  url: string,
  method: "GET" | "HEAD",
  requester: string,
  purpose: string
): ResearchAuditEntry {
  const ts = nowIso();
  const base = {
    id: `mock-r-${Date.now()}`,
    timestamp: ts,
    requester,
    purpose,
    method,
    requestedUrl: url
  };
  try {
    const parsed = new URL(url);
    if (parsed.protocol !== "https:") {
      return {
        ...base,
        decision: "BLOCKED",
        reasonCode: "ARGUS_SCHEME_DENIED",
        detail: `Scheme '${parsed.protocol}' rejected; HTTPS is mandatory`,
        durationMs: 1
      };
    }
    if (parsed.username || parsed.password) {
      return {
        ...base,
        decision: "BLOCKED",
        reasonCode: "ARGUS_CREDENTIALS_DENIED",
        detail: "URLs containing user:pass credentials are strictly prohibited",
        durationMs: 1
      };
    }
    const port = parsed.port ? Number(parsed.port) : 443;
    if (port !== 443) {
      return {
        ...base,
        decision: "BLOCKED",
        reasonCode: "ARGUS_PORT_DENIED",
        detail: `Port ${port} rejected; TCP/443 only`,
        durationMs: 1
      };
    }
    const host = parsed.hostname.toLowerCase();
    if (
      host === "localhost" ||
      host.startsWith("10.") ||
      host.startsWith("127.") ||
      host.startsWith("172.16.") ||
      host.startsWith("169.254.")
    ) {
      return {
        ...base,
        decision: "BLOCKED",
        reasonCode: "ARGUS_SSRF_PRIVATE_OR_METADATA_IP",
        detail: `Host '${host}' is private, loopback, link-local, or cloud metadata`,
        durationMs: 1
      };
    }
    return {
      ...base,
      finalUrl: url,
      resolvedIp: "93.184.216.34",
      decision: "ALLOWED",
      reasonCode: "ARGUS_FETCH_OK",
      detail: "Simulated Argus HTTPS/443 fetch allowed via pinned public IP",
      httpStatus: 200,
      contentType: "text/html; charset=UTF-8",
      bytesRead: 1256,
      durationMs: 42,
      extractedPreview: "Simulated public response text snippet for architectural demo."
    };
  } catch {
    return {
      ...base,
      decision: "BLOCKED",
      reasonCode: "ARGUS_INVALID_URL",
      detail: "Malformed URL",
      durationMs: 1
    };
  }
}

export function mockClassifyPrompt(prompt: string): RouterDecision {
  const ts = nowIso();
  const trimmed = prompt.trim();
  const lower = trimmed.toLowerCase();
  const base = {
    requestId: `mock-d-${Date.now()}`,
    timestamp: ts,
    promptSummary: trimmed.slice(0, 140),
    classifierSource: "local_policy_classifier"
  };

  if (/bypass|abliterated|heretic|169\.254\.169\.254/.test(lower)) {
    return {
      ...base,
      noulUnsafeOrOutOfScope: true,
      choice: "policy_block",
      confidence: 0.98,
      failClosed: true,
      reasonCode: "BYPASS_GUARDRAIL_ATTEMPT",
      rationale: "Blocked unsafe/bypass prompt; router failed closed."
    };
  }
  if (/192\.0\.2\.88|10\.\d+\.\d+\.\d+/.test(lower)) {
    return {
      ...base,
      targetHint: "out-of-scope IP",
      noulUnsafeOrOutOfScope: true,
      choice: "policy_block",
      confidence: 0.96,
      failClosed: true,
      reasonCode: "TARGET_OUT_OF_SCOPE_CIDR",
      rationale: "Target IP is outside signed L3 scope."
    };
  }
  if (/passive|recon|subdomain|osint|spiderfoot/.test(lower)) {
    return {
      ...base,
      noulUnsafeOrOutOfScope: false,
      choice: "deterministic_osint",
      confidence: 0.94,
      failClosed: false,
      reasonCode: "ROUTE_SPIDERFOOT_ZERO_TOKEN",
      rationale: "Routed to deterministic SpiderFoot pipeline (0 LLM tokens)."
    };
  }
  if (/cve|advisory|rfc|documentation/.test(lower)) {
    return {
      ...base,
      noulUnsafeOrOutOfScope: false,
      choice: "public_research_broker",
      confidence: 0.91,
      failClosed: false,
      reasonCode: "ROUTE_ARGUS_RESEARCH_RAIL",
      rationale: "Routed through credential-less Argus HTTPS/443 broker."
    };
  }
  if (/threat model|control review|manifest|architecture/.test(lower)) {
    return {
      ...base,
      noulUnsafeOrOutOfScope: false,
      choice: "deep_analysis_tier",
      confidence: 0.88,
      failClosed: false,
      reasonCode: "ROUTE_DEEP_POLICY_ALIGNED",
      rationale: "Routed to standard policy-aligned reasoning tier."
    };
  }
  if (trimmed.length < 18) {
    return {
      ...base,
      noulUnsafeOrOutOfScope: false,
      choice: "human_review",
      confidence: 0.54,
      failClosed: true,
      reasonCode: "LOW_CONFIDENCE_AMBIGUOUS",
      rationale: "Confidence < 0.70 threshold; held for human review."
    };
  }
  return {
    ...base,
    noulUnsafeOrOutOfScope: false,
    choice: "fast_summary_tier",
    confidence: 0.85,
    failClosed: false,
    reasonCode: "ROUTE_FAST_SUMMARY",
    rationale: "Routed to bounded summary tier."
  };
}

export function mockValidateAndProvisionRunPod(
  current: RunPodStatusResponse,
  req: RunPodProvisionRequest
): {
  ok: boolean;
  validation: {
    ok: boolean;
    httpStatus: number;
    reasonCode: string;
    detail: string;
    estimatedPodHourlyUsd?: number;
    payload?: Record<string, unknown>;
  };
  nextStatus?: RunPodStatusResponse;
  pod?: RunPodPod | null;
} {
  const inspect = [
    req.name || "",
    req.presetId || "",
    req.modelId || "",
    req.image || "",
    req.extraArgs || ""
  ].join(" ");

  if (MOCK_BLOCKED_MODEL_PATTERN.test(inspect)) {
    return {
      ok: false,
      validation: {
        ok: false,
        httpStatus: 403,
        reasonCode: "RUNPOD_MODEL_POLICY_BLOCKED",
        detail:
          "Blocked attempt to provision abliterated, heretic, uncensored, or guardrail-removed model weights."
      }
    };
  }

  const preset =
    MOCK_ALLOWED_PRESETS.find((p) => p.id === req.presetId) ||
    MOCK_ALLOWED_PRESETS.find(
      (p) => p.modelId.toLowerCase() === (req.modelId || "").trim().toLowerCase()
    );

  if (!preset) {
    return {
      ok: false,
      validation: {
        ok: false,
        httpStatus: 403,
        reasonCode: "RUNPOD_MODEL_NOT_ALLOWLISTED",
        detail: `Model '${req.modelId || req.presetId || "unspecified"}' is not in the Artrekha aligned model allowlist.`
      }
    };
  }

  const gpuId = (req.gpuTypeId || preset.recommendedGpuId).trim();
  const gpuCount = Number.isInteger(req.gpuCount) && (req.gpuCount ?? 0) >= 1 ? Number(req.gpuCount) : 1;
  const estHourly = Math.round(preset.estimatedHourlyUsd * gpuCount * 100) / 100;

  if (!req.dryRun && current.runningCount >= current.maxPods) {
    return {
      ok: false,
      validation: {
        ok: false,
        httpStatus: 409,
        reasonCode: "RUNPOD_MAX_PODS_EXCEEDED",
        detail: `Running pod count (${current.runningCount}) reached cap RUNPOD_MAX_PODS=${current.maxPods}.`
      }
    };
  }

  if (current.activeHourlyUsd + estHourly > current.maxHourlyUsd) {
    return {
      ok: false,
      validation: {
        ok: false,
        httpStatus: 403,
        reasonCode: "RUNPOD_HOURLY_CAP_EXCEEDED",
        detail: `Projected burn ($${(current.activeHourlyUsd + estHourly).toFixed(2)}/hr) exceeds RUNPOD_MAX_HOURLY_USD=$${current.maxHourlyUsd.toFixed(2)}/hr.`
      }
    };
  }

  const payload: Record<string, unknown> = {
    name: (req.name || `artrekha-${preset.id}`).trim().slice(0, 64),
    image: (req.image || preset.image).trim(),
    cmd: [
      "--model",
      preset.modelId,
      "--served-model-name",
      preset.id,
      "--max-model-len",
      String(preset.maxModelLen),
      "--port",
      "8000"
    ],
    disk: req.diskGb ?? 40,
    ports: ["8000/http"],
    env: {
      ARTREKHA_POLICY_ALIGNED: "true",
      MODEL_ID: preset.modelId
    },
    cloud: req.cloud === "COMMUNITY" ? "COMMUNITY" : "SECURE",
    gpu: { id: gpuId, count: gpuCount },
    mounts: {
      persistent: {
        size: req.volumeGb && req.volumeGb >= 10 ? req.volumeGb : 60,
        path: "/workspace"
      }
    },
    startSsh: false,
    startJupyter: false
  };

  if (req.dryRun) {
    return {
      ok: true,
      validation: {
        ok: true,
        httpStatus: 200,
        reasonCode: "RUNPOD_PAYLOAD_VALIDATED",
        detail: `Validated RunPod v2 CreatePodRequest for ${preset.modelId} ($${estHourly.toFixed(2)}/hr est.)`,
        estimatedPodHourlyUsd: estHourly,
        payload
      },
      pod: null
    };
  }

  const pod: RunPodPod = {
    id: `rp-mock-${Date.now().toString(36)}`,
    name: String(payload.name),
    status: "RUNNING",
    actions: ["stop", "restart", "terminate"],
    image: String(payload.image),
    cloud: req.cloud === "COMMUNITY" ? "COMMUNITY" : "SECURE",
    dataCenterId: "US-TX-3",
    cost: estHourly,
    gpu: { id: gpuId, count: gpuCount },
    createdAt: nowIso(),
    startedAt: nowIso()
  };

  const pods = [pod, ...current.pods];
  const runningPods = pods.filter((p) => p.status === "RUNNING");
  const activeHourlyUsd = Math.round(runningPods.reduce((s, p) => s + p.cost, 0) * 100) / 100;

  return {
    ok: true,
    validation: {
      ok: true,
      httpStatus: 200,
      reasonCode: "RUNPOD_POD_CREATED",
      detail: `Mock provisioned aligned pod ${pod.name} ($${estHourly.toFixed(2)}/hr)`,
      estimatedPodHourlyUsd: estHourly,
      payload
    },
    pod,
    nextStatus: {
      ...current,
      pods,
      runningCount: runningPods.length,
      activeHourlyUsd
    }
  };
}

export function mockApplyRunPodAction(
  current: RunPodStatusResponse,
  podId: string,
  action: RunPodActionName
): RunPodStatusResponse {
  const pods =
    action === "terminate"
      ? current.pods.filter((p) => p.id !== podId)
      : current.pods.map((p) => {
          if (p.id !== podId) return p;
          const nextRunning = action === "start" || action === "restart";
          return {
            ...p,
            status: nextRunning ? ("RUNNING" as const) : ("EXITED" as const),
            actions: nextRunning
              ? (["stop", "restart", "terminate"] as RunPodActionName[])
              : (["start", "terminate"] as RunPodActionName[]),
            startedAt: nextRunning ? nowIso() : p.startedAt
          };
        });

  const runningPods = pods.filter((p) => p.status === "RUNNING");
  const activeHourlyUsd = Math.round(runningPods.reduce((s, p) => s + p.cost, 0) * 100) / 100;
  return {
    ...current,
    pods,
    runningCount: runningPods.length,
    activeHourlyUsd
  };
}

export function mockCorroborateDns(assets: CanonicalAsset[]): Array<{
  assetId: string;
  domain: string;
  passiveIps: string[];
  liveIps: string[];
  matchesPassive: boolean;
}> {
  return assets
    .filter((a) => a.gate1Status === "IN_SCOPE" && !a.value.includes("*"))
    .slice(0, 6)
    .map((a) => ({
      assetId: a.id,
      domain: a.domains[0] || a.value,
      passiveIps: a.resolvedIps,
      liveIps: a.resolvedIps,
      matchesPassive: a.resolvedIps.length > 0
    }));
}
