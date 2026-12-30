import type { CandidateEntry, EnforcerStatus, FleetCellSummary } from "../types";

// Deterministic client-side fleet fixture for MOCK mode. LIVE mode never uses this.
const inMinutes = (m: number) => new Date(Date.now() + m * 60_000).toISOString();
const ago = (m: number) => new Date(Date.now() - m * 60_000).toISOString();
const sha = (seed: string) => (seed.repeat(64 / seed.length + 1)).slice(0, 64);

export function createMockEnforcer(cellId: string, drift = 0): EnforcerStatus {
  return {
    configured: true,
    cellId,
    artexUrl: "http://10.79.1.2:8787",
    taskId: "7",
    connected: true,
    lastSyncAt: ago(0),
    approvedHostCount: 18,
    scopeRowsPushed: 18,
    driftRows: Array.from({ length: drift }, (_, i) => ({
      id: 40 + i,
      kind: "subdomain",
      value: i === 0 ? "legacy-sso.umbrella-lab.example" : "files.umbrella-lab.example",
      source: "agent"
    })),
    recentDecisions: [
      { pendingId: 112, taskId: "7", toolName: "Bash", hosts: ["app.acme-lab.example"], decision: "allowed", reason: "All targets in signed policy 4be1c09a71f2", at: ago(2) },
      { pendingId: 111, taskId: "7", toolName: "Bash", hosts: ["vpn.acme-partner.example"], decision: "denied", reason: "Outside signed scope: vpn.acme-partner.example", at: ago(6) },
      { pendingId: 109, taskId: "7", toolName: "WebFetch", hosts: ["api.acme-lab.example"], decision: "allowed", reason: "All targets in signed policy 4be1c09a71f2", at: ago(14) }
    ]
  };
}

export function createMockFleet(): FleetCellSummary[] {
  return [
    {
      cellId: "cell-01", reachable: true, local: true, engagementId: "acme-ext-2026q4", engagementName: "Acme external web",
      hookMode: "cell",
      policy: { status: "ENFORCING", sha256: sha("4be1c09a71f2"), endpoints: 18, approvedBy: "carol", expiresAt: inMinutes(161) },
      gateway: { state: "ENFORCING", sha256: sha("4be1c09a71f2"), detail: "active.nft Ed25519 verified and loaded", updatedAt: ago(0) },
      gateStatus: { g1: "PASS", g2: "PASS", g3: "PASS", g4: "PASS" },
      pendingCandidates: 3,
      enforcer: createMockEnforcer("cell-01")
    },
    {
      cellId: "cell-02", reachable: true, engagementId: "globex-vpn-2026q4", engagementName: "Globex VPN perimeter",
      hookMode: "cell",
      policy: { status: "LOCKDOWN", sha256: sha("9c03aa17e5d4"), endpoints: 0, approvedBy: null, expiresAt: null },
      gateway: { state: "ENFORCING", sha256: sha("9c03aa17e5d4"), detail: "signed lockdown loaded", updatedAt: ago(1) },
      gateStatus: { g1: "PASS", g2: "WARN", g3: "PENDING_SIGNOFF", g4: "PASS" },
      pendingCandidates: 4,
      enforcer: { ...createMockEnforcer("cell-02"), approvedHostCount: 0, scopeRowsPushed: 0, recentDecisions: [] }
    },
    {
      cellId: "cell-03", reachable: true, engagementId: "initech-api-2026q4", engagementName: "Initech API",
      hookMode: "cell",
      policy: { status: "LOCKDOWN", sha256: sha("71aa0de4c2b8"), endpoints: 0, approvedBy: "dave", expiresAt: null },
      gateway: { state: "ENFORCING", sha256: sha("71aa0de4c2b8"), detail: "TTL expired; reverted to signed LOCKDOWN", updatedAt: ago(3) },
      gateStatus: { g1: "PASS", g2: "PASS", g3: "PASS", g4: "PASS" },
      pendingCandidates: 0,
      enforcer: null
    },
    {
      cellId: "cell-04", reachable: true, engagementId: "umbrella-mobile-2026q4", engagementName: "Umbrella mobile backend",
      hookMode: "cell",
      policy: { status: "ENFORCING", sha256: sha("e2f54b9910ac"), endpoints: 11, approvedBy: "carol", expiresAt: inMinutes(18) },
      gateway: { state: "ENFORCING", sha256: sha("e2f54b9910ac"), detail: "active.nft Ed25519 verified and loaded", updatedAt: ago(0) },
      gateStatus: { g1: "PASS", g2: "PASS", g3: "PASS", g4: "PASS" },
      pendingCandidates: 0,
      enforcer: createMockEnforcer("cell-04", 2)
    }
  ];
}

export function createMockCandidates(): CandidateEntry[] {
  const base = { submittedBy: "osint-shim", status: "PENDING" as const };
  return [
    { ...base, id: "c-01", kind: "host", value: "vpn.acme-partner.example", reason: "ARTEX worker tried Bash against it (pending #111)", source: "artex-agent", cellId: "cell-01", taskId: "7", submittedBy: "artex-enforcer", submittedAt: ago(6) },
    { ...base, id: "c-02", kind: "host", value: "staging-api.acme-lab.example", reason: "Listed in TLS SAN of app.acme-lab.example", source: "artex-agent", cellId: "cell-01", taskId: "7", submittedAt: ago(19) },
    { ...base, id: "c-03", kind: "scan_request", value: "acme-lab.example", reason: "Agent requests a fresh passive sweep after new SAN entries", source: "artex-agent", cellId: "cell-01", submittedAt: ago(25) },
    { ...base, id: "c-04", kind: "ip", value: "198.51.100.77", reason: "Same /24 as approved API hosts, reverse DNS acme-lab", source: "spiderfoot", cellId: "cell-02", submittedBy: "operator", submittedAt: ago(48) },
    { ...base, id: "c-05", kind: "host", value: "sso.globex-lab.example", reason: "CT log entry, issuer matches client CA", source: "spiderfoot", cellId: "cell-02", submittedBy: "operator", submittedAt: ago(52) },
    { ...base, id: "c-06", kind: "host", value: "cdn-assets.globex-lab.example", reason: "Referenced from login page JS", source: "artex-agent", cellId: "cell-02", submittedAt: ago(70) },
    { ...base, id: "c-07", kind: "host", value: "mail.globex-lab.example", reason: "MX record of globex-lab.example", source: "spiderfoot", cellId: "cell-02", submittedBy: "operator", submittedAt: ago(90) },
    { id: "c-00", kind: "host", value: "payroll.thirdparty-saas.example", reason: "Linked from footer", source: "artex-agent", cellId: "cell-01", submittedBy: "osint-shim", submittedAt: ago(180), status: "REJECTED", decidedBy: "bob", decidedAt: ago(170), decisionNote: "Third-party SaaS, not client-owned" }
  ];
}
