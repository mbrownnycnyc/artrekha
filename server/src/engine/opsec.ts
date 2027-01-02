import crypto from "node:crypto";
import type { EgressMode, NoiseProfile, OpsecFinding, OpsecPlan, OpsecResolution, OpsecReview, TempoProfile, UserAgentPolicy } from "../types.js";
import { parseIpv4ToInt } from "./scope.js";
import { DEFAULT_ARTEX, normalizeCommit, reviewedByCommit } from "./artexProvenance.js";

// Gateway ceiling on NEW connections per target IP, per noise profile. Set above ARTEX's own
// HTTP pacing (2/5/20 rps) so normal tool use fits, while a runaway scan cannot exceed it.
export const NOISE_RATES: Record<Exclude<NoiseProfile, "off">, { perSecond: number; burst: number }> = {
  quiet: { perSecond: 5, burst: 10 },
  balanced: { perSecond: 15, burst: 30 },
  aggressive: { perSecond: 50, burst: 100 }
};

export function targetRateFor(plan: OpsecPlan | null): { perSecond: number; burst: number } | null {
  if (!plan || plan.noiseProfile === "off") return null;
  return NOISE_RATES[plan.noiseProfile];
}

export function emptyReview(): OpsecReview {
  return { plan: null, findings: [], checkedAt: null, complete: false, hash: "" };
}

// ---------------------------------------------------------------------------
// Plan
// ---------------------------------------------------------------------------

const PROFILES: NoiseProfile[] = ["off", "quiet", "balanced", "aggressive"];

export function validatePlan(raw: unknown, actor: string): { ok: true; plan: OpsecPlan } | { ok: false; errors: string[] } {
  const r = (raw ?? {}) as Partial<OpsecPlan>;
  const errors: string[] = [];
  const str = (v: unknown, max = 200) => (typeof v === "string" ? v.trim().slice(0, max) : "");
  const deconfliction = r.deconfliction === "trusted-agent" || r.deconfliction === "blind" ? r.deconfliction : r.deconfliction === "notified" ? "notified" : null;
  if (!deconfliction) errors.push("deconfliction must be notified, trusted-agent or blind");
  const noiseProfile = PROFILES.includes(r.noiseProfile as NoiseProfile) ? (r.noiseProfile as NoiseProfile) : null;
  if (!noiseProfile) errors.push("noiseProfile must be off, quiet, balanced or aggressive");
  const ips = Array.isArray(r.declaredEgressIps) ? r.declaredEgressIps.map((x) => String(x).trim()).filter(Boolean) : [];
  for (const ip of ips) if (parseIpv4ToInt(ip) === null) errors.push(`declared egress IP '${ip}' is not an IPv4 address`);
  if (ips.length > 16) errors.push("at most 16 declared egress IPs");
  const retentionDays = Number(r.retentionDays);
  if (!Number.isInteger(retentionDays) || retentionDays < 0 || retentionDays > 3650) errors.push("retentionDays must be 0-3650");
  const EGRESS_MODES: EgressMode[] = ["direct", "redirector", "proxy-chain"];
  const UA_POLICIES: UserAgentPolicy[] = ["default", "mimic-admin", "custom"];
  const TEMPO_PROFILES: TempoProfile[] = ["normal", "office-hours", "slow-drip"];

  const egressMode: EgressMode = EGRESS_MODES.includes(r.egressMode as EgressMode) ? (r.egressMode as EgressMode) : "direct";
  const redirectorHost = str(r.redirectorHost, 200);
  if (egressMode !== "direct" && !redirectorHost) errors.push("redirectorHost is required when egressMode is redirector or proxy-chain");
  const infraHygiene = r.infraHygiene === true;
  const whoisPrivacy = r.whoisPrivacy === true;
  const minDomainAgeDays = Number(r.minDomainAgeDays ?? 0);
  if (!Number.isInteger(minDomainAgeDays) || minDomainAgeDays < 0 || minDomainAgeDays > 3650) errors.push("minDomainAgeDays must be 0-3650");

  const userAgentPolicy: UserAgentPolicy = UA_POLICIES.includes(r.userAgentPolicy as UserAgentPolicy) ? (r.userAgentPolicy as UserAgentPolicy) : "default";
  const customUserAgent = str(r.customUserAgent, 300);
  if (userAgentPolicy === "custom" && !customUserAgent) errors.push("customUserAgent is required when userAgentPolicy is custom");
  const jitterEnabled = r.jitterEnabled === true;
  const jitterMinMs = Number(r.jitterMinMs ?? 0);
  const jitterMaxMs = Number(r.jitterMaxMs ?? 0);
  if (jitterEnabled) {
    if (!Number.isInteger(jitterMinMs) || jitterMinMs < 0 || jitterMinMs > 60000) errors.push("jitterMinMs must be 0-60000");
    if (!Number.isInteger(jitterMaxMs) || jitterMaxMs < jitterMinMs || jitterMaxMs > 120000) errors.push("jitterMaxMs must be >= jitterMinMs and <= 120000");
  }
  const tempoProfile: TempoProfile = TEMPO_PROFILES.includes(r.tempoProfile as TempoProfile) ? (r.tempoProfile as TempoProfile) : "normal";
  const defenderMonitoring = r.defenderMonitoring === true;
  // Which reviewed ARTEX build this engagement is pinned to. Defaults to the reviewed fork so a
  // fresh plan is already pinned; an operator may record another commit, which the Discover check
  // then measures against the reviewed set (engine/artexProvenance.ts).
  const artexRepo = str(r.artexRepo, 120) || DEFAULT_ARTEX.repo;
  const artexCommitRaw = str(r.artexCommit, 64);
  const artexCommit = artexCommitRaw ? normalizeCommit(artexCommitRaw) : DEFAULT_ARTEX.commit;
  if (artexCommitRaw && !artexCommit) errors.push("artexCommit must be a git commit hash (7-40 hex) or empty");

  if (errors.length > 0) return { ok: false, errors };
  return {
    ok: true,
    plan: {
      deconfliction: deconfliction!,
      clientContact: str(r.clientContact),
      emergencyContact: str(r.emergencyContact),
      trustedAgent: str(r.trustedAgent),
      declaredEgressIps: [...new Set(ips)],
      noiseProfile: noiseProfile!,
      dataHandling: r.dataHandling === "self-hosted" ? "self-hosted" : "provider",
      retentionDays,
      osintThirdParty: r.osintThirdParty === "minimise" ? "minimise" : "allowed",
      egressMode,
      redirectorHost,
      infraHygiene,
      whoisPrivacy,
      minDomainAgeDays,
      userAgentPolicy,
      customUserAgent,
      jitterEnabled,
      jitterMinMs: jitterEnabled ? jitterMinMs : 0,
      jitterMaxMs: jitterEnabled ? jitterMaxMs : 0,
      tempoProfile,
      defenderMonitoring,
      artexRepo,
      artexCommit,
      updatedBy: actor,
      updatedAt: new Date().toISOString()
    }
  };
}

// ---------------------------------------------------------------------------
// Leakage checks
// ---------------------------------------------------------------------------

// Facts gathered at check time (see gatherOpsecFacts in routes). Kept as plain data so the
// checks are pure and testable.
export interface OpsecFacts {
  deploymentTarget: string;
  hookMode: string;
  // The scoped DNS config the cell is running (or will run).
  dnsConf: string;
  // Argus allowlist from the broker's /contract; null when the broker was unreachable.
  researchAllowDomains: string[] | null;
  // Where the cell's default model alias is routed (from LiteLLM /model/info).
  modelRoute: { alias: string; route: "external" | "self-hosted" | "unknown"; detail: string };
  // Egress IP the cell's outbound NAT is pinned to ("" = host default).
  configuredEgressIp: string;
  // Whether the signed policy actually carries the gateway rate ceiling.
  rateEnforced: boolean;
  // ARTEX steering (engine/steering.ts): profile mode and registered flags. Absent = not checked.
  steering?: { mode: "off" | "audit" | "enforce"; registeredFlags: number; packs?: string[]; pauseOn?: string[] };
  // Engagement TTL in minutes (signed policy auto-lockdown). Absent = not checked.
  ttlMinutes?: number;
  // A3 (isolation depth): whether the rendered nft ruleset denies DoH/DoT egress. Absent = not checked.
  dohDotDenied?: boolean;
  // OPSEC infrastructure facts (from config and plan).
  egressMode?: EgressMode;
  mgmtCidrBreadth?: number;
  userAgentPolicy?: UserAgentPolicy;
  // Optional LLM fallback and egress router facts (Ideas 1, 2, 4).
  fallback?: { enabled: boolean; baseUrl: string; model: string };
  egressRouter?: {
    paths: Array<{ id: string; type: string; label: string; healthy: boolean }>;
    strategies: Array<{ id: string; mode: string; paths: string[] }>;
    bindings: Array<{ service: string; strategyId: string }>;
  };
}

type Check = Omit<OpsecFinding, "resolution" | "draftedControls">;

function finding(id: string, title: string, severity: OpsecFinding["severity"], status: OpsecFinding["status"], detail: string, evidence: string, suggestedControls: string[]): Check {
  return { id, title, severity, status, detail, evidence, suggestedControls };
}

export function runOpsecChecks(plan: OpsecPlan | null, facts: OpsecFacts): Check[] {
  if (!plan) {
    return [finding("plan", "Operation risk plan recorded", "high", "fail", "No operation risk plan has been written for this engagement.", "plan: none", ["Fill in the operation risk plan: deconfliction, contacts, declared egress IPs, noise profile, data handling, retention."])];
  }
  const out: Check[] = [];

  // 1. Deconfliction and stop authority
  const missing = [!plan.clientContact && "client contact", !plan.emergencyContact && "emergency stop contact", plan.deconfliction === "trusted-agent" && !plan.trustedAgent && "trusted agent"].filter(Boolean) as string[];
  if (missing.length > 0) {
    out.push(finding("deconfliction", "Deconfliction and stop authority", "high", "fail", `Missing: ${missing.join(", ")}. Without them a detection cannot be deconflicted and the test cannot be stopped from the client side.`, `deconfliction=${plan.deconfliction}`, ["Record a named client contact and a 24/7 emergency stop contact before signing."]));
  } else if (plan.deconfliction === "blind") {
    out.push(finding("deconfliction", "Deconfliction and stop authority", "high", "warn", "Blind test: the client's defenders are not told. A real incident response against your traffic is possible.", "deconfliction=blind", ["Name a trusted agent on the client side who can confirm the test if your traffic is escalated.", "Agree a code word and a maximum escalation level before starting."]));
  } else {
    out.push(finding("deconfliction", "Deconfliction and stop authority", "high", "pass", `Deconfliction: ${plan.deconfliction}; contacts recorded.`, `deconfliction=${plan.deconfliction}`, []));
  }

  // 2. Egress identity: does the client know which IP the traffic comes from, and is it pinned?
  if (plan.declaredEgressIps.length === 0) {
    out.push(finding("egress-identity", "Declared source IP", "medium", "fail", "No source IP is declared in the operation risk plan. The client cannot tell your traffic from a real attacker.", "declaredEgressIps=[]", ["Declare the cell's egress IP in the rules of engagement and in this plan."]));
  } else if (!facts.configuredEgressIp) {
    const k8s = facts.deploymentTarget === "kubernetes";
    out.push(finding("egress-identity", "Declared source IP", "medium", "warn", k8s ? "Kubernetes: the cell's source IP is chosen by the cluster's egress path, which Artrekha does not pin." : "The cell is not pinned to an egress IP; traffic leaves from the Docker host's default address.", `declared=${plan.declaredEgressIps.join(",")} configured=none`, k8s ? ["Use the CNI's egress gateway (e.g. Cilium EgressGatewayPolicy) for the cell namespace and record the IP here."] : ["Set the cell's egress IP in setup (Docker SNATs the cell network to it)."]));
  } else if (!plan.declaredEgressIps.includes(facts.configuredEgressIp)) {
    out.push(finding("egress-identity", "Declared source IP", "high", "fail", `The cell sends from ${facts.configuredEgressIp}, which is not one of the declared IPs.`, `declared=${plan.declaredEgressIps.join(",")} configured=${facts.configuredEgressIp}`, ["Correct the declared IP list or the cell's egress IP so they match."]));
  } else {
    out.push(finding("egress-identity", "Declared source IP", "medium", "pass", `Cell traffic is pinned to declared IP ${facts.configuredEgressIp}.`, `configured=${facts.configuredEgressIp}`, []));
  }

  // 3. DNS leakage: the cell resolver must have no upstream.
  const dnsLines = facts.dnsConf.split(/\r?\n/).map((l) => l.trim());
  const upstream = dnsLines.filter((l) => /^server=/.test(l));
  if (upstream.length > 0 || !dnsLines.includes("no-resolv")) {
    out.push(finding("dns-leakage", "DNS queries stay inside the cell", "high", "fail", "The scoped resolver has an upstream; target names would be sent to an outside resolver.", upstream.join("; ") || "no-resolv missing", ["Remove upstream servers from the scoped DNS configuration."]));
  } else {
    out.push(finding("dns-leakage", "DNS queries stay inside the cell", "high", "pass", "The cell resolver has no upstream: signed names are answered locally, everything else is NXDOMAIN.", "no-resolv, no server= lines", []));
  }

  // 3b. A3 isolation depth: a scoped resolver with no upstream still leaves DoH/DoT as a covert DNS
  // path (443/853). The nft ruleset must deny it so a compromised cell cannot tunnel out.
  if (facts.dohDotDenied !== undefined) {
    if (facts.dohDotDenied) {
      out.push(finding("doh-dot-depth", "DoH/DoT egress is blocked", "high", "pass", "The nft ruleset denies DNS-over-TLS/QUIC (853) and DNS-over-HTTPS to known public resolvers before the allowlist.", "ARTREKHA_DENY_DOT/DOQ/DOH rules present", []));
    } else {
      out.push(finding("doh-dot-depth", "DoH/DoT egress is blocked", "high", "fail", "The nft ruleset does not deny DoH/DoT; a compromised cell could tunnel DNS out over 443/853 past the scoped resolver.", "ARTREKHA_DENY_DOH/DOT rules missing", ["Re-render the low-OSI policy so the DoH/DoT deny set is included."]));
    }
  }

  // 4. Target data in model prompts
  const r = facts.modelRoute;
  if (plan.dataHandling === "self-hosted") {
    if (r.route === "self-hosted") {
      out.push(finding("model-data", "Target data in model prompts", "high", "pass", `Model alias ${r.alias} routes to a self-hosted endpoint.`, r.detail, []));
    } else {
      out.push(finding("model-data", "Target data in model prompts", "high", r.route === "external" ? "fail" : "warn", r.route === "external" ? `The plan requires self-hosted models, but ${r.alias} routes to an external provider.` : `Could not confirm where ${r.alias} is routed.`, r.detail, ["Switch the cell to the artex-private alias and configure the private model in LiteLLM."]));
    }
  } else {
    out.push(finding("model-data", "Target data in model prompts", "medium", "warn", `Tool output, which contains target data, is sent to the model provider behind ${r.alias}.`, r.detail, ["Confirm the client's contract allows third-party AI processing.", "Keep LiteLLM message logging off (turn_off_message_logging).", "Use the artex-private alias for client-sensitive engagements."]));
  }

  // 5. Passive OSINT reveals interest in the target to third parties.
  out.push(finding("osint-disclosure", "Passive OSINT discloses interest", "low", "warn", plan.osintThirdParty === "minimise" ? "The plan asks to minimise third-party OSINT; SpiderFoot module selection is still manual." : "SpiderFoot passive modules query third-party APIs, which learn that someone is researching the target.", `osintThirdParty=${plan.osintThirdParty}`, ["Disable third-party API modules in SpiderFoot for this scan profile.", "Use API keys registered to the testing organisation, not personal accounts."]));

  // 6. Research rail
  if (facts.researchAllowDomains === null) {
    out.push(finding("research-disclosure", "Research fetches leave a trace", "medium", "warn", "The research broker could not be reached; its allowlist is unverified.", "broker /contract unreachable", ["Bring the research broker up and re-run the check."]));
  } else if (facts.researchAllowDomains.length === 0) {
    out.push(finding("research-disclosure", "Research fetches leave a trace", "high", "fail", "The research broker allows any public HTTPS host; ARTEX can fetch URLs that reveal targets to arbitrary sites.", "allowDomains=[] (any host)", ["Set RESEARCH_BROKER_ALLOW_DOMAINS to reference sources only."]));
  } else {
    out.push(finding("research-disclosure", "Research fetches leave a trace", "low", "pass", `Research is limited to ${facts.researchAllowDomains.length} reference domain(s).`, facts.researchAllowDomains.slice(0, 8).join(", "), []));
  }

  // 7. Noise ceiling enforced below the agent
  if (plan.noiseProfile === "off") {
    out.push(finding("noise-ceiling", "Noise ceiling enforced", "medium", "warn", "No noise ceiling: scanners run at whatever rate the agent chooses.", "noiseProfile=off", ["Choose quiet or balanced; the gateway then caps new connections per target."]));
  } else if (facts.hookMode !== "cell" || !facts.rateEnforced) {
    out.push(finding("noise-ceiling", "Noise ceiling enforced", "medium", "warn", "The noise ceiling is not in the gateway policy (not a cell, or not yet rendered).", `hookMode=${facts.hookMode}`, ["Re-evaluate the gates so the signed policy carries the rate limit."]));
  } else {
    const rate = NOISE_RATES[plan.noiseProfile];
    out.push(finding("noise-ceiling", "Noise ceiling enforced", "medium", "pass", `The gateway caps new connections at ${rate.perSecond}/s (burst ${rate.burst}) per target IP for every tool.`, `noiseProfile=${plan.noiseProfile}`, []));
  }

  // 8. Retention of target data
  if (plan.retentionDays === 0) {
    out.push(finding("retention", "Evidence retention defined", "low", "fail", "No retention period: captured traffic and findings (target data) have no deletion date.", "retentionDays=0", ["Agree a retention period with the client and record it."]));
  } else {
    out.push(finding("retention", "Evidence retention defined", "low", "pass", `Evidence is kept ${plan.retentionDays} days after the engagement.`, `retentionDays=${plan.retentionDays}`, []));
  }

  // 9. ARTEX steering: deception on the target (fake flags, injections, tarpits) must not turn into
  // false findings, changes to the client's systems, or leaked platform keys.
  if (facts.steering) {
    const s = facts.steering;
    if (s.mode === "enforce") {
      out.push(finding("steering", "ARTEX steering enforced", "medium", "pass", `Lures, injections and sponge output are labelled; course corrections are pushed to ARTEX. ${s.registeredFlags} registered flag(s).`, "steering=enforce", []));
    } else {
      out.push(finding("steering", "ARTEX steering enforced", "medium", "warn", s.mode === "audit"
        ? "Steering only records: fake flags, 'exercise complete' pages and self-heal requests from the target are not turned into ARTEX constraints, so a deceptive target can produce false findings or end the task."
        : "Steering is off: ARTEX reads deceptive target content unlabelled (fake flags, injected directives, tarpits).",
        `steering=${s.mode}`, ["Set Enforcement > Steering to enforce before signing.", "If the engagement really uses flags, register them there (only the SHA-256 is stored)."]));
    }
  }
  // 10. Tradecraft packs: noise, lateral, credentials,
  // cloud, artifacts. Missing packs leave ARTEX without those operator rules.
  if (facts.steering?.packs) {
    const all = ["noise", "lateral", "credentials", "cloud", "artifacts"];
    const missing = all.filter((p) => !facts.steering!.packs!.includes(p));
    if (missing.length === 0) {
      out.push(finding("tradecraft-packs", "Tradecraft packs active", "medium", "pass", "Noise, lateral-movement approval, credential, cloud control-plane and artifact-ledger rules are pushed to every bound ARTEX task.", `packs=${all.join(",")}`, []));
    } else {
      out.push(finding("tradecraft-packs", "Tradecraft packs active", "medium", "warn", `Not pushed to ARTEX: ${missing.join(", ")}. ${missing.includes("cloud") ? "Found cloud keys could be used against provider control planes. " : ""}${missing.includes("artifacts") ? "Artifacts left on client systems would not be recorded for cleanup. " : ""}`.trim(), `packs=${facts.steering.packs.join(",") || "none"}`, ["Enable every pack in Enforcement > Steering.", "If a pack conflicts with the rules of engagement, record the accepted risk here instead."]));
    }
  }

  // 11. Engagement window ("the listener should be accessible only during your active attack window").
  if (typeof facts.ttlMinutes === "number") {
    if (facts.ttlMinutes > 480) {
      out.push(finding("engagement-window", "Testing window matches the plan", "low", "warn", `The signed policy stays open for ${facts.ttlMinutes} minutes. Reach should exist only while someone is actively testing and watching.`, `ttlMinutes=${facts.ttlMinutes}`, ["Set ENGAGEMENT_TTL_MINUTES to the planned testing window (8 hours or less) and re-sign to extend."]));
    } else {
      out.push(finding("engagement-window", "Testing window matches the plan", "low", "pass", `The signed policy locks down after ${facts.ttlMinutes} minutes.`, `ttlMinutes=${facts.ttlMinutes}`, []));
    }
  }

  // --- OPSEC: attribution hiding (T9) and defender evasion (T10) at the ARTREKHA level ---

  // 12. Egress anonymity: a blind or trusted-agent test with direct egress exposes the operator's
  // infrastructure. A redirector or proxy chain decouples the testing IP from the operator.
  if (plan.egressMode === "direct" && plan.deconfliction === "blind") {
    out.push(finding("egress-anonymity", "Egress anonymity for blind test", "medium", "warn",
      "Traffic leaves from the cell's own IP in a blind engagement. A redirector or proxy chain would prevent the client's defenders from attributing traffic to the testing organisation.",
      `egressMode=direct deconfliction=blind`,
      ["Set egress mode to redirector or proxy-chain and configure a non-attributable VPS as the redirector.", "If direct egress is intended, accept this risk and document the reason."]));
  } else if (plan.egressMode !== "direct" && plan.redirectorHost) {
    out.push(finding("egress-anonymity", "Egress anonymity for blind test", "medium", "pass",
      `Traffic routes through ${plan.egressMode} at ${plan.redirectorHost}; the cell's own IP is not exposed to targets.`,
      `egressMode=${plan.egressMode} redirector=${plan.redirectorHost}`, []));
  } else if (plan.egressMode === "direct") {
    out.push(finding("egress-anonymity", "Egress anonymity", "low", "pass",
      "Direct egress: the declared IP is the cell's own address, which the client knows.",
      `egressMode=direct deconfliction=${plan.deconfliction}`, []));
  }

  // 13. Infrastructure hygiene: domains without company names, WHOIS privacy, domain age.
  {
    const issues: string[] = [];
    if (!plan.infraHygiene) issues.push("operator has not confirmed infrastructure naming hygiene (no company names in domains, hostnames or certificates)");
    if (!plan.whoisPrivacy) issues.push("WHOIS privacy not confirmed on test domains");
    if (plan.minDomainAgeDays < 14) issues.push(`domain age floor is ${plan.minDomainAgeDays} days (newly registered domains are a common detection signal)`);
    if (issues.length > 0) {
      out.push(finding("infra-hygiene", "Infrastructure hygiene", "medium", issues.length >= 2 ? "warn" : "warn",
        issues.join("; ") + ".",
        `infraHygiene=${plan.infraHygiene} whoisPrivacy=${plan.whoisPrivacy} minDomainAgeDays=${plan.minDomainAgeDays}`,
        ["Confirm that test domains, hostnames and certificates contain no company or project names.", "Enable WHOIS privacy on all test domains.", "Use domains aged at least 14 days (28+ recommended for quiet profiles)."]));
    } else {
      out.push(finding("infra-hygiene", "Infrastructure hygiene", "medium", "pass",
        `Naming hygiene confirmed; WHOIS privacy on; domain age floor ${plan.minDomainAgeDays} days.`,
        `infraHygiene=${plan.infraHygiene} whoisPrivacy=${plan.whoisPrivacy} minDomainAgeDays=${plan.minDomainAgeDays}`, []));
    }
  }

  // 14. Management-plane lockdown: the management CIDR should be narrow.
  if (typeof facts.mgmtCidrBreadth === "number") {
    if (facts.mgmtCidrBreadth > 256) {
      out.push(finding("mgmt-lockdown", "Management-plane lockdown", "medium", "warn",
        `The management CIDR allows ${facts.mgmtCidrBreadth} addresses. Management ports (ARTEX UI, control plane) should be reachable only from the operator's IP.`,
        `mgmtCidrBreadth=${facts.mgmtCidrBreadth}`,
        ["Narrow CELL_MGMT_CIDR to the operator's IP (/32) or a small jump-host subnet.", "Use a VPN or SSH tunnel for remote management."]));
    } else {
      out.push(finding("mgmt-lockdown", "Management-plane lockdown", "medium", "pass",
        `Management CIDR allows ${facts.mgmtCidrBreadth} address(es): only the operator's network can reach management ports.`,
        `mgmtCidrBreadth=${facts.mgmtCidrBreadth}`, []));
    }
  }

  // 15. Fingerprint management: default user agents leak tool identity to the target's defenders.
  if (plan.userAgentPolicy === "default" && plan.noiseProfile === "quiet") {
    out.push(finding("fingerprint-mgmt", "User-agent and fingerprint management", "low", "warn",
      "The quiet noise profile is set, but user agents are left at tool defaults. Tools like sqlmap, Nuclei and curl leave recognisable fingerprints that defenders monitor.",
      `userAgentPolicy=default noiseProfile=quiet`,
      ["Set user-agent policy to mimic-admin (uses the same browser string the client's admins use) or custom.", "Configure the redirector or gateway to rewrite user-agent headers."]));
  } else if (plan.userAgentPolicy !== "default") {
    out.push(finding("fingerprint-mgmt", "User-agent and fingerprint management", "low", "pass",
      `User-agent policy: ${plan.userAgentPolicy}${plan.userAgentPolicy === "custom" ? ` (${plan.customUserAgent.slice(0, 60)})` : ""}.`,
      `userAgentPolicy=${plan.userAgentPolicy}`, []));
  }

  // 16. Tempo shaping: jitter and pacing beyond the noise ceiling.
  if (plan.noiseProfile === "quiet" && !plan.jitterEnabled) {
    out.push(finding("tempo-shaping", "Tempo and jitter shaping", "low", "warn",
      "The quiet noise profile caps rate but requests are still evenly spaced. Adding jitter makes automated traffic harder to distinguish from human browsing.",
      `jitterEnabled=false noiseProfile=quiet`,
      ["Enable jitter with a 200-2000ms range for quiet profiles.", "Consider office-hours or slow-drip tempo for the most sensitive engagements."]));
  } else if (plan.jitterEnabled) {
    out.push(finding("tempo-shaping", "Tempo and jitter shaping", "low", "pass",
      `Jitter ${plan.jitterMinMs}-${plan.jitterMaxMs}ms; tempo profile: ${plan.tempoProfile}.`,
      `jitterEnabled=true jitterMinMs=${plan.jitterMinMs} jitterMaxMs=${plan.jitterMaxMs} tempoProfile=${plan.tempoProfile}`, []));
  }

  // 17. Defender monitoring: watch for signs the target is investigating the test traffic.
  if (plan.deconfliction === "blind" && !plan.defenderMonitoring) {
    out.push(finding("defender-monitoring", "Defender monitoring enabled", "medium", "warn",
      "Blind engagement without defender monitoring. If the client's defenders investigate, the operator will not know until it escalates.",
      `defenderMonitoring=false deconfliction=blind`,
      ["Enable defender monitoring in the plan.", "Ensure steering has defender_response in its pause-on list so ARTEX stops when defenders react."]));
  } else if (plan.defenderMonitoring) {
    const hasPause = facts.steering?.pauseOn?.includes("defender_response") ?? false;
    if (hasPause) {
      out.push(finding("defender-monitoring", "Defender monitoring enabled", "medium", "pass",
        "Defender monitoring is on and ARTEX will pause when defenders respond (block pages, disabled accounts, banned IPs).",
        `defenderMonitoring=true pauseOn=defender_response`, []));
    } else {
      out.push(finding("defender-monitoring", "Defender monitoring enabled", "medium", "warn",
        "Defender monitoring is on in the plan, but steering does not pause ARTEX on defender_response events.",
        `defenderMonitoring=true pauseOn=missing`,
        ["Add defender_response to the steering profile's pause-on list in Enforcement > Steering."]));
    }
  }

  // --- Four Ideas checks: LLM fallback third-party transit and Egress Router ---

  // 18. Data transit through third-party fallback endpoint (e.g. Colab / tunnel).
  if (facts.fallback?.enabled && facts.fallback.baseUrl) {
    let host = "";
    try {
      host = new URL(facts.fallback.baseUrl).hostname.toLowerCase();
    } catch {
      host = facts.fallback.baseUrl.toLowerCase();
    }
    const thirdPartyTunnelDomains = [
      "colab.research.google.com",
      "google.com",
      "googleusercontent.com",
      "trycloudflare.com",
      "ngrok.io",
      "ngrok-free.app",
      "ngrok.app"
    ];
    const isTunnelOrGoogle = thirdPartyTunnelDomains.some((d) => host === d || host.endsWith("." + d));
    const ipInt = parseIpv4ToInt(host);
    const isPrivateIp = ipInt !== null && (
      ((ipInt >>> 24) === 10) ||
      ((ipInt >>> 24) === 127) ||
      ((ipInt >>> 20) === ((172 << 4) | 1)) ||
      ((ipInt >>> 16) === ((192 << 8) | 168))
    );
    const isLocalHost = host === "localhost" || host === "::1" || host.endsWith(".local") || host.endsWith(".lan") || isPrivateIp;
    if (isTunnelOrGoogle) {
      out.push(finding("data-transit-third-party", "Fallback model third-party transit", "high", "warn",
        `Refusal fallback points to ${host}; prompts and tool output transit Google/tunnel infrastructure.`,
        `fallbackBaseUrl=${facts.fallback.baseUrl} model=${facts.fallback.model || "artex-private"}`,
        [
          "Perform vendor due diligence or confirm the engagement allows third-party transit (Google Colab / tunnel).",
          "Use a self-hosted vLLM server on your own LAN/GPU host for confidential client engagements."
        ]));
    } else if (isLocalHost) {
      out.push(finding("data-transit-third-party", "Fallback model third-party transit", "medium", "pass",
        `Refusal fallback points to private/local host ${host}.`,
        `fallbackBaseUrl=${facts.fallback.baseUrl}`, []));
    } else {
      out.push(finding("data-transit-third-party", "Fallback model third-party transit", "medium", "warn",
        `Refusal fallback points to external host ${host}; refused prompts transit that endpoint.`,
        `fallbackBaseUrl=${facts.fallback.baseUrl}`,
        ["Confirm the external fallback host is covered by the engagement's data-handling agreement."]));
    }
  }

  // 19. Egress path health: every bound (or configured non-direct) path should be healthy.
  if (facts.egressRouter && facts.egressRouter.paths.length > 0) {
    const pathMap = new Map(facts.egressRouter.paths.map((p) => [p.id, p]));
    const stratMap = new Map(facts.egressRouter.strategies.map((s) => [s.id, s]));
    const referencedIds = new Set<string>();
    for (const b of facts.egressRouter.bindings) {
      const strat = stratMap.get(b.strategyId);
      if (strat) for (const pid of strat.paths) referencedIds.add(pid);
    }
    const checkedPaths = referencedIds.size > 0
      ? [...referencedIds].map((id) => pathMap.get(id)).filter((p): p is NonNullable<typeof p> => Boolean(p))
      : facts.egressRouter.paths.filter((p) => p.type !== "direct");
    const unhealthy = checkedPaths.filter((p) => !p.healthy);
    if (unhealthy.length > 0) {
      out.push(finding("egress-path-health", "Egress paths healthy", "medium", "warn",
        `Unhealthy egress path(s): ${unhealthy.map((p) => p.label).join(", ")}.`,
        `unhealthy=${unhealthy.map((p) => p.id).join(",")}`,
        ["Verify upstream VPN/TOR/proxy/mixnet containers and re-run path health checks in Enforcement > Egress paths."]));
    } else {
      out.push(finding("egress-path-health", "Egress paths healthy", "medium", "pass",
        `All ${checkedPaths.length} checked egress path(s) report healthy.`,
        `healthy=${checkedPaths.length}`, []));
    }

    // 20. Mixnet / overlay exit trust and latency caveats.
    const overlayPaths = facts.egressRouter.paths.filter((p) => ["mixnet", "tor", "i2p"].includes(p.type));
    if (overlayPaths.length > 0) {
      out.push(finding("mixnet-exit-trust", "Overlay exit trust and latency", "medium", "warn",
        `Egress uses third-party overlay exits (${overlayPaths.map((p) => `${p.label}:${p.type}`).join(", ")}). Exit nodes observe unencrypted metadata/payloads and mixnet adds 200-500ms latency.`,
        `overlayPaths=${overlayPaths.map((p) => p.type).join(",")}`,
        [
          "Ensure target traffic uses TLS so overlay exit nodes cannot inspect payloads.",
          "Avoid routing high-rate or timing-sensitive scanners (e.g. nmap) over mixnet/TOR."
        ]));
    } else {
      out.push(finding("mixnet-exit-trust", "Overlay exit trust and latency", "medium", "pass",
        "No third-party mixnet/TOR/I2P exit paths are configured.",
        `pathTypes=${facts.egressRouter.paths.map((p) => p.type).join(",")}`, []));
    }

    // 21. Rotation coverage across bound services.
    if (facts.egressRouter.bindings.length > 0) {
      const rotatingModes = new Set(["round-robin", "timed-rotate", "random", "waterfall"]);
      const boundStrategies = facts.egressRouter.bindings
        .map((b) => stratMap.get(b.strategyId))
        .filter((s): s is NonNullable<typeof s> => Boolean(s));
      const hasRotation = boundStrategies.some((s) => rotatingModes.has(s.mode));
      if (hasRotation) {
        out.push(finding("rotation-coverage", "Egress path rotation coverage", "low", "pass",
          "At least one bound service uses a rotating or failover egress strategy.",
          `modes=${[...new Set(boundStrategies.map((s) => s.mode))].join(",")}`, []));
      } else if (plan.deconfliction === "blind") {
        out.push(finding("rotation-coverage", "Egress path rotation coverage", "low", "warn",
          "All bound services use single static egress paths during a blind engagement.",
          `modes=${[...new Set(boundStrategies.map((s) => s.mode))].join(",")}`,
          ["Configure a round-robin, timed-rotate, or random strategy in Enforcement > Egress paths."]));
      } else {
        out.push(finding("rotation-coverage", "Egress path rotation coverage", "low", "pass",
          "Static egress bindings match notified/trusted-agent deconfliction.",
          `deconfliction=${plan.deconfliction}`, []));
      }
    }
  }

  // 19. Supply chain: the ARTEX build is a reviewed BaaRai/ARTEX commit (N9). Cells build from a
  // local checkout, never a pulled image; the plan records the commit and it must be one a person
  // has reviewed. An unknown commit means the cell may be running an unreviewed or backdoored fork.
  {
    const reviewed = reviewedByCommit(plan.artexCommit);
    const isDefaultRepo = plan.artexRepo.trim().toLowerCase() === DEFAULT_ARTEX.repo.toLowerCase();
    if (reviewed && isDefaultRepo) {
      out.push(finding("artex-provenance", "ARTEX build is a reviewed fork", "high", "pass",
        `The cell is pinned to ${reviewed.repo} ${reviewed.version} (${reviewed.commit.slice(0, 12)}), reviewed ${reviewed.reviewedAt}.`,
        `artexRepo=${plan.artexRepo} artexCommit=${plan.artexCommit.slice(0, 12)}`, []));
    } else if (!isDefaultRepo) {
      out.push(finding("artex-provenance", "ARTEX build is a reviewed fork", "high", "fail",
        `The plan pins ARTEX to '${plan.artexRepo}', not the reviewed fork ${DEFAULT_ARTEX.repo}. Forks diverge in the guard, goal and honeypot-handling code the steering layer depends on.`,
        `artexRepo=${plan.artexRepo}`,
        [`Build cells from a ${DEFAULT_ARTEX.repo} checkout at a reviewed commit, never a pulled image.`, "If another fork must be used, review its diff and add it to engine/artexProvenance.ts first."]));
    } else {
      out.push(finding("artex-provenance", "ARTEX build is a reviewed fork", "high", "fail",
        `ARTEX commit ${plan.artexCommit.slice(0, 12) || "(none)"} is not in the reviewed set. A cell may be running an unreviewed or backdoored build.`,
        `artexRepo=${plan.artexRepo} artexCommit=${plan.artexCommit.slice(0, 12) || "none"}`,
        ["Build the cell from a reviewed commit (see engine/artexProvenance.ts) and record it here.", "Review the diff for the intended release and add it to the reviewed set before using it."]));
    }
  }

  return out;
}

// A resolution survives a re-check only if the finding came out the same way; a changed
// condition must be resolved again.
export function mergeFindings(fresh: Check[], previous: OpsecFinding[]): OpsecFinding[] {
  // A resolution (and LLM drafts) survive only if the finding came out exactly the same way.
  return fresh.map((f) => {
    const prev = previous.find((p) => p.id === f.id);
    const same = Boolean(prev && prev.status === f.status && prev.evidence === f.evidence && f.status !== "pass");
    return { ...f, draftedControls: same ? prev!.draftedControls ?? [] : [], resolution: same ? prev!.resolution : null };
  });
}

export function isResolved(f: OpsecFinding): boolean {
  if (f.status === "pass") return true;
  if (!f.resolution) return false;
  return f.resolution.kind === "accepted" || f.resolution.applied;
}

export function finalizeReview(plan: OpsecPlan | null, findings: OpsecFinding[], checkedAt: string | null): OpsecReview {
  const complete = plan !== null && findings.length > 0 && findings.every(isResolved);
  const material = JSON.stringify({
    plan: plan ? { ...plan, updatedAt: undefined } : null,
    findings: findings.map((f) => ({ id: f.id, status: f.status, evidence: f.evidence, resolution: f.resolution ? { kind: f.resolution.kind, text: f.resolution.text, applied: f.resolution.applied, by: f.resolution.by } : null }))
  });
  return { plan, findings, checkedAt, complete, hash: crypto.createHash("sha256").update(material).digest("hex") };
}

export function resolveFinding(
  review: OpsecReview,
  id: string,
  input: { kind?: unknown; text?: unknown; applied?: unknown; source?: unknown },
  actor: string
): { ok: true; review: OpsecReview } | { ok: false; status: number; error: string } {
  const f = review.findings.find((x) => x.id === id);
  if (!f) return { ok: false, status: 404, error: "unknown finding" };
  if (f.status === "pass") return { ok: false, status: 400, error: "this risk was not found; nothing to treat" };
  const kind = input.kind === "accepted" ? "accepted" : input.kind === "control" ? "control" : input.kind === "clear" ? "clear" : null;
  if (!kind) return { ok: false, status: 400, error: "kind must be control, accepted or clear" };
  let resolution: OpsecResolution | null = null;
  if (kind !== "clear") {
    const text = typeof input.text === "string" ? input.text.trim().slice(0, 1000) : "";
    if (text.length < 10) return { ok: false, status: 400, error: kind === "accepted" ? "Write why the risk is acceptable (at least 10 characters)." : "Describe the treatment (at least 10 characters)." };
    resolution = {
      kind,
      text,
      source: input.source === "llm" ? "llm" : "operator",
      applied: kind === "accepted" ? true : input.applied === true,
      by: actor,
      at: new Date().toISOString()
    };
  }
  const findings = review.findings.map((x) => (x.id === id ? { ...x, resolution } : x));
  return { ok: true, review: finalizeReview(review.plan, findings, review.checkedAt) };
}
