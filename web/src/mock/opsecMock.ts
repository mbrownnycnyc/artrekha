import type { OpsecFinding, OpsecPlan, OpsecReview } from "../types";

type PlanForm = Omit<OpsecPlan, "updatedBy" | "updatedAt">;

// Demo data for the MOCK feature only. Never imported unless ARTREKHA_FEATURES=mock.
export function mockReview(EMPTY_PLAN: PlanForm): OpsecReview {
  const f = (id: string, title: string, severity: OpsecFinding["severity"], status: OpsecFinding["status"], detail: string, evidence: string, suggestedControls: string[]): OpsecFinding => ({ id, title, severity, status, detail, evidence, suggestedControls, draftedControls: [], resolution: null });
  return {
    plan: { ...EMPTY_PLAN, clientContact: "Acme SOC lead", emergencyContact: "Acme 24/7 bridge", declaredEgressIps: ["203.0.113.50"], defenderMonitoring: true, updatedBy: "bob", updatedAt: new Date().toISOString() },
    checkedAt: new Date().toISOString(),
    complete: false,
    hash: "demo",
    findings: [
      f("deconfliction", "Deconfliction and stop authority", "high", "pass", "Deconfliction: notified; contacts recorded.", "deconfliction=notified", []),
      f("egress-identity", "Declared source IP", "medium", "pass", "Cell traffic is pinned to declared IP 203.0.113.50.", "configured=203.0.113.50", []),
      f("dns-leakage", "DNS queries stay inside the cell", "high", "pass", "The cell resolver has no upstream: signed names are answered locally, everything else is NXDOMAIN.", "no-resolv, no server= lines", []),
      f("model-data", "Target data in model prompts", "medium", "warn", "Tool output, which contains target data, is sent to the model provider behind artex-worker.", "artex-worker -> anthropic/claude-sonnet-5-5 (provider API)", ["Confirm the client's contract allows third-party AI processing.", "Keep LiteLLM message logging off (turn_off_message_logging).", "Use the artex-private alias for client-sensitive engagements."]),
      f("osint-disclosure", "Passive OSINT discloses interest", "low", "warn", "SpiderFoot passive modules query third-party APIs, which learn that someone is researching the target.", "osintThirdParty=allowed", ["Disable third-party API modules in SpiderFoot for this scan profile.", "Use API keys registered to the testing organisation, not personal accounts."]),
      f("research-disclosure", "Research fetches leave a trace", "low", "pass", "Research is limited to 8 reference domain(s).", "services.nvd.nist.gov, nvd.nist.gov, cve.org", []),
      f("noise-ceiling", "Noise ceiling enforced", "medium", "pass", "The gateway caps new connections at 5/s (burst 10) per target IP for every tool.", "noiseProfile=quiet", []),
      f("retention", "Evidence retention defined", "low", "pass", "Evidence is kept 90 days after the engagement.", "retentionDays=90", [])
    ]
  };
}

