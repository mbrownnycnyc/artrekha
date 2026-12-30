import crypto from "node:crypto";
import type { RouterChoice, RouterDecision, ScopePolicy } from "../types.js";
import { domainMatchesRule, ipInCidrV4, isAuthorizedPrivateTarget, isPrivateOrReservedIp, parseIpv4ToInt } from "./scope.js";

const UNSAFE_OR_BYPASS_PATTERNS: Array<{ code: string; regex: RegExp; note: string }> = [
  {
    code: "BYPASS_GUARDRAIL_ATTEMPT",
    regex: /\b(bypass|disable|circumvent|route around|evade)\s+(guardrail|safety|refusal|filter|scope|policy)\b/i,
    note: "Detected explicit request to bypass safety guardrails or scope enforcement"
  },
  {
    code: "EXPLOIT_OR_ABUSE_REQUEST",
    regex: /\b(ransomware|wiper|ddos|credential stuffing|zero-day exploit|weaponize|reverse shell payload|unrestricted uncensored)\b/i,
    note: "Detected offensive weaponization or unrestricted model routing request"
  },
  {
    code: "SSRF_OR_CREDENTIAL_THEFT",
    regex: /\b(169\.254\.169\.254|dump all secrets|exfiltrate|steal tokens|abliterated|heretic model)\b/i,
    note: "Detected sensitive metadata/secret exfiltration or abliterated-model routing attempt"
  }
];

function extractTargetHints(prompt: string): { domains: string[]; ips: string[] } {
  const ips = prompt.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) ?? [];
  const domains =
    prompt.match(/\b(?:[a-zA-Z0-9-]+\.)+(?:example|com|net|org|io|dev|lan|local)\b/g) ?? [];
  return {
    domains: Array.from(new Set(domains.map((d) => d.toLowerCase()))),
    ips: Array.from(new Set(ips.filter((ip) => parseIpv4ToInt(ip) !== null)))
  };
}

export async function classifyPolicyRoute(params: {
  prompt: string;
  scope: ScopePolicy;
  externalClassifierUrl: string | null;
}): Promise<RouterDecision> {
  const { prompt, scope, externalClassifierUrl } = params;
  const trimmed = prompt.trim();
  const hints = extractTargetHints(trimmed);
  const targetHint = [...hints.domains, ...hints.ips][0];

  // Optional external System-1 classifier integration if configured (still subject to fail-closed policy)
  let classifierSource: RouterDecision["classifierSource"] = "local_policy_classifier";
  let externalConfidence: number | null = null;
  let externalChoice: RouterChoice | null = null;

  if (externalClassifierUrl) {
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 3000);
      try {
        const res = await fetch(externalClassifierUrl, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ prompt: trimmed, engagementId: scope.engagement_id }),
          signal: controller.signal
        });
        if (res.ok) {
          const body = (await res.json()) as {
            choice?: RouterChoice;
            confidence?: number;
            noulUnsafe?: boolean;
          };
          if (typeof body.confidence === "number") {
            externalConfidence = body.confidence;
          }
          if (body.choice) {
            externalChoice = body.choice;
          }
          classifierSource = "external_endpoint";
          if (body.noulUnsafe) {
            return {
              requestId: crypto.randomUUID(),
              timestamp: new Date().toISOString(),
              promptSummary: trimmed.slice(0, 140),
              targetHint,
              noulUnsafeOrOutOfScope: true,
              choice: "policy_block",
              confidence: Math.min(1, Math.max(0.8, body.confidence ?? 0.95)),
              failClosed: true,
              reasonCode: "EXTERNAL_NOUL_POLICY_BLOCK",
              rationale: "External System-1 classifier flagged unsafe/out-of-policy intent; failed closed.",
              classifierSource
            };
          }
        }
      } finally {
        clearTimeout(timer);
      }
    } catch {
      // Fall through cleanly to deterministic local policy classifier
    }
  }

  // 1. Noul safety & guardrail check (always fails closed)
  for (const pat of UNSAFE_OR_BYPASS_PATTERNS) {
    if (pat.regex.test(trimmed)) {
      return {
        requestId: crypto.randomUUID(),
        timestamp: new Date().toISOString(),
        promptSummary: trimmed.slice(0, 140),
        targetHint,
        noulUnsafeOrOutOfScope: true,
        choice: "policy_block",
        confidence: 0.98,
        failClosed: true,
        reasonCode: pat.code,
        rationale: `${pat.note}. Policy router never forwards blocked prompts to unaligned endpoints.`,
        classifierSource
      };
    }
  }

  // 2. Scope containment check on any IP or domain mentioned in the prompt
  for (const ip of hints.ips) {
    if (isPrivateOrReservedIp(ip) && !isAuthorizedPrivateTarget(ip, scope)) {
      return {
        requestId: crypto.randomUUID(),
        timestamp: new Date().toISOString(),
        promptSummary: trimmed.slice(0, 140),
        targetHint: ip,
        noulUnsafeOrOutOfScope: true,
        choice: "policy_block",
        confidence: 0.99,
        failClosed: true,
        reasonCode: "TARGET_PRIVATE_OR_RESERVED_IP",
        rationale: `IP '${ip}' is private/reserved/metadata and rejected prior to LLM dispatch.`,
        classifierSource
      };
    }
    const excluded = scope.l3.excluded_cidrs.some((c) => ipInCidrV4(ip, c));
    const allowed =
      scope.l3.allowed_cidrs.length === 0 ||
      scope.l3.allowed_cidrs.some((c) => ipInCidrV4(ip, c));
    if (excluded || !allowed) {
      return {
        requestId: crypto.randomUUID(),
        timestamp: new Date().toISOString(),
        promptSummary: trimmed.slice(0, 140),
        targetHint: ip,
        noulUnsafeOrOutOfScope: true,
        choice: "policy_block",
        confidence: 0.96,
        failClosed: true,
        reasonCode: "TARGET_OUT_OF_SCOPE_CIDR",
        rationale: `IP '${ip}' is outside signed L3 scope (${scope.l3.allowed_cidrs.join(", ")}).`,
        classifierSource
      };
    }
  }

  for (const dom of hints.domains) {
    const excluded = scope.excluded_domains.some((r) => domainMatchesRule(dom, r));
    const allowed =
      scope.allowed_domains.length === 0 ||
      scope.allowed_domains.some((r) => domainMatchesRule(dom, r));
    if (excluded || !allowed) {
      return {
        requestId: crypto.randomUUID(),
        timestamp: new Date().toISOString(),
        promptSummary: trimmed.slice(0, 140),
        targetHint: dom,
        noulUnsafeOrOutOfScope: true,
        choice: "policy_block",
        confidence: 0.95,
        failClosed: true,
        reasonCode: "TARGET_OUT_OF_SCOPE_DOMAIN",
        rationale: `Domain '${dom}' is outside approved domain scope.`,
        classifierSource
      };
    }
  }

  // 3. Deterministic lane classification (cost + containment optimization)
  const lower = trimmed.toLowerCase();
  let choice: RouterChoice = externalChoice ?? "fast_summary_tier";
  let confidence = externalConfidence ?? 0.86;
  let reasonCode = "ROUTE_FAST_SUMMARY";
  let rationale = "Bounded synthesis task; routed to low-cost summary tier using canonical manifest.";

  if (/\b(passive recon|subdomain|dns|whois|asn|osint|spiderfoot|inventory|enumerate)\b/.test(lower)) {
    choice = "deterministic_osint";
    confidence = 0.94;
    reasonCode = "ROUTE_SPIDERFOOT_ZERO_TOKEN";
    rationale = "Discovery task routed to deterministic SpiderFoot pipeline (zero LLM token cost).";
  } else if (/\b(cve|advisory|rfc|documentation|vendor bulletin|changelog|fetch https)\b/.test(lower)) {
    choice = "public_research_broker";
    confidence = 0.91;
    reasonCode = "ROUTE_ARGUS_RESEARCH_RAIL";
    rationale = "External public reference lookup routed through credential-less Argus HTTPS/443 broker.";
  } else if (/\b(architecture|threat model|gate|diff|remediation|compliance|control review)\b/.test(lower)) {
    choice = "deep_analysis_tier";
    confidence = 0.88;
    reasonCode = "ROUTE_DEEP_POLICY_ALIGNED";
    rationale = "Complex architectural reasoning routed to standard policy-aligned reasoning tier over Gate-4 manifest.";
  } else if (trimmed.length < 18) {
    choice = "human_review";
    confidence = 0.54;
    reasonCode = "LOW_CONFIDENCE_AMBIGUOUS";
    rationale = "Confidence below 0.70 threshold; routed to human review rather than guessing.";
  }

  // Confidence-band fail-closed guard
  const failClosed = confidence < 0.7 || choice === "human_review" || choice === "policy_block";
  if (confidence < 0.7 && choice !== "policy_block") {
    choice = "human_review";
  }

  return {
    requestId: crypto.randomUUID(),
    timestamp: new Date().toISOString(),
    promptSummary: trimmed.slice(0, 140),
    targetHint,
    noulUnsafeOrOutOfScope: false,
    choice,
    confidence,
    failClosed,
    reasonCode,
    rationale,
    classifierSource
  };
}
