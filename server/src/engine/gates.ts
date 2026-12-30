import crypto from "node:crypto";
import type {
  CanonicalAsset,
  CanonicalManifest,
  GateEvaluationResult,
  PolicySnapshot,
  ScopePolicy
} from "../types.js";
import {
  computeScopeHash,
  domainMatchesRule,
  ipInCidrV4,
  isAuthorizedPrivateTarget,
  isPortAllowed,
  isPrivateOrReservedIp,
  isSharedCdnAsset
} from "./scope.js";
import {
  diffPolicies,
  extractCandidateEndpoints,
  renderNftablesRuleset
} from "./nftables.js";
import { estimateTokens } from "./spiderfoot.js";

function evaluateGate1Asset(asset: CanonicalAsset, scope: ScopePolicy): {
  status: "IN_SCOPE" | "QUARANTINED";
  reasons: string[];
} {
  const reasons: string[] = [];

  // Check domains first
  for (const dom of asset.domains) {
    if (scope.excluded_domains.some((rule) => domainMatchesRule(dom, rule))) {
      reasons.push("QUARANTINE_EXCLUDED_DOMAIN");
    } else if (
      scope.allowed_domains.length > 0 &&
      !scope.allowed_domains.some((rule) => domainMatchesRule(dom, rule))
    ) {
      reasons.push("QUARANTINE_OUT_OF_SCOPE_DOMAIN");
    }
  }

  // Check IPs against private/bogon, excluded CIDRs, allowed CIDRs, and CDN quarantine
  for (const ip of asset.resolvedIps) {
    if (isPrivateOrReservedIp(ip) && !isAuthorizedPrivateTarget(ip, scope)) {
      reasons.push("QUARANTINE_PRIVATE_BOGON_IP");
      continue;
    }
    if (scope.l3.excluded_cidrs.some((cidr) => ipInCidrV4(ip, cidr))) {
      reasons.push("QUARANTINE_EXCLUDED_CIDR");
      continue;
    }
    if (
      scope.gates.quarantine_shared_cdn &&
      isSharedCdnAsset([ip], asset.asn, asset.org, scope)
    ) {
      reasons.push("QUARANTINE_SHARED_CDN");
      continue;
    }
    if (
      scope.l3.allowed_cidrs.length > 0 &&
      !scope.l3.allowed_cidrs.some((cidr) => ipInCidrV4(ip, cidr))
    ) {
      reasons.push("QUARANTINE_OUT_OF_SCOPE_CIDR");
    }
  }

  // Also flag CDN metadata even if IP wasn't populated
  if (
    asset.resolvedIps.length === 0 &&
    scope.gates.quarantine_shared_cdn &&
    isSharedCdnAsset([], asset.asn, asset.org, scope)
  ) {
    reasons.push("QUARANTINE_SHARED_CDN");
  }

  // Check L4 ports: if an asset exposes ONLY disallowed ports, quarantine it
  if (asset.ports.length > 0) {
    const anyAllowed = asset.ports.some((p) => isPortAllowed(p, scope));
    if (!anyAllowed) {
      reasons.push("QUARANTINE_DISALLOWED_PORT");
    }
  }

  // Must have at least one domain or IP match inside scope
  if (asset.domains.length === 0 && asset.resolvedIps.length === 0) {
    reasons.push("QUARANTINE_UNBOUND_ENTITY");
  }

  const dedupedReasons = Array.from(new Set(reasons));
  return {
    status: dedupedReasons.length === 0 ? "IN_SCOPE" : "QUARANTINED",
    reasons: dedupedReasons
  };
}

function evaluateGate2Asset(
  asset: CanonicalAsset,
  gate1Status: "IN_SCOPE" | "QUARANTINED",
  scope: ScopePolicy
): {
  status: "ELIGIBLE" | "WARN_NEEDS_REVIEW" | "QUARANTINED";
  reasons: string[];
} {
  if (gate1Status === "QUARANTINED") {
    return {
      status: "QUARANTINED",
      reasons: ["BLOCKED_BY_GATE1"]
    };
  }

  const reasons: string[] = [];
  if (asset.fpCount > 0) {
    reasons.push("QUARANTINE_FALSE_POSITIVE_FLAGGED");
    return { status: "QUARANTINED", reasons };
  }

  if (asset.sources.length < scope.gates.min_sources) {
    reasons.push(`WARN_INSUFFICIENT_CORROBORATION_${asset.sources.length}_OF_${scope.gates.min_sources}`);
  }
  if (asset.ageDays > scope.gates.max_stale_days) {
    reasons.push(`WARN_STALE_OBSERVATION_${asset.ageDays}D`);
  }
  if (asset.resolvedIps.length === 0) {
    reasons.push("WARN_NO_RESOLVED_IP");
  }

  return {
    status: reasons.length === 0 ? "ELIGIBLE" : "WARN_NEEDS_REVIEW",
    reasons
  };
}

function buildCanonicalManifest(
  scope: ScopePolicy,
  assets: CanonicalAsset[],
  policySha256: string,
  evaluatedAt: string
): CanonicalManifest {
  const approvedFull = assets
    .filter(
      (a) =>
        a.finalStatus === "ELIGIBLE" ||
        (a.finalStatus === "WARN_NEEDS_REVIEW" && a.warnAcknowledged)
    )
    .map((a) => ({
      id: a.id,
      kind: a.kind,
      value: a.value,
      ips: a.resolvedIps,
      ports: (a.ports.length > 0 ? a.ports : [{ proto: "tcp" as const, port: 443 }]).map(
        (p) => `${p.proto}/${p.port}`
      ),
      sources: a.sources.length,
      ageDays: a.ageDays
    }));

  const quarantinedSummary = assets
    .filter((a) => a.finalStatus === "QUARANTINED")
    .map((a) => ({
      id: a.id,
      value: a.value,
      reasons: [...a.gate1Reasons, ...a.gate2Reasons]
    }));

  const warnPendingCount = assets.filter(
    (a) => a.finalStatus === "WARN_NEEDS_REVIEW" && !a.warnAcknowledged
  ).length;

  const baseManifest: Omit<CanonicalManifest, "manifestSha256" | "estimatedTokens"> = {
    schemaVersion: "1.0",
    engagementId: scope.engagement_id,
    generatedAt: evaluatedAt,
    policySha256,
    tokenBudget: scope.gates.max_manifest_tokens,
    truncated: false,
    counts: {
      totalDiscovered: assets.length,
      approved: approvedFull.length,
      warnPending: warnPendingCount,
      quarantined: quarantinedSummary.length
    },
    approvedAssets: [...approvedFull],
    quarantinedSummary: [...quarantinedSummary]
  };

  // Enforce deterministic token budget
  let serialized = JSON.stringify(baseManifest);
  let tokens = estimateTokens(serialized);
  while (tokens > scope.gates.max_manifest_tokens && baseManifest.quarantinedSummary.length > 0) {
    baseManifest.quarantinedSummary.pop();
    baseManifest.truncated = true;
    serialized = JSON.stringify(baseManifest);
    tokens = estimateTokens(serialized);
  }
  while (tokens > scope.gates.max_manifest_tokens && baseManifest.approvedAssets.length > 0) {
    baseManifest.approvedAssets.pop();
    baseManifest.truncated = true;
    serialized = JSON.stringify(baseManifest);
    tokens = estimateTokens(serialized);
  }

  const manifestSha256 = crypto.createHash("sha256").update(serialized, "utf8").digest("hex");
  return {
    ...baseManifest,
    estimatedTokens: tokens,
    manifestSha256
  };
}

export function evaluateGates(params: {
  scope: ScopePolicy;
  assets: CanonicalAsset[];
  warnAcknowledgedIds: string[];
  activePolicy: PolicySnapshot;
  nowIso?: string;
}): GateEvaluationResult {
  const { scope, assets, warnAcknowledgedIds, activePolicy } = params;
  const evaluatedAt = params.nowIso ?? new Date().toISOString();
  const ackSet = new Set(warnAcknowledgedIds);

  const reasonCounts: Record<string, number> = {};
  let inScopeCount = 0;
  let g1Quarantined = 0;
  let eligibleCount = 0;
  let warnCount = 0;
  let g2Quarantined = 0;
  let staleCount = 0;
  let fpCount = 0;

  const evaluatedAssets: CanonicalAsset[] = assets.map((asset) => {
    const g1 = evaluateGate1Asset(asset, scope);
    if (g1.status === "IN_SCOPE") {
      inScopeCount += 1;
    } else {
      g1Quarantined += 1;
      for (const r of g1.reasons) {
        reasonCounts[r] = (reasonCounts[r] ?? 0) + 1;
      }
    }

    const g2 = evaluateGate2Asset(asset, g1.status, scope);
    const acked = ackSet.has(asset.id);
    if (g2.status === "ELIGIBLE") {
      eligibleCount += 1;
    } else if (g2.status === "WARN_NEEDS_REVIEW") {
      warnCount += 1;
    } else {
      g2Quarantined += 1;
    }
    if (g2.reasons.some((r) => r.startsWith("WARN_STALE_"))) {
      staleCount += 1;
    }
    if (asset.fpCount > 0) {
      fpCount += 1;
    }

    return {
      ...asset,
      gate1Status: g1.status,
      gate1Reasons: g1.reasons,
      gate2Status: g2.status,
      gate2Reasons: g2.reasons,
      finalStatus: g2.status,
      warnAcknowledged: g2.status === "WARN_NEEDS_REVIEW" && acked
    };
  });

  const candidateEndpoints = extractCandidateEndpoints(scope, evaluatedAssets);
  const rendered = renderNftablesRuleset(scope, candidateEndpoints);
  const diff = diffPolicies(activePolicy, candidateEndpoints, rendered.l2Signature);

  const signoffAlreadyActive =
    activePolicy.status === "ENFORCING" &&
    activePolicy.sha256 === rendered.sha256;

  const gate3Status =
    assets.length === 0
      ? "IDLE"
      : signoffAlreadyActive
        ? "PASS"
        : scope.gates.require_human_signoff
          ? "PENDING_SIGNOFF"
          : "PASS";

  const manifest = buildCanonicalManifest(
    scope,
    evaluatedAssets,
    signoffAlreadyActive ? activePolicy.sha256 : rendered.sha256,
    evaluatedAt
  );

  return {
    evaluatedAt,
    scopeHash: computeScopeHash(scope),
    gate1: {
      status: assets.length === 0 ? "IDLE" : inScopeCount > 0 ? "PASS" : "BLOCKED",
      inScopeCount,
      quarantinedCount: g1Quarantined,
      reasonCounts
    },
    gate2: {
      status:
        assets.length === 0
          ? "IDLE"
          : eligibleCount === 0
            ? "BLOCKED"
            : warnCount > 0
              ? "WARN"
              : "PASS",
      eligibleCount,
      warnCount,
      quarantinedCount: g2Quarantined,
      staleCount,
      fpCount
    },
    gate3: {
      status: gate3Status,
      requiresHumanSignoff: scope.gates.require_human_signoff,
      signoffCompleted: signoffAlreadyActive,
      candidatePolicyHash: rendered.sha256,
      candidateRulesText: rendered.rulesText,
      candidateEndpoints,
      candidateL2Signature: rendered.l2Signature,
      diff,
      approvedBy: signoffAlreadyActive ? activePolicy.approvedBy : undefined,
      approvedAt: signoffAlreadyActive ? activePolicy.appliedAt : undefined,
      rationale: signoffAlreadyActive ? activePolicy.rationale : undefined
    },
    gate4: {
      status: assets.length === 0 ? "IDLE" : manifest.approvedAssets.length > 0 ? "PASS" : "BLOCKED",
      manifest
    },
    assets: evaluatedAssets
  };
}
