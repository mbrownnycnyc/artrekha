import crypto from "node:crypto";
import type { CanonicalAsset, ScanPlan, ScanPlanModule, ScopePolicy } from "../types.js";
import { domainMatchesRule, ipInCidrV4, parseIpv4ToInt } from "./scope.js";

// SpiderFoot module catalogue: passive-only modules grouped by asset kind.
// Each entry records whether it needs an API key and its rough runtime.

const MODULE_CATALOGUE: ScanPlanModule[] = [
  { id: "sfp_dnsresolve", label: "DNS resolution", passive: true, requiresApiKey: false, estimatedMinutes: 1 },
  { id: "sfp_dnsbrute", label: "DNS brute-force (passive wordlist)", passive: true, requiresApiKey: false, estimatedMinutes: 3 },
  { id: "sfp_cert_transparency", label: "Certificate Transparency logs", passive: true, requiresApiKey: false, estimatedMinutes: 2 },
  { id: "sfp_crt", label: "crt.sh lookup", passive: true, requiresApiKey: false, estimatedMinutes: 1 },
  { id: "sfp_whois", label: "WHOIS", passive: true, requiresApiKey: false, estimatedMinutes: 1 },
  { id: "sfp_dnszonexfer", label: "DNS zone transfer attempt", passive: true, requiresApiKey: false, estimatedMinutes: 1 },
  { id: "sfp_wayback", label: "Wayback Machine", passive: true, requiresApiKey: false, estimatedMinutes: 2 },
  { id: "sfp_webanalytics", label: "Web analytics IDs", passive: true, requiresApiKey: false, estimatedMinutes: 1 },
  { id: "sfp_emailformat", label: "Email format discovery", passive: true, requiresApiKey: false, estimatedMinutes: 1 },
  { id: "sfp_shodan", label: "Shodan (passive)", passive: true, requiresApiKey: true, apiKeyName: "SHODAN_API_KEY", estimatedMinutes: 1 },
  { id: "sfp_virustotal", label: "VirusTotal", passive: true, requiresApiKey: true, apiKeyName: "VIRUSTOTAL_API_KEY", estimatedMinutes: 1 },
  { id: "sfp_hunter", label: "Hunter.io emails", passive: true, requiresApiKey: true, apiKeyName: "HUNTER_API_KEY", estimatedMinutes: 1 },
  { id: "sfp_securitytrails", label: "SecurityTrails", passive: true, requiresApiKey: true, apiKeyName: "SECURITYTRAILS_API_KEY", estimatedMinutes: 1 },
  { id: "sfp_censys", label: "Censys", passive: true, requiresApiKey: true, apiKeyName: "CENSYS_API_KEY", estimatedMinutes: 1 },
  { id: "sfp_builtwith", label: "BuiltWith technology", passive: true, requiresApiKey: true, apiKeyName: "BUILTWITH_API_KEY", estimatedMinutes: 1 },
  { id: "sfp_whatcms", label: "WhatCMS detection", passive: true, requiresApiKey: false, estimatedMinutes: 1 },
];

function isDomain(target: string): boolean {
  return parseIpv4ToInt(target) === null && /^[a-z0-9.-]+\.[a-z]{2,}$/i.test(target);
}

function isIp(target: string): boolean {
  return parseIpv4ToInt(target) !== null;
}

/** Pick the modules that make sense for a given target type. */
function selectModules(target: string, availableApiKeys: Set<string>): ScanPlanModule[] {
  const selected: ScanPlanModule[] = [];
  const domain = isDomain(target);
  const ip = isIp(target);

  for (const mod of MODULE_CATALOGUE) {
    if (!mod.passive) continue;
    if (mod.requiresApiKey && mod.apiKeyName && !availableApiKeys.has(mod.apiKeyName)) continue;

    // DNS and cert modules only for domains
    if (mod.id.startsWith("sfp_dns") && !domain) continue;
    if (mod.id === "sfp_cert_transparency" && !domain) continue;
    if (mod.id === "sfp_crt" && !domain) continue;
    if (mod.id === "sfp_emailformat" && !domain) continue;
    if (mod.id === "sfp_hunter" && !domain) continue;
    if (mod.id === "sfp_webanalytics" && !domain) continue;
    if (mod.id === "sfp_whatcms" && !domain) continue;
    if (mod.id === "sfp_builtwith" && !domain) continue;

    selected.push(mod);
  }

  return selected;
}

/** Check that the scan target falls within the engagement scope. */
export function isTargetInScope(target: string, scope: ScopePolicy): boolean {
  const t = target.trim().toLowerCase().replace(/\.$/, "");
  if (!t) return false;
  if (parseIpv4ToInt(t) !== null) {
    return scope.l3.allowed_cidrs.some((c) => ipInCidrV4(t, c)) &&
      !scope.l3.excluded_cidrs.some((c) => ipInCidrV4(t, c));
  }
  if (scope.excluded_domains.some((rule) => domainMatchesRule(t, rule))) return false;
  return scope.allowed_domains.some((rule) => domainMatchesRule(t, rule));
}

/** Build a scan plan for a target. The plan must be approved before execution. */
export function buildScanPlan(params: {
  target: string;
  scope: ScopePolicy;
  availableApiKeys: Set<string>;
  actor: string;
}): { ok: true; plan: ScanPlan } | { ok: false; error: string } {
  const target = params.target.trim().toLowerCase();
  if (!target) return { ok: false, error: "Target is empty" };

  if (!isTargetInScope(target, params.scope)) {
    return { ok: false, error: `Target '${target}' is outside the engagement scope` };
  }

  const modules = selectModules(target, params.availableApiKeys);
  if (modules.length === 0) {
    return { ok: false, error: "No applicable modules for this target type" };
  }

  const estimatedMinutes = modules.reduce((sum, m) => sum + m.estimatedMinutes, 0);

  return {
    ok: true,
    plan: {
      id: crypto.randomUUID().slice(0, 8),
      target,
      modules,
      estimatedMinutes,
      noiseLevel: "zero",
      status: "draft",
      createdAt: new Date().toISOString(),
    },
  };
}

/** Turn a plan's module list into a SpiderFoot modulelist string. */
export function planToModuleList(plan: ScanPlan): string {
  return plan.modules.map((m) => m.id).join(",");
}

/** Given ARTEX report results, find new hosts/IPs to enrich that are within scope. */
export function findEnrichmentTargets(
  reportHosts: string[],
  existingAssets: CanonicalAsset[],
  scope: ScopePolicy
): string[] {
  const existing = new Set(existingAssets.map((a) => a.value.toLowerCase()));
  const candidates: string[] = [];
  for (const host of reportHosts) {
    const h = host.trim().toLowerCase();
    if (!h || existing.has(h)) continue;
    if (isTargetInScope(h, scope)) {
      candidates.push(h);
    }
  }
  return [...new Set(candidates)];
}

/**
 * A2 (new-asset coverage SLA): a newly-discovered in-scope asset that is never scanned is a silent
 * blind spot -- ARTREKHA "has" the asset but has produced no coverage for it. Given the covered
 * (scanned/enriched) asset values and an SLA in minutes, return the in-scope assets whose firstSeen
 * is older than the SLA and that have no coverage yet, most overdue first. Pure and deterministic.
 */
export function coverageDebt(
  assets: CanonicalAsset[],
  coveredValues: Iterable<string>,
  scope: ScopePolicy,
  slaMinutes: number,
  nowMs = Date.now()
): Array<{ value: string; firstSeen: string; overdueMinutes: number }> {
  const covered = new Set([...coveredValues].map((v) => v.trim().toLowerCase()));
  const slaMs = Math.max(0, slaMinutes) * 60_000;
  const debt: Array<{ value: string; firstSeen: string; overdueMinutes: number }> = [];
  for (const a of assets) {
    const value = a.value.trim().toLowerCase();
    if (!value || covered.has(value)) continue;
    if (!isTargetInScope(value, scope)) continue;
    const first = Date.parse(a.firstSeen);
    if (!Number.isFinite(first)) continue;
    const age = nowMs - first;
    if (age >= slaMs) debt.push({ value, firstSeen: a.firstSeen, overdueMinutes: Math.floor((age - slaMs) / 60_000) });
  }
  return debt.sort((x, y) => y.overdueMinutes - x.overdueMinutes);
}

/** Return the full module catalogue (for the UI). */
export function getModuleCatalogue(): ScanPlanModule[] {
  return [...MODULE_CATALOGUE];
}
