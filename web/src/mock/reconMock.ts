// Mock data for the Recon Planner view in demo mode.
import type { EnrichmentRequestDto, ScanPlanDto, ScanPlanModuleDto } from "../api";

export type MockScanPlan = ScanPlanDto;
export type MockEnrichmentRequest = EnrichmentRequestDto;

export function createMockModuleCatalogue(): ScanPlanModuleDto[] {
  return [
    { id: "sfp_dnsresolve", label: "DNS Resolver", passive: true, requiresApiKey: false, estimatedMinutes: 2 },
    { id: "sfp_whois", label: "WHOIS Lookup", passive: true, requiresApiKey: false, estimatedMinutes: 1 },
    { id: "sfp_crt", label: "Certificate Transparency", passive: true, requiresApiKey: false, estimatedMinutes: 3 },
    { id: "sfp_sublist3r", label: "Sublist3r Subdomain Enum", passive: true, requiresApiKey: false, estimatedMinutes: 5 },
    { id: "sfp_webframework", label: "Web Framework Detection", passive: true, requiresApiKey: false, estimatedMinutes: 2 },
    { id: "sfp_sslcert", label: "SSL Certificate Analysis", passive: true, requiresApiKey: false, estimatedMinutes: 1 },
    { id: "sfp_emailformat", label: "Email Format Discovery", passive: true, requiresApiKey: false, estimatedMinutes: 2 },
    { id: "sfp_haveibeenpwned", label: "Have I Been Pwned", passive: true, requiresApiKey: true, apiKeyName: "HIBP_API_KEY", estimatedMinutes: 1 },
    { id: "sfp_shodan", label: "Shodan", passive: true, requiresApiKey: true, apiKeyName: "SHODAN_API_KEY", estimatedMinutes: 3 },
    { id: "sfp_censys", label: "Censys", passive: true, requiresApiKey: true, apiKeyName: "CENSYS_API_KEY", estimatedMinutes: 3 },
    { id: "sfp_virustotal", label: "VirusTotal", passive: true, requiresApiKey: true, apiKeyName: "VIRUSTOTAL_API_KEY", estimatedMinutes: 2 },
    { id: "sfp_securitytrails", label: "SecurityTrails", passive: true, requiresApiKey: true, apiKeyName: "SECURITYTRAILS_API_KEY", estimatedMinutes: 2 },
  ];
}

export function createMockScanPlans(): ScanPlanDto[] {
  const cat = new Map(createMockModuleCatalogue().map((m) => [m.id, m]));
  const pick = (ids: string[]) => ids.map((id) => cat.get(id)).filter((m): m is ScanPlanModuleDto => Boolean(m));
  return [
    {
      id: "plan-001",
      target: "example-target.com",
      modules: pick(["sfp_dnsresolve", "sfp_whois", "sfp_crt", "sfp_sublist3r", "sfp_webframework"]),
      estimatedMinutes: 13,
      noiseLevel: "zero",
      status: "complete",
      createdAt: "2026-12-09T14:30:00Z",
      approvedAt: "2026-12-09T14:35:00Z",
      approvedBy: "approver",
    },
    {
      id: "plan-002",
      target: "10.0.50.0/24",
      modules: pick(["sfp_dnsresolve", "sfp_sslcert", "sfp_shodan", "sfp_censys"]),
      estimatedMinutes: 9,
      noiseLevel: "zero",
      status: "approved",
      createdAt: "2026-12-10T09:15:00Z",
      approvedAt: "2026-12-10T09:20:00Z",
      approvedBy: "approver",
    },
    {
      id: "plan-003",
      target: "mail.example-target.com",
      modules: pick(["sfp_dnsresolve", "sfp_whois", "sfp_emailformat", "sfp_haveibeenpwned", "sfp_sslcert"]),
      estimatedMinutes: 7,
      noiseLevel: "zero",
      status: "draft",
      createdAt: "2026-12-10T11:00:00Z",
    },
  ];
}

export function createMockEnrichmentRequests(): EnrichmentRequestDto[] {
  return [
    {
      id: "enrich-001",
      source: "artex-report",
      newTargets: ["10.0.50.10", "10.0.50.11", "10.0.50.25"],
      scopeChecked: true,
      status: "complete",
      createdAt: "2026-12-09T16:00:00Z",
      approvedBy: "approver",
    },
    {
      id: "enrich-002",
      source: "operator",
      newTargets: ["api.example-target.com", "cdn.example-target.com"],
      scopeChecked: true,
      status: "pending",
      createdAt: "2026-12-10T10:30:00Z",
    },
  ];
}
