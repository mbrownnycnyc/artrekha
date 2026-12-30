import { useCallback, useEffect, useState } from "react";
import { CheckCircle, Clock, Crosshair, Info, Play, RefreshCw, Search, XCircle } from "lucide-react";
import {
  reconApi,
  type EnrichmentRequestDto,
  type ScanPlanDto,
  type ScanPlanModuleDto,
} from "../../api";
import { KpiTile, Empty } from "../ConsoleParts";
import type { RouteParams, AppNavigate } from "../../route";
import type { MockModule } from "../../mockGate";

interface ReconPlannerViewProps {
  isMock: boolean;
  canDecide: boolean;
  mock: MockModule | null;
  params: RouteParams;
  navigate: AppNavigate;
}

type Tab = "plans" | "enrich" | "modules";

const VALID_TABS: readonly Tab[] = ["plans", "enrich", "modules"];

function statusPillClass(status: string): string {
  if (status === "complete") return "pill-emerald";
  if (status === "approved") return "pill-cyan";
  if (status === "running") return "pill-amber";
  if (status === "failed") return "pill-red";
  return "pill-slate";
}

function StatusIcon({ status }: { status: string }) {
  if (status === "complete" || status === "approved") return <CheckCircle size={12} />;
  if (status === "running") return <RefreshCw size={12} />;
  if (status === "failed") return <XCircle size={12} />;
  return <Clock size={12} />;
}

export function ReconPlannerView({ isMock, canDecide, mock, params, navigate }: ReconPlannerViewProps) {
  const [plans, setPlans] = useState<ScanPlanDto[]>([]);
  const [enrichReqs, setEnrichReqs] = useState<EnrichmentRequestDto[]>([]);
  const [modules, setModules] = useState<ScanPlanModuleDto[]>([]);
  const [loaded, setLoaded] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [newTarget, setNewTarget] = useState("");
  const [newEnrichHosts, setNewEnrichHosts] = useState("");

  const tab: Tab = VALID_TABS.includes(params.tab as Tab) ? (params.tab as Tab) : "plans";
  const switchTab = (next: Tab) => {
    navigate("recon", { ...params, tab: next === "plans" ? undefined : next });
  };

  const load = useCallback(async (resetMock = false) => {
    if (isMock) {
      if (!mock) return;
      if (resetMock || !loaded) {
        setPlans(mock.createMockScanPlans());
        setEnrichReqs(mock.createMockEnrichmentRequests());
        setModules(mock.createMockModuleCatalogue());
        setLoaded(true);
      }
      setError(null);
      return;
    }
    try {
      const [planRes, enrichRes, modRes] = await Promise.all([
        reconApi.plans(),
        reconApi.enrichmentRequests(),
        reconApi.modules(),
      ]);
      setPlans(planRes.plans);
      setEnrichReqs(enrichRes.requests);
      setModules(modRes.modules);
      setLoaded(true);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }, [isMock, mock, loaded]);

  useEffect(() => {
    setLoaded(false);
    void load(true);
  }, [isMock]); // eslint-disable-line react-hooks/exhaustive-deps

  const handleCreatePlan = async () => {
    const target = newTarget.trim();
    if (!target) return;
    if (isMock) {
      const picked = modules.filter((m) => !m.requiresApiKey).slice(0, 4);
      const est = picked.reduce((s, m) => s + m.estimatedMinutes, 0) || 4;
      const created: ScanPlanDto = {
        id: `plan-mock-${plans.length + 1}`,
        target,
        modules: picked,
        estimatedMinutes: est,
        noiseLevel: "zero",
        status: "draft",
        createdAt: new Date().toISOString(),
      };
      setPlans((prev) => [created, ...prev]);
      setNewTarget("");
      setNotice(`Built scan plan for '${target}' (mock: nothing sent)`);
      return;
    }
    setBusy(true);
    try {
      const res = await reconApi.createPlan(target, []);
      setNewTarget("");
      setNotice(`Built scan plan for '${res.plan.target}' (${res.plan.modules.length} modules)`);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleApprovePlan = async (plan: ScanPlanDto) => {
    if (isMock) {
      setPlans((prev) => prev.map((p) => (p.id === plan.id ? { ...p, status: "approved", approvedAt: new Date().toISOString(), approvedBy: "approver" } : p)));
      setNotice(`Approved scan plan '${plan.id}' (mock: nothing sent)`);
      return;
    }
    setBusy(true);
    try {
      await reconApi.approvePlan(plan.id);
      setNotice(`Approved scan plan '${plan.id}'`);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleRunPlan = async (plan: ScanPlanDto) => {
    if (isMock) {
      setPlans((prev) => prev.map((p) => (p.id === plan.id ? { ...p, status: "running", scanId: `sf-mock-${plan.id}` } : p)));
      setNotice(`Started passive scan for '${plan.target}' (mock: nothing sent)`);
      return;
    }
    setBusy(true);
    try {
      const res = await reconApi.runPlan(plan.id);
      setNotice(`Started passive scan '${res.scanId}' for '${plan.target}'`);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleEnrich = async () => {
    const hosts = newEnrichHosts.split(/[\n,]+/).map((h) => h.trim()).filter(Boolean);
    if (hosts.length === 0) return;
    if (isMock) {
      const created: EnrichmentRequestDto = {
        id: `enrich-mock-${enrichReqs.length + 1}`,
        source: "operator",
        newTargets: hosts,
        scopeChecked: true,
        status: "pending",
        createdAt: new Date().toISOString(),
      };
      setEnrichReqs((prev) => [created, ...prev]);
      setNewEnrichHosts("");
      setNotice(`Queued ${hosts.length} enrichment target(s) (mock: nothing sent)`);
      return;
    }
    setBusy(true);
    try {
      const res = await reconApi.enrich(hosts, "operator");
      setNewEnrichHosts("");
      setNotice(res.newTargets.length > 0 ? `Queued ${res.newTargets.length} in-scope enrichment target(s)` : (res.message || "No new in-scope targets to enrich"));
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleApproveEnrichment = async (req: EnrichmentRequestDto) => {
    if (isMock) {
      setEnrichReqs((prev) => prev.map((r) => (r.id === req.id ? { ...r, status: "approved", approvedBy: "approver" } : r)));
      setNotice(`Approved enrichment request '${req.id}' (mock: nothing sent)`);
      return;
    }
    setBusy(true);
    try {
      await reconApi.approveEnrichment(req.id);
      setNotice(`Approved enrichment request '${req.id}'`);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const TABS: Array<{ id: Tab; label: string }> = [
    { id: "plans", label: "Scan plans" },
    { id: "enrich", label: "Enrichment" },
    { id: "modules", label: "Module catalogue" },
  ];

  return (
    <section className="view-stack">
      <div className="panel">
        <div className="panel-toolbar">
          <div className="segmented" role="tablist" aria-label="Recon Planner sections">
            {TABS.map((t) => (
              <button
                key={t.id}
                role="tab"
                aria-selected={tab === t.id}
                className={`seg-btn ${tab === t.id ? "active" : ""}`}
                onClick={() => switchTab(t.id)}
              >
                {t.label}
              </button>
            ))}
          </div>
          {isMock && <span className="pill pill-amber pill-xs">demo data</span>}
          <button className="btn btn-ghost btn-sm" onClick={() => void load(true)} aria-label="Refresh">
            <RefreshCw size={14} />
          </button>
        </div>
        <div className="notice">
          <Info size={13} /> Build scope-gated passive SpiderFoot scan plans and feed newly confirmed ARTEX hosts back into OSINT enrichment without leaving signed scope.
        </div>
        {error && <div className="notice notice-error">{error}</div>}
        {notice && <div className="notice">{notice}</div>}
      </div>

      <div className="kpi-strip" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(140px, 1fr))" }}>
        <KpiTile label="Scan plans" value={plans.length} caption="passive OSINT" tone="slate" />
        <KpiTile label="Running" value={plans.filter((p) => p.status === "running").length} caption="active scans" tone="amber" />
        <KpiTile label="Enrichment" value={enrichReqs.length} caption="feedback requests" tone="cyan" />
        <KpiTile label="Modules" value={modules.length} caption="SpiderFoot catalogue" tone="slate" />
      </div>

      {tab === "plans" && (
        <div className="panel">
          <div className="panel-head">
            <h3 className="panel-title">OSINT Scan Plans</h3>
          </div>
          {canDecide && (
            <div className="form-row" style={{ marginBottom: 12 }}>
              <input
                type="text"
                className="input"
                placeholder="Target (domain, IP, CIDR, email...)"
                value={newTarget}
                onChange={(e) => setNewTarget(e.target.value)}
                onKeyDown={(e) => { if (e.key === "Enter") void handleCreatePlan(); }}
                style={{ flex: 1 }}
              />
              <button className="btn btn-primary btn-sm" onClick={() => void handleCreatePlan()} disabled={busy || !newTarget.trim()}>
                <Crosshair size={14} /> Build plan
              </button>
            </div>
          )}

          {plans.length === 0 ? (
            <Empty>No scan plans yet. Enter a target above to build a passive OSINT scan plan.</Empty>
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Target</th>
                    <th>Status</th>
                    <th>Modules</th>
                    <th>Est. time</th>
                    <th>Created</th>
                    {canDecide && <th>Actions</th>}
                  </tr>
                </thead>
                <tbody>
                  {plans.map((plan) => (
                    <tr key={plan.id}>
                      <td className="mono"><strong>{plan.target}</strong></td>
                      <td>
                        <span className={`pill pill-xs ${statusPillClass(plan.status)}`}>
                          <StatusIcon status={plan.status} />
                          {plan.status}
                        </span>
                      </td>
                      <td className="mono small">{plan.modules.length}</td>
                      <td className="mono small">{plan.estimatedMinutes} min</td>
                      <td className="small muted nowrap">{new Date(plan.createdAt).toLocaleString()}</td>
                      {canDecide && (
                        <td>
                          <div className="form-row">
                            {plan.status === "draft" && (
                              <button className="btn btn-primary btn-sm" disabled={busy} onClick={() => void handleApprovePlan(plan)}>
                                <CheckCircle size={13} /> Approve
                              </button>
                            )}
                            {plan.status === "approved" && (
                              <button className="btn btn-emerald btn-sm" disabled={busy} onClick={() => void handleRunPlan(plan)}>
                                <Play size={13} /> Run
                              </button>
                            )}
                          </div>
                        </td>
                      )}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {tab === "enrich" && (
        <div className="panel">
          <div className="panel-head">
            <h3 className="panel-title">Post-Attack Enrichment</h3>
          </div>
          <div className="notice">
            <Info size={13} /> Paste confirmed hosts discovered during engagement to generate scope-checked passive enrichment scans.
          </div>
          {canDecide && (
            <div className="view-stack" style={{ marginBottom: 14 }}>
              <textarea
                className="textarea mono"
                placeholder="Hosts (one per line or comma-separated)"
                value={newEnrichHosts}
                onChange={(e) => setNewEnrichHosts(e.target.value)}
                rows={3}
              />
              <div className="form-row">
                <button className="btn btn-primary btn-sm" onClick={() => void handleEnrich()} disabled={busy || !newEnrichHosts.trim()}>
                  <Search size={14} /> Find enrichment targets
                </button>
              </div>
            </div>
          )}

          {enrichReqs.length === 0 ? (
            <Empty>No enrichment requests.</Empty>
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr><th>Source</th><th>Targets</th><th>Status</th><th>Created</th>{canDecide && <th></th>}</tr>
                </thead>
                <tbody>
                  {enrichReqs.map((req) => (
                    <tr key={req.id}>
                      <td><span className="pill pill-slate pill-xs mono">{req.source}</span></td>
                      <td className="mono small">{req.newTargets.join(", ")}</td>
                      <td>
                        <span className={`pill pill-xs ${statusPillClass(req.status)}`}>
                          <StatusIcon status={req.status} />
                          {req.status}
                        </span>
                      </td>
                      <td className="small muted nowrap">{new Date(req.createdAt).toLocaleString()}</td>
                      {canDecide && (
                        <td>
                          {req.status === "pending" && (
                            <button className="btn btn-primary btn-sm" disabled={busy} onClick={() => void handleApproveEnrichment(req)}>
                              <CheckCircle size={13} /> Approve
                            </button>
                          )}
                        </td>
                      )}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {tab === "modules" && (
        <div className="panel">
          <div className="panel-head">
            <h3 className="panel-title">SpiderFoot Module Catalogue</h3>
          </div>
          {modules.length === 0 ? (
            <Empty>Loading module catalogue...</Empty>
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr><th>Module</th><th>SF module ID</th><th>Type</th><th>API key</th><th>Est. time</th></tr>
                </thead>
                <tbody>
                  {modules.map((mod) => (
                    <tr key={mod.id}>
                      <td><strong>{mod.label}</strong></td>
                      <td className="mono small">{mod.id}</td>
                      <td>
                        <span className={`pill pill-xs ${mod.passive ? "pill-emerald" : "pill-amber"}`}>
                          {mod.passive ? "Passive" : "Active"}
                        </span>
                      </td>
                      <td className="mono small muted">{mod.apiKeyName || (mod.requiresApiKey ? "yes" : "-")}</td>
                      <td className="mono small">{mod.estimatedMinutes} min</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
