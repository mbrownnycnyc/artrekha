import { useCallback, useEffect, useMemo, useState } from "react";
import { AlertTriangle, Check, CheckCircle2, Info, RefreshCw, ShieldAlert, Sparkles, X } from "lucide-react";
import { opsecApi } from "../../api";
import type { OpsecFinding, OpsecPlan, OpsecReview } from "../../types";
import { Empty, FilterChips, KpiTile, UserLink, chipsFor } from "../ConsoleParts";
import { hrefWith, links, type AppNavigate, type RouteParams } from "../../route";
import type { MockModule } from "../../mockGate";

interface OpsecViewProps {
  isMock: boolean;
  canDecide: boolean;
  mock: MockModule | null;
  params: RouteParams; // outcome=clear|treated|found, severity=high|medium|low
  navigate: AppNavigate;
}

type PlanForm = Omit<OpsecPlan, "updatedBy" | "updatedAt">;

const EMPTY_PLAN: PlanForm = {
  deconfliction: "notified",
  clientContact: "",
  emergencyContact: "",
  trustedAgent: "",
  declaredEgressIps: [],
  noiseProfile: "quiet",
  dataHandling: "provider",
  retentionDays: 90,
  osintThirdParty: "allowed",
  egressMode: "direct",
  redirectorHost: "",
  infraHygiene: false,
  whoisPrivacy: false,
  minDomainAgeDays: 0,
  userAgentPolicy: "default",
  customUserAgent: "",
  jitterEnabled: false,
  jitterMinMs: 200,
  jitterMaxMs: 2000,
  tempoProfile: "normal",
  defenderMonitoring: false
};

function resolvedOk(f: OpsecFinding): boolean {
  return f.status === "pass" || Boolean(f.resolution && (f.resolution.kind === "accepted" || f.resolution.applied));
}

function StatusIcon({ f }: { f: OpsecFinding }) {
  if (f.status === "pass") return <CheckCircle2 size={16} className="text-emerald" />;
  if (resolvedOk(f)) return <Check size={16} className="text-emerald" />;
  return f.status === "fail" ? <X size={16} className="text-red" /> : <AlertTriangle size={16} className="text-amber" />;
}

export function OpsecView({ isMock, canDecide, mock, params }: OpsecViewProps) {
  const [review, setReview] = useState<OpsecReview | null>(null);
  const [required, setRequired] = useState(true);
  const [llmConfigured, setLlmConfigured] = useState(false);
  const [plan, setPlan] = useState<PlanForm>(EMPTY_PLAN);
  const [ipsText, setIpsText] = useState("");
  const [editingPlan, setEditingPlan] = useState(false);
  const [drafts, setDrafts] = useState<Record<string, { text: string; source: "llm" | "operator" }>>({});
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const adopt = useCallback((r: OpsecReview) => {
    setReview(r);
    if (r.plan) {
      const { updatedBy: _b, updatedAt: _a, ...rest } = r.plan;
      setPlan(rest);
      setIpsText(r.plan.declaredEgressIps.join(", "));
    }
  }, []);

  const load = useCallback(async () => {
    setError(null);
    if (isMock) {
      // Demo data comes only through the mock bundle App loaded (absent when the mock feature is off).
      if (!mock) return;
      adopt(mock.mockReview(EMPTY_PLAN));
      setLlmConfigured(true);
      return;
    }
    try {
      const s = await opsecApi.get();
      adopt(s.review);
      setRequired(s.required);
      setLlmConfigured(s.llmConfigured);
      if (!s.review.plan) setEditingPlan(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }, [isMock, adopt, mock]);

  useEffect(() => {
    void load();
  }, [load]);

  const act = async (fn: () => Promise<{ review: OpsecReview }>, mockFn?: (r: OpsecReview) => OpsecReview) => {
    setBusy(true);
    setError(null);
    try {
      if (isMock) {
        if (review && mockFn) {
          const next = mockFn(review);
          adopt({ ...next, complete: next.findings.every(resolvedOk) });
        }
      } else {
        adopt((await fn()).review);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const savePlan = () => {
    const next: PlanForm = { ...plan, declaredEgressIps: ipsText.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean) };
    void act(
      () => opsecApi.savePlan(next),
      (r) => ({ ...r, plan: { ...next, updatedBy: "you", updatedAt: new Date().toISOString() } })
    ).then(() => setEditingPlan(false));
  };

  const resolve = (f: OpsecFinding, kind: "control" | "accepted" | "clear", applied = false) => {
    const d = drafts[f.id] ?? { text: "", source: "operator" as const };
    void act(
      () => opsecApi.resolve(f.id, kind === "clear" ? { kind } : { kind, text: d.text, applied, source: d.source }),
      (r) => ({
        ...r,
        findings: r.findings.map((x) =>
          x.id !== f.id ? x : { ...x, resolution: kind === "clear" ? null : { kind, text: d.text, source: d.source, applied: kind === "accepted" ? true : applied, by: "you", at: new Date().toISOString() } }
        )
      })
    );
  };

  const markApplied = (f: OpsecFinding) => {
    if (!f.resolution) return;
    const res = f.resolution;
    void act(
      () => opsecApi.resolve(f.id, { kind: "control", text: res.text, applied: true, source: res.source }),
      (r) => ({ ...r, findings: r.findings.map((x) => (x.id === f.id && x.resolution ? { ...x, resolution: { ...x.resolution, applied: true } } : x)) })
    );
  };

  const suggest = () =>
    void act(
      () => opsecApi.suggest(),
      (r) => ({ ...r, findings: r.findings.map((x) => (x.status !== "pass" && !x.resolution ? { ...x, draftedControls: [`(demo) ${x.suggestedControls[0] ?? "Document the control in the RoE"}`] } : x)) })
    );

  const open = useMemo(() => (review?.findings ?? []).filter((f) => !resolvedOk(f)), [review]);
  // Risks that were found (anything not a pass), untreated first.
  const found = useMemo(() => {
    const rank = (f: OpsecFinding) => (resolvedOk(f) ? 2 : f.status === "fail" ? 0 : 1);
    return (review?.findings ?? []).filter((f) => f.status !== "pass").sort((a, b) => rank(a) - rank(b));
  }, [review]);

  const outcomeKey = (f: OpsecFinding): "clear" | "treated" | "found" => (f.status === "pass" ? "clear" : resolvedOk(f) ? "treated" : "found");
  const outcomeSel = params.outcome === "clear" || params.outcome === "treated" || params.outcome === "found" ? params.outcome : undefined;
  const severitySel = params.severity === "high" || params.severity === "medium" || params.severity === "low" ? params.severity : undefined;
  const keep = (f: OpsecFinding) => (!outcomeSel || outcomeKey(f) === outcomeSel) && (!severitySel || f.severity === severitySel);
  const to = (patch: RouteParams) => hrefWith("opsec", params, patch);
  const countOf = (k: "clear" | "treated" | "found") => (review?.findings ?? []).filter((f) => outcomeKey(f) === k).length;
  const chips = chipsFor("opsec", params, [
    { key: "outcome", label: outcomeSel ? `outcome: ${outcomeSel === "clear" ? "not found" : outcomeSel === "treated" ? "treated" : "risk found"}` : undefined },
    { key: "severity", label: severitySel ? `severity: ${severitySel}` : undefined }
  ]);

  const outcome = (f: OpsecFinding) =>
    f.status === "pass" ? { label: "Not found", cls: "pill-emerald" } : resolvedOk(f) ? { label: f.resolution?.kind === "accepted" ? "Risk accepted" : "Treated", cls: "pill-emerald" } : { label: "Risk found", cls: f.status === "fail" ? "pill-red" : "pill-amber" };

  return (
    <section className="view-stack">
      <div className="panel">
        <div className="panel-head">
          <h3>Operation risks</h3>
          <div className="opsec-actions">
            {review && (review.complete ? <span className="pill pill-emerald">All risks treated</span> : <span className="pill pill-amber">{review.plan ? `${open.length} untreated` : "Not discovered yet"}</span>)}
          </div>
        </div>
        <div className="notice">
          <Info size={13} />
          {required
            ? " The approver cannot sign the scope until every discovered risk has a treatment in place or has been accepted. The hash of this record is stored with the signature."
            : " Operation risks are advisory in this control plane (OPSEC_REQUIRED=false)."}
          {isMock && <span className="pill pill-amber pill-xs">demo data</span>}
        </div>
        {error && <div className="opsec-error"><ShieldAlert size={14} /> {error}</div>}
        {!canDecide && <div className="muted small">Read-only: the operator role is needed to change the plan or treat risks.</div>}
      </div>

      <div className="panel">
        <div className="panel-head">
          <h3>1. Discover</h3>
          <div className="opsec-actions">
            {review?.plan && !editingPlan && (
              <button className="btn btn-sm" disabled={!canDecide} onClick={() => setEditingPlan(true)}>Edit plan</button>
            )}
            <button className="btn btn-sm" disabled={busy || !canDecide || !review?.plan} onClick={() => void act(() => opsecApi.check(), (r) => r)}>
              <RefreshCw size={12} /> Run discovery
            </button>
          </div>
        </div>
        <p className="muted small opsec-lead">Describe how the operation will run, then discover what could expose the engagement, the client or the team.</p>
        {review?.plan && !editingPlan ? (
          <dl className="opsec-plan">
            {review.plan.updatedBy && <><dt>Last edited by</dt><dd><UserLink name={review.plan.updatedBy} /></dd></>}
            <dt>Deconfliction</dt><dd>{review.plan.deconfliction}{review.plan.trustedAgent ? ` (trusted agent: ${review.plan.trustedAgent})` : ""}</dd>
            <dt>Client contact</dt><dd>{review.plan.clientContact || "-"}</dd>
            <dt>Emergency stop</dt><dd>{review.plan.emergencyContact || "-"}</dd>
            <dt>Declared source IPs</dt><dd className="mono">{review.plan.declaredEgressIps.join(", ") || "-"}</dd>
            <dt>Noise profile</dt><dd>{review.plan.noiseProfile}</dd>
            <dt>Target data</dt><dd>{review.plan.dataHandling === "self-hosted" ? "Self-hosted model only" : "Model provider allowed"}</dd>
            <dt>Retention</dt><dd>{review.plan.retentionDays} days</dd>
            <dt>Third-party OSINT</dt><dd>{review.plan.osintThirdParty}</dd>
            <dt>Egress mode</dt><dd>{review.plan.egressMode}{review.plan.redirectorHost ? ` (${review.plan.redirectorHost})` : ""}</dd>
            <dt>Infra hygiene</dt><dd>{review.plan.infraHygiene ? "Confirmed" : "Not confirmed"}{review.plan.whoisPrivacy ? "; WHOIS privacy on" : ""}{review.plan.minDomainAgeDays > 0 ? `; domains aged ${review.plan.minDomainAgeDays}+ days` : ""}</dd>
            <dt>User-agent policy</dt><dd>{review.plan.userAgentPolicy}{review.plan.userAgentPolicy === "custom" ? `: ${review.plan.customUserAgent}` : ""}</dd>
            <dt>Jitter</dt><dd>{review.plan.jitterEnabled ? `${review.plan.jitterMinMs}-${review.plan.jitterMaxMs}ms; tempo: ${review.plan.tempoProfile}` : "Off"}</dd>
            <dt>Defender monitoring</dt><dd>{review.plan.defenderMonitoring ? "On" : "Off"}</dd>
          </dl>
        ) : (
          <div className="opsec-form">
            <label>Deconfliction
              <select className="input" value={plan.deconfliction} onChange={(e) => setPlan({ ...plan, deconfliction: e.target.value as PlanForm["deconfliction"] })}>
                <option value="notified">Notified: the client's defenders know</option>
                <option value="trusted-agent">Trusted agent: one named person knows</option>
                <option value="blind">Blind: nobody on the defending side knows</option>
              </select>
            </label>
            <label>Client contact<input className="input" value={plan.clientContact} onChange={(e) => setPlan({ ...plan, clientContact: e.target.value })} /></label>
            <label>Emergency stop contact (24/7)<input className="input" value={plan.emergencyContact} onChange={(e) => setPlan({ ...plan, emergencyContact: e.target.value })} /></label>
            {plan.deconfliction === "trusted-agent" && (
              <label>Trusted agent<input className="input" value={plan.trustedAgent} onChange={(e) => setPlan({ ...plan, trustedAgent: e.target.value })} /></label>
            )}
            <label>Declared source IPs (comma-separated)<input className="input mono" value={ipsText} onChange={(e) => setIpsText(e.target.value)} /></label>
            <label>Noise profile
              <select className="input" value={plan.noiseProfile} onChange={(e) => setPlan({ ...plan, noiseProfile: e.target.value as PlanForm["noiseProfile"] })}>
                <option value="quiet">Quiet: 5 new connections/s per target</option>
                <option value="balanced">Balanced: 15/s</option>
                <option value="aggressive">Aggressive: 50/s</option>
                <option value="off">Off: no ceiling</option>
              </select>
            </label>
            <label>Target data in model prompts
              <select className="input" value={plan.dataHandling} onChange={(e) => setPlan({ ...plan, dataHandling: e.target.value as PlanForm["dataHandling"] })}>
                <option value="provider">Model provider allowed</option>
                <option value="self-hosted">Self-hosted model only</option>
              </select>
            </label>
            <label>Evidence retention (days)<input className="input mono" type="number" min={0} value={plan.retentionDays} onChange={(e) => setPlan({ ...plan, retentionDays: Number(e.target.value) })} /></label>
            <label>Third-party OSINT
              <select className="input" value={plan.osintThirdParty} onChange={(e) => setPlan({ ...plan, osintThirdParty: e.target.value as PlanForm["osintThirdParty"] })}>
                <option value="allowed">Allowed</option>
                <option value="minimise">Minimise</option>
              </select>
            </label>
            <div className="opsec-subhead">OPSEC: attribution hiding</div>
            <label>Egress mode
              <select className="input" value={plan.egressMode} onChange={(e) => setPlan({ ...plan, egressMode: e.target.value as PlanForm["egressMode"] })}>
                <option value="direct">Direct: cell's own IP reaches targets</option>
                <option value="redirector">Redirector: traffic routed through a VPS</option>
                <option value="proxy-chain">Proxy chain: multi-hop egress</option>
              </select>
            </label>
            {plan.egressMode !== "direct" && (
              <label>Redirector/proxy host<input className="input mono" value={plan.redirectorHost} onChange={(e) => setPlan({ ...plan, redirectorHost: e.target.value })} placeholder="198.51.100.1 or hostname" /></label>
            )}
            <label className="opsec-check-row">
              <input type="checkbox" checked={plan.infraHygiene} onChange={(e) => setPlan({ ...plan, infraHygiene: e.target.checked })} />
              Infrastructure naming hygiene (no company names in domains, hostnames or certificates)
            </label>
            <label className="opsec-check-row">
              <input type="checkbox" checked={plan.whoisPrivacy} onChange={(e) => setPlan({ ...plan, whoisPrivacy: e.target.checked })} />
              WHOIS privacy enabled on all test domains
            </label>
            <label>Minimum domain age (days)<input className="input mono" type="number" min={0} value={plan.minDomainAgeDays} onChange={(e) => setPlan({ ...plan, minDomainAgeDays: Number(e.target.value) })} /></label>
            <div className="opsec-subhead">OPSEC: defender evasion</div>
            <label>User-agent policy
              <select className="input" value={plan.userAgentPolicy} onChange={(e) => setPlan({ ...plan, userAgentPolicy: e.target.value as PlanForm["userAgentPolicy"] })}>
                <option value="default">Default: tool's own user-agent</option>
                <option value="mimic-admin">Mimic admin: match the client's browser string</option>
                <option value="custom">Custom string</option>
              </select>
            </label>
            {plan.userAgentPolicy === "custom" && (
              <label>Custom user-agent<input className="input mono" value={plan.customUserAgent} onChange={(e) => setPlan({ ...plan, customUserAgent: e.target.value })} /></label>
            )}
            <label className="opsec-check-row">
              <input type="checkbox" checked={plan.jitterEnabled} onChange={(e) => setPlan({ ...plan, jitterEnabled: e.target.checked })} />
              Jitter on request timing
            </label>
            {plan.jitterEnabled && (
              <>
                <div className="opsec-inline-fields">
                  <label>Min ms<input className="input mono" type="number" min={0} style={{width: "5rem"}} value={plan.jitterMinMs} onChange={(e) => setPlan({ ...plan, jitterMinMs: Number(e.target.value) })} /></label>
                  <label>Max ms<input className="input mono" type="number" min={0} style={{width: "5rem"}} value={plan.jitterMaxMs} onChange={(e) => setPlan({ ...plan, jitterMaxMs: Number(e.target.value) })} /></label>
                </div>
                <label>Tempo profile
                  <select className="input" value={plan.tempoProfile} onChange={(e) => setPlan({ ...plan, tempoProfile: e.target.value as PlanForm["tempoProfile"] })}>
                    <option value="normal">Normal: requests at any time</option>
                    <option value="office-hours">Office hours: activity only during business hours</option>
                    <option value="slow-drip">Slow drip: minimal, spaced activity</option>
                  </select>
                </label>
              </>
            )}
            <label className="opsec-check-row">
              <input type="checkbox" checked={plan.defenderMonitoring} onChange={(e) => setPlan({ ...plan, defenderMonitoring: e.target.checked })} />
              Defender monitoring (watch for block pages, disabled accounts, IP bans)
            </label>
            <div className="opsec-form-actions">
              {review?.plan && <button className="btn btn-sm" onClick={() => setEditingPlan(false)}>Cancel</button>}
              <button className="btn btn-sm btn-primary" disabled={busy || !canDecide} onClick={savePlan}>Save plan and discover</button>
            </div>
            <div className="muted small">Changing the noise profile changes the signed firewall policy, so the approver will review a new hash.</div>
          </div>
        )}

        {(review?.findings.length ?? 0) > 0 && (
          <>
            <div className="kpi-strip" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(130px, 1fr))", marginTop: 12 }}>
              <KpiTile label="Not found" value={countOf("clear")} caption="checks that passed" tone="emerald" href={to({ outcome: "clear" })} active={outcomeSel === "clear"} />
              <KpiTile label="Risk found" value={countOf("found")} caption="untreated" tone={countOf("found") > 0 ? "red" : "emerald"} href={to({ outcome: "found" })} active={outcomeSel === "found"} />
              <KpiTile label="Treated" value={countOf("treated")} caption="in place or accepted" tone="cyan" href={to({ outcome: "treated" })} active={outcomeSel === "treated"} />
            </div>
            <FilterChips chips={chips} clearHref={links.to("opsec")} />
            <div className="opsec-subhead">
              Discovery results
              {review?.checkedAt && <span className="muted small"> - {new Date(review.checkedAt).toLocaleString()}</span>}
            </div>
            <div className="table-wrap">
            <table className="data-table opsec-results">
              <tbody>
                {review!.findings.filter(keep).length === 0 && <tr><td className="empty-row">No results match this filter.</td></tr>}
                {review!.findings.filter(keep).map((f) => {
                  const o = outcome(f);
                  return (
                    <tr key={f.id}>
                      <td className="nowrap"><StatusIcon f={f} /></td>
                      <td>{f.title}</td>
                      <td className="nowrap"><a className={`pill pill-xs ${f.severity === "high" ? "pill-red" : f.severity === "medium" ? "pill-amber" : "pill-slate"}`} href={to({ severity: f.severity })}>{f.severity}</a></td>
                      <td className="nowrap"><a className={`pill pill-xs ${o.cls}`} href={to({ outcome: outcomeKey(f) })}>{o.label}</a></td>
                      <td className="small muted">{f.status === "pass" ? f.detail : f.evidence}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
            </div>
          </>
        )}
      </div>

      <div className="panel">
        <div className="panel-head">
          <h3>2. Risk treatment development</h3>
          <div className="opsec-actions">
            <button className="btn btn-sm" disabled={busy || !canDecide || !llmConfigured || open.length === 0} title={llmConfigured ? "Draft treatments for untreated risks" : "LiteLLM is not configured for this control plane"} onClick={suggest}>
              <Sparkles size={12} /> Draft treatments with LLM
            </button>
          </div>
        </div>
        <p className="muted small opsec-lead">For each risk found, put a treatment in place, or accept the risk with a reason. LLM drafts are suggestions only: nothing is applied until you record it.</p>
        {found.length === 0 && <Empty>{review?.plan ? "No risks found: nothing to treat." : "Run discovery first."}</Empty>}
        <ul className="opsec-findings">
          {found.filter(keep).map((f) => {
            const d = drafts[f.id] ?? { text: "", source: "operator" as const };
            const setDraft = (text: string, source: "llm" | "operator") => setDrafts((p) => ({ ...p, [f.id]: { text, source } }));
            return (
              <li key={f.id} className={`opsec-finding ${resolvedOk(f) ? "is-ok" : `is-${f.status}`}`}>
                <div className="opsec-finding-head">
                  <StatusIcon f={f} />
                  <b>{f.title}</b>
                  <span className={`pill pill-xs ${f.severity === "high" ? "pill-red" : f.severity === "medium" ? "pill-amber" : "pill-slate"}`}>{f.severity}</span>
                </div>
                <div className="opsec-detail">{f.detail}</div>
                <div className="mono small muted">{f.evidence}</div>

                {f.resolution && (
                  <div className="opsec-resolution">
                    <span className={`pill pill-xs ${f.resolution.kind === "accepted" ? "pill-amber" : f.resolution.applied ? "pill-emerald" : "pill-slate"}`}>
                      {f.resolution.kind === "accepted" ? "Risk accepted" : f.resolution.applied ? "Treatment in place" : "Treatment planned"}
                    </span>
                    {f.resolution.source === "llm" && <span className="pill pill-xs pill-slate">LLM draft</span>}
                    <span>{f.resolution.text}</span>
                    <span className="muted small"> by <UserLink name={f.resolution.by} /></span>
                    {canDecide && (
                      <span className="opsec-inline-actions">
                        {f.resolution.kind === "control" && !f.resolution.applied && <button className="btn btn-sm" disabled={busy} onClick={() => markApplied(f)}><Check size={12} /> Treatment is in place</button>}
                        <button className="btn btn-sm btn-ghost-danger" disabled={busy} onClick={() => resolve(f, "clear")}>Reopen</button>
                      </span>
                    )}
                  </div>
                )}

                {!f.resolution && (
                  <div className="opsec-resolve">
                    {(f.draftedControls.length > 0 || f.suggestedControls.length > 0) && (
                      <div className="opsec-suggestions">
                        {f.draftedControls.map((c) => (
                          <button key={`d-${c}`} className="opsec-chip llm" disabled={!canDecide} onClick={() => setDraft(c, "llm")} title="LLM-drafted treatment: click to use, then edit"><Sparkles size={11} /> {c}</button>
                        ))}
                        {f.suggestedControls.map((c) => (
                          <button key={`s-${c}`} className="opsec-chip" disabled={!canDecide} onClick={() => setDraft(c, "operator")}>{c}</button>
                        ))}
                      </div>
                    )}
                    <textarea
                      className="input"
                      rows={2}
                      placeholder="Describe the treatment, or why the risk is acceptable"
                      value={d.text}
                      disabled={!canDecide || busy}
                      aria-label={`Treatment for ${f.title}`}
                      onChange={(e) => setDraft(e.target.value, d.source)}
                    />
                    <div className="opsec-inline-actions">
                      <button className="btn btn-sm" disabled={!canDecide || busy || d.text.trim().length < 10} onClick={() => resolve(f, "control", false)}>Record treatment (planned)</button>
                      <button className="btn btn-sm btn-primary" disabled={!canDecide || busy || d.text.trim().length < 10} onClick={() => resolve(f, "control", true)}>Treatment is in place</button>
                      <button className="btn btn-sm btn-ghost-danger" disabled={!canDecide || busy || d.text.trim().length < 10} onClick={() => resolve(f, "accepted")}>Accept risk</button>
                    </div>
                  </div>
                )}
              </li>
            );
          })}
        </ul>
      </div>
    </section>
  );
}
