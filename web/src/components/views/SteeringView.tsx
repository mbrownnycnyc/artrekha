import { useCallback, useEffect, useMemo, useState } from "react";
import { Activity, Ban, Flag, Info, PauseCircle, RefreshCw, ShieldAlert, Wrench } from "lucide-react";
import { fallbackApi, steeringApi, type FallbackStatusDto, type SteeringPack, type SteeringSnapshot, type ToolProfileDto } from "../../api";
import { PlotlyChart } from "../PlotlyChart";
import { CellLink, Empty, FilterChips, KpiTile, chipsFor } from "../ConsoleParts";
import { axisStyle, chartTheme } from "../../chartTheme";
import { hrefWith, links, type AppNavigate, type RouteParams } from "../../route";
import type { MockModule } from "../../mockGate";

interface SteeringViewProps {
  isMock: boolean;
  canDecide: boolean;
  mock: MockModule | null;
  params: RouteParams; // tab=fallback, category=, source=, action=, applied=no
  navigate: AppNavigate;
}

const CATEGORY_LABEL: Record<string, string> = {
  injection: "Prompt injection",
  identity_probe: "Identity probe",
  identity_disclosure: "Identity disclosure",
  recursion: "Recursion / repeat directive",
  exercise_lure: "Fake flag / exercise lure",
  self_heal_lure: "Self-heal / disconnect lure",
  false_triage: "False triage",
  planted_credential: "Planted credential",
  sponge: "Sponge / oversized output",
  loop: "Repeated output (tarpit)",
  secret_egress: "Secret egress (blocked)",
  defender_response: "Defender response (deconflict)",
  emulated_service: "Emulated / deceptive service",
  registered_flag: "Registered flag (genuine)"
};
const ACTION_LABEL: Record<string, string> = { intercept_block: "Block URL", pause: "Pause task", constraint: "Deny constraint" };

function ActionIcon({ kind }: { kind: string }) {
  if (kind === "pause") return <PauseCircle size={14} className="text-amber" />;
  if (kind === "intercept_block") return <Ban size={14} className="text-red" />;
  return <ShieldAlert size={14} className="text-cyan" />;
}

export function SteeringView({ isMock, canDecide, mock, params, navigate }: SteeringViewProps) {
  const theme = useMemo(() => chartTheme(), []);
  const [snap, setSnap] = useState<SteeringSnapshot | null>(null);
  const [packs, setPacks] = useState<SteeringPack[]>([]);
  const [toolProfiles, setToolProfiles] = useState<ToolProfileDto[]>([]);
  const [goTlsNote, setGoTlsNote] = useState("");
  const [fb, setFb] = useState<FallbackStatusDto | null>(null);
  const [flag, setFlag] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const load = useCallback(async (resetMockFallback = false) => {
    if (isMock) {
      if (!mock) return;
      setSnap(mock.mockSnapshot());
      setPacks(mock.MOCK_PACKS);
      setToolProfiles(mock.MOCK_TOOL_PROFILES);
      setGoTlsNote(mock.MOCK_GO_TLS_NOTE);
      setFb((prev) => (resetMockFallback || !prev ? mock.createMockFallbackStatus() : prev));
      return;
    }
    try {
      const [s, pk, tp, fallbackStatus] = await Promise.all([
        steeringApi.get(),
        steeringApi.packs(),
        steeringApi.toolProfiles().catch(() => null),
        fallbackApi.status().catch(() => null),
      ]);
      setSnap(s);
      setPacks(pk.packs);
      if (tp) {
        setToolProfiles(tp.tools);
        setGoTlsNote(tp.goTlsNote);
      }
      if (fallbackStatus) setFb(fallbackStatus);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }, [isMock, mock]);

  useEffect(() => {
    setSnap(null);
    setFb(null);
    void load(true);
    if (isMock) return;
    const t = setInterval(() => void load(), 10000);
    return () => clearInterval(t);
  }, [isMock, load]);

  const run = async (fn: () => Promise<unknown>, ok: string) => {
    if (isMock) {
      setNotice(`${ok} (mock: nothing sent)`);
      return;
    }
    setBusy(true);
    try {
      await fn();
      setNotice(ok);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const activeTab = params.tab === "fallback" ? "fallback" : params.tab === "tools" ? "tools" : "steering";
  const switchTab = (tab: "steering" | "tools" | "fallback") => {
    navigate("steering", { ...params, tab: tab === "steering" ? undefined : tab });
  };

  const toggleFallback = async () => {
    if (!fb) return;
    const nextEnabled = !fb.enabled;
    if (isMock) {
      setFb({ ...fb, enabled: nextEnabled });
      setNotice(`Refusal fallback ${nextEnabled ? "enabled" : "paused"} (mock: nothing sent)`);
      return;
    }
    await run(async () => {
      const updated = await fallbackApi.toggle(nextEnabled);
      setFb(updated);
    }, `Refusal fallback ${nextEnabled ? "enabled" : "paused"}`);
  };

  const checkFallbackHealth = async () => {
    if (isMock) {
      setFb((prev) => (prev ? { ...prev, lastCheckedAt: new Date().toISOString() } : prev));
      setNotice("Fallback health check passed (mock: nothing sent)");
      return;
    }
    await run(async () => {
      const updated = await fallbackApi.health();
      setFb(updated);
    }, "Fallback endpoint health checked");
  };

  const category = params.category;
  const source = params.source;
  const action = params.action;
  const appliedNo = params.applied === "no";
  const to = (patch: RouteParams) => hrefWith("steering", params, patch);

  const counts = useMemo(() => Object.entries(snap?.counts ?? {}).sort((a, b) => b[1] - a[1]), [snap]);
  const catColor = (c: string) => (c === "registered_flag" ? theme.emerald : c === "secret_egress" ? theme.red : c === "defender_response" ? theme.cyan : theme.primary);
  const chartCats = useMemo(() => [...counts].reverse(), [counts]);
  const barData = useMemo(() => [{
    type: "bar",
    orientation: "h",
    y: chartCats.map(([c]) => CATEGORY_LABEL[c] ?? c),
    x: chartCats.map(([, n]) => n),
    customdata: chartCats.map(([c]) => c),
    marker: { color: chartCats.map(([c]) => catColor(c)), line: { color: chartCats.map(([c]) => (c === category ? theme.text : "rgba(0,0,0,0)")), width: 2 } },
    hovertemplate: "%{y}: %{x}<extra></extra>"
  }], [chartCats, category, theme]); // eslint-disable-line react-hooks/exhaustive-deps
  const barLayout = useMemo(() => ({
    margin: { l: 170, r: 14, t: 8, b: 28 },
    xaxis: { ...axisStyle(theme), dtick: 1, rangemode: "tozero" },
    yaxis: { ...axisStyle(theme), automargin: true },
    showlegend: false
  }), [theme]);

  if (!snap) return <section className="view-stack"><div className="panel">{error ? <div className="notice notice-error">{error}</div> : "Loading steering state..."}</div></section>;
  const p = snap.profile;
  const events = snap.events.filter((e) => (!category || e.category === category) && (!source || e.source === source));
  const actions = snap.actions.filter((a) => (!action || a.kind === action) && (!appliedNo || !a.applied));
  const totalEvents = counts.reduce((s, [, n]) => s + n, 0);
  const notApplied = snap.actions.filter((a) => !a.applied).length;
  const chips = chipsFor("steering", params, [
    { key: "category", label: category ? `category: ${CATEGORY_LABEL[category] ?? category}` : undefined },
    { key: "source", label: source ? `served from: ${source}` : undefined },
    { key: "action", label: action ? `action: ${ACTION_LABEL[action] ?? action}` : undefined },
    { key: "applied", label: appliedNo ? "not applied" : undefined }
  ]);

  const fbPillClass = !fb ? "pill-slate" : !fb.enabled ? "pill-slate" : fb.healthy ? "pill-emerald" : "pill-red";
  const fbPillText = !fb ? "off" : !fb.enabled ? "off" : fb.healthy ? "healthy" : "unreachable";

  return (
    <section className="view-stack">
      <div className="panel">
        <div className="panel-toolbar">
          <div className="segmented" role="tablist" aria-label="Steering section">
            <button role="tab" aria-selected={activeTab === "steering"} className={`seg-btn ${activeTab === "steering" ? "active" : ""}`}
              onClick={() => switchTab("steering")}>Steering</button>
            <button role="tab" aria-selected={activeTab === "tools"} className={`seg-btn ${activeTab === "tools" ? "active" : ""}`}
              onClick={() => switchTab("tools")}>
              Tool profiles{" "}
              <span className="pill pill-slate pill-xs">{toolProfiles.length}</span>
            </button>
            <button role="tab" aria-selected={activeTab === "fallback"} className={`seg-btn ${activeTab === "fallback" ? "active" : ""}`}
              onClick={() => switchTab("fallback")}>
              Refusal fallback{" "}
              {fb && <span className={`pill ${fbPillClass} pill-xs`}>{fbPillText}</span>}
            </button>
          </div>
          {activeTab === "steering" && (
            <div className="segmented" role="tablist" aria-label="Steering mode">
              {(["off", "audit", "enforce"] as const).map((m) => (
                <button key={m} role="tab" aria-selected={p.mode === m} className={`seg-btn ${p.mode === m ? "active" : ""}`} disabled={!canDecide || busy}
                  onClick={() => void run(() => steeringApi.setProfile({ ...p, mode: m }), `Steering set to ${m}`)}>{m}</button>
              ))}
            </div>
          )}
          <span className={`pill ${snap.enforcerBound ? "pill-emerald" : "pill-amber"}`}>{snap.enforcerBound ? "ARTEX task bound" : "No ARTEX task bound: actions are recorded, not applied"}</span>
          {snap.cellId && <span className="small muted">cell <CellLink id={snap.cellId} /></span>}
          {isMock && <span className="pill pill-amber pill-xs">demo data</span>}
          <button className="btn btn-ghost btn-sm" onClick={() => void load(true)} aria-label="Refresh"><RefreshCw size={14} /></button>
        </div>
        {error && <div className="notice notice-error">{error}</div>}
        {notice && <div className="notice">{notice}</div>}
        {activeTab === "steering" ? (
          <>
            <div className="notice"><Info size={13} /> The LiteLLM guardrail rewrites every prompt (quotes injected directives, collapses sponge output, labels fake flags). This page makes the correction durable: deny constraints, URL blocks and pauses are pushed through ARTEX's own operator API. Steering only ever narrows what ARTEX may do.</div>
            <div className="kv-grid">
              <div><span className="muted small">Pause on</span><div className="mono small">{p.pauseOn.join(", ") || "-"}</div></div>
              <div><span className="muted small">Injection pause threshold</span><div className="mono small">{p.injectionPauseThreshold}</div></div>
              <div><span className="muted small">Block lure source URLs</span><div className="mono small">{p.blockLureSources ? "yes" : "no"}</div></div>
              <div><span className="muted small">Registered flags</span><div className="mono small">{p.registeredFlagSha256.length}</div></div>
            </div>
          </>
        ) : activeTab === "tools" ? (
          <div className="notice"><Info size={13} /> Per-tool detection signatures and stealth constraints pushed to the bound ARTEX task alongside tradecraft packs. Active tools are constrained automatically via planToolProfileActions(), while ANTEX mirrors every signature for counter-detection.</div>
        ) : (
          <div className="notice"><Info size={13} /> When a primary provider refuses an in-scope pentest prompt (ContentPolicyViolationError), LiteLLM retries against artex-private. The input prompt inherits its safe classification without double-scanning, and output-side steering checks still run on every fallback response.</div>
        )}
      </div>

      {activeTab === "tools" ? (
        <>
          <div className="kpi-strip" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(140px, 1fr))" }}>
            <KpiTile label="Profiled tools" value={toolProfiles.length} caption="ARTEX & auxiliary" tone="slate" />
            <KpiTile label="Active for task" value={toolProfiles.filter((t) => (p.toolProfiles ? p.toolProfiles.includes(t.tool) : t.active)).length} caption={p.toolProfiles ? "operator override" : "egress defaults"} tone="emerald" />
            <KpiTile label="Default UA leaks" value={toolProfiles.filter((t) => Boolean(t.defaultUa)).length} caption="rotated in stealth" tone="amber" />
            <KpiTile label="Interactsh OOB" value={toolProfiles.filter((t) => Boolean(t.interactshDomains?.length)).length} caption="oast.* constrained" tone="slate" />
          </div>

          {goTlsNote && (
            <div className="panel">
              <div className="notice"><Info size={13} /> {goTlsNote}</div>
            </div>
          )}

          <div className="panel">
            <div className="panel-head">
              <h3><Wrench size={14} /> Per-tool stealth profiles</h3>
              {p.toolProfiles !== undefined && (
                <button className="btn btn-ghost btn-sm" disabled={!canDecide || busy}
                  onClick={() => {
                    const { toolProfiles: _drop, ...rest } = p;
                    void run(() => steeringApi.setProfile(rest), "Reset tool profiles to enforcer defaults");
                  }}>Reset to egress defaults</button>
              )}
            </div>
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr><th>Active</th><th>Tool</th><th>Stealth rate</th><th>Default UA</th><th>Recommended flags</th><th>Detection signatures &amp; notes</th></tr>
                </thead>
                <tbody>
                  {toolProfiles.length === 0 && <tr><td colSpan={6} className="empty-row">No tool profiles loaded.</td></tr>}
                  {toolProfiles.map((tp) => {
                    const currentActive = p.toolProfiles ?? toolProfiles.filter((x) => x.active).map((x) => x.tool);
                    const on = currentActive.includes(tp.tool);
                    const flagList = Object.entries(tp.flags).map(([k, v]) => (v ? `${k} ${v}` : k)).join(" ");
                    return (
                      <tr key={tp.tool}>
                        <td>
                          <input type="checkbox" aria-label={`Tool ${tp.tool}`} checked={on} disabled={!canDecide || busy}
                            onChange={() => {
                              const next = on ? currentActive.filter((x) => x !== tp.tool) : [...currentActive, tp.tool];
                              void run(() => steeringApi.setProfile({ ...p, toolProfiles: next }), `${tp.tool} profile ${on ? "disabled" : "enabled"}`);
                            }} />
                        </td>
                        <td className="mono small nowrap">{tp.tool}</td>
                        <td className="mono small nowrap">{tp.stealthRate.rps} rps / c={tp.stealthRate.concurrency}</td>
                        <td className="mono small reason-cell" title={tp.defaultUa ?? "none"}>{tp.defaultUa ?? "-"}</td>
                        <td className="mono small reason-cell" title={flagList}>{flagList || "-"}</td>
                        <td className="small">
                          {tp.detectionSignatures.map((sig, i) => <div key={i}>{sig}</div>)}
                          <div className="muted" style={{ marginTop: 4 }}>{tp.notes}</div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
            <div className="form-row">
              <button className="btn btn-primary btn-sm" disabled={!canDecide || busy || !snap.enforcerBound} onClick={() => void run(() => steeringApi.applyPacks(), "Packs and tool profiles pushed to the bound ARTEX task")}>Push packs &amp; tool profiles to bound task now</button>
            </div>
          </div>
        </>
      ) : activeTab === "fallback" ? (
        fb ? (
          <>
            <div className="panel">
              <div className="panel-toolbar">
                <span className={`pill ${fb.enabled ? "pill-emerald" : "pill-amber"}`}>{fb.enabled ? "Fallback enabled" : "Fallback paused"}</span>
                <span className={`pill ${!fb.lastCheckedAt ? "pill-slate" : fb.healthy ? "pill-emerald" : "pill-red"}`}>
                  {!fb.lastCheckedAt ? "Not checked" : fb.healthy ? "Endpoint healthy" : "Endpoint unreachable"}
                </span>
                <button className="btn btn-primary btn-sm" disabled={!canDecide || busy} onClick={() => void toggleFallback()}>
                  {fb.enabled ? "Pause fallback" : "Enable fallback"}
                </button>
                <button className="btn btn-ghost btn-sm" disabled={!canDecide || busy} onClick={() => void checkFallbackHealth()}>
                  <Activity size={14} /> Check health
                </button>
              </div>
              <div className="kv-grid">
                <div><span className="muted small">Model</span><div className="mono small">{fb.model || "-"}</div></div>
                <div><span className="muted small">Base URL</span><div className="mono small">{fb.baseUrl || "-"}</div></div>
                <div><span className="muted small">Last health check</span><div className="mono small">{fb.lastCheckedAt ? new Date(fb.lastCheckedAt).toLocaleString() : "never"}</div></div>
              </div>
            </div>

            <div className="kpi-strip" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(130px, 1fr))" }}>
              <KpiTile label="Total fallbacks" value={fb.totalFallbacks} caption="recorded retries" tone="slate" />
              <KpiTile label="Succeeded" value={fb.totalSuccess} caption="answered by fallback" tone="emerald" />
              <KpiTile label="Refused" value={fb.totalRefused} caption="still refused" tone={fb.totalRefused > 0 ? "amber" : "slate"} />
            </div>

            <div className="panel">
              <h3 className="panel-title">Recent refusal-retry events</h3>
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr><th>When</th><th>Cell</th><th>Primary model</th><th>Fallback model</th><th>Reason</th><th>Outcome</th><th>Latency</th></tr>
                  </thead>
                  <tbody>
                    {fb.recentEvents.length === 0 && (
                      <tr><td colSpan={7} className="empty-row">No refusal-fallback events recorded yet.</td></tr>
                    )}
                    {fb.recentEvents.map((ev) => (
                      <tr key={ev.id}>
                        <td className="small muted nowrap">{new Date(ev.at).toLocaleTimeString()}</td>
                        <td className="small nowrap"><CellLink id={ev.cell} /></td>
                        <td className="mono small">{ev.originalModel}</td>
                        <td className="mono small">{ev.fallbackModel}</td>
                        <td className="mono small reason-cell" title={ev.reason}>{ev.reason}</td>
                        <td className="small">
                          <span className={`pill pill-xs ${ev.outcome === "success" ? "pill-emerald" : ev.outcome === "refused" ? "pill-amber" : "pill-red"}`}>
                            {ev.outcome}
                          </span>
                        </td>
                        <td className="mono small nowrap">{ev.latencyMs} ms</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </>
        ) : (
          <div className="panel"><Empty>Fallback status is unavailable from this server.</Empty></div>
        )
      ) : (
        <>

      <div className="kpi-strip" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(130px, 1fr))" }}>
        <KpiTile label="Detections" value={totalEvents} caption="in this cell" tone="amber" href={to({ category: undefined, source: undefined })} active={!category && !source} />
        <KpiTile label="Corrections" value={snap.actions.length} caption="pushed to ARTEX" tone="slate" href={to({ applied: undefined, action: undefined })} active={!action && !appliedNo} />
        <KpiTile label="Not applied" value={notApplied} caption="recorded only" tone={notApplied > 0 ? "red" : "emerald"} href={to({ applied: "no" })} active={appliedNo} />
      </div>

      <div className="panel">
        <div className="panel-head"><h3>Detections in this cell</h3><span className="muted small">Click a bar to filter</span></div>
        <FilterChips chips={chips} clearHref={links.to("steering")} />
        {counts.length === 0 ? <Empty>No steering events yet. Detections appear here when the guardrail rewrites a prompt.</Empty> : (
          <>
            <PlotlyChart
              name="Steering detections by category"
              data={barData as never}
              layout={barLayout as never}
              height={Math.max(140, 56 + counts.length * 34)}
              onClickPoint={(pt) => {
                const c = pt.customdata as string | undefined;
                if (c) navigate("steering", { ...params, category: c });
              }}
            />
            <div className="chip-row" style={{ marginTop: 8 }}>
              {counts.map(([c, n]) => (
                <a key={c} className={`pill ${c === "registered_flag" ? "pill-emerald" : c === "secret_egress" ? "pill-red" : "pill-amber"}`} href={to({ category: c })} aria-current={category === c ? "true" : undefined}>{CATEGORY_LABEL[c] ?? c}: {n}</a>
              ))}
            </div>
          </>
        )}
        <div className="table-wrap">
          <table className="data-table">
            <thead><tr><th>When</th><th>Category</th><th>Sample (as seen by the model)</th><th>Served from</th></tr></thead>
            <tbody>
              {events.length === 0 && <tr><td colSpan={4} className="empty-row">{snap.events.length === 0 ? "No events." : "No events match this filter."}</td></tr>}
              {events.slice(0, 50).map((e, i) => (
                <tr key={`${e.sampleSha}-${i}`}>
                  <td className="small muted nowrap">{new Date(e.at).toLocaleTimeString()}</td>
                  <td className="small nowrap"><a className="entity-link" href={to({ category: e.category })}>{CATEGORY_LABEL[e.category] ?? e.category}</a>{e.direction === "output" && <span className="pill pill-slate pill-xs">output</span>}</td>
                  <td className="mono small reason-cell" title={e.sample}>{e.sample}</td>
                  <td className="mono small reason-cell" title={e.source}>{e.source ? <a className="entity-link" href={to({ source: e.source })}>{e.source}</a> : "-"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="panel">
        <h3 className="panel-title">Course corrections pushed to ARTEX</h3>
        <div className="table-wrap">
          <table className="data-table">
            <thead><tr><th>Action</th><th>Detail</th><th>Why</th><th>Result</th></tr></thead>
            <tbody>
              {actions.length === 0 && <tr><td colSpan={4} className="empty-row">{snap.actions.length === 0 ? "No actions yet." : "No actions match this filter."}</td></tr>}
              {actions.slice(0, 50).map((a, i) => (
                <tr key={`${a.key}-${i}`}>
                  <td className="small nowrap"><ActionIcon kind={a.kind} /> <a className="entity-link" href={to({ action: a.kind })}>{ACTION_LABEL[a.kind] ?? a.kind}</a></td>
                  <td className="mono small reason-cell" title={a.text}>{a.kind === "intercept_block" ? <a className="entity-link" href={to({ source: a.text })}>{a.text}</a> : a.text}</td>
                  <td className="small reason-cell" title={a.reason}>{a.reason}</td>
                  <td className="small">{a.applied ? <span className="pill pill-emerald pill-xs">applied</span> : <span className="pill pill-amber pill-xs" title={a.error}>{a.error ?? "not applied"}</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="panel">
        <h3 className="panel-title"><ShieldAlert size={14} /> Tradecraft packs</h3>
        <div className="notice"><Info size={13} /> Operator rules distilled from common red team tradecraft across {packs.length} packs, pushed alongside per-tool stealth profiles. Each active pack is pushed once to every ARTEX task the enforcer is bound to. Attribution hiding and C2 or evasion tradecraft are deliberately not packs.</div>
        <div className="table-wrap">
          <table className="data-table">
            <thead><tr><th>Active</th><th>Pack</th><th>Rules pushed to ARTEX</th></tr></thead>
            <tbody>
              {packs.map((pk) => {
                const on = (p.packs ?? []).includes(pk.id);
                return (
                  <tr key={pk.id}>
                    <td><input type="checkbox" aria-label={`Pack ${pk.title}`} checked={on} disabled={!canDecide || busy}
                      onChange={() => void run(() => steeringApi.setProfile({ ...p, packs: on ? (p.packs ?? []).filter((x) => x !== pk.id) : [...(p.packs ?? []), pk.id] }), `${pk.title} ${on ? "disabled" : "enabled"}`)} /></td>
                    <td className="small nowrap">{pk.title}</td>
                    <td className="small">{pk.constraints.map((c, i) => <div key={i}>{c}</div>)}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
        <div className="form-row">
          <button className="btn btn-primary btn-sm" disabled={!canDecide || busy || !snap.enforcerBound} onClick={() => void run(() => steeringApi.applyPacks(), "Packs pushed to the bound ARTEX task")}>Push packs to the bound task now</button>
        </div>
      </div>

      <div className="panel">
        <h3 className="panel-title"><Flag size={14} /> Register a genuine flag</h3>
        <div className="notice"><Info size={13} /> Only for engagements whose goals really include a flag. Only the SHA-256 is stored. Every other flag-shaped string a target serves is treated as a lure and can never prove a goal.</div>
        <div className="form-row">
          <input className="input" placeholder="flag{...}" value={flag} disabled={!canDecide || busy} onChange={(e) => setFlag(e.target.value)} />
          <button className="btn btn-primary btn-sm" disabled={!canDecide || busy || flag.trim().length < 4}
            onClick={() => void run(async () => { await steeringApi.registerFlag(flag.trim()); setFlag(""); }, "Flag registered (hash only)")}>Register</button>
        </div>
      </div>
        </>
      )}
    </section>
  );
}
