import { useEffect, useMemo, useState } from "react";
import { ArrowRight, ShieldAlert, ShieldCheck, Trash2 } from "lucide-react";
import type { FleetCellSummary, GateStatusCode } from "../../types";
import type { DestroyCellResult, ManagedCellInfo, ManagedCellsStatus } from "../../api";
import type { DrillView } from "../HeaderBar";
import { Modal } from "../Modal";
import { PlotlyChart } from "../PlotlyChart";
import { CellLink, ChartLegend, Empty, FilterChips, HashLink, Headline, KpiTile, PolicyLink, UserLink, type Chip, type Tone } from "../ConsoleParts";
import { axisStyle, chartTheme } from "../../chartTheme";
import { links, type AppNavigate, type RouteParams } from "../../route";

interface CellsViewProps {
  cells: FleetCellSummary[];
  params: RouteParams; // cell=<id> opens one cell; state= and policy= filter the list
  isMock: boolean;
  managedCells?: ManagedCellsStatus | null;
  canDestroy?: boolean;
  onDestroyCell?: (
    cellId: string,
    payload: { confirmCellId: string; removeVolumes?: boolean }
  ) => Promise<DestroyCellResult>;
  onNavigate: (view: DrillView) => void;
  navigate: AppNavigate;
}

export type CellStateKey = "testing" | "signature" | "locked" | "unreachable";

// One label per cell that answers "is this cell safe, and does it need me?"
export function cellState(c: FleetCellSummary): { key: CellStateKey; label: string; tone: "emerald" | "amber" | "red" | "slate" } {
  if (!c.reachable) return { key: "unreachable", label: "Unreachable", tone: "slate" };
  if (c.gateway && c.gateway.state !== "ENFORCING") return { key: "locked", label: "Fail-closed", tone: "red" };
  if (c.gateStatus?.g3 === "PENDING_SIGNOFF") return { key: "signature", label: "Needs signature", tone: "amber" };
  if (c.policy?.status === "ENFORCING") return { key: "testing", label: "Testing", tone: "emerald" };
  return { key: "locked", label: "Locked down", tone: "red" };
}

const STATE_LABEL: Record<CellStateKey, string> = { testing: "Testing", signature: "Needs signature", locked: "Locked down", unreachable: "Unreachable" };

function minutesLeft(expiresAt: string | null | undefined, nowMs: number): number | null {
  if (!expiresAt) return null;
  return Math.max(0, Math.round((Date.parse(expiresAt) - nowMs) / 60000));
}
function fmtMin(min: number | null): string {
  if (min === null) return "-";
  return min >= 60 ? `${Math.floor(min / 60)}h ${String(min % 60).padStart(2, "0")}m` : `${min}m`;
}

const GATE_TONE: Record<GateStatusCode, string> = { PASS: "pill-emerald", WARN: "pill-amber", BLOCKED: "pill-red", PENDING_SIGNOFF: "pill-amber", IDLE: "pill-slate" };

export function CellsView({ cells, params, isMock, managedCells, canDestroy = false, onDestroyCell, onNavigate, navigate }: CellsViewProps) {
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [destroyTarget, setDestroyTarget] = useState<ManagedCellInfo | null>(null);
  useEffect(() => {
    const t = window.setInterval(() => setNowMs(Date.now()), 30000);
    return () => window.clearInterval(t);
  }, []);

  const managedForDetail = managedCells?.cells.find((c) => c.cellId === params.cell) ?? null;

  return (
    <>
      {params.cell ? (
        <CellDetail
          cellId={params.cell}
          cell={cells.find((c) => c.cellId === params.cell) ?? null}
          managed={managedForDetail}
          canDestroy={canDestroy && Boolean(onDestroyCell)}
          onRequestDestroy={setDestroyTarget}
          nowMs={nowMs}
          isMock={isMock}
          onNavigate={onNavigate}
        />
      ) : (
        <CellsOverview
          cells={cells}
          params={params}
          nowMs={nowMs}
          isMock={isMock}
          managedCells={managedCells ?? null}
          canDestroy={canDestroy && Boolean(onDestroyCell)}
          onRequestDestroy={setDestroyTarget}
          navigate={navigate}
        />
      )}
      {onDestroyCell && (
        <DestroyCellModal
          target={destroyTarget}
          onClose={() => setDestroyTarget(null)}
          onDestroyCell={onDestroyCell}
        />
      )}
    </>
  );
}

function CellsOverview({
  cells,
  params,
  nowMs,
  isMock,
  managedCells,
  canDestroy,
  onRequestDestroy,
  navigate
}: {
  cells: FleetCellSummary[];
  params: RouteParams;
  nowMs: number;
  isMock: boolean;
  managedCells: ManagedCellsStatus | null;
  canDestroy: boolean;
  onRequestDestroy: (cell: ManagedCellInfo) => void;
  navigate: AppNavigate;
}) {
  const managedById = useMemo(
    () => new Map((managedCells?.cells ?? []).map((c) => [c.cellId, c])),
    [managedCells]
  );
  const destroyingSet = useMemo(() => new Set(managedCells?.destroying ?? []), [managedCells]);
  const theme = useMemo(() => chartTheme(), []);
  const stateFilter = params.state as CellStateKey | undefined;
  const policyFilter = params.policy;
  const rows = cells.filter((c) => (!stateFilter || cellState(c).key === stateFilter) && (!policyFilter || (c.policy?.sha256 ?? "").startsWith(policyFilter)));
  const count = (k: CellStateKey) => cells.filter((c) => cellState(c).key === k).length;
  const newTargets = cells.reduce((n, c) => n + (c.pendingCandidates ?? 0), 0);
  const drift = cells.reduce((n, c) => n + (c.enforcer?.driftRows.length ?? 0), 0);
  const needAttention = count("signature") + count("locked") + count("unreachable");

  const chips: Chip[] = [];
  if (stateFilter) chips.push({ key: "state", label: `state: ${STATE_LABEL[stateFilter] ?? stateFilter}`, removeHref: links.to("cells", { policy: policyFilter }) });
  if (policyFilter) chips.push({ key: "policy", label: `policy: ${policyFilter}`, removeHref: links.to("cells", { state: stateFilter }) });

  const lanes = useMemo(() => cells.map((c) => c.cellId).sort().reverse(), [cells]);
  const openWork = useMemo(() => {
    const by = (pick: (c: FleetCellSummary) => number) => lanes.map((id) => pick(cells.find((c) => c.cellId === id)!));
    const bar = (name: string, color: string, vals: number[]) => ({ type: "bar", orientation: "h", name, y: lanes, x: vals, marker: { color }, width: 0.55, hovertemplate: `<b>%{y}</b><br>${name}: %{x}<extra></extra>` });
    return [
      bar("New targets", theme.amber, by((c) => c.pendingCandidates ?? 0)),
      bar("Scope drift", theme.red, by((c) => c.enforcer?.driftRows.length ?? 0)),
      bar("Operation risks", theme.cyan, by((c) => Math.max(0, c.opsec?.open ?? 0)))
    ];
  }, [cells, lanes, theme]);
  const timeLeft = useMemo(() => {
    const live = lanes.filter((id) => cells.find((c) => c.cellId === id)?.policy?.status === "ENFORCING");
    const mins = live.map((id) => minutesLeft(cells.find((c) => c.cellId === id)?.policy?.expiresAt, nowMs) ?? 0);
    return {
      has: live.length > 0,
      data: [{ type: "bar", orientation: "h", y: live, x: mins, width: 0.55, text: mins.map(fmtMin), textposition: "outside", cliponaxis: false, marker: { color: mins.map((m) => (m < 30 ? theme.amber : theme.emerald)) }, hovertemplate: "<b>%{y}</b><br>%{text} left on the signed scope<extra></extra>" }]
    };
  }, [cells, lanes, nowMs, theme]);
  const barLayout = useMemo(() => ({
    barmode: "stack",
    showlegend: false,
    margin: { l: 72, r: 40, t: 8, b: 30 },
    xaxis: { ...axisStyle(theme), rangemode: "tozero" },
    yaxis: { ...axisStyle(theme), type: "category", categoryorder: "array", categoryarray: lanes, tickfont: { family: "JetBrains Mono, monospace", size: 12, color: theme.textSecondary } },
    hovermode: "closest"
  }), [lanes, theme]);
  const timeLayout = useMemo(() => ({ ...barLayout, xaxis: { ...axisStyle(theme), rangemode: "tozero", title: { text: "minutes", font: { size: 11, color: theme.muted } } } }), [barLayout, theme]);
  const h = 60 + lanes.length * 44;
  const openCell = (p: { y?: number | string }) => { if (p.y !== undefined) navigate("cells", { cell: String(p.y) }); };

  return (
    <section className="view-stack home">
      <Headline
        main={<><span className="text-emerald">{count("testing")}</span> of {cells.length} cells are testing. {needAttention > 0 ? <span className="text-amber">{needAttention} need{needAttention > 1 ? "" : "s"} a look.</span> : <span className="muted">All cells are in order.</span>}</>}
        sub={<>Click a tile to filter, click a bar to open that cell.{isMock && <span className="pill pill-amber pill-xs">demo data</span>}</>}
      />
      <div className="kpi-strip">
        <KpiTile label="Testing" value={count("testing")} caption="running a signed scope" tone="emerald" href={links.to("cells", { state: "testing", policy: policyFilter })} active={stateFilter === "testing"} />
        <KpiTile label="Needs signature" value={count("signature")} caption="scope changed, waiting" tone="amber" href={links.to("cells", { state: "signature", policy: policyFilter })} active={stateFilter === "signature"} />
        <KpiTile label="Locked down" value={count("locked") + count("unreachable")} caption="fail-closed or unreachable" tone="red" href={links.to("cells", { state: "locked", policy: policyFilter })} active={stateFilter === "locked"} />
        <KpiTile label="New targets" value={newTargets} caption="in the review queue" tone="cyan" href={links.to("review", { state: "PENDING" })} />
        <KpiTile label="Scope drift" value={drift} caption="rows ARTEX added itself" tone={drift > 0 ? "amber" : undefined} />
      </div>

      {cells.length === 0 ? (
        <div className="panel"><Empty>No cells reported. LIVE lists this cell plus FLEET_PEERS.</Empty></div>
      ) : (
        <div className="grid-2">
          <div className="panel">
            <div className="panel-head"><h3>Open work per cell</h3><span className="muted small">Click a bar to open the cell</span></div>
            <ChartLegend items={[{ label: "New targets", color: theme.amber }, { label: "Scope drift", color: theme.red }, { label: "Operation risks", color: theme.cyan }]} />
            <PlotlyChart name="Open work per cell" data={openWork as never} layout={barLayout as never} height={h} onClickPoint={openCell} />
          </div>
          <div className="panel">
            <div className="panel-head"><h3>Time left on the signed scope</h3><span className="muted small">Amber under 30 minutes</span></div>
            {timeLeft.has ? (
              <PlotlyChart name="Time left per cell" data={timeLeft.data as never} layout={timeLayout as never} height={h + 22} onClickPoint={openCell} />
            ) : (
              <Empty>No cell is running a signed scope right now.</Empty>
            )}
          </div>
        </div>
      )}

      <div className="panel">
        <FilterChips chips={chips} clearHref={links.to("cells")} />
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr><th>Cell</th><th>Engagement</th><th>State</th><th>Policy</th><th>Time left</th><th className="num">New targets</th><th className="num">Drift</th><th aria-label="Open" /></tr>
            </thead>
            <tbody>
              {rows.length === 0 && <tr><td colSpan={8} className="empty-row">{cells.length === 0 ? "No cells reported." : "No cells match this filter."}</td></tr>}
              {rows.map((c) => {
                const st = cellState(c);
                const drifts = c.enforcer?.driftRows.length ?? 0;
                return (
                  <tr key={c.cellId}>
                    <td className="nowrap"><CellLink id={c.cellId} />{c.local && <span className="pill pill-slate pill-xs">this</span>}</td>
                    <td className="cell-title">{c.engagementName ?? "-"}</td>
                    <td><span className={`pill pill-${st.tone}`}>{st.tone === "emerald" ? <ShieldCheck size={12} /> : <ShieldAlert size={12} />} {st.label}</span></td>
                    <td>{c.policy ? <PolicyLink hash={c.policy.sha256} /> : <span className="muted">-</span>}</td>
                    <td className="mono small">{c.policy?.status === "ENFORCING" ? fmtMin(minutesLeft(c.policy.expiresAt, nowMs)) : "-"}</td>
                    <td className="num mono">{c.pendingCandidates ?? 0}</td>
                    <td className={`num mono ${drifts > 0 ? "text-amber" : ""}`}>{drifts}</td>
                    <td>
                      <div className="row-gap">
                        <HashLink to={links.cell(c.cellId)} className="btn btn-sm">Open <ArrowRight size={12} /></HashLink>
                        {managedCells?.available && managedById.get(c.cellId)?.deployed && canDestroy && (
                          <button
                            type="button"
                            className="btn btn-danger btn-sm"
                            disabled={destroyingSet.has(c.cellId)}
                            onClick={() => onRequestDestroy(managedById.get(c.cellId)!)}
                          >
                            <Trash2 size={12} /> {destroyingSet.has(c.cellId) ? "Destroying..." : "Destroy"}
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {managedCells?.available && managedCells.cells.length > 0 && (
        <div className="panel">
          <div className="panel-head">
            <h3>Managed cells (IaC)</h3>
            {!canDestroy && <span className="muted small">Operator role or higher required to destroy cells.</span>}
          </div>
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr><th>Cell ID</th><th>Target</th><th>Status</th><th>Operator / Approver</th><th aria-label="Actions" /></tr>
              </thead>
              <tbody>
                {managedCells.cells.map((mc) => {
                  const isDestroying = destroyingSet.has(mc.cellId);
                  return (
                    <tr key={mc.cellId}>
                      <td className="mono">{mc.cellId}</td>
                      <td className="mono small">{mc.target}</td>
                      <td>
                        <span className={`pill ${isDestroying ? "pill-amber" : mc.deployed ? "pill-emerald" : "pill-slate"}`}>
                          {isDestroying ? "Destroying" : mc.deployed ? "Deployed" : "Destroyed"}
                        </span>
                      </td>
                      <td className="mono small">
                        {mc.operator || "-"} / {mc.approver || "-"}
                      </td>
                      <td>
                        {mc.deployed && canDestroy && (
                          <button
                            type="button"
                            className="btn btn-danger btn-sm"
                            disabled={isDestroying}
                            onClick={() => onRequestDestroy(mc)}
                          >
                            <Trash2 size={12} /> {isDestroying ? "Destroying..." : "Destroy..."}
                          </button>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </section>
  );
}

function CellDetail({
  cellId,
  cell,
  managed,
  canDestroy,
  onRequestDestroy,
  nowMs,
  isMock,
  onNavigate
}: {
  cellId: string;
  cell: FleetCellSummary | null;
  managed: ManagedCellInfo | null;
  canDestroy: boolean;
  onRequestDestroy: (cell: ManagedCellInfo) => void;
  nowMs: number;
  isMock: boolean;
  onNavigate: (v: DrillView) => void;
}) {
  if (!cell) {
    return (
      <section className="view-stack">
        <HashLink to={links.to("cells")} className="entity-link back-link">All cells</HashLink>
        <div className="panel"><Empty>No cell named <span className="mono">{cellId}</span> reported.</Empty></div>
        {managed && managed.deployed && canDestroy && (
          <div className="panel oc-danger">
            <div className="panel-head"><h3><Trash2 size={15} /> Destroy cell</h3></div>
            <p className="muted small">
              Runs OpenTofu destroy for <span className="mono">{cellId}</span> while leaving <span className="mono">artrekha-shared</span> running.
            </p>
            <button type="button" className="btn btn-danger" onClick={() => onRequestDestroy(managed)}>
              <Trash2 size={13} /> Destroy {cellId}...
            </button>
          </div>
        )}
      </section>
    );
  }
  const st = cellState(cell);
  const left = cell.policy?.status === "ENFORCING" ? minutesLeft(cell.policy.expiresAt, nowMs) : null;
  const drift = cell.enforcer?.driftRows ?? [];
  const decisions = cell.enforcer?.recentDecisions ?? [];
  const gs = cell.gateStatus;
  const toneOf = (t: string): Tone => (t === "emerald" ? "emerald" : t === "amber" ? "amber" : t === "red" ? "red" : "slate");
  return (
    <section className="view-stack home">
      <HashLink to={links.to("cells")} className="entity-link back-link">All cells</HashLink>
      <Headline
        main={<><span className="mono">{cell.cellId}</span> <span className={`text-${st.tone === "slate" ? "amber" : st.tone}`}>{st.label.toLowerCase()}</span>.{" "}{cell.engagementName ?? "No engagement"}</>}
        sub={<>{cell.engagementId ? <>Engagement <span className="mono">{cell.engagementId}</span>. </> : null}{cell.local ? "This console controls this cell." : "Peer cell: it is managed from its own console."}{isMock && <span className="pill pill-amber pill-xs">demo data</span>}</>}
      />
      <div className="kpi-strip">
        <KpiTile label="State" value={st.label} tone={toneOf(st.tone)} caption={cell.gateway?.detail ?? cell.error ?? ""} />
        <KpiTile label="Time left" value={fmtMin(left)} caption={cell.policy?.expiresAt ? `expires ${new Date(cell.policy.expiresAt).toLocaleTimeString()}` : "no signed scope running"} tone={left !== null && left < 30 ? "amber" : undefined} />
        <KpiTile label="Endpoints" value={cell.policy?.endpoints ?? 0} caption="in the signed policy" tone="cyan" />
        <KpiTile label="New targets" value={cell.pendingCandidates ?? 0} caption="to accept or reject" tone="amber" href={links.to("review", { cell: cell.cellId, state: "PENDING" })} />
        <KpiTile label="Scope drift" value={drift.length} caption="rows ARTEX added itself" tone={drift.length > 0 ? "amber" : undefined} />
      </div>

      <div className="grid-2">
        <div className="panel">
          <div className="panel-head"><h3>Policy and gates</h3></div>
          <dl className="cell-facts">
            <dt>Policy hash</dt><dd>{cell.policy ? <PolicyLink hash={cell.policy.sha256} /> : "-"}</dd>
            <dt>Signed by</dt><dd>{cell.policy?.approvedBy ? <UserLink name={cell.policy.approvedBy} /> : "-"}</dd>
            <dt>Policy status</dt><dd className="mono">{cell.policy?.status ?? "-"}</dd>
            <dt>Gateway</dt><dd className="mono">{cell.gateway ? `${cell.gateway.state} ${cell.gateway.sha256.slice(0, 12)}` : "-"}</dd>
            <dt>Gates</dt>
            <dd>{gs ? (["g1", "g2", "g3", "g4"] as const).map((g) => <span key={g} className={`pill pill-xs ${GATE_TONE[gs[g]]}`}>{g.toUpperCase()} {gs[g]}</span>) : "-"}</dd>
            <dt>Operation risks</dt><dd>{cell.opsec ? (cell.opsec.complete ? "treated" : cell.opsec.open < 0 ? "not discovered yet" : `${cell.opsec.open} open`) : "-"}</dd>
          </dl>
        </div>
        <div className="panel">
          <div className="panel-head"><h3>Go to</h3></div>
          <div className="link-grid">
            <HashLink to={links.to("review", { cell: cell.cellId })}>Review queue for this cell</HashLink>
            <HashLink to={links.to("decisions", { cell: cell.cellId })}>Gate decisions</HashLink>
            <HashLink to={links.to("spend")}>LLM spend</HashLink>
            <HashLink to={links.to("admin", { cat: "fleet" })}>Fleet audit events</HashLink>
            {cell.local && <button className="link-btn entity-link" onClick={() => onNavigate("lifecycle")}>Scope lifecycle</button>}
          </div>
          {drift.length > 0 && (
            <ul className="compact-list" style={{ marginTop: 10 }}>
              {drift.map((d) => <li key={d.id}><span className="pill pill-amber pill-xs">drift</span><span className="mono">{d.value}</span><span className="muted small">{d.kind}, {d.source}</span></li>)}
            </ul>
          )}
        </div>
      </div>

      <div className="panel">
        <div className="panel-head"><h3>Recent gate decisions</h3><HashLink to={links.to("decisions", { cell: cell.cellId })}>All decisions for {cell.cellId}</HashLink></div>
        {decisions.length === 0 ? (
          <Empty>No gate decisions reported by this cell.</Empty>
        ) : (
          <ul className="decision-rows wide">
            {decisions.map((d) => (
              <li key={d.pendingId}>
                <span className={`status-dot ${d.decision === "allowed" ? "dot-emerald" : d.decision === "denied" ? "dot-red" : "dot-amber"}`} />
                <span className="mono decision-cell">{new Date(d.at).toLocaleTimeString()}</span>
                <span className="decision-text"><span className="mono">{d.toolName}</span> {d.hosts.join(", ")} <span className="muted">{d.reason}</span></span>
                <span className={`pill pill-xs ${d.decision === "allowed" ? "pill-emerald" : d.decision === "denied" ? "pill-red" : "pill-amber"}`}>{d.decision}</span>
              </li>
            ))}
          </ul>
        )}
      </div>

      {managed && managed.deployed && canDestroy && (
        <div className="panel oc-danger">
          <div className="panel-head"><h3><Trash2 size={15} /> Destroy cell</h3></div>
          <p className="muted small">
            Runs OpenTofu destroy to tear down <span className="mono">{cell.cellId}</span> containers while leaving <span className="mono">artrekha-shared</span> running.
          </p>
          <button type="button" className="btn btn-danger" onClick={() => onRequestDestroy(managed)}>
            <Trash2 size={13} /> Destroy {cell.cellId}...
          </button>
        </div>
      )}
    </section>
  );
}

function DestroyCellModal({
  target,
  onClose,
  onDestroyCell
}: {
  target: ManagedCellInfo | null;
  onClose: () => void;
  onDestroyCell: (
    cellId: string,
    payload: { confirmCellId: string; removeVolumes?: boolean }
  ) => Promise<DestroyCellResult>;
}) {
  const [confirmText, setConfirmText] = useState("");
  const [removeVolumes, setRemoveVolumes] = useState(false);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<DestroyCellResult | null>(null);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    setConfirmText("");
    setRemoveVolumes(false);
    setBusy(false);
    setResult(null);
    setErr(null);
  }, [target]);

  if (!target) return null;

  const handleClose = () => {
    if (busy) return;
    onClose();
  };

  const handleSubmit = async () => {
    if (confirmText.trim() !== target.cellId || busy) return;
    setBusy(true);
    setErr(null);
    setResult(null);
    try {
      const res = await onDestroyCell(target.cellId, {
        confirmCellId: confirmText.trim(),
        removeVolumes
      });
      setResult(res);
      if (!res.ok) {
        setErr(res.error || "Cell destruction failed");
      }
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Cell destruction failed");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open={Boolean(target)}
      title={`Destroy cell ${target.cellId}`}
      subtitle={`${target.target} deployment (OpenTofu destroy)`}
      wide
      onClose={handleClose}
    >
      <div className="oc-stack">
        <p className="small muted" style={{ margin: 0 }}>
          Runs OpenTofu destroy for <span className="mono">{target.cellId}</span> (
          {target.target === "docker" ? `docker compose -p artex-${target.cellId} down` : "Helm release and namespace teardown"}
          ), keeping <span className="mono">artrekha-shared</span> intact and updating <span className="mono">tfstate</span>.
        </p>

        {target.target === "docker" && (
          <label className="row-gap small" style={{ alignItems: "flex-start", cursor: "pointer" }}>
            <input
              type="checkbox"
              checked={removeVolumes}
              disabled={busy || Boolean(result?.ok)}
              onChange={(e) => setRemoveVolumes(e.target.checked)}
              style={{ marginTop: 3 }}
            />
            <span>
              <strong>Also remove cell volumes (ARTEX DB, signing keys, policy data)</strong>
              <br />
              <span className="muted">
                Leave unchecked to preserve pinned signing keys and the ARTEX database for rebuilds; check to wipe all volumes for this cell.
              </span>
            </span>
          </label>
        )}

        {!result?.ok && (
          <label className="small muted">
            Type <span className="mono">{target.cellId}</span> to confirm
            <input
              className="input mono"
              value={confirmText}
              disabled={busy}
              placeholder={target.cellId}
              onChange={(e) => setConfirmText(e.target.value)}
              autoFocus
            />
          </label>
        )}

        {err && <div className="oc-notice oc-notice-error">{err}</div>}
        {result?.ok && (
          <div className="oc-notice oc-notice-ok">
            Destroyed {result.cellId} ({result.target}
            {result.removedVolumes.length > 0 ? `; removed ${result.removedVolumes.length} volume(s)` : ""}).
          </div>
        )}

        {result?.log && (
          <pre className="code-block" style={{ maxHeight: 240, overflow: "auto", margin: 0 }}>
            {result.log}
          </pre>
        )}

        <div className="row-gap" style={{ justifyContent: "flex-end" }}>
          <button type="button" className="btn" disabled={busy} onClick={handleClose}>
            Close
          </button>
          {!result?.ok && (
            <button
              type="button"
              className="btn btn-danger"
              disabled={busy || confirmText.trim() !== target.cellId}
              onClick={() => void handleSubmit()}
            >
              <Trash2 size={13} /> {busy ? "Destroying..." : "Destroy cell"}
            </button>
          )}
        </div>
      </div>
    </Modal>
  );
}
