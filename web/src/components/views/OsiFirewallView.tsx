import { useMemo } from "react";
import { FileCode2, Lock, ScrollText, ShieldCheck } from "lucide-react";
import { PlotlyChart } from "../PlotlyChart";
import { CellLink, ChartLegend, Empty, FilterChips, HashLink, HostLink, KpiTile, PolicyLink, chipsFor } from "../ConsoleParts";
import { chartTheme } from "../../chartTheme";
import { hrefWith, links, type AppNavigate, type RouteParams } from "../../route";
import type { GateEvaluationResult, InventorySnapshot, PolicySnapshot, ScopePolicy } from "../../types";

interface OsiFirewallViewProps {
  targetKind?: InventorySnapshot["targetKind"];
  scope: ScopePolicy | null;
  gates: GateEvaluationResult | null;
  activePolicy: PolicySnapshot | null;
  localCellId?: string;
  busy: boolean;
  params: RouteParams; // show=admitted|dropped, host=<asset>, node=gateway|sandbox
  navigate: AppNavigate;
  onOpenScope: () => void;
  onOpenNftDrawer: () => void;
  onOpenApprove: () => void;
  onLockdown: () => void;
  onInspectAsset: (assetId: string) => void;
}

type NodeKind = "ok" | "staged" | "drop";
interface EpNode {
  key: string;
  label: string;
  y: number;
  kind: NodeKind;
  hover: string;
  assetId: string;
  host: string; // the asset's value, used for the host filter and links
  detail: string;
}

export function OsiFirewallView({
  targetKind, scope, gates, activePolicy, localCellId, busy, params, navigate,
  onOpenScope, onOpenNftDrawer, onOpenApprove, onLockdown, onInspectAsset
}: OsiFirewallViewProps) {
  const theme = useMemo(() => chartTheme(), []);
  const kindColor: Record<NodeKind, string> = { ok: theme.emerald, staged: theme.amber, drop: theme.red };
  const isEnforcing = activePolicy?.status === "ENFORCING";
  const candidateEndpoints = gates?.gate3.candidateEndpoints ?? [];
  const assets = gates?.assets ?? [];
  const quarantinedAssets = assets.filter((a) => a.finalStatus === "QUARANTINED");
  const valueOf = (assetId: string, fallback: string) => assets.find((a) => a.id === assetId)?.value ?? fallback;

  const show = params.show === "admitted" || params.show === "dropped" ? params.show : undefined;
  const host = params.host;
  const nodeSel = params.node === "gateway" || params.node === "sandbox" ? params.node : undefined;

  const allNodes: EpNode[] = [];
  for (const ep of candidateEndpoints) {
    const hostValue = valueOf(ep.assetId, ep.domain || ep.ip);
    allNodes.push({
      key: `ep:${ep.ip}:${ep.port}`,
      label: `${ep.ip}:${ep.port} (${ep.domain || ep.assetId})`,
      y: 0,
      kind: isEnforcing ? "ok" : "staged",
      hover: `${isEnforcing ? "ENFORCING" : "STAGED"} L4 Rule<br>${ep.ip} . ${ep.proto} . ${ep.port}<br>Click to filter to this host`,
      assetId: ep.assetId,
      host: hostValue,
      detail: `${isEnforcing ? "Enforcing" : "Staged"} L4 rule ${ep.ip} ${ep.proto}/${ep.port}`
    });
  }
  for (const qa of quarantinedAssets) {
    allNodes.push({
      key: `q:${qa.id}`,
      label: `DROP: ${qa.value} (${qa.resolvedIps[0] ?? "no-ip"})`,
      y: 0,
      kind: "drop",
      hover: `QUARANTINED (DROP)<br>${[...qa.gate1Reasons, ...qa.gate2Reasons].join("<br>")}<br>Click to filter to this host`,
      assetId: qa.id,
      host: qa.value,
      detail: `Dropped: ${[...qa.gate1Reasons, ...qa.gate2Reasons].join(", ") || "quarantined"}`
    });
  }
  const admittedCount = allNodes.filter((n) => n.kind !== "drop").length;
  const droppedCount = allNodes.length - admittedCount;

  const rightNodes = allNodes.filter((n) => (!show || (show === "dropped") === (n.kind === "drop")) && (!host || n.host === host));
  const totalRight = Math.max(1, rightNodes.length);
  rightNodes.forEach((n, i) => {
    n.y = totalRight === 1 ? 3.0 : 5.5 - (i * 5.0) / (totalRight - 1);
  });

  const filterLabel = scope?.l2.enforce_l2 ? `L2 VLAN ${scope.l2.vlan_id} + L3/L4 Filter` : "L3/L4 Filter (L2 Advisory)";
  const xSandbox = 0.8, ySandbox = 3.0, xGw = 3.1, yGw = 3.0, xRight = 6.2;

  const lines: Record<NodeKind, { x: Array<number | null>; y: Array<number | null> }> = {
    ok: { x: [], y: [] }, staged: { x: [], y: [] }, drop: { x: [], y: [] }
  };
  for (const n of rightNodes) {
    lines[n.kind].x.push(xGw, xRight, null);
    lines[n.kind].y.push(yGw, n.y, null);
  }

  const markerLine = [nodeSel === "sandbox", nodeSel === "gateway", ...rightNodes.map((n) => Boolean(host) && n.host === host)];
  const traces = [
    { type: "scatter", mode: "lines", x: [xSandbox, xGw], y: [ySandbox, yGw], line: { color: theme.primary, width: 3 }, hoverinfo: "skip" },
    { type: "scatter", mode: "lines", x: lines.ok.x, y: lines.ok.y, line: { color: theme.emerald, width: 2.2 }, hoverinfo: "skip" },
    { type: "scatter", mode: "lines", x: lines.staged.x, y: lines.staged.y, line: { color: theme.amber, width: 2, dash: "dash" }, hoverinfo: "skip" },
    { type: "scatter", mode: "lines", x: lines.drop.x, y: lines.drop.y, line: { color: theme.red, width: 1.5, dash: "dot" }, hoverinfo: "skip" },
    {
      type: "scatter",
      mode: "markers+text",
      x: [xSandbox, xGw, ...rightNodes.map(() => xRight)],
      y: [ySandbox, yGw, ...rightNodes.map((n) => n.y)],
      text: ["Sandbox (172.30.1.10)", filterLabel, ...rightNodes.map((n) => n.label)],
      textfont: { color: theme.textSecondary },
      textposition: ["bottom center", "top center", ...rightNodes.map(() => "middle right")],
      hovertext: [
        "Sealed Sandbox Workload (scope_sealed)<br>All egress forced through nftables / NetworkPolicy gateway<br>Click for details",
        `nftables inet artrekha (${activePolicy?.status ?? "LOCKDOWN"})<br>Click for the policy and its rules`,
        ...rightNodes.map((n) => n.hover)
      ],
      hoverinfo: "text",
      customdata: [{ kind: "sandbox" }, { kind: "gateway" }, ...rightNodes.map((n) => ({ kind: "host", host: n.host }))],
      marker: {
        size: [26, 30, ...rightNodes.map(() => 16)],
        color: [theme.primary, isEnforcing ? theme.emerald : theme.amber, ...rightNodes.map((n) => kindColor[n.kind])],
        line: { color: markerLine.map((on) => (on ? theme.text : theme.canvas)), width: markerLine.map((on) => (on ? 3 : 2)) }
      },
      showlegend: false
    }
  ];

  const chips = chipsFor("osi", params, [
    { key: "show", label: show ? `show: ${show}` : undefined },
    { key: "host", label: host ? `host: ${host}` : undefined },
    { key: "node", label: nodeSel ? `node: ${nodeSel}` : undefined }
  ]);
  const selectedHost = host ? allNodes.find((n) => n.host === host) : undefined;
  const to = (patch: RouteParams) => hrefWith("osi", params, patch);

  return (
    <div className="stack-col">
      <div className="view-desc">
        <span className="view-desc-title">L2-L4 Firewall</span>
        <span className="view-desc-text">
          Low-OSI nftables / Kubernetes NetworkPolicy boundary graph showing admitted L3/L4 endpoints and dropped CDN, RFC1918, excluded, or disallowed-port destinations.
        </span>
      </div>

      <div className="panel toolbar" style={{ padding: "10px 14px" }}>
        <div className="chip-strip">
          <span className={`pill ${isEnforcing ? "pill-emerald" : "pill-red"}`}>{activePolicy?.status ?? "LOCKDOWN"}</span>
          <span className="pill pill-amber">TARGET: {(targetKind || "disconnected").toUpperCase()}</span>
          <span className="pill pill-slate">L2={scope?.l2.enforce_l2 ? `VLAN ${scope.l2.vlan_id}` : "Advisory"}</span>
          <span className="pill pill-cyan">{gates?.gate3.diff.summary ?? "No diff"}</span>
          {activePolicy?.sha256 && <PolicyLink hash={activePolicy.sha256} />}
          {localCellId && <CellLink id={localCellId} />}
        </div>

        <div className="row-gap">
          <button className="btn btn-sm" onClick={onOpenScope} disabled={busy}><FileCode2 size={12} /> scope.yaml</button>
          <button className="btn btn-sm" onClick={onOpenNftDrawer}><ScrollText size={12} /> Policy Artifacts</button>
          {gates && !gates.gate3.signoffCompleted && (
            <button className="btn btn-emerald btn-sm" onClick={onOpenApprove} disabled={busy}><ShieldCheck size={12} /> Approve Gate 3</button>
          )}
          <button className="btn btn-danger btn-sm" onClick={onLockdown} disabled={busy}><Lock size={12} /> Lockdown</button>
        </div>
      </div>

      <div className="kpi-strip" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(130px, 1fr))" }}>
        <KpiTile label="Admitted" value={admittedCount} caption={isEnforcing ? "enforcing L4 rules" : "staged L4 rules"} tone={isEnforcing ? "emerald" : "amber"} href={to({ show: "admitted" })} active={show === "admitted"} />
        <KpiTile label="Dropped" value={droppedCount} caption="quarantined destinations" tone="red" href={to({ show: "dropped" })} active={show === "dropped"} />
      </div>

      <div className="panel" style={{ padding: 12 }}>
        <div className="panel-head">
          <h3>L2 / L3 / L4 Egress Enforcement Map</h3>
          <span className="muted small">Click a node to filter and inspect it</span>
        </div>
        <ChartLegend items={[{ label: "Enforcing", color: theme.emerald }, { label: "Staged", color: theme.amber }, { label: "Dropped", color: theme.red }, { label: "Sandbox", color: theme.primary }]} />
        <FilterChips chips={chips} clearHref={links.to("osi")} />
        {allNodes.length === 0 && <Empty>{gates ? "No admitted or dropped destinations yet. Run OSINT and the gates to populate this map." : "No gate data yet."}</Empty>}
        <PlotlyChart
          name="L2-L4 egress enforcement map"
          data={traces as never}
          layout={{
            xaxis: { range: [0, 9.6], visible: false, fixedrange: true },
            yaxis: { range: [0, 6.0], visible: false, fixedrange: true },
            margin: { l: 10, r: 10, t: 10, b: 10 },
            showlegend: false
          }}
          height={520}
          onClickPoint={(pt) => {
            const cd = pt.customdata as { kind?: string; host?: string } | undefined;
            if (cd?.kind === "gateway" || cd?.kind === "sandbox") navigate("osi", { ...params, node: cd.kind, host: undefined });
            else if (cd?.kind === "host" && cd.host) navigate("osi", { ...params, host: cd.host, node: undefined });
          }}
        />
      </div>

      {nodeSel === "gateway" && (
        <div className="panel">
          <div className="panel-head"><h3>Gateway</h3><button className="btn btn-sm" onClick={onOpenNftDrawer}>Open nftables.conf</button></div>
          <dl className="cell-facts">
            <dt>Policy</dt><dd>{activePolicy ? <><PolicyLink hash={activePolicy.sha256} /> {activePolicy.status}</> : "none"}</dd>
            <dt>Approved by</dt><dd>{activePolicy?.approvedBy ?? "-"}</dd>
            <dt>Endpoints</dt><dd>{activePolicy?.endpoints.length ?? 0}</dd>
            <dt>Filter</dt><dd>{filterLabel}</dd>
            {localCellId && <><dt>Cell</dt><dd><CellLink id={localCellId} /></dd></>}
          </dl>
        </div>
      )}
      {nodeSel === "sandbox" && (
        <div className="panel">
          <div className="panel-head"><h3>Sealed sandbox</h3><HashLink to={links.to("containers")}>Container isolation</HashLink></div>
          <p className="muted small">All egress from the sandbox is forced through the gateway. It has no direct WAN route.</p>
        </div>
      )}
      {selectedHost && (
        <div className="panel">
          <div className="panel-head">
            <h3>Host <HostLink host={selectedHost.host} /></h3>
            <button className="btn btn-sm" onClick={() => onInspectAsset(selectedHost.assetId)}>Inspect provenance</button>
          </div>
          <p className="small">{selectedHost.detail}. <HashLink to={links.host(selectedHost.host)}>Open the asset in the gates view</HashLink></p>
        </div>
      )}

      <div className="panel">
        <div className="panel-head"><h3>Destinations</h3><span className="muted small">{rightNodes.length} shown</span></div>
        {rightNodes.length === 0 ? <Empty>No destinations match this filter.</Empty> : (
          <ul className="compact-list">
            {rightNodes.map((n) => (
              <li key={n.key}>
                <span className={`status-dot ${n.kind === "ok" ? "dot-green" : n.kind === "staged" ? "dot-amber" : "dot-red"}`} />
                <HostLink host={n.host} />
                <span className="muted small">{n.detail}</span>
                <a className="entity-link small" href={to({ host: n.host, node: undefined })}>filter</a>
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}
