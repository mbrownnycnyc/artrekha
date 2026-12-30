import { useMemo } from "react";
import { Play, Power, RefreshCw } from "lucide-react";
import { PlotlyChart } from "../PlotlyChart";
import { ChartLegend, Empty, FilterChips, HashLink, chipsFor } from "../ConsoleParts";
import { chartTheme } from "../../chartTheme";
import { hrefWith, links, type AppNavigate, type RouteParams } from "../../route";
import type { InventorySnapshot } from "../../types";

interface ContainerIsolationViewProps {
  isMock: boolean;
  inventory: InventorySnapshot | null;
  busy: boolean;
  params: RouteParams; // container=<name>, network=<name>
  navigate: AppNavigate;
  onStackAction: (action: "up" | "down") => void;
  onRefresh: () => void;
  onInspectContainer: (containerId: string) => void;
}

export function ContainerIsolationView({ isMock, inventory, busy, params, navigate, onStackAction, onRefresh, onInspectContainer }: ContainerIsolationViewProps) {
  const theme = useMemo(() => chartTheme(), []);
  const containers = inventory?.containers ?? [];
  const networks = inventory?.networks ?? [];
  const canControl = isMock || Boolean(inventory?.dockerSocketReachable || inventory?.k8sReachable);
  const selContainer = containers.find((c) => c.name === params.container);
  const selNetwork = networks.find((n) => n.name === params.network);
  const to = (patch: RouteParams) => hrefWith("containers", params, patch);

  // A selection dims everything it is not connected to.
  const netOn = (name: string) => (selContainer ? selContainer.networks.includes(name) : selNetwork ? selNetwork.name === name : true);
  const ctrOn = (name: string, nets: string[]) => (selContainer ? selContainer.name === name : selNetwork ? nets.includes(selNetwork.name) : true);

  const netNodes = networks.map((n, i) => ({
    name: n.name,
    label: `${n.name} ${n.internal ? "[internal=true]" : "[wan/mgmt]"}`,
    y: networks.length === 1 ? 3 : 5.0 - (i * 4.0) / Math.max(1, networks.length - 1),
    internal: n.internal,
    hover: `Network: ${n.name}<br>Subnet: ${n.subnet}<br>Internal: ${String(n.internal)}<br>${n.role}<br>Click to filter`
  }));
  const cNodes = containers.map((c, i) => ({
    id: c.id,
    name: c.name,
    label: `${c.role} (${c.state.toUpperCase()})`,
    y: containers.length === 1 ? 3 : 5.0 - (i * 4.0) / Math.max(1, containers.length - 1),
    up: c.state === "running",
    networks: c.networks,
    hover: `${c.name}<br>State: ${c.state}<br>Networks: ${c.networks.join(", ")}<br>Click to filter`
  }));
  const netMap = new Map(netNodes.map((n) => [n.name, n]));

  const internalX: Array<number | null> = [];
  const internalY: Array<number | null> = [];
  const externalX: Array<number | null> = [];
  const externalY: Array<number | null> = [];
  for (const c of cNodes) {
    for (const netName of c.networks) {
      const n = netMap.get(netName);
      if (!n) continue;
      if (selContainer && selContainer.name !== c.name) continue;
      if (selNetwork && selNetwork.name !== netName) continue;
      const [lx, ly] = n.internal ? [internalX, internalY] : [externalX, externalY];
      lx.push(2.0, 6.2, null);
      ly.push(n.y, c.y, null);
    }
  }

  const sel = [...netNodes.map((n) => n.name === params.network), ...cNodes.map((c) => c.name === params.container)];
  const traces = [
    { type: "scatter", mode: "lines", x: internalX, y: internalY, line: { color: theme.emerald, width: 2.5 }, hoverinfo: "skip" },
    { type: "scatter", mode: "lines", x: externalX, y: externalY, line: { color: theme.amber, width: 2, dash: "dash" }, hoverinfo: "skip" },
    {
      type: "scatter",
      mode: "markers+text",
      x: [...netNodes.map(() => 2.0), ...cNodes.map(() => 6.2)],
      y: [...netNodes.map((n) => n.y), ...cNodes.map((c) => c.y)],
      text: [...netNodes.map((n) => n.label), ...cNodes.map((c) => c.label)],
      textfont: { color: theme.textSecondary },
      textposition: [...netNodes.map(() => "middle left"), ...cNodes.map(() => "middle right")],
      hovertext: [...netNodes.map((n) => n.hover), ...cNodes.map((c) => c.hover)],
      hoverinfo: "text",
      customdata: [...netNodes.map((n) => ({ network: n.name })), ...cNodes.map((c) => ({ container: c.name }))],
      marker: {
        size: [...netNodes.map(() => 20), ...cNodes.map(() => 24)],
        opacity: [...netNodes.map((n) => (netOn(n.name) ? 1 : 0.3)), ...cNodes.map((c) => (ctrOn(c.name, c.networks) ? 1 : 0.3))],
        color: [
          ...netNodes.map((n) => (n.internal ? theme.emerald : theme.amber)),
          ...cNodes.map((c) => (c.up ? theme.emerald : theme.red))
        ],
        line: { color: sel.map((on) => (on ? theme.text : theme.canvas)), width: sel.map((on) => (on ? 3 : 2)) }
      },
      showlegend: false
    }
  ];

  const runtimeLabel = isMock ? "MOCK DATASET" : inventory?.k8sReachable ? `LIVE KUBERNETES (${inventory.k8sNamespace || "artrekha-system"})` : inventory?.dockerSocketReachable ? "LIVE DOCKER" : "RUNTIME DISCONNECTED";
  const chips = chipsFor("containers", params, [
    { key: "container", label: params.container ? `container: ${params.container}` : undefined },
    { key: "network", label: params.network ? `network: ${params.network}` : undefined }
  ]);
  const listed = containers.filter((c) => (!params.container || c.name === params.container) && (!params.network || c.networks.includes(params.network)));

  return (
    <div className="stack-col">
      <div className="view-desc">
        <span className="view-desc-title">Container Isolation</span>
        <span className="view-desc-text">
          Runtime network-to-workload matrix for Docker and Kubernetes clusters proving sealed pods attach only to default-deny internal networks with zero direct WAN path.
        </span>
      </div>

      <div className="panel toolbar" style={{ padding: "10px 14px" }}>
        <div className="chip-strip">
          <span className={`pill ${inventory?.dockerSocketReachable || inventory?.k8sReachable ? "pill-emerald" : isMock ? "pill-amber" : "pill-red"}`}>{runtimeLabel}</span>
          <span className="pill pill-emerald">Internal Zones: {networks.filter((n) => n.internal).length}</span>
          <span className="pill pill-slate">Running: {containers.filter((c) => c.state === "running").length}/{containers.length}</span>
        </div>
        <div className="row-gap">
          <button className="btn btn-emerald btn-sm" onClick={() => onStackAction("up")} disabled={busy || !canControl}><Play size={12} /> Stack Up</button>
          <button className="btn btn-danger btn-sm" onClick={() => onStackAction("down")} disabled={busy || !canControl}><Power size={12} /> Stack Down</button>
          <button className="btn btn-sm" onClick={onRefresh} disabled={busy}><RefreshCw size={12} /> Refresh</button>
        </div>
      </div>

      {containers.length === 0 && networks.length === 0 ? (
        <div className="panel" style={{ padding: 28, textAlign: "center" }}>
          <div style={{ fontWeight: 600, fontSize: 14 }}>No live Docker Engine or Kubernetes cluster connected -- 0 workloads, 0 networks</div>
          <div className="small muted" style={{ marginTop: 6 }}>
            {inventory?.dockerMessage || "Deploy Artrekha via docker compose or Kubernetes Helm/Kustomize (with in-cluster or kubeconfig access), or toggle MOCK in the top bar."}
          </div>
        </div>
      ) : (
        <>
          <div className="panel" style={{ padding: 12 }}>
            <div className="panel-head">
              <h3>Network-to-Container Isolation Graph</h3>
              <span className="muted small">Click a network or container node to filter</span>
            </div>
            <ChartLegend items={[{ label: "Internal network / running", color: theme.emerald }, { label: "WAN or mgmt network", color: theme.amber }, { label: "Stopped", color: theme.red }]} />
            <FilterChips chips={chips} clearHref={links.to("containers")} />
            <PlotlyChart
              name="Network-to-container isolation graph"
              data={traces as never}
              layout={{
                xaxis: { range: [0, 8.8], visible: false, fixedrange: true },
                yaxis: { range: [0.3, 5.7], visible: false, fixedrange: true },
                margin: { l: 10, r: 10, t: 10, b: 10 },
                showlegend: false
              }}
              height={480}
              onClickPoint={(pt) => {
                const cd = pt.customdata as { container?: string; network?: string } | undefined;
                if (cd?.container) navigate("containers", { container: cd.container });
                else if (cd?.network) navigate("containers", { network: cd.network });
              }}
            />
          </div>

          <div className="panel">
            <div className="panel-head"><h3>Workloads</h3><span className="muted small">{listed.length} of {containers.length} shown</span></div>
            {listed.length === 0 ? <Empty>No workloads match this filter.</Empty> : (
              <div className="table-wrap">
                <table className="data-table">
                  <thead><tr><th>Workload</th><th>Role</th><th>State</th><th>Networks</th><th>Hardening</th><th></th></tr></thead>
                  <tbody>
                    {listed.map((c) => (
                      <tr key={c.id}>
                        <td className="mono"><a className="entity-link" href={to({ container: c.name, network: undefined })}>{c.name}</a></td>
                        <td className="small">{c.role}</td>
                        <td><span className={`pill pill-xs ${c.state === "running" ? "pill-emerald" : "pill-red"}`}>{c.state}</span></td>
                        <td className="small">{c.networks.map((n) => <a key={n} className="entity-link mono" style={{ marginRight: 8 }} href={to({ network: n, container: undefined })}>{n}</a>)}</td>
                        <td className="small muted">{[c.hardening.readOnlyRootfs && "ro-rootfs", c.hardening.capDropAll && "cap-drop-all", c.hardening.noNewPrivileges && "no-new-privs"].filter(Boolean).join(", ") || "-"}</td>
                        <td><button className="btn btn-sm" onClick={() => onInspectContainer(c.id)}>Inspect</button></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            {selNetwork && (
              <p className="small muted" style={{ marginTop: 8 }}>
                {selNetwork.name}: {selNetwork.subnet}, {selNetwork.internal ? "internal (no WAN route)" : "WAN or management"}. {selNetwork.role}.{" "}
                <HashLink to={links.to("osi")}>Egress firewall</HashLink>
              </p>
            )}
          </div>
        </>
      )}
    </div>
  );
}
