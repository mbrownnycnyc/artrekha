import { useMemo } from "react";
import { Play, ShieldCheck, Square } from "lucide-react";
import { PlotlyChart } from "../PlotlyChart";
import { ChartLegend, TileLink } from "../ConsoleParts";
import { alpha, chartTheme } from "../../chartTheme";
import { links, type AppNavigate, type RouteParams } from "../../route";
import type {
  ContainerInventoryItem,
  GateEvaluationResult,
  IngestionReport,
  InventorySnapshot,
  PolicySnapshot,
  RunPodStatusResponse
} from "../../types";

interface ArchitectureMapViewProps {
  isMock: boolean;
  targetKind?: InventorySnapshot["targetKind"];
  dockerConnected: boolean;
  k8sReachable?: boolean;
  containers: ContainerInventoryItem[];
  ingestion: IngestionReport | null;
  gates: GateEvaluationResult | null;
  activePolicy: PolicySnapshot | null;
  runpodStatus: RunPodStatusResponse | null;
  busy: boolean;
  navigate: AppNavigate;
  onInspectContainer: (containerId: string) => void;
  onContainerAction: (id: string, action: "start" | "stop" | "restart") => void;
  onOpenApprove: () => void;
}

interface ArchNode {
  id: string;
  label: string;
  subtitle: string;
  x: number;
  y: number;
  color: string;
  drill: { view: string; params?: RouteParams };
  hover: string;
}

export function ArchitectureMapView({
  isMock,
  targetKind,
  dockerConnected,
  k8sReachable,
  containers,
  ingestion,
  gates,
  activePolicy,
  runpodStatus,
  busy,
  navigate,
  onInspectContainer,
  onContainerAction,
  onOpenApprove
}: ArchitectureMapViewProps) {
  const theme = useMemo(() => chartTheme(), []);
  const isEnforcing = activePolicy?.status === "ENFORCING";
  const hasRuntime = isMock || dockerConnected || Boolean(k8sReachable);
  const sandboxUp = containers.find((c) => c.role === "sandbox-workload")?.state === "running";
  const gwUp = containers.find((c) => c.role === "egress-gateway")?.state === "running";
  const brokerUp = containers.find((c) => c.role === "research-broker")?.state === "running";
  const approvedCount = gates?.gate4.manifest.counts.approved ?? 0;
  const quarantinedCount = gates?.gate1.quarantinedCount ?? 0;
  const l4Count = activePolicy?.endpoints.length ?? 0;
  const assetCount = gates?.assets.length ?? 0;
  const runningGpu = runpodStatus?.runningCount ?? 0;
  const maxGpu = runpodStatus?.maxPods ?? 2;
  const gpuBurn = runpodStatus?.activeHourlyUsd ?? 0;
  const gpuCap = runpodStatus?.maxHourlyUsd ?? 5;
  const targetLabel = (targetKind || (isMock ? "mock" : "none")).toUpperCase();

  const nodes: ArchNode[] = [
    {
      id: "spiderfoot",
      label: "SpiderFoot OSINT",
      subtitle: ingestion ? `${ingestion.tokenReductionPct}% token savings` : "0 assets (empty)",
      x: 1.2,
      y: 4.7,
      color: ingestion ? theme.cyan : theme.muted,
      drill: { view: "gates", params: { tokens: "raw" } },
      hover: `SpiderFoot Passive Collector<br>Raw Events: ${ingestion?.rawEventCount ?? 0}<br>Canonical Assets: ${ingestion?.deduplicatedAssetCount ?? 0}<br>Click to drill into Sankey Funnel`
    },
    {
      id: "gates",
      label: "Validation Gates (G1-G4)",
      subtitle: `${gates?.gate3.status ?? "IDLE"}`,
      x: 3.9,
      y: 4.7,
      color: assetCount === 0 ? theme.muted : gates?.gate3.status === "PASS" ? theme.emerald : theme.amber,
      drill: { view: "gates" },
      hover: `Deterministic Validation Gates<br>Approved: ${approvedCount} | Quarantined: ${quarantinedCount}<br>Gate 3: ${gates?.gate3.status ?? "IDLE"}<br>Click to drill into Gates & Funnel`
    },
    {
      id: "router",
      label: "Policy Router",
      subtitle: "Fail-Closed System-1",
      x: 1.2,
      y: 2.1,
      color: theme.cyan,
      drill: { view: "router" },
      hover: "Policy-Enforcing System-1 Router<br>Routes OSINT/Argus/Summary/Deep tiers<br>Fails closed on policy violations<br>Click to drill into Router"
    },
    {
      id: "sandbox",
      label: "Sealed Sandbox",
      subtitle: !hasRuntime ? "DISCONNECTED (0 up)" : sandboxUp ? "RUNNING (internal)" : "STOPPED",
      x: 3.9,
      y: 2.1,
      color: !hasRuntime ? theme.muted : sandboxUp ? theme.emerald : theme.red,
      drill: { view: "containers", params: { container: containers.find((c) => c.role === "sandbox-workload")?.name } },
      hover: !hasRuntime
        ? "No Docker/Kubernetes runtime connected (0 workloads)<br>Click to inspect runtime status"
        : "Sealed Workload Tier<br>Docker internal=true / K8s NetworkPolicy default-deny<br>Zero direct WAN route<br>Click to drill into Container Isolation"
    },
    {
      id: "nftables",
      label: targetKind === "kubernetes" ? "K8s + Cilium Gateway" : "nftables Gateway",
      subtitle: `${activePolicy?.status ?? "LOCKDOWN"} (${l4Count} L4)`,
      x: 6.7,
      y: 4.2,
      color: !hasRuntime ? theme.amber : !gwUp && targetKind !== "kubernetes" ? theme.red : isEnforcing ? theme.emerald : theme.amber,
      drill: { view: "osi", params: { node: "gateway" } },
      hover: `Low-OSI Enforcement Policy (${targetLabel})<br>Mode: ${activePolicy?.status ?? "LOCKDOWN"}<br>Active L4 Endpoints: ${l4Count}<br>Click to drill into L2-L4 Firewall & Artifacts`
    },
    {
      id: "argus",
      label: "Argus Rail (:443)",
      subtitle: !hasRuntime ? "CONTROL-PLANE RAIL" : brokerUp ? "HTTPS GET/HEAD" : "STOPPED",
      x: 6.7,
      y: 2.1,
      color: !hasRuntime || brokerUp ? theme.cyan : theme.red,
      drill: { view: "argus" },
      hover: "Argus Credential-Less Research Broker<br>HTTPS/443 GET/HEAD only, SSRF-pinned<br>Click to drill into Argus Rail"
    },
    {
      id: "runpod",
      label: "RunPod GPUs (v2)",
      subtitle: !isMock && !runpodStatus?.connected ? "DISCONNECTED (0 pods)" : `${runningGpu}/${maxGpu} up ($${gpuBurn.toFixed(2)}/h)`,
      x: 6.7,
      y: 0.35,
      color: !isMock && !runpodStatus?.connected ? theme.muted : runningGpu > 0 ? theme.emerald : theme.amber,
      drill: { view: "runpod" },
      hover: `RunPod REST API v2.0.0 GPU Inference Tier<br>Running Pods: ${runningGpu}/${maxGpu}<br>Hourly Burn: $${gpuBurn.toFixed(2)} / $${gpuCap.toFixed(2)} cap<br>Aligned open-weight allowlist enforced<br>Click to drill into RunPod GPUs`
    },
    {
      id: "targets",
      label: "Approved Lab Scope",
      subtitle: `${l4Count} admitted / ${quarantinedCount} dropped`,
      x: 9.2,
      y: 4.2,
      color: isEnforcing && l4Count > 0 ? theme.emerald : theme.red,
      drill: { view: "osi", params: { show: "admitted" } },
      hover: `External Lab Targets<br>Admitted L4 tuples: ${l4Count}<br>Quarantined assets: ${quarantinedCount}<br>Click to inspect L2-L4 endpoint map`
    },
    {
      id: "web",
      label: "Public Web (443)",
      subtitle: "Read-Only Refs",
      x: 9.2,
      y: 2.1,
      color: theme.cyan,
      drill: { view: "argus", params: { decision: "ALLOWED" } },
      hover: "Public HTTPS/443 Documentation & Advisories<br>Reachable ONLY via Argus Rail<br>Click to test Argus Rail"
    }
  ];

  const byId = new Map(nodes.map((n) => [n.id, n]));

  const buildEdgeTrace = (
    pairs: Array<[string, string]>,
    color: string,
    dash: "solid" | "dash" | "dot",
    name: string
  ) => {
    const x: Array<number | null> = [];
    const y: Array<number | null> = [];
    for (const [a, b] of pairs) {
      const na = byId.get(a);
      const nb = byId.get(b);
      if (na && nb) {
        x.push(na.x, nb.x, null);
        y.push(na.y, nb.y, null);
      }
    }
    return {
      type: "scatter",
      mode: "lines",
      x,
      y,
      name,
      hoverinfo: "skip",
      line: { color, width: 2.4, dash }
    };
  };

  const traces = [
    buildEdgeTrace(
      [
        ["spiderfoot", "gates"],
        ["gates", "sandbox"],
        ["router", "spiderfoot"],
        ["router", "sandbox"]
      ],
      theme.muted,
      "solid",
      "Control Flow"
    ),
    buildEdgeTrace(
      [["gates", "nftables"]],
      isEnforcing ? theme.emerald : theme.amber,
      isEnforcing ? "solid" : "dash",
      "Policy Push"
    ),
    buildEdgeTrace([["sandbox", "nftables"]], theme.emerald, "solid", "scope_sealed"),
    buildEdgeTrace(
      [["nftables", "targets"]],
      isEnforcing && l4Count > 0 ? theme.emerald : theme.red,
      isEnforcing && l4Count > 0 ? "solid" : "dash",
      "L4 Egress"
    ),
    buildEdgeTrace(
      [
        ["sandbox", "argus"],
        ["argus", "web"],
        ["router", "argus"]
      ],
      theme.cyan,
      "solid",
      "Argus Rail"
    ),
    buildEdgeTrace(
      [
        ["router", "runpod"],
        ["sandbox", "runpod"]
      ],
      theme.amber,
      "dash",
      "RunPod Aligned vLLM"
    ),
    {
      type: "scatter",
      mode: "markers+text",
      x: nodes.map((n) => n.x),
      y: nodes.map((n) => n.y),
      text: nodes.map(
        (n) => `<b>${n.label}</b><br><span style="font-size:10px;color:${theme.muted}">${n.subtitle}</span>`
      ),
      textposition: "bottom center",
      hovertext: nodes.map((n) => n.hover),
      hoverinfo: "text",
      customdata: nodes.map((n) => n.id),
      marker: {
        size: 30,
        color: nodes.map((n) => n.color),
        line: { color: theme.canvas, width: 2.5 }
      },
      showlegend: false
    }
  ];

  const edgeLabels = [
    { x: 2.55, y: 4.92, text: "passive -> compress" },
    { x: 5.3, y: 4.68, text: "active.nft + sig" },
    { x: 4.1, y: 3.45, text: "manifest" },
    { x: 5.2, y: 3.15, text: "scope_sealed" },
    { x: 7.95, y: 4.42, text: isEnforcing ? "L4 allow / DROP" : "DROP (lockdown)" },
    { x: 5.3, y: 2.32, text: "broker_net :8791" },
    { x: 7.95, y: 2.32, text: "HTTPS/443 only" },
    { x: 4.9, y: 1.05, text: "aligned v2 pods" }
  ];

  const layout = {
    xaxis: { range: [0.2, 10.2], visible: false, fixedrange: true },
    yaxis: { range: [-0.48, 5.75], visible: false, fixedrange: true },
    margin: { l: 10, r: 10, t: 14, b: 10 },
    showlegend: false,
    shapes: [
      {
        type: "rect",
        x0: 0.4,
        y0: 3.65,
        x1: 4.8,
        y1: 5.55,
        line: { color: alpha(theme.cyan, 0.3), width: 1, dash: "dot" },
        fillcolor: alpha(theme.cyan, 0.03),
        layer: "below"
      },
      {
        type: "rect",
        x0: 2.9,
        y0: 1.35,
        x1: 5.0,
        y1: 3.1,
        line: { color: alpha(theme.emerald, 0.35), width: 1, dash: "dot" },
        fillcolor: alpha(theme.emerald, 0.04),
        layer: "below"
      },
      {
        type: "rect",
        x0: 5.7,
        y0: 1.35,
        x1: 7.7,
        y1: 5.05,
        line: { color: alpha(theme.primary, 0.4), width: 1, dash: "dot" },
        fillcolor: alpha(theme.primary, 0.035),
        layer: "below"
      },
      {
        type: "rect",
        x0: 5.7,
        y0: -0.35,
        x1: 7.8,
        y1: 1.1,
        line: { color: alpha(theme.primary, 0.34), width: 1, dash: "dot" },
        fillcolor: alpha(theme.primary, 0.03),
        layer: "below"
      }
    ],
    annotations: [
      {
        x: 2.6,
        y: 5.4,
        text: "ZONE A: OSINT + GATES",
        showarrow: false,
        font: { size: 10, color: theme.cyanBright }
      },
      {
        x: 3.95,
        y: 2.95,
        text: "ZONE C: SEALED INTERNAL",
        showarrow: false,
        font: { size: 10, color: theme.emerald }
      },
      {
        x: 6.7,
        y: 4.9,
        text: "ENFORCEMENT BOUNDARY",
        showarrow: false,
        font: { size: 10, color: theme.redBright }
      },
      {
        x: 6.75,
        y: 0.96,
        text: "GPU TIER (RUNPOD V2)",
        showarrow: false,
        font: { size: 9.5, color: theme.primarySoft }
      },
      ...edgeLabels.map((lbl) => ({
        x: lbl.x,
        y: lbl.y,
        text: lbl.text,
        showarrow: false,
        font: { size: 10, color: theme.textSecondary, family: '"JetBrains Mono", Consolas, monospace' },
        bgcolor: alpha(theme.canvas, 0.85),
        borderpad: 2
      }))
    ]
  };

  return (
    <div className="stack-col">
      <div className="view-desc">
        <div className="view-desc-left">
          <span className="view-desc-title">Architecture Map</span>
          <span className="view-desc-text">
            End-to-end containment topology mapping OSINT ingestion, Gate 1-4 validation, Docker/Kubernetes low-OSI enforcement, Argus research rail, and RunPod v2 GPU nodes.
          </span>
        </div>
        <span className={`pill ${isMock ? "pill-amber" : hasRuntime ? "pill-emerald" : "pill-red"}`}>
          TARGET: {targetLabel}
        </span>
      </div>

      <div className="panel" style={{ padding: 10 }}>
        <div className="toolbar" style={{ marginBottom: 8, padding: "0 4px" }}>
          <div className="chip-strip">
            <span className="small muted">Click any topology node to drill into live flows, manifests, and rules</span>
            <span className={`pill ${activePolicy?.signatureB64 ? "pill-emerald" : "pill-slate"}`}>
              {activePolicy?.signatureB64 ? "ED25519 SIGNED" : "UNSIGNED"}
            </span>
          </div>
          <div className="row-gap">
            {gates && assetCount > 0 && !gates.gate3.signoffCompleted && (
              <button className="btn btn-emerald btn-sm" onClick={onOpenApprove} disabled={busy}>
                <ShieldCheck size={13} /> Approve Gate 3 ({gates.gate3.candidateEndpoints.length} L4)
              </button>
            )}
          </div>
        </div>

        <ChartLegend items={[{ label: "OSINT, router, argus", color: theme.cyan }, { label: "Enforcing / up", color: theme.emerald }, { label: "Staged / warn", color: theme.amber }, { label: "Down / dropped", color: theme.red }, { label: "Disconnected", color: theme.muted }]} />
        <PlotlyChart
          name="Architecture map"
          data={traces as never}
          layout={layout as never}
          height={510}
          onClickPoint={(pt) => {
            const node = nodes.find((n) => n.id === pt.customdata);
            if (node) navigate(node.drill.view, node.drill.params);
          }}
        />
      </div>

      <div className="panel toolbar" style={{ padding: "10px 14px" }}>
        <div className="chip-strip">
          <span className="small muted" style={{ marginRight: 4 }}>Workloads ({targetLabel}):</span>
          {containers.length === 0 ? (
            <span className="small muted">
              No live runtime connected (Docker socket and Kubernetes API disconnected -- 0 workloads running)
            </span>
          ) : (
            containers.map((c) => {
              const up = c.state === "running";
              return (
                <span key={c.id} className="mini-tile mini-static">
                  <span className={`status-dot ${up ? "dot-green" : "dot-red"}`} />
                  <a className="entity-link mono" href={links.to("containers", { container: c.name })} title={`Open ${c.name} in container isolation`}>{c.role}</a>
                  <button className="link-btn" onClick={() => onInspectContainer(c.id)} aria-label={`Inspect ${c.name}`}>inspect</button>
                  <button
                    className="icon-btn"
                    style={{ width: 22, height: 22 }}
                    disabled={busy}
                    title={up ? `Stop ${c.role}` : `Start ${c.role}`}
                    onClick={() => onContainerAction(c.id, up ? "stop" : "start")}
                  >
                    {up ? <Square size={10} /> : <Play size={10} />}
                  </button>
                </span>
              );
            })
          )}
        </div>

        <TileLink href={links.to("runpod")} title="Open RunPod GPUs">
          <span
            className={`status-dot ${
              !isMock && !runpodStatus?.connected
                ? "dot-red"
                : runningGpu > 0
                  ? "dot-green"
                  : "dot-amber"
            }`}
          />
          <span className="mono">RunPod Burn:</span>
          <strong className="mono" style={{ color: "var(--accent-cyan-bright)" }}>
            ${gpuBurn.toFixed(2)}/${gpuCap.toFixed(2)}/hr
          </strong>
          <span className="small muted">({runningGpu}/{maxGpu})</span>
        </TileLink>
      </div>
    </div>
  );
}
