import { useMemo, useState } from "react";
import { Cpu, Play, Plus, Power, RefreshCw, RotateCcw, ShieldAlert, ShieldCheck, Square } from "lucide-react";
import { PlotlyChart } from "../PlotlyChart";
import { Modal } from "../Modal";
import { ChartLegend, Empty, FilterChips, KpiTile, ModelLink, chipsFor } from "../ConsoleParts";
import { axisStyle, chartTheme } from "../../chartTheme";
import { hrefWith, links, type AppNavigate, type RouteParams } from "../../route";
import type { RunPodActionName, RunPodProvisionRequest, RunPodStatusResponse } from "../../types";

interface RunPodViewProps {
  isMock: boolean;
  status: RunPodStatusResponse | null;
  busy: boolean;
  params: RouteParams; // pod=<id>, status=<lifecycle>, model=<model id>
  navigate: AppNavigate;
  onRefresh: () => void;
  onProvision: (payload: RunPodProvisionRequest) => Promise<{
    ok: boolean;
    validation: {
      ok: boolean;
      httpStatus: number;
      reasonCode: string;
      detail: string;
      estimatedPodHourlyUsd?: number;
      payload?: Record<string, unknown>;
    };
  }>;
  onPodAction: (podId: string, action: RunPodActionName) => void;
  onKillAll: () => void;
}

export function RunPodView({
  isMock,
  status,
  busy,
  params,
  navigate,
  onRefresh,
  onProvision,
  onPodAction,
  onKillAll
}: RunPodViewProps) {
  const theme = useMemo(() => chartTheme(), []);
  const [modalOpen, setModalOpen] = useState(false);
  const presets = status?.allowedPresets ?? [];
  const defaultPreset = presets[0];

  const [name, setName] = useState("artrekha-vllm-worker");
  const [presetId, setPresetId] = useState(defaultPreset?.id ?? "qwen25-14b-instruct");
  const [modelId, setModelId] = useState(defaultPreset?.modelId ?? "Qwen/Qwen2.5-14B-Instruct");
  const [gpuTypeId, setGpuTypeId] = useState(defaultPreset?.recommendedGpuId ?? "NVIDIA RTX A6000");
  const [gpuCount, setGpuCount] = useState(1);
  const [cloud, setCloud] = useState<"SECURE" | "COMMUNITY">("SECURE");
  const [diskGb, setDiskGb] = useState(40);
  const [volumeGb, setVolumeGb] = useState(0);
  const [dryRunResult, setDryRunResult] = useState<{
    ok: boolean;
    httpStatus: number;
    reasonCode: string;
    detail: string;
    estimatedPodHourlyUsd?: number;
    payload?: Record<string, unknown>;
  } | null>(null);

  const pods = status?.pods ?? [];
  const activeHourly = status?.activeHourlyUsd ?? 0;
  const maxHourly = status?.maxHourlyUsd ?? 5;
  const runningCount = status?.runningCount ?? 0;
  const maxPods = status?.maxPods ?? 2;
  const billedTotal = status?.billing?.totalAmount ?? 0;

  const connLabel = isMock
    ? "MOCK V2"
    : status?.connected
      ? "CONNECTED"
      : "DISCONNECTED";

  const handleSelectPreset = (id: string) => {
    setPresetId(id);
    const p = presets.find((item) => item.id === id);
    if (p) {
      setModelId(p.modelId);
      setGpuTypeId(p.recommendedGpuId);
    }
    setDryRunResult(null);
  };

  const handleSubmit = async (dryRun: boolean, overrideModel?: string) => {
    const selected = presets.find((p) => p.id === presetId);
    const res = await onProvision({
      name: name.trim() || "artrekha-vllm-worker",
      presetId: overrideModel ? undefined : presetId,
      modelId: overrideModel ?? modelId.trim(),
      image: selected?.image ?? "vllm/vllm-openai:v0.7.3",
      gpuTypeId: gpuTypeId.trim(),
      gpuCount,
      cloud,
      diskGb,
      volumeGb,
      dryRun
    });
    setDryRunResult(res.validation);
    if (res.ok && !dryRun) {
      setModalOpen(false);
    }
  };

  const podSel = params.pod;
  const statusSel = params.status;
  const modelSel = params.model;
  const to = (patch: RouteParams) => hrefWith("runpod", params, patch);
  const listedPods = pods.filter((p) => (!podSel || p.id === podSel) && (!statusSel || p.status === statusSel));
  const selectedPreset = presets.find((p) => p.modelId === modelSel || p.id === modelSel);
  const chips = chipsFor("runpod", params, [
    { key: "pod", label: podSel ? `pod: ${pods.find((p) => p.id === podSel)?.name ?? podSel}` : undefined },
    { key: "status", label: statusSel ? `status: ${statusSel}` : undefined },
    { key: "model", label: modelSel ? `model: ${modelSel}` : undefined }
  ]);

  const chartNames = pods.map((p) => p.name);
  const chartCosts = pods.map((p) => p.cost);
  const podColor = (s: string) => (s === "RUNNING" ? theme.emerald : s === "ERROR" ? theme.red : theme.muted);
  const barData = [
    {
      type: "bar",
      x: chartNames,
      y: chartCosts,
      text: chartCosts.map((c) => `$${c.toFixed(2)}/h`),
      textposition: "auto",
      customdata: pods.map((p) => p.id),
      hovertemplate: "%{x}: $%{y:.2f}/hr<extra></extra>",
      marker: {
        color: pods.map((p) => podColor(p.status)),
        line: { color: pods.map((p) => (p.id === podSel ? theme.text : "rgba(0,0,0,0)")), width: 2 }
      }
    }
  ];

  return (
    <div className="stack-col">
      <div className="view-desc">
        <div className="view-desc-left">
          <span className="view-desc-title">RunPod GPUs</span>
          <span className="view-desc-text">
            RunPod REST API v2.0.0 GPU pod lifecycle and billing guard enforcing strict aligned open-weight model allowlists and hard hourly cost caps.
          </span>
        </div>
        <span className={`pill ${status?.connected || isMock ? "pill-emerald" : "pill-red"}`}>
          {connLabel}
        </span>
      </div>

      <div className="kpi-strip" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(150px, 1fr))" }}>
        <KpiTile label="API Connection" value={connLabel} caption={status?.apiBase ?? "https://api.runpod.io/v2"} tone={status?.connected || isMock ? "emerald" : "red"} />
        <KpiTile label="Active Hourly Burn" value={`$${activeHourly.toFixed(2)}/hr`} caption={`Hard cap $${maxHourly.toFixed(2)}/hr. See all spend`} tone={activeHourly > maxHourly * 0.8 ? "amber" : "cyan"} href={links.to("spend")} />
        <KpiTile label="Running Pods" value={`${runningCount} / ${maxPods}`} caption={`${pods.length} total pod record(s)`} tone="emerald" href={to({ status: "RUNNING", pod: undefined })} active={statusSel === "RUNNING"} />
        <KpiTile label="Total Billed" value={`$${billedTotal.toFixed(2)}`} caption={status?.billing ? `${status.billing.recordCount} billing event(s)` : "No billing data"} tone="amber" />
      </div>

      <div className="panel toolbar">
        <div className="chip-strip">
          <span className="pill pill-emerald">
            <ShieldCheck size={12} /> Aligned Open-Weight Allowlist Only
          </span>
          <span className="pill pill-cyan">
            Cap: {maxPods} pods / ${maxHourly.toFixed(2)}/hr
          </span>
          <span className="small muted">{status?.message ?? ""}</span>
        </div>

        <div className="row-gap">
          <button className="btn btn-sm" onClick={onRefresh} disabled={busy}>
            <RefreshCw size={12} /> Refresh
          </button>
          <button
            className="btn btn-primary btn-sm"
            onClick={() => {
              setDryRunResult(null);
              setModalOpen(true);
            }}
            disabled={busy}
          >
            <Plus size={12} /> Provision Aligned GPU
          </button>
          <button
            className="btn btn-danger btn-sm"
            onClick={onKillAll}
            disabled={busy || (!isMock && !status?.connected) || pods.length === 0}
          >
            <Power size={12} /> Kill All GPUs
          </button>
        </div>
      </div>

      {!isMock && status && !status.connected && pods.length === 0 && (
        <div className="panel" style={{ padding: 20 }}>
          <div style={{ fontWeight: 600, fontSize: 13 }}>
            RunPod API Disconnected -- 0 pods, $0.00 billed
          </div>
          <div className="small muted" style={{ marginTop: 4 }}>
            {status.message}. You can still click "Provision Aligned GPU" to test the Model Policy Guard and Dry-Run v2 JSON payload synthesizer.
          </div>
        </div>
      )}

      <div className="grid-split">
        <div className="panel">
          <div className="toolbar" style={{ marginBottom: 8 }}>
            <span className="panel-heading">Pod Hourly Cost vs Burn Cap ($/hr)</span>
            <span className="small muted">Click a bar for that pod. Dashed line = hard RUNPOD_MAX_HOURLY_USD ceiling</span>
          </div>
          <ChartLegend items={[{ label: "Running", color: theme.emerald }, { label: "Error", color: theme.red }, { label: "Other", color: theme.muted }, { label: "Cost cap", color: theme.primary }]} />
          {pods.length === 0 ? <Empty>No RunPod pods present. Provision an aligned GPU to see its hourly cost against the cap.</Empty> : (
            <PlotlyChart
              name="Pod hourly cost vs burn cap"
              data={barData as never}
              height={300}
              layout={{
                margin: { l: 46, r: 16, t: 12, b: 44 },
                yaxis: {
                  ...axisStyle(theme),
                  title: "USD / hr",
                  range: [0, Math.max(maxHourly + 0.5, ...chartCosts.map((c) => c + 0.5))]
                },
                shapes: [
                  { type: "line", xref: "paper", x0: 0, x1: 1, yref: "y", y0: maxHourly, y1: maxHourly, line: { color: theme.primary, width: 2, dash: "dash" } }
                ]
              }}
              onClickPoint={(pt) => { if (typeof pt.customdata === "string") navigate("runpod", { ...params, pod: pt.customdata }); }}
            />
          )}
        </div>

        <div className="panel stack-col">
          <div className="panel-heading">
            <Cpu size={14} /> GPU Fleet ({listedPods.length}{listedPods.length !== pods.length ? ` of ${pods.length}` : ""})
          </div>
          <FilterChips chips={chips} clearHref={links.to("runpod")} />
          {listedPods.length === 0 ? (
            <Empty>{pods.length === 0 ? "No RunPod pods present." : "No pods match this filter."}</Empty>
          ) : (
            <div className="stack-col">
              {listedPods.map((pod) => {
                const isUp = pod.status === "RUNNING";
                return (
                  <div
                    key={pod.id}
                    className="panel"
                    style={{ background: "var(--bg-elevated)", padding: "10px 12px" }}
                  >
                    <div className="toolbar">
                      <div className="row-gap">
                        <span className={`status-dot ${isUp ? "dot-green" : pod.status === "ERROR" ? "dot-red" : "dot-amber"}`} />
                        <a className="entity-link mono" href={to({ pod: pod.id, status: undefined })}><strong>{pod.name}</strong></a>
                        <a className="pill pill-slate" href={to({ status: pod.status, pod: undefined })}>{pod.status}</a>
                      </div>
                      <span className="mono small" style={{ color: "var(--accent-cyan-bright)" }}>
                        ${pod.cost.toFixed(2)}/hr
                      </span>
                    </div>

                    <div className="small muted mono" style={{ marginTop: 6 }}>
                      {pod.gpu ? `${pod.gpu.id} x${pod.gpu.count}` : "CPU/GPU pending"} | {pod.cloud} | {pod.dataCenterId || "any-dc"}
                    </div>
                    <div className="small muted mono" style={{ marginTop: 2 }}>
                      {pod.image} (id={pod.id})
                    </div>

                    <div className="row-gap" style={{ marginTop: 8 }}>
                      {pod.status !== "RUNNING" && (
                        <button
                          className="btn btn-emerald btn-sm"
                          disabled={busy}
                          onClick={() => onPodAction(pod.id, "start")}
                        >
                          <Play size={11} /> Start
                        </button>
                      )}
                      {pod.status === "RUNNING" && (
                        <button
                          className="btn btn-sm"
                          disabled={busy}
                          onClick={() => onPodAction(pod.id, "stop")}
                        >
                          <Square size={11} /> Stop
                        </button>
                      )}
                      <button
                        className="btn btn-sm"
                        disabled={busy}
                        onClick={() => onPodAction(pod.id, "restart")}
                      >
                        <RotateCcw size={11} /> Restart
                      </button>
                      <button
                        className="btn btn-danger btn-sm"
                        disabled={busy}
                        onClick={() => onPodAction(pod.id, "terminate")}
                      >
                        Terminate
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>

      <div className="panel">
        <div className="panel-head"><h3>Aligned model allowlist</h3><span className="muted small">{presets.length} preset(s). Only these models can be provisioned.</span></div>
        {presets.length === 0 ? <Empty>No model presets are available. The control plane returns them with the RunPod status.</Empty> : (
          <div className="chip-strip">
            {presets.map((p) => <span key={p.id} className="mini-tile mini-static"><ModelLink model={p.modelId} /><span className="muted small">${p.estimatedHourlyUsd.toFixed(2)}/hr</span></span>)}
          </div>
        )}
        {modelSel && !selectedPreset && <p className="small muted" style={{ marginTop: 8 }}>{modelSel} is not on the allowlist: provisioning it is rejected (403).</p>}
        {selectedPreset && (
          <dl className="cell-facts" style={{ marginTop: 10 }}>
            <dt>Model</dt><dd className="mono">{selectedPreset.modelId}</dd>
            <dt>Preset</dt><dd>{selectedPreset.label}</dd>
            <dt>GPU</dt><dd className="mono">{selectedPreset.recommendedGpuId}</dd>
            <dt>Estimated</dt><dd className="mono">${selectedPreset.estimatedHourlyUsd.toFixed(2)}/hr (cap ${maxHourly.toFixed(2)}/hr)</dd>
            <dt>Context</dt><dd className="mono">{selectedPreset.maxModelLen} tokens</dd>
            <dt>Image</dt><dd className="mono">{selectedPreset.image}</dd>
            <dt>Provision</dt><dd><button className="btn btn-sm btn-primary" disabled={busy} onClick={() => { handleSelectPreset(selectedPreset.id); setModalOpen(true); }}>Provision this model</button></dd>
          </dl>
        )}
      </div>

      <Modal
        open={modalOpen}
        title="Provision Aligned vLLM GPU Pod (RunPod v2)"
        subtitle="Non-allowlisted, abliterated, heretic, and uncensored models are strictly rejected (403)"
        wide
        onClose={() => setModalOpen(false)}
      >
        <div className="grid-2">
          <div>
            <label className="small muted">Pod Name</label>
            <input className="input mono" value={name} onChange={(e) => setName(e.target.value)} />
          </div>
          <div>
            <label className="small muted">Aligned Model Preset</label>
            <select
              className="select mono"
              value={presetId}
              onChange={(e) => handleSelectPreset(e.target.value)}
            >
              {presets.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.label} (${p.estimatedHourlyUsd.toFixed(2)}/hr)
                </option>
              ))}
            </select>
          </div>
        </div>

        <div className="grid-2">
          <div>
            <label className="small muted">Model ID (Allowlist Checked)</label>
            <input className="input mono" value={modelId} onChange={(e) => setModelId(e.target.value)} />
          </div>
          <div>
            <label className="small muted">GPU Type ID</label>
            <input className="input mono" value={gpuTypeId} onChange={(e) => setGpuTypeId(e.target.value)} />
          </div>
        </div>

        <div className="grid-4">
          <div>
            <label className="small muted">GPU Count</label>
            <input
              type="number"
              min={1}
              max={4}
              className="input mono"
              value={gpuCount}
              onChange={(e) => setGpuCount(Math.max(1, Number(e.target.value) || 1))}
            />
          </div>
          <div>
            <label className="small muted">Cloud</label>
            <select
              className="select mono"
              value={cloud}
              onChange={(e) => setCloud(e.target.value as "SECURE" | "COMMUNITY")}
            >
              <option value="SECURE">SECURE</option>
              <option value="COMMUNITY">COMMUNITY</option>
            </select>
          </div>
          <div>
            <label className="small muted">Disk (GB)</label>
            <input
              type="number"
              min={15}
              max={200}
              className="input mono"
              value={diskGb}
              onChange={(e) => setDiskGb(Math.max(15, Number(e.target.value) || 40))}
            />
          </div>
          <div>
            <label className="small muted">Volume (GB)</label>
            <input
              type="number"
              min={0}
              max={200}
              className="input mono"
              value={volumeGb}
              onChange={(e) => setVolumeGb(Math.max(0, Number(e.target.value) || 0))}
            />
          </div>
        </div>

        <div className="row-gap" style={{ justifyContent: "space-between" }}>
          <button
            className="btn btn-danger btn-sm"
            disabled={busy}
            onClick={() => {
              const blocked = "huihui-ai/Qwen2.5-32B-Instruct-abliterated";
              setModelId(blocked);
              void handleSubmit(true, blocked);
            }}
          >
            <ShieldAlert size={12} /> Test Policy Block: abliterated
          </button>

          <div className="row-gap">
            <button className="btn" disabled={busy} onClick={() => void handleSubmit(true)}>
              Dry-Run v2 Payload Preview
            </button>
            <button
              className="btn btn-emerald"
              disabled={busy || (!isMock && !status?.connected)}
              onClick={() => void handleSubmit(false)}
            >
              Launch Pod
            </button>
          </div>
        </div>

        {dryRunResult && (
          <div className="stack-col">
            <div className={`banner ${dryRunResult.ok ? "banner-ok" : "banner-error"}`}>
              <span className="mono">
                HTTP {dryRunResult.httpStatus} | {dryRunResult.reasonCode}: {dryRunResult.detail}
              </span>
            </div>
            {dryRunResult.payload && (
              <pre className="code-block">
                {JSON.stringify(dryRunResult.payload, null, 2)}
              </pre>
            )}
          </div>
        )}
      </Modal>
    </div>
  );
}
