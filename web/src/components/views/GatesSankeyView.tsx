import { useMemo } from "react";
import { FileJson, Globe, Link2, ShieldCheck, UploadCloud, Zap } from "lucide-react";
import { PlotlyChart } from "../PlotlyChart";
import { ChartLegend, Empty, FilterChips, HashLink, HostLink, KpiTile, TileLink, chipsFor } from "../ConsoleParts";
import { alpha, axisStyle, chartTheme } from "../../chartTheme";
import { hrefWith, links, type AppNavigate, type RouteParams } from "../../route";
import type { CanonicalAsset, GateEvaluationResult, IngestionReport } from "../../types";

export interface DnsCorroborationRow {
  assetId: string;
  domain: string;
  passiveIps: string[];
  liveIps: string[];
  matchesPassive: boolean;
  error?: string;
}

interface GatesSankeyViewProps {
  isMock: boolean;
  ingestion: IngestionReport | null;
  gates: GateEvaluationResult | null;
  corroborationResult: DnsCorroborationRow[] | null;
  busy: boolean;
  params: RouteParams; // status=, flow=, host=, tokens=
  navigate: AppNavigate;
  onIngestDemo: () => void;
  onCorroborateDns: () => void;
  onOpenUpload: () => void;
  onOpenConnect: () => void;
  onOpenManifest: () => void;
  onOpenApprove: () => void;
  onInspectAsset: (assetId: string) => void;
}

type Status = CanonicalAsset["finalStatus"];
const STATUSES: Status[] = ["ELIGIBLE", "WARN_NEEDS_REVIEW", "QUARANTINED"];
const STATUS_LABEL: Record<Status, string> = { ELIGIBLE: "Eligible", WARN_NEEDS_REVIEW: "Needs review", QUARANTINED: "Quarantined" };

// Sankey node order. A node click filters the asset list to the assets that flowed through that node.
const NODE_KEYS = ["raw", "stripped", "structured", "g1in", "g1out", "elig", "warn", "fp", "rules"] as const;
type FlowKey = (typeof NODE_KEYS)[number];
const FLOW_LABEL: Record<FlowKey, string> = {
  raw: "raw events", stripped: "stripped blobs", structured: "structured events", g1in: "G1 in-scope", g1out: "G1 quarantined",
  elig: "G2 eligible", warn: "G2 needs review", fp: "G2 false positives", rules: "G3 L4 rules"
};
const FLOW_TEST: Partial<Record<FlowKey, (a: CanonicalAsset) => boolean>> = {
  g1in: (a) => a.gate1Status === "IN_SCOPE",
  g1out: (a) => a.gate1Status === "QUARANTINED",
  elig: (a) => a.gate2Status === "ELIGIBLE",
  warn: (a) => a.gate2Status === "WARN_NEEDS_REVIEW",
  fp: (a) => a.fpCount > 0
};

export function GatesSankeyView({
  isMock, ingestion, gates, corroborationResult, busy, params, navigate,
  onIngestDemo, onCorroborateDns, onOpenUpload, onOpenConnect, onOpenManifest, onOpenApprove, onInspectAsset
}: GatesSankeyViewProps) {
  const theme = useMemo(() => chartTheme(), []);
  const assets = gates?.assets ?? [];
  const status = STATUSES.find((s) => s === params.status);
  const flow = NODE_KEYS.find((k) => k === params.flow);
  const host = params.host;
  const tokens = params.tokens === "raw" || params.tokens === "canonical" ? params.tokens : undefined;
  const flowTest = flow ? FLOW_TEST[flow] : undefined;

  const filteredAssets = assets.filter((a) => (!status || a.finalStatus === status) && (!flowTest || flowTest(a)) && (!host || a.value === host || a.id === host));
  const selected = host ? assets.find((a) => a.value === host || a.id === host) : undefined;
  const to = (patch: RouteParams) => hrefWith("gates", params, patch);

  const rawEvents = ingestion?.rawEventCount ?? 0;
  const blobsStripped = ingestion?.strippedBlobCount ?? 0;
  const structuredEvents = Math.max(0, rawEvents - blobsStripped);
  const g1In = gates?.gate1.inScopeCount ?? 0;
  const g1Quar = gates?.gate1.quarantinedCount ?? 0;
  const g2Elig = gates?.gate2.eligibleCount ?? 0;
  const g2Warn = gates?.gate2.warnCount ?? 0;
  const g2Fp = gates?.gate2.fpCount ?? 0;
  const l4Rules = gates?.gate3.candidateEndpoints.length ?? 0;

  const rawLinks: Array<{ source: number; target: number; value: number; color: string }> = [
    { source: 0, target: 1, value: blobsStripped, color: alpha(theme.muted, 0.45) },
    { source: 0, target: 2, value: structuredEvents, color: alpha(theme.primary, 0.45) },
    { source: 2, target: 3, value: g1In, color: alpha(theme.emerald, 0.45) },
    { source: 2, target: 4, value: g1Quar, color: alpha(theme.red, 0.45) },
    { source: 3, target: 5, value: g2Elig, color: alpha(theme.emerald, 0.55) },
    { source: 3, target: 6, value: g2Warn, color: alpha(theme.amber, 0.55) },
    { source: 3, target: 7, value: g2Fp, color: alpha(theme.red, 0.5) },
    { source: 5, target: 8, value: l4Rules, color: alpha(theme.emerald, 0.75) }
  ].filter((l) => l.value > 0);

  // Plotly mis-positions the labels of sankey nodes that have no link (NaN transforms), so only linked nodes are drawn.
  const used = [...new Set(rawLinks.flatMap((l) => [l.source, l.target]))].sort((a, b) => a - b);
  const remap = new Map(used.map((n, i) => [n, i]));
  const nodeColors = [theme.primary, theme.muted, theme.primary, theme.emerald, theme.red, theme.emerald, theme.amber, theme.red, theme.emerald];
  const sankeyTrace = [
    {
      type: "sankey",
      orientation: "h",
      arrangement: "fixed", // nodes stay put so a click is a click (dragging a node swallows it)
      node: {
        pad: 16,
        thickness: 18,
        line: { color: used.map((n) => (NODE_KEYS[n] === flow ? theme.text : theme.canvas)), width: 1.5 },
        label: [
          `Raw Events (${rawEvents})`, `Stripped Blobs (${blobsStripped})`, `Structured (${structuredEvents})`,
          `G1 In-Scope (${g1In})`, `G1 Quarantined (${g1Quar})`, `G2 Eligible (${g2Elig})`,
          `G2 Warn (${g2Warn})`, `G2 False Pos (${g2Fp})`, `G3 L4 Rules (${l4Rules})`
        ].filter((_, i) => remap.has(i)),
        color: nodeColors.filter((_, i) => remap.has(i))
      },
      link: {
        source: rawLinks.map((l) => remap.get(l.source)),
        target: rawLinks.map((l) => remap.get(l.target)),
        value: rawLinks.map((l) => l.value),
        color: rawLinks.map((l) => l.color)
      }
    }
  ];

  const rawTok = ingestion?.estimatedRawTokens ?? 0;
  const canTok = ingestion?.estimatedCanonicalTokens ?? 0;
  const tokenKeys = ["raw", "canonical"];
  const tokenBarTrace = [
    {
      type: "bar",
      x: ["Raw OSINT", "Canonical"],
      y: [rawTok, canTok],
      text: [`${rawTok} tok`, `${canTok} tok`],
      textposition: "auto",
      customdata: tokenKeys,
      hovertemplate: "%{x}: %{y} tokens<extra></extra>",
      marker: {
        color: [theme.muted, theme.emerald],
        line: { color: tokenKeys.map((k) => (k === tokens ? theme.text : "rgba(0,0,0,0)")), width: 2 }
      }
    }
  ];

  const onSankeyClick = (pt: { pointNumber: number; source?: { pointNumber?: number }; target?: { pointNumber?: number } }) => {
    // A link click filters to the node it flows into; a node click filters to that node.
    const idx = pt.target?.pointNumber ?? (pt.source ? remap.get(rawLinks[pt.pointNumber]?.target) : pt.pointNumber);
    const key = idx === undefined ? undefined : NODE_KEYS[used[idx]];
    if (!key) return;
    if (key === "rules") navigate("osi");
    else if (key === "raw" || key === "stripped") navigate("gates", { ...params, tokens: "raw", flow: undefined });
    else if (key === "structured") navigate("gates", { ...params, tokens: "canonical", flow: undefined });
    else navigate("gates", { ...params, flow: key, tokens: undefined, host: undefined });
  };

  const chips = chipsFor("gates", params, [
    { key: "status", label: status ? `status: ${STATUS_LABEL[status]}` : undefined },
    { key: "flow", label: flow ? `flow: ${FLOW_LABEL[flow]}` : undefined },
    { key: "host", label: host ? `host: ${host}` : undefined },
    { key: "tokens", label: tokens ? `tokens: ${tokens}` : undefined }
  ]);
  const count = (s: Status) => assets.filter((a) => a.finalStatus === s).length;

  return (
    <div className="stack-col">
      <div className="view-desc">
        <span className="view-desc-title">Gates &amp; Funnel</span>
        <span className="view-desc-text">
          Deterministic SpiderFoot token compression and 4-stage validation pipeline quarantining out-of-scope, CDN, stale, and false-positive findings before firewall admission.
          {isMock && <span className="pill pill-amber pill-xs">demo data</span>}
        </span>
      </div>

      <div className="panel toolbar" style={{ padding: "10px 14px" }}>
        <div className="chip-strip">
          <span className="pill pill-cyan">G1: {g1In} in / {g1Quar} quar</span>
          <span className="pill pill-amber">G2: {g2Elig} elig / {g2Warn} warn</span>
          <span className={`pill ${gates?.gate3.signoffCompleted ? "pill-emerald" : "pill-amber"}`}>G3: {gates?.gate3.status ?? "IDLE"}</span>
          <span className="pill pill-slate">G4: {gates?.gate4.manifest.estimatedTokens ?? 0}/{gates?.gate4.manifest.tokenBudget ?? 0} tok</span>
        </div>

        <div className="row-gap">
          {isMock && (
            <button className="btn btn-sm" onClick={onIngestDemo} disabled={busy}><Zap size={12} /> Demo OSINT</button>
          )}
          <button className="btn btn-sm" onClick={onCorroborateDns} disabled={busy || assets.length === 0} title="Check live DNS A/AAAA resolution against passive OSINT IPs">
            <Globe size={12} /> Corroborate DNS
          </button>
          <button className="btn btn-sm" onClick={onOpenUpload} disabled={busy}><UploadCloud size={12} /> Upload</button>
          <button className="btn btn-sm" onClick={onOpenConnect} disabled={busy}><Link2 size={12} /> SpiderFoot API</button>
          <button className="btn btn-sm" onClick={onOpenManifest} disabled={!gates || assets.length === 0}><FileJson size={12} /> Manifest</button>
          {gates && assets.length > 0 && !gates.gate3.signoffCompleted && (
            <button className="btn btn-emerald btn-sm" onClick={onOpenApprove} disabled={busy}><ShieldCheck size={12} /> Approve Gate 3</button>
          )}
        </div>
      </div>

      {corroborationResult && corroborationResult.length > 0 && (
        <div className="panel stack-col" style={{ padding: "10px 14px" }}>
          <div className="toolbar">
            <span className="panel-heading">
              Live DNS Corroboration ({corroborationResult.filter((r) => r.matchesPassive).length}/{corroborationResult.length} matched passive discovery)
            </span>
            <span className="small muted">Passive A/AAAA records vs live system resolver</span>
          </div>
          <div className="chip-strip">
            {corroborationResult.map((r) => (
              <TileLink key={r.assetId} href={links.host(r.domain)} title={`Passive: ${r.passiveIps.join(", ") || "-"} | Live: ${r.liveIps.join(", ") || r.error || "-"}`}>
                <span className={`pill ${r.matchesPassive ? "pill-emerald" : "pill-amber"}`}>{r.matchesPassive ? "MATCH" : r.error ? "ERR" : "DRIFT"}</span>
                <span className="mono">{r.domain}</span>
                <span className="small muted mono">{r.liveIps[0] ?? r.error ?? "-"}</span>
              </TileLink>
            ))}
          </div>
        </div>
      )}

      {assets.length === 0 ? (
        <div className="panel" style={{ padding: 28, textAlign: "center" }}>
          <div style={{ fontWeight: 600, fontSize: 14 }}>No live OSINT ingested yet</div>
          <div className="small muted" style={{ marginTop: 6 }}>
            Upload a SpiderFoot JSON/CSV export or connect an external SpiderFoot instance to populate Gates 1-4.
          </div>
          <div className="row-gap" style={{ justifyContent: "center", marginTop: 14 }}>
            <button className="btn btn-primary btn-sm" onClick={onOpenUpload} disabled={busy}><UploadCloud size={13} /> Upload SpiderFoot Export</button>
            <button className="btn btn-sm" onClick={onOpenConnect} disabled={busy}><Link2 size={13} /> Connect SpiderFoot API</button>
          </div>
        </div>
      ) : (
        <>
          <div className="grid-split">
            <div className="panel" style={{ padding: 12 }}>
              <div className="panel-head">
                <h3>Recon-to-Gate Data Flow (Sankey)</h3>
                <span className="muted small">Click a stage to filter the assets below</span>
              </div>
              <PlotlyChart
                name="Recon-to-gate data flow"
                data={sankeyTrace as never}
                layout={{ margin: { l: 10, r: 10, t: 12, b: 12 } }}
                height={330}
                onClickPoint={(pt) => onSankeyClick(pt as never)}
              />
            </div>

            <div className="panel" style={{ padding: 12 }}>
              <div className="panel-head">
                <h3>Token Load Reduction ({ingestion?.tokenReductionPct ?? 0}% Saved)</h3>
                <span className="muted small">Click a bar for detail</span>
              </div>
              <PlotlyChart
                name="Token load reduction"
                data={tokenBarTrace as never}
                layout={{
                  margin: { l: 44, r: 16, t: 12, b: 34 },
                  yaxis: { ...axisStyle(theme), title: "Est. Tokens" }
                }}
                height={330}
                onClickPoint={(pt) => {
                  const key = pt.customdata as string | undefined;
                  if (key) navigate("gates", { ...params, tokens: key });
                }}
              />
            </div>
          </div>

          {tokens && ingestion && (
            <div className="panel">
              <div className="panel-head"><h3>{tokens === "raw" ? "Raw OSINT" : "Canonical manifest"}</h3></div>
              <dl className="cell-facts">
                {tokens === "raw" ? (
                  <>
                    <dt>Raw events</dt><dd className="mono">{rawEvents}</dd>
                    <dt>Stripped blobs</dt><dd className="mono">{blobsStripped}</dd>
                    <dt>Raw size</dt><dd className="mono">{ingestion.rawBytes} bytes, about {rawTok} tokens</dd>
                    <dt>Modules used</dt><dd className="mono">{ingestion.modulesUsed.join(", ") || "-"}</dd>
                  </>
                ) : (
                  <>
                    <dt>Canonical assets</dt><dd className="mono">{ingestion.deduplicatedAssetCount}</dd>
                    <dt>Canonical size</dt><dd className="mono">{ingestion.canonicalBytes} bytes, about {canTok} tokens</dd>
                    <dt>Saved</dt><dd className="mono">{ingestion.tokenReductionPct}%</dd>
                    <dt>Scan</dt><dd className="mono">{ingestion.scanId} ({ingestion.sourceMode})</dd>
                  </>
                )}
              </dl>
            </div>
          )}

          <div className="kpi-strip" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(130px, 1fr))" }}>
            <KpiTile label="All assets" value={assets.length} tone="slate" href={to({ status: undefined })} active={!status} />
            {STATUSES.map((s) => (
              <KpiTile key={s} label={STATUS_LABEL[s]} value={count(s)} tone={s === "ELIGIBLE" ? "emerald" : s === "WARN_NEEDS_REVIEW" ? "amber" : "red"} href={to({ status: s })} active={status === s} />
            ))}
          </div>

          {selected && (
            <div className="panel">
              <div className="panel-head">
                <h3>Asset <span className="mono">{selected.value}</span></h3>
                <button className="btn btn-sm" onClick={() => onInspectAsset(selected.id)}>Inspect provenance</button>
              </div>
              <dl className="cell-facts">
                <dt>Kind</dt><dd>{selected.kind}</dd>
                <dt>Status</dt><dd><span className={`pill pill-xs ${selected.finalStatus === "ELIGIBLE" ? "pill-emerald" : selected.finalStatus === "WARN_NEEDS_REVIEW" ? "pill-amber" : "pill-red"}`}>{STATUS_LABEL[selected.finalStatus]}</span>{selected.warnAcknowledged && <span className="pill pill-cyan pill-xs">ACK</span>}</dd>
                <dt>Resolved IPs</dt><dd className="mono">{selected.resolvedIps.join(", ") || "-"}</dd>
                <dt>Sources</dt><dd>{selected.sources.join(", ") || "-"} ({selected.eventCount} events)</dd>
                <dt>Gate 1</dt><dd>{selected.gate1Status}{selected.gate1Reasons.length > 0 ? `: ${selected.gate1Reasons.join(", ")}` : ""}</dd>
                <dt>Gate 2</dt><dd>{selected.gate2Status}{selected.gate2Reasons.length > 0 ? `: ${selected.gate2Reasons.join(", ")}` : ""}</dd>
                <dt>Firewall</dt><dd><HashLink to={links.to("osi", { host: selected.value })}>Show on the L2-L4 firewall map</HashLink></dd>
              </dl>
            </div>
          )}

          <div className="panel" style={{ padding: "12px 14px" }}>
            <div className="panel-head">
              <h3>Assets</h3>
              <span className="muted small">{filteredAssets.length} of {assets.length} shown</span>
            </div>
            <ChartLegend items={[{ label: "Eligible", color: theme.emerald }, { label: "Needs review", color: theme.amber }, { label: "Quarantined", color: theme.red }]} />
            <FilterChips chips={chips} clearHref={links.to("gates")} />
            {filteredAssets.length === 0 ? (
              <Empty>No assets match this filter.</Empty>
            ) : (
              <div className="chip-strip">
                {filteredAssets.map((a) => {
                  const dot = a.finalStatus === "ELIGIBLE" ? "dot-green" : a.finalStatus === "WARN_NEEDS_REVIEW" ? "dot-amber" : "dot-red";
                  return (
                    <span key={a.id} className="mini-tile mini-static">
                      <span className={`status-dot ${dot}`} />
                      <HostLink host={a.value} />
                      <span className="small muted">{a.resolvedIps[0] ?? "-"}</span>
                      {a.warnAcknowledged && <span className="pill pill-cyan">ACK</span>}
                      <button className="link-btn" onClick={() => onInspectAsset(a.id)} aria-label={`Inspect ${a.value}`}>inspect</button>
                    </span>
                  );
                })}
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
}
