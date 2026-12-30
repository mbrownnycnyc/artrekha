import { useMemo, useState } from "react";
import { Send } from "lucide-react";
import { PlotlyChart } from "../PlotlyChart";
import { ChartLegend, Empty, FilterChips, KpiTile, chipsFor } from "../ConsoleParts";
import { axisStyle, chartTheme } from "../../chartTheme";
import { hrefWith, links, type AppNavigate, type RouteParams } from "../../route";
import type { ResearchAuditEntry, ResearchContract } from "../../types";

interface ArgusRailViewProps {
  contract: ResearchContract | null;
  auditEntries: ResearchAuditEntry[];
  busy: boolean;
  params: RouteParams; // stage=https|creds|ssrf, decision=ALLOWED|BLOCKED, reason=<code>
  navigate: AppNavigate;
  onFetch: (payload: { url: string; method: "GET" | "HEAD"; requester: string; purpose: string }) => void;
  onInspectEntry: (entryId: string) => void;
}

const PRESETS: Array<{ label: string; url: string; block: boolean }> = [
  { label: "http://", url: "http://example.com/", block: true },
  { label: ":8443", url: "https://example.com:8443/", block: true },
  { label: "169.254.169.254", url: "https://169.254.169.254/latest/meta-data", block: true },
  { label: "10.0.0.1", url: "https://10.0.0.1/admin", block: true },
  { label: "user:pass@", url: "https://user:pass@example.com/", block: true },
  { label: "https://example.com", url: "https://example.com/", block: false }
];

type Stage = "https" | "creds" | "ssrf";
const STAGE_LABEL: Record<Stage, string> = { https: "HTTPS + :443", creds: "No credentials", ssrf: "Dial SSRF pin" };
// Which inspection stage refused a request, from its reason code.
function stageOf(e: ResearchAuditEntry): Stage | "allowed" {
  if (e.decision === "ALLOWED") return "allowed";
  if (/CRED/i.test(e.reasonCode)) return "creds";
  if (/SSRF|REDIRECT|PRIVATE|DNS|METADATA/i.test(e.reasonCode)) return "ssrf";
  return "https";
}

export function ArgusRailView({ contract, auditEntries, busy, params, navigate, onFetch, onInspectEntry }: ArgusRailViewProps) {
  const theme = useMemo(() => chartTheme(), []);
  const [url, setUrl] = useState("https://example.com/");
  const [method, setMethod] = useState<"GET" | "HEAD">("GET");

  const stage = (["https", "creds", "ssrf"] as const).find((s) => s === params.stage);
  const decision = params.decision === "ALLOWED" || params.decision === "BLOCKED" ? params.decision : undefined;
  const reason = params.reason;
  const to = (patch: RouteParams) => hrefWith("argus", params, patch);

  const allowedCount = auditEntries.filter((e) => e.decision === "ALLOWED").length;
  const blockedCount = auditEntries.filter((e) => e.decision === "BLOCKED").length;
  const stageCount = (s: Stage) => auditEntries.filter((e) => stageOf(e) === s).length;

  const reasons = useMemo(() => {
    const map = new Map<string, { count: number; allowed: boolean }>();
    for (const e of auditEntries) {
      const prev = map.get(e.reasonCode);
      map.set(e.reasonCode, { count: (prev?.count ?? 0) + 1, allowed: e.decision === "ALLOWED" });
    }
    return Array.from(map.entries());
  }, [auditEntries]);

  const listed = auditEntries.filter((e) => (!decision || e.decision === decision) && (!stage || stageOf(e) === stage) && (!reason || e.reasonCode === reason));

  const pipeNodes = [
    { key: "requests", x: 1, y: 2, label: `Requests (${auditEntries.length})`, color: theme.primary, on: !decision && !stage && !reason },
    { key: "https", x: 2.5, y: 2, label: `HTTPS + :443 (${stageCount("https")})`, color: theme.primary, on: stage === "https" },
    { key: "creds", x: 4.0, y: 2, label: `No Creds (${stageCount("creds")})`, color: theme.primary, on: stage === "creds" },
    { key: "ssrf", x: 5.5, y: 2, label: `Dial SSRF Pin (${stageCount("ssrf")})`, color: theme.amber, on: stage === "ssrf" },
    { key: "allowed", x: 7.2, y: 2.9, label: `Allowed (${allowedCount})`, color: theme.emerald, on: decision === "ALLOWED" },
    { key: "blocked", x: 7.2, y: 1.1, label: `Blocked 403 (${blockedCount})`, color: theme.red, on: decision === "BLOCKED" }
  ];
  const pipeTrace = [
    { type: "scatter", mode: "lines", x: [1, 2.5, 4.0, 5.5, 7.2, null, 5.5, 7.2], y: [2, 2, 2, 2, 2.9, null, 2, 1.1], line: { color: theme.border, width: 2.5 }, hoverinfo: "skip" },
    {
      type: "scatter",
      mode: "markers+text",
      x: pipeNodes.map((n) => n.x),
      y: pipeNodes.map((n) => n.y),
      text: pipeNodes.map((n) => n.label),
      textfont: { color: theme.textSecondary },
      textposition: "bottom center",
      hovertext: pipeNodes.map((n) => `${n.label}<br>Click to filter`),
      hoverinfo: "text",
      customdata: pipeNodes.map((n) => n.key),
      marker: { size: 24, color: pipeNodes.map((n) => n.color), line: { color: pipeNodes.map((n) => (n.on ? theme.text : theme.canvas)), width: pipeNodes.map((n) => (n.on ? 3 : 2)) } },
      showlegend: false
    }
  ];

  const barTrace = [
    {
      type: "bar",
      orientation: "h",
      y: reasons.map(([r]) => r),
      x: reasons.map(([, v]) => v.count),
      customdata: reasons.map(([r]) => r),
      hovertemplate: "%{y}: %{x}<extra></extra>",
      marker: {
        color: reasons.map(([, v]) => (v.allowed ? theme.emerald : theme.red)),
        line: { color: reasons.map(([r]) => (r === reason ? theme.text : "rgba(0,0,0,0)")), width: 2 }
      }
    }
  ];

  const onPipeClick = (key: string) => {
    if (key === "requests") navigate("argus");
    else if (key === "allowed") navigate("argus", { decision: "ALLOWED" });
    else if (key === "blocked") navigate("argus", { decision: "BLOCKED" });
    else navigate("argus", { stage: key, decision: "BLOCKED" });
  };

  const chips = chipsFor("argus", params, [
    { key: "stage", label: stage ? `stage: ${STAGE_LABEL[stage]}` : undefined },
    { key: "decision", label: decision ? `decision: ${decision.toLowerCase()}` : undefined },
    { key: "reason", label: reason ? `reason: ${reason}` : undefined }
  ]);

  return (
    <div className="stack-col">
      <div className="view-desc">
        <span className="view-desc-title">Argus Research Rail</span>
        <span className="view-desc-text">
          Credential-less HTTPS/443 GET/HEAD research broker enforcing dial-time SSRF protection, redirect revalidation, and size/content caps for public lookups.
        </span>
      </div>

      <div className="panel stack-col" style={{ padding: "12px 14px" }}>
        <div className="chip-strip">
          <span className="pill pill-cyan">HTTPS/443</span>
          <span className="pill pill-cyan">GET/HEAD</span>
          <span className="pill pill-cyan">ZERO CREDS</span>
          <span className="pill pill-amber">SSRF PINNED</span>
          <span className="pill pill-slate">MAX {Math.round((contract?.maxBytes ?? 2097152) / 1024)} KiB</span>
          <span className="pill pill-slate">REDIRECTS: {contract?.maxRedirects ?? 3}</span>
        </div>

        <div className="row-gap">
          {PRESETS.map((p) => (
            <button key={p.label} className={`btn btn-sm ${p.block ? "btn-danger" : "btn-emerald"}`} disabled={busy}
              onClick={() => { setUrl(p.url); onFetch({ url: p.url, method, requester: "sandbox-workload", purpose: "rail_verification" }); }}>
              {p.label}
            </button>
          ))}
        </div>

        <div className="row-gap">
          <select className="select" style={{ width: 90 }} value={method} onChange={(e) => setMethod(e.target.value as "GET" | "HEAD")}>
            <option value="GET">GET</option>
            <option value="HEAD">HEAD</option>
          </select>
          <input className="input mono" style={{ flex: 1, minWidth: 0 }} value={url} onChange={(e) => setUrl(e.target.value)} aria-label="URL to test" />
          <button className="btn btn-primary" disabled={busy || !url.trim()} onClick={() => onFetch({ url, method, requester: "sandbox-workload", purpose: "manual_lookup" })}>
            <Send size={13} /> Test Rail
          </button>
        </div>
      </div>

      <div className="kpi-strip" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(130px, 1fr))" }}>
        <KpiTile label="Requests" value={auditEntries.length} caption="recorded by the rail" tone="slate" href={links.to("argus")} active={!decision && !stage && !reason} />
        <KpiTile label="Allowed" value={allowedCount} caption="passed every check" tone="emerald" href={to({ decision: "ALLOWED", stage: undefined })} active={decision === "ALLOWED"} />
        <KpiTile label="Blocked" value={blockedCount} caption="refused with 403" tone="red" href={to({ decision: "BLOCKED" })} active={decision === "BLOCKED"} />
      </div>

      {auditEntries.length === 0 ? (
        <div className="panel"><Empty>No research requests yet. Use the presets above to test the rail, or wait for the sandbox to make a lookup.</Empty></div>
      ) : (
        <div className="grid-split">
          <div className="panel" style={{ padding: 12 }}>
            <div className="panel-head"><h3>Argus Inspection Pipeline</h3><span className="muted small">Click a stage</span></div>
            <PlotlyChart
              name="Argus inspection pipeline"
              data={pipeTrace as never}
              layout={{
                xaxis: { range: [0.3, 8.2], visible: false, fixedrange: true },
                yaxis: { range: [0.3, 3.6], visible: false, fixedrange: true },
                margin: { l: 8, r: 8, t: 10, b: 10 },
                showlegend: false
              }}
              height={280}
              onClickPoint={(pt) => { if (typeof pt.customdata === "string") onPipeClick(pt.customdata); }}
            />
          </div>

          <div className="panel" style={{ padding: 12 }}>
            <div className="panel-head"><h3>Reason Codes</h3><span className="muted small">Click a bar</span></div>
            <ChartLegend items={[{ label: "Allowed", color: theme.emerald }, { label: "Blocked", color: theme.red }]} />
            <PlotlyChart
              name="Argus reason codes"
              data={barTrace as never}
              layout={{
                margin: { l: 170, r: 16, t: 10, b: 28 },
                xaxis: { ...axisStyle(theme), dtick: 1 },
                yaxis: { ...axisStyle(theme), automargin: true }
              }}
              height={280}
              onClickPoint={(pt) => { if (typeof pt.customdata === "string") navigate("argus", { reason: pt.customdata }); }}
            />
          </div>
        </div>
      )}

      <div className="panel" style={{ padding: "10px 14px" }}>
        <div className="panel-head"><h3>Audit</h3><span className="muted small">{listed.length} shown{listed.length > 50 ? ", first 50" : ""}</span></div>
        <FilterChips chips={chips} clearHref={links.to("argus")} />
        {listed.length === 0 ? <Empty>{auditEntries.length === 0 ? "Nothing recorded yet." : "No requests match this filter."}</Empty> : (
          <div className="table-wrap">
            <table className="data-table">
              <thead><tr><th>When</th><th>Decision</th><th>Reason</th><th>Request</th><th></th></tr></thead>
              <tbody>
                {listed.slice(0, 50).map((e) => (
                  <tr key={e.id}>
                    <td className="small muted nowrap">{new Date(e.timestamp).toLocaleTimeString()}</td>
                    <td><span className={`pill pill-xs ${e.decision === "ALLOWED" ? "pill-emerald" : "pill-red"}`}>{e.decision}</span></td>
                    <td className="mono small"><a className="entity-link" href={to({ reason: e.reasonCode })}>{e.reasonCode}</a></td>
                    <td className="mono small reason-cell" title={e.requestedUrl}>{e.method} {e.requestedUrl}</td>
                    <td><button className="btn btn-sm" onClick={() => onInspectEntry(e.id)}>Inspect</button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
