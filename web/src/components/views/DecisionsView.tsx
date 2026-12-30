import { useMemo } from "react";
import { PlotlyChart } from "../PlotlyChart";
import { CellLink, ChartLegend, Empty, FilterChips, HashLink, Headline, KpiTile, type Chip } from "../ConsoleParts";
import { HOUR_MS, axisStyle, chartTheme, fmtHour, hourStart, localStamp } from "../../chartTheme";
import { links, type AppNavigate, type RouteParams } from "../../route";
import type { DecisionRow } from "../../chartTypes";

interface DecisionsViewProps {
  rows: DecisionRow[] | null; // null = still loading
  error: string | null;
  isMock: boolean;
  params: RouteParams; // cell=, decision=, bucket=<hour start ms>
  navigate: AppNavigate;
}

type Decision = DecisionRow["decision"];
const DECISIONS: Decision[] = ["allowed", "denied", "escalated"];
const LABEL: Record<Decision, string> = { allowed: "Allowed", denied: "Denied", escalated: "Escalated" };
const BUCKETS = 24;
const LIST_MAX = 100;

export function DecisionsView({ rows, error, isMock, params, navigate }: DecisionsViewProps) {
  const theme = useMemo(() => chartTheme(), []);
  const color: Record<Decision, string> = { allowed: theme.emerald, denied: theme.red, escalated: theme.amber };
  const all = useMemo(() => rows ?? [], [rows]);
  const cell = params.cell;
  const decision = DECISIONS.find((d) => d === params.decision);
  const bucket = params.bucket && /^\d+$/.test(params.bucket) ? Number(params.bucket) : undefined;

  const end = useMemo(() => hourStart(Date.now()) + HOUR_MS, [rows]); // eslint-disable-line react-hooks/exhaustive-deps
  const start = end - BUCKETS * HOUR_MS;
  const buckets = useMemo(() => Array.from({ length: BUCKETS }, (_, i) => start + i * HOUR_MS), [start]);
  const cells = useMemo(() => [...new Set(all.map((r) => r.cellId))].sort().reverse(), [all]);

  const byCell = useMemo(() => all.filter((r) => !cell || r.cellId === cell), [all, cell]);
  const listRows = all.filter((r) => {
    if (cell && r.cellId !== cell) return false;
    if (decision && r.decision !== decision) return false;
    if (bucket !== undefined) { const t = Date.parse(r.at); if (!(t >= bucket && t < bucket + HOUR_MS)) return false; }
    return true;
  });
  const total = (d: Decision) => byCell.filter((r) => r.decision === d).length;

  const timeData = useMemo(() => DECISIONS.map((d) => ({
    type: "bar",
    name: LABEL[d],
    x: buckets.map(localStamp),
    y: buckets.map((b) => byCell.filter((r) => r.decision === d && Date.parse(r.at) >= b && Date.parse(r.at) < b + HOUR_MS).length),
    customdata: buckets.map((b) => [b, d]),
    marker: { color: color[d], line: { width: 0 } },
    hovertemplate: `%{x|%H:00}: ${LABEL[d]} %{y}<extra></extra>`
  })), [buckets, byCell, theme]); // eslint-disable-line react-hooks/exhaustive-deps
  const timeLayout = useMemo(() => ({
    barmode: "stack",
    bargap: 0.15,
    showlegend: false,
    margin: { l: 36, r: 12, t: 8, b: 32 },
    xaxis: { ...axisStyle(theme), type: "date", range: [localStamp(start), localStamp(end)], tickformat: "%H:%M" },
    yaxis: { ...axisStyle(theme), rangemode: "tozero" },
    hovermode: "closest"
  }), [theme, start, end]);

  const cellData = useMemo(() => DECISIONS.map((d) => ({
    type: "bar",
    orientation: "h",
    name: LABEL[d],
    y: cells,
    x: cells.map((c) => all.filter((r) => r.cellId === c && r.decision === d).length),
    customdata: cells.map((c) => [c, d]),
    marker: { color: color[d], line: { width: 0 } },
    width: 0.55,
    hovertemplate: `<b>%{y}</b><br>${LABEL[d]}: %{x}<extra></extra>`
  })), [cells, all, theme]); // eslint-disable-line react-hooks/exhaustive-deps
  const cellLayout = useMemo(() => ({
    barmode: "stack",
    showlegend: false,
    margin: { l: 72, r: 12, t: 8, b: 30 },
    xaxis: { ...axisStyle(theme), rangemode: "tozero" },
    yaxis: { ...axisStyle(theme), type: "category", categoryorder: "array", categoryarray: cells, tickfont: { family: "JetBrains Mono, monospace", size: 12, color: theme.textSecondary } },
    hovermode: "closest"
  }), [theme, cells]);

  const keep = (drop: string): RouteParams => ({ cell: drop === "cell" ? undefined : cell, decision: drop === "decision" ? undefined : decision, bucket: drop === "bucket" ? undefined : params.bucket });
  const chips: Chip[] = [];
  if (cell) chips.push({ key: "cell", label: `cell: ${cell}`, removeHref: links.to("decisions", keep("cell")) });
  if (decision) chips.push({ key: "decision", label: `decision: ${decision}`, removeHref: links.to("decisions", keep("decision")) });
  if (bucket !== undefined) chips.push({ key: "bucket", label: `hour: ${fmtHour(bucket)}`, removeHref: links.to("decisions", keep("bucket")) });

  const denied = total("denied");
  const emptyText = rows === null ? "Loading gate decisions..." : "No gate decisions recorded in the last 24 hours.";

  return (
    <section className="view-stack home">
      <Headline
        main={all.length === 0 ? <span className="muted">No gate decisions in the last 24 hours.</span> : <><span className="text-emerald">{total("allowed")}</span> allowed, <span className={denied > 0 ? "text-red" : ""}>{denied}</span> denied, <span className={total("escalated") > 0 ? "text-amber" : ""}>{total("escalated")}</span> escalated in the last 24 hours{cell ? <> on <span className="mono">{cell}</span></> : null}.</>}
        sub={<>Every ARTEX target request is checked against the signed scope before it leaves the cell. Click a bar to see those decisions. The funnel that builds the scope is under <HashLink to={links.to("gates")}>OSINT and gates</HashLink>.{isMock && <span className="pill pill-amber pill-xs">demo data</span>}</>}
      />
      {error && <div className="notice notice-error">Could not load gate decisions: {error}</div>}
      <div className="kpi-strip">
        <KpiTile label="Allowed" value={total("allowed")} caption="inside the signed policy" tone="emerald" href={links.to("decisions", { ...keep("decision"), decision: "allowed" })} active={decision === "allowed"} />
        <KpiTile label="Denied" value={denied} caption="outside the signed scope" tone="red" href={links.to("decisions", { ...keep("decision"), decision: "denied" })} active={decision === "denied"} />
        <KpiTile label="Escalated" value={total("escalated")} caption="sent to a human" tone="amber" href={links.to("decisions", { ...keep("decision"), decision: "escalated" })} active={decision === "escalated"} />
      </div>

      {all.length === 0 ? (
        !error && <div className="panel"><Empty>{emptyText}</Empty></div>
      ) : (
        <div className="grid-split">
          <div className="panel">
            <div className="panel-head"><h3>Gate decisions over time</h3><span className="muted small">Hourly. Click a bar for that hour.</span></div>
            <ChartLegend items={DECISIONS.map((d) => ({ label: LABEL[d], color: color[d] }))} />
            <PlotlyChart
              name="Gate decisions over time"
              data={timeData as never}
              layout={timeLayout as never}
              height={260}
              onClickPoint={(p) => {
                const cd = p.customdata as [number, Decision] | undefined;
                if (cd) navigate("decisions", { cell, bucket: String(cd[0]), decision: cd[1] });
              }}
            />
          </div>
          <div className="panel">
            <div className="panel-head"><h3>By cell</h3><span className="muted small">Click a bar for that cell</span></div>
            <PlotlyChart
              name="Gate decisions by cell"
              data={cellData as never}
              layout={cellLayout as never}
              height={Math.max(120, 60 + cells.length * 44)}
              onClickPoint={(p) => {
                const cd = p.customdata as [string, Decision] | undefined;
                if (cd) navigate("decisions", { cell: cd[0], decision: cd[1], bucket: params.bucket });
              }}
            />
          </div>
        </div>
      )}

      <div className="panel">
        <div className="panel-head"><h3>Decisions</h3><span className="muted small">{listRows.length} shown{listRows.length > LIST_MAX ? `, first ${LIST_MAX}` : ""}</span></div>
        <FilterChips chips={chips} clearHref={links.to("decisions")} />
        {listRows.length === 0 ? (
          <Empty>{all.length === 0 ? "Decisions appear here when ARTEX asks this cell to approve a target request." : "No decisions match this filter."}</Empty>
        ) : (
          <ul className="decision-rows wide">
            {listRows.slice(0, LIST_MAX).map((r) => (
              <li key={r.id}>
                <span className={`status-dot ${r.decision === "allowed" ? "dot-emerald" : r.decision === "denied" ? "dot-red" : "dot-amber"}`} />
                <span className="mono decision-cell">{new Date(r.at).toLocaleTimeString()}</span>
                <span className="decision-text" title={r.reason}><CellLink id={r.cellId} /> <span className="mono">{r.tool}</span> {r.hosts.join(", ")} <span className="muted">{r.reason}</span></span>
                <span className={`pill pill-xs ${r.decision === "allowed" ? "pill-emerald" : r.decision === "denied" ? "pill-red" : "pill-amber"}`}>{r.decision}</span>
              </li>
            ))}
          </ul>
        )}
      </div>
    </section>
  );
}
