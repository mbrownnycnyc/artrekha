import { useMemo } from "react";
import { PlotlyChart } from "../PlotlyChart";
import { CellLink, ChartLegend, Empty, HashLink, Headline, KpiTile } from "../ConsoleParts";
import { axisStyle, chartTheme, localStamp, seriesColor } from "../../chartTheme";
import { links, type AppNavigate } from "../../route";
import type { SpendReport } from "../../chartTypes";

interface SpendViewProps {
  report: SpendReport | null; // null = still loading
  error: string | null;
  isMock: boolean;
  navigate: AppNavigate;
}

const usd = (n: number) => (n >= 100 ? `$${n.toFixed(0)}` : n >= 1 ? `$${n.toFixed(2)}` : `$${n.toFixed(3)}`);
const kilo = (n: number) => (n >= 1_000_000 ? `${(n / 1_000_000).toFixed(1)}M` : n >= 1000 ? `${Math.round(n / 1000)}k` : String(n));

export function SpendView({ report, error, isMock, navigate }: SpendViewProps) {
  const theme = useMemo(() => chartTheme(), []);
  const rows = useMemo(() => report?.rows ?? [], [report]);
  const cells = useMemo(() => [...new Set(rows.map((r) => r.cellId))].sort(), [rows]);
  const models = useMemo(() => [...new Set(rows.map((r) => r.model))].sort(), [rows]);
  const buckets = useMemo(() => [...new Set(rows.map((r) => Date.parse(r.bucket)))].sort((a, b) => a - b), [rows]);
  const cellColor = (c: string) => seriesColor(theme, cells.indexOf(c));
  const modelColor = (m: string) => seriesColor(theme, models.indexOf(m));

  const byCell = cells.map((c) => ({ cell: c, usd: rows.filter((r) => r.cellId === c).reduce((s, r) => s + r.usd, 0) })).sort((a, b) => b.usd - a.usd);
  const totalReq = rows.reduce((s, r) => s + r.requests, 0);
  const totalTok = rows.reduce((s, r) => s + r.tokens, 0);
  const total = report?.totalUsd ?? 0;
  const hours = report?.hours ?? 24;
  const bucketMs = report?.bucketMs ?? 3_600_000;

  const timeData = useMemo(() => cells.map((c) => ({
    type: "bar",
    name: c,
    x: buckets.map(localStamp),
    y: buckets.map((b) => rows.filter((r) => r.cellId === c && Date.parse(r.bucket) === b).reduce((s, r) => s + r.usd, 0)),
    customdata: buckets.map(() => c),
    marker: { color: cellColor(c), line: { width: 0 } },
    hovertemplate: `<b>${c}</b> %{x|%H:%M}<br>$%{y:.3f}<extra></extra>`
  })), [cells, buckets, rows, theme]); // eslint-disable-line react-hooks/exhaustive-deps
  const timeLayout = useMemo(() => ({
    barmode: "stack",
    bargap: 0.15,
    showlegend: false,
    margin: { l: 48, r: 12, t: 8, b: 32 },
    xaxis: { ...axisStyle(theme), type: "date", tickformat: "%H:%M" },
    yaxis: { ...axisStyle(theme), rangemode: "tozero", tickprefix: "$" },
    hovermode: "closest"
  }), [theme]);

  const cellsDesc = useMemo(() => byCell.map((b) => b.cell).reverse(), [rows]); // eslint-disable-line react-hooks/exhaustive-deps
  const modelData = useMemo(() => models.map((m) => ({
    type: "bar",
    orientation: "h",
    name: m,
    y: cellsDesc,
    x: cellsDesc.map((c) => rows.filter((r) => r.cellId === c && r.model === m).reduce((s, r) => s + r.usd, 0)),
    customdata: cellsDesc.map((c) => c),
    marker: { color: modelColor(m), line: { width: 0 } },
    width: 0.55,
    hovertemplate: `<b>%{y}</b><br>${m}: $%{x:.3f}<extra></extra>`
  })), [models, cellsDesc, rows, theme]); // eslint-disable-line react-hooks/exhaustive-deps
  const modelLayout = useMemo(() => ({
    barmode: "stack",
    showlegend: false,
    margin: { l: 72, r: 12, t: 8, b: 30 },
    xaxis: { ...axisStyle(theme), rangemode: "tozero", tickprefix: "$" },
    yaxis: { ...axisStyle(theme), type: "category", categoryorder: "array", categoryarray: cellsDesc, tickfont: { family: "JetBrains Mono, monospace", size: 12, color: theme.textSecondary } },
    hovermode: "closest"
  }), [theme, cellsDesc]);

  const toCell = (p: { customdata?: unknown }) => { if (typeof p.customdata === "string") navigate("cells", { cell: p.customdata }); };

  if (report && !report.configured) {
    return (
      <section className="view-stack home">
        <Headline main={<span className="muted">No LLM spend to show.</span>} sub="Per-cell, per-model LLM spend is read from LiteLLM's spend logs." />
        <div className="panel">
          <Empty>
            <strong>LiteLLM spend not configured</strong>
            <div className="muted small" style={{ marginTop: 6 }}>{report.error ?? "Set OPSEC_LLM_URL and OPSEC_LLM_KEY on the control plane to read spend."}</div>
          </Empty>
        </div>
      </section>
    );
  }
  if (!report) {
    return (
      <section className="view-stack home">
        <Headline main={<span className="muted">LLM spend</span>} />
        {error ? <div className="notice notice-error">Could not load spend: {error}</div> : <div className="panel"><Empty>Loading LLM spend...</Empty></div>}
      </section>
    );
  }

  return (
    <section className="view-stack home">
      <Headline
        main={rows.length === 0 ? <span className="muted">No LLM spend recorded in the last {hours} hours.</span> : <><span className="text-amber">{usd(total)}</span> spent across {cells.length} cell{cells.length === 1 ? "" : "s"} in the last {hours} hours.</>}
        sub={<>Read from LiteLLM spend logs. Click a bar to open that cell.{isMock && <span className="pill pill-amber pill-xs">demo data</span>}</>}
      />
      {report.error && <div className="notice notice-error">{report.error}</div>}
      <div className="kpi-strip">
        <KpiTile label="Spend" value={usd(total)} caption={`last ${hours}h`} tone="amber" />
        <KpiTile label="Requests" value={kilo(totalReq)} caption="model calls" tone="cyan" />
        <KpiTile label="Tokens" value={kilo(totalTok)} caption="prompt + completion" />
        <KpiTile label="Top cell" value={byCell[0] ? byCell[0].cell : "-"} caption={byCell[0] ? usd(byCell[0].usd) : "no spend"} href={byCell[0] ? links.cell(byCell[0].cell) : undefined} />
      </div>

      {rows.length === 0 ? (
        <div className="panel"><Empty>No spend rows in this window. Cells that call models through LiteLLM appear here.</Empty></div>
      ) : (
        <>
          <div className="panel">
            <div className="panel-head"><h3>Spend over time, by cell</h3><span className="muted small">{bucketMs >= 86_400_000 ? "Daily" : "Hourly"}. Click a bar to open the cell.</span></div>
            <ChartLegend items={cells.map((c) => ({ label: c, color: cellColor(c) }))} />
            <PlotlyChart name="LLM spend over time by cell" data={timeData as never} layout={timeLayout as never} height={260} onClickPoint={toCell} />
          </div>
          <div className="grid-split">
            <div className="panel">
              <div className="panel-head"><h3>Spend by cell and model</h3><span className="muted small">Click a bar to open the cell</span></div>
              <ChartLegend items={models.map((m) => ({ label: m, color: modelColor(m) }))} />
              <PlotlyChart name="LLM spend by cell and model" data={modelData as never} layout={modelLayout as never} height={Math.max(140, 60 + cells.length * 44)} onClickPoint={toCell} />
            </div>
            <div className="panel">
              <div className="panel-head"><h3>Cell and model</h3></div>
              <div className="table-wrap">
                <table className="data-table">
                  <thead><tr><th>Cell</th><th>Model</th><th className="num">Spend</th><th className="num">Requests</th></tr></thead>
                  <tbody>
                    {cells.flatMap((c) => models.map((m) => {
                      const sel = rows.filter((r) => r.cellId === c && r.model === m);
                      if (sel.length === 0) return null;
                      return (
                        <tr key={`${c}|${m}`}>
                          <td><CellLink id={c} /></td>
                          <td className="mono small">{m}</td>
                          <td className="num mono">{usd(sel.reduce((s, r) => s + r.usd, 0))}</td>
                          <td className="num mono">{sel.reduce((s, r) => s + r.requests, 0)}</td>
                        </tr>
                      );
                    }))}
                  </tbody>
                </table>
              </div>
              <div className="panel-foot muted small">Budgets and keys are managed per cell. <HashLink to={links.to("cells")}>All cells</HashLink></div>
            </div>
          </div>
        </>
      )}
    </section>
  );
}
