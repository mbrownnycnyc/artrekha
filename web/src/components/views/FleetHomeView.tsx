import { useMemo } from "react";
import { ArrowRight, CheckCircle2 } from "lucide-react";
import { PlotlyChart } from "../PlotlyChart";
import type { FleetCellSummary } from "../../types";
import type { DrillView } from "../HeaderBar";
import { kindStyle, stateColors, laneStateOf, type ActivityKind, type ActivityPoint, type FleetActivity, type LaneState } from "../../fleetActivity";
import { chartTheme, axisStyle } from "../../chartTheme";
import { CellLink } from "../ConsoleParts";

export interface Decision {
  cellId: string;
  local: boolean;
  urgent: boolean;
  text: string;
  action: string;
  view: DrillView;
}

export function decisionsFor(cells: FleetCellSummary[]): Decision[] {
  const out: Decision[] = [];
  for (const c of cells) {
    const local = Boolean(c.local);
    if (!c.reachable) out.push({ cellId: c.cellId, local, urgent: true, text: "Cell controller is unreachable", action: "Open cells", view: "cells" });
    if (c.gateway && c.gateway.state !== "ENFORCING") out.push({ cellId: c.cellId, local, urgent: true, text: "Gateway fell back to its fail-closed baseline", action: "Check firewall", view: "osi" });
    if (c.opsec && !c.opsec.complete) out.push({ cellId: c.cellId, local, urgent: c.gateStatus?.g3 === "PENDING_SIGNOFF", text: c.opsec.open < 0 ? "Operation risks not discovered yet: signing is blocked" : `Operation risks: ${c.opsec.open} need treatment`, action: "Treat risks", view: "opsec" });
    if (c.gateStatus?.g3 === "PENDING_SIGNOFF") out.push({ cellId: c.cellId, local, urgent: true, text: "Scope changed and needs a second person to sign", action: "Review", view: "lifecycle" });
    if ((c.enforcer?.driftRows.length ?? 0) > 0) out.push({ cellId: c.cellId, local, urgent: false, text: `ARTEX added ${c.enforcer?.driftRows.length} scope row(s) on its own`, action: "Inspect", view: "lifecycle" });
    if ((c.pendingCandidates ?? 0) > 0) out.push({ cellId: c.cellId, local, urgent: false, text: `${c.pendingCandidates} new target(s) to accept or reject`, action: "Review queue", view: "review" });
  }
  return out.sort((a, b) => Number(b.urgent) - Number(a.urgent));
}

interface FleetHomeViewProps {
  cells: FleetCellSummary[];
  activity: FleetActivity;
  isMock: boolean;
  onNavigate: (view: DrillView) => void;
  onOpenCell: (cellId: string) => void; // lane click
  onInspectEvent: (point: ActivityPoint) => void; // marker click opens the inspector drawer
}

const iso = (ms: number) => new Date(ms).toISOString();

export function FleetHomeView({ cells, activity, isMock, onNavigate, onOpenCell, onInspectEvent }: FleetHomeViewProps) {
  const lanes = useMemo(() => [...cells.map((c) => c.cellId)].sort().reverse(), [cells]);
  const theme = useMemo(() => chartTheme(), []);
  const STATE_COLORS = useMemo(() => stateColors(theme), [theme]);
  const KIND_STYLE = useMemo(() => kindStyle(theme), [theme]);
  const testing = cells.filter((c) => laneStateOf(c) === "ENFORCING").length;
  const decisions = decisionsFor(cells);
  const urgent = decisions.filter((d) => d.urgent).length;

  const { data, layout } = useMemo(() => {
    const states: LaneState[] = ["ENFORCING", "PENDING", "LOCKDOWN"];
    const bars = states.map((st) => {
      const segs = activity.segments.filter((s) => s.state === st);
      return {
        type: "bar",
        orientation: "h",
        name: st === "ENFORCING" ? "Testing (signed scope)" : st === "PENDING" ? "Waiting for signature" : "Locked down",
        y: segs.map((s) => s.cellId),
        x: segs.map((s) => s.to - s.from),
        base: segs.map((s) => iso(s.from)),
        marker: { color: STATE_COLORS[st], line: { width: 0 } },
        width: 0.55,
        customdata: segs.map((s) => s.note),
        hovertemplate: `<b>%{y}</b><br>${st} from %{base|%H:%M}<br>%{customdata}<extra></extra>`,
        legendgroup: "state"
      };
    });
    const kinds = Object.keys(KIND_STYLE) as ActivityKind[];
    const marks = kinds
      .map((k) => {
        const pts = activity.points.filter((p) => p.kind === k);
        const st = KIND_STYLE[k];
        return {
          type: "scatter",
          mode: "markers",
          name: st.label,
          x: pts.map((p) => iso(p.at)),
          y: pts.map((p) => p.cellId),
          text: pts.map((p) => p.label),
          customdata: pts.map((p) => [k, p.label, p.at]),
          marker: { color: st.color, symbol: st.symbol, size: st.size, line: { width: 1, color: theme.canvas } },
          hovertemplate: "<b>%{y}</b> %{x|%H:%M}<br>%{text}<extra></extra>",
          legendgroup: "events"
        };
      })
      .filter((t) => (t.x as string[]).length > 0);
    return {
      data: [...bars, ...marks],
      layout: {
        barmode: "overlay",
        height: 60 + lanes.length * 52,
        showlegend: false,
        margin: { l: 72, r: 16, t: 8, b: 32 },
        xaxis: { ...axisStyle(theme), type: "date", range: [iso(activity.windowStart), iso(activity.windowEnd)], tickformat: "%H:%M", fixedrange: false },
        yaxis: { ...axisStyle(theme), type: "category", categoryorder: "array", categoryarray: lanes, tickfont: { family: "JetBrains Mono, monospace", size: 12, color: theme.textSecondary } },
        legend: { orientation: "h", y: -0.28, x: 0, font: { size: 11 } },
        hovermode: "closest",
        dragmode: "zoom"
      }
    };
  }, [activity, lanes, theme, STATE_COLORS, KIND_STYLE]);

  return (
    <section className="view-stack home">
      <div className="home-headline">
        <div>
          <div className="headline-main">
            <span className="text-emerald">{testing}</span> of {cells.length} cells are testing.{" "}
            {urgent > 0 ? <span className="text-amber">{urgent} decision{urgent > 1 ? "s" : ""} need you.</span> : <span className="muted">Nothing urgent.</span>}
          </div>
          <div className="headline-sub">
            Every cell is fail-closed: it reaches targets only while running a scope that two people signed.
            {isMock && <span className="pill pill-amber pill-xs">demo data</span>}
          </div>
        </div>
      </div>

      <div className="panel">
        <div className="panel-head">
          <h3>Fleet activity</h3>
          <span className="muted small">Last {Math.round((activity.windowEnd - activity.windowStart) / 3_600_000)}h. Click a lane to open the cell, click a marker to inspect the event. Drag to zoom, double-click to reset.</span>
        </div>
        <div className="chart-legend" aria-label="Legend">
          {(["ENFORCING", "PENDING", "LOCKDOWN"] as LaneState[]).map((st) => (
            <span key={st} className="legend-item"><span className="legend-swatch" style={{ background: STATE_COLORS[st] }} />{st === "ENFORCING" ? "Testing" : st === "PENDING" ? "Waiting for signature" : "Locked down"}</span>
          ))}
          <span className="legend-sep" />
          {(["denied", "candidate", "signed", "drift"] as ActivityKind[]).map((k) => (
            <span key={k} className="legend-item"><span className="legend-dot" style={{ color: KIND_STYLE[k].color }}>{k === "denied" ? "x" : k === "candidate" ? "◆" : k === "signed" ? "★" : "▲"}</span>{KIND_STYLE[k].label}</span>
          ))}
        </div>
        {cells.length === 0 ? (
          <div className="empty-row">No cells reported yet.</div>
        ) : (
          <PlotlyChart
            name="Fleet activity swimlanes"
            data={data as never}
            layout={layout as never}
            height={(layout as { height: number }).height}
            onClickPoint={(p) => {
              const cellId = String(p.y ?? "");
              if (!cellId) return;
              if ((p.data as { type?: string } | undefined)?.type === "bar") {
                onOpenCell(cellId);
                return;
              }
              const cd = p.customdata as [ActivityKind, string, number] | undefined;
              if (cd) onInspectEvent({ cellId, kind: cd[0], label: cd[1], at: cd[2] });
            }}
          />
        )}
        {cells.length > 0 && (
          <div className="chart-lanes">
            <span>Cells:</span>
            {lanes.slice().reverse().map((id) => <CellLink key={id} id={id} />)}
          </div>
        )}
        {activity.note && <div className="muted small">{activity.note}</div>}
      </div>

      <div className="panel">
        <div className="panel-head"><h3>Waiting on you</h3></div>
        {decisions.length === 0 ? (
          <div className="all-clear"><CheckCircle2 size={16} /> No decisions pending.</div>
        ) : (
          <ul className="decision-rows">
            {decisions.slice(0, 5).map((d, i) => (
              <li key={`${d.cellId}-${i}`}>
                <span className={`status-dot ${d.urgent ? "dot-amber" : "dot-slate"}`} />
                <span className="decision-cell"><CellLink id={d.cellId} /></span>
                <span className="decision-text">{d.text}</span>
                {d.local ? (
                  <button className={`btn btn-sm ${d.urgent ? "btn-primary" : ""}`} onClick={() => onNavigate(d.view)}>
                    {d.action} <ArrowRight size={12} />
                  </button>
                ) : (
                  <span className="muted small">on its own console</span>
                )}
              </li>
            ))}
            {decisions.length > 5 && <li className="muted small">+{decisions.length - 5} more in Cells</li>}
          </ul>
        )}
      </div>
    </section>
  );
}
