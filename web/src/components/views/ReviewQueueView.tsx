import { useMemo, useState } from "react";
import { Check, Info, X } from "lucide-react";
import type { CandidateEntry } from "../../types";
import { PlotlyChart } from "../PlotlyChart";
import { CellLink, ChartLegend, Empty, FilterChips, Headline, KpiTile, UserLink, type Chip } from "../ConsoleParts";
import { axisStyle, chartTheme } from "../../chartTheme";
import { links, type AppNavigate, type RouteParams } from "../../route";

interface ReviewQueueViewProps {
  isMock: boolean;
  candidates: CandidateEntry[];
  busy: boolean;
  canDecide: boolean;
  onDecide: (id: string, action: "promote" | "reject", note: string) => void;
  params: RouteParams; // source=, state=, cell= filters (removable chips, kept in the hash)
  navigate: AppNavigate;
}

type Source = CandidateEntry["source"];
type State = CandidateEntry["status"];
const SOURCES: Source[] = ["artex-agent", "spiderfoot", "operator"];
const STATES: State[] = ["PENDING", "PROMOTED", "REJECTED"];

const SOURCE_LABEL: Record<Source, string> = {
  "artex-agent": "ARTEX agent",
  spiderfoot: "SpiderFoot",
  operator: "Operator"
};
const STATE_LABEL: Record<State, string> = { PENDING: "Pending", PROMOTED: "Accepted", REJECTED: "Rejected" };

function age(iso: string): string {
  const min = Math.max(0, Math.round((Date.now() - Date.parse(iso)) / 60000));
  return min < 60 ? `${min}m ago` : `${Math.floor(min / 60)}h ${min % 60}m ago`;
}

export function ReviewQueueView({ isMock, candidates, busy, canDecide, onDecide, params, navigate }: ReviewQueueViewProps) {
  const [showDecided, setShowDecided] = useState(false);
  const [notes, setNotes] = useState<Record<string, string>>({});
  const theme = useMemo(() => chartTheme(), []);
  const source = SOURCES.find((s) => s === params.source);
  const state = STATES.find((s) => s === params.state);
  const cell = params.cell;
  const rows = candidates.filter((c) =>
    (!source || c.source === source) && (!cell || c.cellId === cell) && (state ? c.status === state : showDecided || c.status === "PENDING")
  );
  const count = (s: State) => candidates.filter((c) => c.status === s).length;
  const pending = count("PENDING");

  const stateColor: Record<State, string> = { PENDING: theme.amber, PROMOTED: theme.emerald, REJECTED: theme.red };
  const data = useMemo(
    () => STATES.map((st) => ({
      type: "bar",
      name: STATE_LABEL[st],
      x: SOURCES.map((s) => SOURCE_LABEL[s]),
      y: SOURCES.map((s) => candidates.filter((c) => c.source === s && c.status === st && (!cell || c.cellId === cell)).length),
      customdata: SOURCES.map((s) => [s, st]),
      marker: { color: stateColor[st], line: { width: 0 } },
      width: 0.5,
      hovertemplate: `<b>%{x}</b><br>${STATE_LABEL[st]}: %{y}<extra></extra>`
    })),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [candidates, cell, theme]
  );
  const layout = useMemo(() => ({
    barmode: "stack",
    showlegend: false,
    margin: { l: 36, r: 12, t: 8, b: 30 },
    xaxis: { ...axisStyle(theme) },
    yaxis: { ...axisStyle(theme), rangemode: "tozero", dtick: 1 },
    hovermode: "closest"
  }), [theme]);

  const chips: Chip[] = [];
  const keep = (drop: string): RouteParams => ({ source: drop === "source" ? undefined : source, state: drop === "state" ? undefined : state, cell: drop === "cell" ? undefined : cell });
  if (source) chips.push({ key: "source", label: `source: ${SOURCE_LABEL[source]}`, removeHref: links.to("review", keep("source")) });
  if (state) chips.push({ key: "state", label: `state: ${STATE_LABEL[state]}`, removeHref: links.to("review", keep("state")) });
  if (cell) chips.push({ key: "cell", label: `cell: ${cell}`, removeHref: links.to("review", keep("cell")) });

  return (
    <section className="view-stack home">
      <Headline
        main={pending > 0 ? <><span className="text-amber">{pending}</span> candidate{pending > 1 ? "s" : ""} waiting for a decision.</> : <span className="muted">Nothing is waiting for a decision.</span>}
        sub={<>Candidates come from the ARTEX agent, SpiderFoot and operators. Click a bar to filter the queue.{isMock && <span className="pill pill-amber pill-xs">demo data</span>}</>}
      />
      <div className="kpi-strip">
        <KpiTile label="Pending" value={count("PENDING")} caption="to accept or reject" tone="amber" href={links.to("review", { ...keep("state"), state: "PENDING" })} active={state === "PENDING"} />
        <KpiTile label="Accepted" value={count("PROMOTED")} caption="added to the scope draft" tone="emerald" href={links.to("review", { ...keep("state"), state: "PROMOTED" })} active={state === "PROMOTED"} />
        <KpiTile label="Rejected" value={count("REJECTED")} caption="kept out of scope" tone="red" href={links.to("review", { ...keep("state"), state: "REJECTED" })} active={state === "REJECTED"} />
      </div>

      <div className="panel">
        <div className="panel-head"><h3>Candidates by source and state</h3><span className="muted small">Click a bar to filter</span></div>
        <ChartLegend items={STATES.map((s) => ({ label: STATE_LABEL[s], color: stateColor[s] }))} />
        {candidates.length === 0 ? (
          <Empty>No candidates yet. {isMock ? "" : "Targets found by ARTEX, SpiderFoot or an operator appear here."}</Empty>
        ) : (
          <PlotlyChart
            name="Candidates by source and state"
            data={data as never}
            layout={layout as never}
            height={220}
            onClickPoint={(p) => {
              const cd = p.customdata as [Source, State] | undefined;
              if (cd) navigate("review", { ...keep(""), source: cd[0], state: cd[1] });
            }}
          />
        )}
      </div>

      <div className="panel">
        <div className="panel-toolbar">
          <div className="segmented" role="tablist" aria-label="Filter candidates">
            <button role="tab" aria-selected={!showDecided} className={`seg-btn ${!showDecided ? "active" : ""}`} onClick={() => setShowDecided(false)}>Pending ({pending})</button>
            <button role="tab" aria-selected={showDecided} className={`seg-btn ${showDecided ? "active" : ""}`} onClick={() => setShowDecided(true)}>All ({candidates.length})</button>
          </div>
          {!canDecide && <span className="pill pill-slate">Read-only: operator role required to decide</span>}
        </div>
        <FilterChips chips={chips} clearHref={links.to("review")} />
        <div className="notice"><Info size={13} /> Nothing here is reachable. Accepting adds it to the draft scope; a second person must then sign. Confirm ownership with the client first.</div>
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr><th>Target</th><th>Source</th><th>Cell</th><th>Reason</th><th>Submitted</th><th>Status / decision note</th><th aria-label="Actions" /></tr>
            </thead>
            <tbody>
              {rows.length === 0 && <tr><td colSpan={7} className="empty-row">{chips.length > 0 ? "No candidates match this filter." : pending === 0 ? "Queue is empty." : "No rows."}</td></tr>}
              {rows.map((c) => {
                const note = notes[c.id] ?? "";
                const noteOk = note.trim().length >= 3;
                return (
                  <tr key={c.id} className={c.status === "REJECTED" ? "row-removed" : c.status === "PROMOTED" ? "row-added" : ""}>
                    <td className="mono nowrap">{c.value}<span className="pill pill-slate pill-xs">{c.kind === "scan_request" ? "scan" : c.kind}</span></td>
                    <td className="small nowrap"><a className="entity-link" href={links.to("review", { ...keep(""), source: c.source })}>{SOURCE_LABEL[c.source]}</a></td>
                    <td className="small nowrap">{c.cellId ? <CellLink id={c.cellId} /> : "-"}{c.taskId && <div className="muted">task {c.taskId}</div>}</td>
                    <td className="small reason-cell" title={c.reason}>{c.reason}</td>
                    <td className="small muted nowrap" title={c.submittedAt}>{age(c.submittedAt)}<div><UserLink name={c.submittedBy} /></div></td>
                    <td>
                      {c.status === "PENDING" ? (
                        <input className="input input-sm" placeholder="Decision note (required)" value={note} disabled={!canDecide || busy}
                          aria-label={`Decision note for ${c.value}`}
                          onChange={(e) => setNotes((prev) => ({ ...prev, [c.id]: e.target.value }))} />
                      ) : (
                        <span className="small">
                          <span className={`pill pill-xs ${c.status === "PROMOTED" ? "pill-emerald" : "pill-red"}`}>{c.status}</span> {c.decidedBy && <UserLink name={c.decidedBy} />} {c.decisionNote ? `- ${c.decisionNote}` : ""}
                        </span>
                      )}
                    </td>
                    <td className="actions-cell">
                      {c.status === "PENDING" && (
                        <>
                          <button className="btn btn-sm" disabled={!canDecide || busy || !noteOk} title={noteOk ? "Promote into scope draft" : "Write a note first"}
                            onClick={() => onDecide(c.id, "promote", note.trim())}><Check size={12} /> Accept</button>
                          <button className="btn btn-sm btn-ghost-danger" disabled={!canDecide || busy || !noteOk} title={noteOk ? "Reject" : "Write a note first"}
                            onClick={() => onDecide(c.id, "reject", note.trim())}><X size={12} /> Reject</button>
                        </>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </section>
  );
}
