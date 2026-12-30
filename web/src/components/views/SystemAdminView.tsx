import { useMemo } from "react";
import { Download, FileCode2, KeyRound, ScrollText, Users } from "lucide-react";
import type { AuditEvent, PolicySnapshot } from "../../types";
import { PlotlyChart } from "../PlotlyChart";
import { ChartLegend, Empty, FilterChips, Headline, HashLink, KpiTile, UserLink, type Chip } from "../ConsoleParts";
import { HOUR_MS, axisStyle, chartTheme, fmtHour, hourStart, localStamp, seriesColor } from "../../chartTheme";
import { links, type AppNavigate, type RouteParams } from "../../route";

interface SystemAdminViewProps {
  engagementId: string;
  activePolicy: PolicySnapshot | null;
  auditEvents: AuditEvent[];
  busy: boolean;
  isMock: boolean;
  params: RouteParams; // cat=, bucket=<hour start ms>, actor=, outcome=
  navigate: AppNavigate;
  onOpenScope: () => void;
  onOpenAuth: () => void;
  onOpenAudit: () => void;
  onExportBundle: () => void;
  onOpenAccounts?: () => void; // accounts mode: identities are console accounts, not pasted tokens
}

const BUCKETS = 24;
const LIST_MAX = 50;
const OUTCOMES: AuditEvent["outcome"][] = ["OK", "WARN", "BLOCKED", "ERROR"];

// Rarely used controls, plus the audit log: events by category over time, click to filter the list.
export function SystemAdminView({ engagementId, activePolicy, auditEvents, busy, isMock, params, navigate, onOpenScope, onOpenAuth, onOpenAudit, onExportBundle, onOpenAccounts }: SystemAdminViewProps) {
  const theme = useMemo(() => chartTheme(), []);
  const cat = params.cat;
  const actor = params.actor;
  const outcome = OUTCOMES.find((o) => o === params.outcome);
  const bucket = params.bucket && /^\d+$/.test(params.bucket) ? Number(params.bucket) : undefined;

  const end = useMemo(() => hourStart(Date.now()) + HOUR_MS, [auditEvents]); // eslint-disable-line react-hooks/exhaustive-deps
  const start = end - BUCKETS * HOUR_MS;
  const buckets = useMemo(() => Array.from({ length: BUCKETS }, (_, i) => start + i * HOUR_MS), [start]);
  const categories = useMemo(() => {
    const n = new Map<string, number>();
    for (const e of auditEvents) n.set(e.category, (n.get(e.category) ?? 0) + 1);
    return [...n.entries()].sort((a, b) => b[1] - a[1]).map(([c]) => c);
  }, [auditEvents]);
  const catColor = (c: string) => seriesColor(theme, categories.indexOf(c));

  const data = useMemo(() => categories.map((c) => ({
    type: "bar",
    name: c,
    x: buckets.map(localStamp),
    y: buckets.map((b) => auditEvents.filter((e) => e.category === c && Date.parse(e.timestamp) >= b && Date.parse(e.timestamp) < b + HOUR_MS).length),
    customdata: buckets.map((b) => [b, c]),
    marker: { color: catColor(c), line: { width: 0 } },
    hovertemplate: `${c} %{x|%H:00}: %{y}<extra></extra>`
  })), [categories, buckets, auditEvents, theme]); // eslint-disable-line react-hooks/exhaustive-deps
  const layout = useMemo(() => ({
    barmode: "stack",
    bargap: 0.15,
    showlegend: false,
    margin: { l: 36, r: 12, t: 8, b: 32 },
    xaxis: { ...axisStyle(theme), type: "date", range: [localStamp(start), localStamp(end)], tickformat: "%H:%M" },
    yaxis: { ...axisStyle(theme), rangemode: "tozero" },
    hovermode: "closest"
  }), [theme, start, end]);

  const filtered = auditEvents.filter((e) => {
    if (cat && e.category !== cat) return false;
    if (actor && e.actor !== actor) return false;
    if (outcome && e.outcome !== outcome) return false;
    if (bucket !== undefined) { const t = Date.parse(e.timestamp); if (!(t >= bucket && t < bucket + HOUR_MS)) return false; }
    return true;
  });

  const keep = (drop: string): RouteParams => ({ cat: drop === "cat" ? undefined : cat, actor: drop === "actor" ? undefined : actor, outcome: drop === "outcome" ? undefined : outcome, bucket: drop === "bucket" ? undefined : params.bucket });
  const chips: Chip[] = [];
  if (cat) chips.push({ key: "cat", label: `category: ${cat}`, removeHref: links.to("admin", keep("cat")) });
  if (actor) chips.push({ key: "actor", label: `user: ${actor}`, removeHref: links.to("admin", keep("actor")) });
  if (outcome) chips.push({ key: "outcome", label: `outcome: ${outcome}`, removeHref: links.to("admin", keep("outcome")) });
  if (bucket !== undefined) chips.push({ key: "bucket", label: `hour: ${fmtHour(bucket)}`, removeHref: links.to("admin", keep("bucket")) });

  const countOutcome = (o: AuditEvent["outcome"]) => auditEvents.filter((e) => e.outcome === o).length;
  const problems = countOutcome("BLOCKED") + countOutcome("ERROR");

  return (
    <section className="view-stack home">
      <Headline
        main={auditEvents.length === 0 ? <span className="muted">No audit events yet.</span> : <><span className="text-emerald">{auditEvents.length}</span> audit events loaded. {problems > 0 ? <span className="text-red">{problems} blocked or failed.</span> : <span className="muted">Nothing blocked.</span>}</>}
        sub={<>Append-only log of every scope, gate, firewall and account action. Click a bar to filter the list.{isMock && <span className="pill pill-amber pill-xs">demo data</span>}</>}
      />
      <div className="admin-grid">
        <button className="admin-card" onClick={onOpenScope} disabled={busy}>
          <FileCode2 size={18} /><span className="admin-card-title">Edit scope (YAML)</span>
          <span className="muted small">Engagement <span className="mono">{engagementId || "-"}</span>. Editing makes you the last modifier.</span>
        </button>
        {onOpenAccounts ? (
          <button className="admin-card" onClick={onOpenAccounts}>
            <Users size={18} /><span className="admin-card-title">Accounts and roles</span>
            <span className="muted small">Viewer, operator, approver, admin. Two-person signing.</span>
          </button>
        ) : (
          <button className="admin-card" onClick={onOpenAuth}>
            <KeyRound size={18} /><span className="admin-card-title">Identity and API token</span>
            <span className="muted small">Bearer token for LIVE mode.</span>
          </button>
        )}
        <button className="admin-card" onClick={onOpenAudit}>
          <ScrollText size={18} /><span className="admin-card-title">Full audit log</span>
          <span className="muted small">{auditEvents.length} events loaded.</span>
        </button>
        <button className="admin-card" onClick={onExportBundle} disabled={busy}>
          <Download size={18} /><span className="admin-card-title">Export evidence bundle</span>
          <span className="muted small">Scope, policy {activePolicy?.sha256 ? <HashLink to={links.policy(activePolicy.sha256)} className="entity-link mono">{activePolicy.sha256.slice(0, 10)}</HashLink> : "-"}, audit, manifest.</span>
        </button>
      </div>

      <div className="kpi-strip">
        <KpiTile label="Events" value={auditEvents.length} caption="loaded" href={links.to("admin")} active={!outcome && !cat && !actor && bucket === undefined} />
        <KpiTile label="Blocked" value={countOutcome("BLOCKED")} caption="refused by a guard" tone="red" href={links.to("admin", { ...keep("outcome"), outcome: "BLOCKED" })} active={outcome === "BLOCKED"} />
        <KpiTile label="Warnings" value={countOutcome("WARN")} caption="needs a look" tone="amber" href={links.to("admin", { ...keep("outcome"), outcome: "WARN" })} active={outcome === "WARN"} />
        <KpiTile label="Categories" value={categories.length} caption="of activity" tone="cyan" />
      </div>

      <div className="panel">
        <div className="panel-head"><h3>Events by category, last 24 hours</h3><span className="muted small">Hourly. Click a bar for that category and hour.</span></div>
        {auditEvents.length === 0 ? (
          <Empty>No audit events recorded yet.</Empty>
        ) : (
          <>
            <ChartLegend items={categories.map((c) => ({ label: c, color: catColor(c) }))} />
            <PlotlyChart
              name="Audit events by category"
              data={data as never}
              layout={layout as never}
              height={240}
              onClickPoint={(p) => {
                const cd = p.customdata as [number, string] | undefined;
                if (cd) navigate("admin", { ...keep(""), bucket: String(cd[0]), cat: cd[1] });
              }}
            />
          </>
        )}
      </div>

      <div className="panel">
        <div className="panel-head"><h3>Audit events</h3><div className="row-gap"><span className="muted small">{filtered.length} shown{filtered.length > LIST_MAX ? `, latest ${LIST_MAX}` : ""}</span><button className="btn btn-sm" onClick={onOpenAudit}>Open all</button></div></div>
        <FilterChips chips={chips} clearHref={links.to("admin")} />
        <ul className="decision-rows wide">
          {filtered.length === 0 && <li className="muted small">{auditEvents.length === 0 ? "No events yet." : "No events match this filter."}</li>}
          {filtered.slice(0, LIST_MAX).map((e) => (
            <li key={e.id}>
              <span className={`status-dot ${e.outcome === "OK" ? "dot-emerald" : e.outcome === "BLOCKED" || e.outcome === "ERROR" ? "dot-red" : "dot-amber"}`} />
              <span className="mono decision-cell">{new Date(e.timestamp).toLocaleTimeString()}</span>
              <span className="decision-text" title={e.summary}><a className="entity-link" href={links.to("admin", { ...keep(""), cat: e.category })}>{e.category}</a> {e.summary}</span>
              <span className="small"><UserLink name={e.actor} /></span>
            </li>
          ))}
        </ul>
      </div>
    </section>
  );
}
