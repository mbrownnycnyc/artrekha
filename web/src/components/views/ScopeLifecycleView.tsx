import { CheckCircle2, Circle, CircleDot, Copy, XCircle } from "lucide-react";
import type { CandidateEntry, FleetCellSummary, GateEvaluationResult, IngestionReport, PolicySnapshot } from "../../types";
import type { DrillView } from "../HeaderBar";
import { CellLink, HostLink, PolicyLink } from "../ConsoleParts";
import { links, type RouteParams } from "../../route";

type StepState = "done" | "current" | "waiting" | "blocked";

interface Step {
  n: number;
  title: string;
  metric: string;
  state: StepState;
  view?: DrillView;
  params?: RouteParams;
}

interface ScopeLifecycleViewProps {
  ingestion: IngestionReport | null;
  gates: GateEvaluationResult | null;
  activePolicy: PolicySnapshot | null;
  localCell: FleetCellSummary | null;
  pendingCandidates: CandidateEntry[];
  busy: boolean;
  onNavigate: (view: DrillView) => void;
  onOpenApprove: () => void;
  onOpenRules: () => void;
  onSyncEnforcer: () => void;
}

export function buildLifecycleSteps(
  ingestion: IngestionReport | null,
  gates: GateEvaluationResult | null,
  policy: PolicySnapshot | null,
  nowMs = Date.now()
): Step[] {
  const has = Boolean(ingestion);
  const g3 = gates?.gate3.status ?? "IDLE";
  const enforcing = policy?.status === "ENFORCING";
  const ttlMin = enforcing && policy?.expiresAt ? Math.round((Date.parse(policy.expiresAt) - nowMs) / 60000) : null;
  const signedOnce = Boolean(policy?.approvedBy);
  return [
    { n: 1, title: "Discover", metric: has ? `${ingestion?.rawEventCount ?? 0} OSINT events` : "no scan yet", state: has ? "done" : "current", view: "gates", params: { tokens: "raw" } },
    { n: 2, title: "Filter", metric: gates && has ? `${gates.gate1.inScopeCount} in, ${gates.gate1.quarantinedCount} out` : "-", state: !gates || !has ? "waiting" : gates.gate1.status === "BLOCKED" ? "blocked" : "done", view: "gates", params: { flow: "g1in" } },
    { n: 3, title: "Corroborate", metric: gates && has ? `${gates.gate2.eligibleCount} ok, ${gates.gate2.warnCount} to check` : "-", state: !gates || !has ? "waiting" : gates.gate2.warnCount > 0 ? "current" : "done", view: "gates", params: { flow: "warn" } },
    { n: 4, title: "Sign", metric: g3 === "PENDING_SIGNOFF" ? "needs 2nd person" : g3 === "PASS" ? "signed" : "-", state: g3 === "PENDING_SIGNOFF" ? "current" : g3 === "PASS" ? "done" : "waiting" },
    { n: 5, title: "Enforce", metric: enforcing ? `${policy?.endpoints.length ?? 0} targets open` : "nothing open", state: enforcing ? "done" : g3 === "PASS" ? "current" : "waiting", view: "osi", params: { show: "admitted" } },
    { n: 6, title: "Expire", metric: ttlMin !== null ? `${Math.max(0, ttlMin)} min left` : signedOnce && !enforcing ? "expired" : "-", state: enforcing ? "current" : signedOnce ? "done" : "waiting", view: "admin", params: { cat: "nftables" } }
  ];
}

const STEP_ICON: Record<StepState, typeof Circle> = { done: CheckCircle2, current: CircleDot, waiting: Circle, blocked: XCircle };

export function ScopeLifecycleView(props: ScopeLifecycleViewProps) {
  const { ingestion, gates, activePolicy, localCell, pendingCandidates, busy, onNavigate, onOpenApprove, onOpenRules, onSyncEnforcer } = props;
  const steps = buildLifecycleSteps(ingestion, gates, activePolicy);
  const current = steps.find((s) => s.state === "current" || s.state === "blocked");
  const diff = gates?.gate3.diff;
  const enforcer = localCell?.enforcer ?? null;
  const gw = localCell?.gateway ?? null;

  // One next action, chosen by where the scope is.
  const next = (() => {
    if (!ingestion) return { title: "Run passive OSINT", body: "Start a passive SpiderFoot scan on the client's declared roots, then review the raw results.", cta: "Open OSINT & gates", go: () => onNavigate("gates") };
    if (gates?.gate2.warnCount) return { title: `Check ${gates.gate2.warnCount} weakly-corroborated asset(s)`, body: "Single-source or stale assets stay out of scope until an operator acknowledges them.", cta: "Open OSINT & gates", go: () => onNavigate("gates") };
    if (gates?.gate3.status === "PENDING_SIGNOFF") return { title: "Sign the new scope", body: `${diff ? `+${diff.added.length} / -${diff.removed.length} targets. ` : ""}A different person than the last scope editor must approve this exact hash.`, cta: "Review and sign", go: onOpenApprove, primary: true };
    if (pendingCandidates.length) return { title: `${pendingCandidates.length} new target(s) waiting`, body: "Accept or reject them. Accepting edits the draft and asks for a new signature.", cta: "Open review queue", go: () => onNavigate("review") };
    return { title: "Nothing to do", body: activePolicy?.status === "ENFORCING" ? "The signed scope is enforced. It expires automatically." : "The cell is locked down.", cta: "View firewall", go: () => onNavigate("osi") };
  })();

  const layers: Array<{ label: string; ok: boolean | null }> = [
    { label: "Policy signed", ok: Boolean(activePolicy?.signatureB64) },
    { label: "Gateway loaded it", ok: gw ? gw.state === "ENFORCING" && gw.sha256 === activePolicy?.sha256 : null },
    { label: "Cell isolation mode", ok: localCell ? localCell.hookMode === "cell" : null },
    { label: "ARTEX in sync", ok: enforcer?.configured ? enforcer.connected && enforcer.driftRows.length === 0 : null }
  ];

  return (
    <section className="view-stack">
      <ol className="stepper" aria-label="Scope lifecycle">
        {steps.map((s) => {
          const Icon = STEP_ICON[s.state];
          return (
            <li key={s.n} className={`step step-${s.state}`}>
              {(() => {
                const body = (
                  <>
                    <div className="step-head"><span className="step-n">{s.n}</span><Icon size={14} /></div>
                    <div className="step-title">{s.title}</div>
                    <div className="step-metric">{s.metric}</div>
                  </>
                );
                return s.view
                  ? <a className="step-btn" href={links.to(s.view, s.params)} aria-current={s.state === "current" ? "step" : undefined}>{body}</a>
                  : <div className="step-btn step-static" aria-current={s.state === "current" ? "step" : undefined}>{body}</div>;
              })()}
            </li>
          );
        })}
      </ol>

      <div className="lifecycle-grid">
        <div className={`panel next-card ${next.primary ? "next-primary" : ""}`}>
          <div className="next-eyebrow">Next {current ? `(step ${current.n})` : ""}</div>
          <h2 className="next-title">{next.title}</h2>
          <p className="next-body">{next.body}</p>
          <button className={`btn ${next.primary ? "btn-primary" : ""}`} disabled={busy} onClick={next.go}>{next.cta}</button>

          {gates && diff && diff.added.length + diff.removed.length > 0 && (
            <details className="diff-details">
              <summary>Show the {diff.added.length + diff.removed.length} changed target(s) and hash</summary>
              <div className="hash-row">
                <code className="hash">{gates.gate3.candidatePolicyHash}</code>
                <PolicyLink hash={gates.gate3.candidatePolicyHash} />
                <button className="link-btn" title="Copy" onClick={() => void navigator.clipboard?.writeText(gates.gate3.candidatePolicyHash)}><Copy size={12} /></button>
                <button className="link-btn" onClick={onOpenRules}>firewall rules</button>
              </div>
              <ul className="compact-list">
                {diff.added.map((e) => <li key={`a${e.ip}${e.proto}${e.port}`}><span className="text-emerald mono">+</span>{e.domain ? <HostLink host={e.domain} /> : <span className="mono">{e.ip}</span>}<span className="muted mono small">{e.ip}:{e.port}/{e.proto}</span></li>)}
                {diff.removed.map((e) => <li key={`r${e.ip}${e.proto}${e.port}`}><span className="text-red mono">-</span>{e.domain ? <HostLink host={e.domain} /> : <span className="mono">{e.ip}</span>}<span className="muted mono small">{e.ip}:{e.port}/{e.proto}</span></li>)}
              </ul>
            </details>
          )}
        </div>

        <div className="panel">
          <div className="panel-head">
            <h3>Is it enforced?</h3>
            <span className="small muted">
              {localCell && <CellLink id={localCell.cellId} />}{activePolicy?.sha256 && <>{" "}<PolicyLink hash={activePolicy.sha256} /></>}
            </span>
          </div>
          <ul className="layer-list">
            {layers.map((l) => (
              <li key={l.label} className={l.ok === null ? "layer-unknown" : l.ok ? "layer-ok" : "layer-bad"}>
                {l.ok === null ? <Circle size={13} /> : l.ok ? <CheckCircle2 size={13} /> : <XCircle size={13} />}
                <span>{l.label}</span>
                <span className="small layer-detail">{l.ok === null ? "unknown" : l.ok ? "yes" : "no"}</span>
              </li>
            ))}
          </ul>
          {enforcer?.configured && (
            <button className="btn btn-sm" style={{ marginTop: 10 }} disabled={busy} onClick={onSyncEnforcer}>Sync ARTEX now</button>
          )}
        </div>
      </div>
    </section>
  );
}
