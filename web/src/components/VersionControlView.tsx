import { useCallback, useEffect, useMemo, useState } from "react";
import { Check, GitCommit, Info, RotateCcw, Rocket, Upload } from "lucide-react";
import { PlotlyChart } from "./PlotlyChart";
import { vcsApi } from "../api";
import type { mockVcs as MockVcsData } from "../mock/vcsMock";
import type { AuthIdentity, VcsCommit, VcsCommitState, VcsDirtyFile, VcsRemoteView, VcsStatus } from "../types";
import type { VcsSummary } from "../vcsRoute";
import "../vcs.css";

interface Props {
  isMock: boolean;
  mockData: typeof MockVcsData | null;
  me: AuthIdentity | null;
  selectedSha: string | null;
  onSelectSha: (sha: string | null) => void;
  onSummary: (s: VcsSummary) => void;
}

const RANK: Record<string, number> = { submitter: 0, viewer: 1, operator: 2, approver: 3, admin: 4 };
const STATE_COLOR: Record<VcsCommitState, string> = { committed: "#cbd5e1", approved: "#56e5a9", applied: "#4cd7f6", reverted: "#ff6b6b" };
const STATE_SYMBOL: Record<VcsCommitState, string> = { committed: "circle", approved: "diamond", applied: "star", reverted: "x" };

function Diff({ text }: { text: string }) {
  if (!text.trim()) return <div className="empty-row">No differences.</div>;
  return (
    <pre className="vcs-diff" aria-label="Unified diff">
      {text.split("\n").map((l, i) => {
        const cls = l.startsWith("diff --git") ? "d-file" : l.startsWith("@@") ? "d-hunk" : l.startsWith("+++") || l.startsWith("---") ? "d-ctx" : l.startsWith("+") ? "d-add" : l.startsWith("-") ? "d-del" : "d-ctx";
        return <span key={i} className={cls}>{l || " "}</span>;
      })}
    </pre>
  );
}

const ago = (iso: string) => {
  const min = Math.max(0, Math.round((Date.now() - Date.parse(iso)) / 60000));
  return min < 60 ? `${min}m ago` : min < 2880 ? `${Math.floor(min / 60)}h ago` : `${Math.floor(min / 1440)}d ago`;
};

export function VersionControlView({ isMock, mockData, me, selectedSha, onSelectSha, onSummary }: Props) {
  // MOCK clones the demo data so actions work locally; LIVE starts empty and only ever shows API data.
  const [status, setStatus] = useState<VcsStatus | null>(null);
  const [commits, setCommits] = useState<VcsCommit[]>([]);
  const [workDiff, setWorkDiff] = useState("");
  const [detail, setDetail] = useState<{ commit: VcsCommit | null; diff: string } | null>(null);
  const [message, setMessage] = useState("");
  const [target, setTarget] = useState("");
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState<{ kind: "ok" | "error"; text: string } | null>(null);
  const [remoteUrl, setRemoteUrl] = useState("");
  const [remoteToken, setRemoteToken] = useState("");
  const [loadError, setLoadError] = useState("");

  const rank = isMock ? 4 : RANK[me?.role ?? "viewer"] ?? 1;
  const username = isMock ? me?.username ?? "mock-operator" : me?.username ?? "";
  const canOperate = rank >= 2;
  const canApprove = rank >= 3;
  const isAdmin = rank >= 4;

  const load = useCallback(async () => {
    setLoadError("");
    if (isMock) {
      setStatus((prev) => prev ?? structuredClone(mockData!.status));
      setCommits((prev) => (prev.length ? prev : structuredClone(mockData!.log)));
      setWorkDiff((prev) => prev || mockData!.workingDiff);
      setRemoteUrl((prev) => prev || mockData!.remote.url);
      return;
    }
    try {
      const [st, lg, df] = await Promise.all([vcsApi.status(), vcsApi.log(200), vcsApi.diff()]);
      setStatus(st);
      setCommits(lg.commits);
      setWorkDiff(df.diff);
      setRemoteUrl((prev) => prev || st.remote?.url || "");
    } catch (e) {
      setStatus(null);
      setCommits([]);
      setWorkDiff("");
      setLoadError(e instanceof Error ? e.message : "Could not load version control");
    }
  }, [isMock]);

  // Switching MOCK/LIVE must never leave the other mode's data on screen.
  useEffect(() => {
    setStatus(null); setCommits([]); setWorkDiff(""); setDetail(null); setNote(null); setRemoteToken("");
    void load();
  }, [isMock, load]);

  useEffect(() => {
    if (isMock) return;
    const t = window.setInterval(() => void load(), 20_000);
    return () => window.clearInterval(t);
  }, [isMock, load]);

  useEffect(() => {
    onSummary({
      available: Boolean(status?.available),
      shortHead: status?.shortHead ?? null,
      dirty: status?.dirty?.length ?? 0,
      unapproved: Boolean(status?.unapproved)
    });
  }, [status, onSummary]);

  // Drill into one commit (route #/fleet/changes/<sha>).
  useEffect(() => {
    if (!selectedSha) { setDetail(null); return; }
    const found = commits.find((c) => c.sha.startsWith(selectedSha));
    if (isMock) {
      setDetail(found ? { commit: found, diff: mockData!.diffFor(found) } : null);
      return;
    }
    let cancelled = false;
    vcsApi.commit(selectedSha).then((d) => { if (!cancelled) setDetail(d); }).catch((e) => { if (!cancelled) { setDetail(null); setNote({ kind: "error", text: e instanceof Error ? e.message : "Unknown commit" }); } });
    return () => { cancelled = true; };
  }, [selectedSha, isMock, commits]);

  const act = async (fn: () => Promise<string>) => {
    setBusy(true); setNote(null);
    try {
      setNote({ kind: "ok", text: await fn() });
      if (!isMock) await load();
    } catch (e) {
      setNote({ kind: "error", text: e instanceof Error ? e.message : "Action failed" });
    } finally {
      setBusy(false);
    }
  };

  const newMockCommit = (subject: string, files: VcsCommit["files"], extra: Partial<VcsCommit> = {}): VcsCommit => {
    const n = commits.length + 1;
    const full = `${n.toString(16).padStart(2, "0")}c0ffee${Date.now().toString(16)}`.padEnd(40, "0").slice(0, 40);
    return { sha: full, short: full.slice(0, 7), author: username, authorEmail: `${username}@artrekha.local`, date: new Date().toISOString(), subject, body: "", files, approval: null, applied: [], revertedBy: null, reverts: null, state: "committed", ...extra };
  };

  const doCommit = () => act(async () => {
    if (isMock) {
      const c = newMockCommit(message.trim(), (status?.dirty ?? []).map((d) => ({ path: d.path, added: 1, deleted: 0 })));
      setCommits((prev) => [c, ...prev]);
      setStatus((prev) => prev && { ...prev, head: c.sha, shortHead: c.short, dirty: [], unapproved: true });
      setWorkDiff("");
      setMessage("");
      return `Mock: committed ${c.short}.`;
    }
    const out = await vcsApi.commitChanges(message.trim());
    setMessage("");
    return `Committed ${out.short}.`;
  });

  const doApprove = (c: VcsCommit) => act(async () => {
    if (isMock) {
      setCommits((prev) => prev.map((x) => (x.sha === c.sha ? { ...x, state: x.state === "committed" ? "approved" : x.state, approval: { sha: c.sha, approver: username, signed_at: new Date().toISOString(), signature: "bW9jaw==", key_fingerprint: "mock", verified: true } } : x)));
      setStatus((prev) => prev && (prev.head === c.sha ? { ...prev, unapproved: false } : prev));
      return `Mock: approved ${c.short}.`;
    }
    await vcsApi.approve(c.sha);
    return `Approved ${c.short} (Ed25519 signed).`;
  });

  const doRevert = (c: VcsCommit) => act(async () => {
    if (isMock) {
      const r = newMockCommit(`Revert "${c.subject}"`, c.files, { reverts: c.sha });
      setCommits((prev) => [r, ...prev.map((x) => (x.sha === c.sha ? { ...x, state: "reverted" as const, revertedBy: r.sha } : x))]);
      setStatus((prev) => prev && { ...prev, head: r.sha, shortHead: r.short, unapproved: true });
      return `Mock: reverted ${c.short} in ${r.short}.`;
    }
    const out = await vcsApi.revert(c.sha);
    return `Revert committed as ${out.short}. It needs its own approval.`;
  });

  const doApplied = (c: VcsCommit) => act(async () => {
    const tgt = target.trim();
    if (isMock) {
      const n = commits.flatMap((x) => x.applied).filter((a) => a.target === tgt).length + 1;
      setCommits((prev) => prev.map((x) => (x.sha === c.sha ? { ...x, state: "applied", applied: [...x.applied, { tag: `applied/${tgt}/${n}`, target: tgt, n }] } : x)));
      return `Mock: applied/${tgt}/${n} -> ${c.short}.`;
    }
    const out = await vcsApi.markApplied(c.sha, tgt);
    return `Tagged ${out.tag}.`;
  });

  const doSaveRemote = () => act(async () => {
    if (isMock) { setStatus((prev) => prev && { ...prev, remote: { ...(prev.remote as VcsRemoteView), url: remoteUrl, hasToken: prev.remote?.hasToken || Boolean(remoteToken) } }); setRemoteToken(""); return "Mock: remote saved."; }
    await vcsApi.setRemote({ url: remoteUrl.trim(), ...(remoteToken ? { token: remoteToken } : {}) });
    setRemoteToken("");
    return "Remote saved. The token is stored in the secrets file, never in the repo.";
  });

  const doPush = () => act(async () => {
    if (isMock) {
      setStatus((prev) => prev && { ...prev, remote: { ...(prev.remote as VcsRemoteView), ahead: 0, lastPush: { at: new Date().toISOString(), by: username, ok: true, detail: "mock push" } } });
      return "Mock: pushed main, notes and tags.";
    }
    const out = await vcsApi.push();
    return `Pushed main, notes and tags (${out.pushed} refs).`;
  });

  const { data, layout } = useMemo(() => {
    const sorted = [...commits].sort((a, b) => Date.parse(a.date) - Date.parse(b.date));
    const lanes = [...new Set(sorted.map((c) => c.author))];
    const line = { type: "scatter", mode: "lines", x: sorted.map((c) => c.date), y: sorted.map((c) => c.author), line: { color: "rgba(220,38,38,0.35)", width: 1.5, shape: "hv" }, hoverinfo: "skip", showlegend: false };
    const states: VcsCommitState[] = ["committed", "approved", "applied", "reverted"];
    const marks = states.map((st) => {
      const pts = sorted.filter((c) => c.state === st);
      return {
        type: "scatter", mode: "markers", name: st, x: pts.map((c) => c.date), y: pts.map((c) => c.author),
        text: pts.map((c) => `${c.short} ${c.subject}`), customdata: pts.map((c) => c.sha),
        marker: { color: STATE_COLOR[st], symbol: STATE_SYMBOL[st], size: st === "applied" ? 15 : 12, line: { width: 1, color: "#0a0709" } },
        hovertemplate: "<b>%{text}</b><br>%{x|%b %d %H:%M}<extra></extra>"
      };
    }).filter((t) => (t.x as string[]).length > 0);
    return {
      data: [line, ...marks],
      layout: {
        showlegend: false, hovermode: "closest", margin: { l: 90, r: 16, t: 8, b: 36 },
        xaxis: { type: "date", gridcolor: "rgba(255,255,255,0.05)" },
        yaxis: { type: "category", categoryorder: "array", categoryarray: [...lanes].reverse(), gridcolor: "rgba(255,255,255,0.04)", tickfont: { family: "JetBrains Mono, monospace", size: 12 } }
      } as Record<string, unknown>,
    };
  }, [commits]);
  const chartHeight = 90 + new Set(commits.map((c) => c.author)).size * 46;

  const dirty: VcsDirtyFile[] = status?.dirty ?? [];
  const unavailable = status && !status.available;
  const empty = status?.available && commits.length === 0;
  const openCommit = detail?.commit ?? null;
  const approvalOf = (c: VcsCommit) => (c.approval ? `${c.approval.approver}${c.approval.verified ? "" : " (signature INVALID)"}` : "-");

  return (
    <section className="view-stack">
      {isMock && <div className="notice"><Info size={13} /> Demo data (MOCK). Actions change this page only; switch to LIVE to use the real fleet repo.</div>}
      {loadError && <div className="banner banner-error"><span>{loadError}</span></div>}
      {unavailable && <div className="banner banner-error"><span>Version control is unavailable: {status?.reason ?? "git is not installed on this host"}. Install git on the control plane (the Docker image includes it).</span></div>}
      {note && <div className={`banner ${note.kind === "error" ? "banner-error" : "banner-ok"}`}><span>{note.text}</span><button className="btn btn-sm" onClick={() => setNote(null)}>Dismiss</button></div>}

      <div className="panel">
        <div className="panel-head">
          <h3>Pending changes</h3>
          <span className="muted small">Uncommitted edits to the fleet repo on branch {status?.branch ?? "main"}.</span>
        </div>
        {dirty.length === 0 ? (
          <div className="all-clear small muted">{empty ? "No commits yet: finish the setup wizard (it records your answers as the first commit)." : "Working tree is clean. Nothing to commit."}</div>
        ) : (
          <>
            <ul className="vcs-files">{dirty.map((f) => <li key={f.path}><span className="pill pill-slate pill-xs">{f.status}</span><span>{f.path}</span></li>)}</ul>
            <Diff text={workDiff} />
          </>
        )}
        {dirty.length > 0 && (
          <div className="vcs-commit-box">
            <input className="input" aria-label="Commit message" placeholder="Commit message (required): what changed and why" value={message} disabled={!canOperate || busy} onChange={(e) => setMessage(e.target.value)} />
            <button className="btn btn-primary" disabled={!canOperate || busy || message.trim().length < 3} title={canOperate ? "Record these changes, authored by you" : "Operator role required"} onClick={doCommit}><GitCommit size={13} /> Commit</button>
          </div>
        )}
        {!canOperate && <div className="muted small" style={{ marginTop: 6 }}>Read-only: operator role required to commit.</div>}
      </div>

      <div className="panel">
        <div className="panel-head">
          <h3>History</h3>
          <span className="muted small">Click a marker to open that commit's diff.</span>
        </div>
        <div className="chart-legend" aria-label="Legend">
          {(["committed", "approved", "applied", "reverted"] as VcsCommitState[]).map((st) => (
            <span key={st} className="legend-item"><span className="legend-dot" style={{ color: STATE_COLOR[st] }}>{st === "applied" ? "*" : st === "reverted" ? "x" : st === "approved" ? "◆" : "●"}</span>{st}</span>
          ))}
        </div>
        {commits.length === 0 ? (
          <div className="empty-row">{unavailable ? "Version control is unavailable." : "No commits yet: finish the setup wizard."}</div>
        ) : (
          <PlotlyChart data={data as never} layout={layout as never} height={chartHeight} onClickPoint={(p) => { const s = p.customdata as string | undefined; if (s) onSelectSha(s); }} />
        )}

        {selectedSha && (
          <div className="panel" style={{ marginTop: 10 }}>
            <div className="panel-head">
              <h3>Commit <span className="mono">{selectedSha.slice(0, 7)}</span></h3>
              <button className="btn btn-sm" onClick={() => onSelectSha(null)}>Close</button>
            </div>
            {openCommit ? (
              <>
                <div className="small" style={{ marginBottom: 6 }}><b>{openCommit.subject}</b> by <span className="mono">{openCommit.author}</span>, {ago(openCommit.date)}; approved by <span className="mono">{approvalOf(openCommit)}</span></div>
                <ul className="vcs-files">{openCommit.files.map((f) => <li key={f.path}><span className="text-emerald">+{f.added ?? "-"}</span><span className="text-red">-{f.deleted ?? "-"}</span><span>{f.path}</span></li>)}</ul>
              </>
            ) : <div className="muted small">Loading commit...</div>}
            {detail && <Diff text={detail.diff} />}
          </div>
        )}

        <div className="form-row" style={{ margin: "10px 0 6px" }}>
          <label className="small muted" htmlFor="vcs-target">Applied target</label>
          <input id="vcs-target" className="input input-sm mono" placeholder="e.g. cell-01 (needed for Mark applied)" value={target} onChange={(e) => setTarget(e.target.value)} style={{ maxWidth: 280 }} />
        </div>
        <div className="table-wrap">
          <table className="data-table">
            <thead><tr><th>Rev</th><th>Message</th><th>Author</th><th>Approver</th><th>Applied to</th><th>State</th><th aria-label="Actions" /></tr></thead>
            <tbody>
              {commits.length === 0 && <tr><td colSpan={7} className="empty-row">No commits yet: finish the setup wizard.</td></tr>}
              {commits.map((c) => {
                const mine = c.author.toLowerCase() === username.toLowerCase();
                const canAppr = canApprove && !c.approval && c.state !== "reverted";
                return (
                  <tr key={c.sha} className={selectedSha && c.sha.startsWith(selectedSha) ? "vcs-row-selected" : ""}>
                    <td className="mono nowrap"><a href={`#/fleet/changes/${c.sha}`} onClick={(e) => { e.preventDefault(); onSelectSha(c.sha); }}>{c.short}</a></td>
                    <td className="small reason-cell" title={c.subject}>{c.subject}<div className="muted">{ago(c.date)}</div></td>
                    <td className="mono small nowrap">{c.author}</td>
                    <td className="mono small nowrap">{approvalOf(c)}</td>
                    <td className="mono small">{c.applied.length ? c.applied.map((a) => a.tag).join(", ") : "-"}</td>
                    <td><span className={`vcs-state vcs-state-${c.state}`}>{c.state}</span></td>
                    <td>
                      <div className="vcs-row-actions">
                        {canApprove && !c.approval && <button className="btn btn-sm" disabled={busy || mine || !canAppr} title={mine ? "Separation of duties: you authored this commit" : "Sign and attach an approval"} onClick={() => doApprove(c)}><Check size={12} /> Approve</button>}
                        {canOperate && c.state !== "reverted" && !c.reverts && <button className="btn btn-sm btn-ghost-danger" disabled={busy} title="Create a commit that undoes this one" onClick={() => doRevert(c)}><RotateCcw size={12} /> Revert</button>}
                        {canApprove && c.approval && c.state !== "reverted" && <button className="btn btn-sm" disabled={busy || !target.trim()} title={target.trim() ? `Tag applied/${target.trim()}/n` : "Enter the applied target above"} onClick={() => doApplied(c)}><Rocket size={12} /> Mark applied</button>}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      <div className="panel">
        <div className="panel-head">
          <h3>Remote (GitLab mirror)</h3>
          <span className="muted small">Optional. ARTREKHA stays the approver of record; a push mirrors main, approval notes and applied tags.</span>
        </div>
        {status?.remote?.url ? (
          <div className="small">
            <span className="mono">{status.remote.url}</span>
            {" "}<span className="pill pill-slate pill-xs">{status.remote.ahead == null ? "not pushed yet" : status.remote.ahead === 0 ? "in sync" : `${status.remote.ahead} ahead`}</span>
            {status.remote.lastPush && <span className={`pill pill-xs ${status.remote.lastPush.ok ? "pill-emerald" : "pill-red"}`}>last push {status.remote.lastPush.ok ? "ok" : "failed"} {ago(status.remote.lastPush.at)} by {status.remote.lastPush.by}</span>}
          </div>
        ) : <div className="muted small">No remote configured. Commits stay local.</div>}
        {isAdmin ? (
          <div className="vcs-remote-grid">
            <input className="input mono" aria-label="Remote URL" placeholder="https://gitlab.example/group/fleet-repo.git" value={remoteUrl} onChange={(e) => setRemoteUrl(e.target.value)} />
            <input className="input mono" type="password" autoComplete="off" aria-label="Access token" placeholder={status?.remote?.hasToken ? "token stored (enter a new one to replace)" : "project access token (write_repository)"} value={remoteToken} onChange={(e) => setRemoteToken(e.target.value)} />
            <button className="btn" disabled={busy} onClick={doSaveRemote}>Save remote</button>
          </div>
        ) : <div className="muted small" style={{ marginTop: 6 }}>Admin role required to configure the remote.</div>}
        <div style={{ marginTop: 8 }}>
          <button className="btn btn-primary" disabled={!canOperate || busy || !status?.remote?.url} title={status?.remote?.url ? "Push main, notes and tags" : "Configure a remote first"} onClick={doPush}><Upload size={13} /> Push</button>
        </div>
      </div>
    </section>
  );
}
