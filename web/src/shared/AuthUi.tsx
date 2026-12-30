// Obsidian Command shared auth UI. Kept IDENTICAL in ANTEX/web/src/shared and
// ARTREKHA/web/src/shared (tools/Test-SharedUi.ps1 checks it). Product-specific behaviour comes in
// through props (an API adapter), so neither console depends on the other's client.
import { APP_VERSION } from "./appVersion";
import { useCallback, useEffect, useState, type FormEvent, type ReactNode } from "react";
import { LogOut, Shield, Trash2, UserPlus, Users } from "lucide-react";

export type OcRole = "viewer" | "operator" | "approver" | "admin";
export type OcUser = { username: string; role: OcRole; created_at: string; created_by?: string };
export type OcMe = { username: string; role: string };
export const OC_ROLES: OcRole[] = ["viewer", "operator", "approver", "admin"];

const ROLE_HELP: Record<OcRole, string> = {
  viewer: "reads everything, changes nothing",
  operator: "drafts and operates; cannot sign",
  approver: "signs what someone else drafted",
  admin: "approver rights plus account management",
};

export function LoginCard(props: {
  product: string;
  setup: boolean;
  setupBlocked?: string | null;
  // Off-loopback first run (Docker NAT): ask for the one-time setup token from the container log.
  setupToken?: { required: boolean; initial?: string };
  mark?: ReactNode;
  onLogin: (username: string, password: string) => Promise<void>;
  onSetup: (username: string, password: string, setupToken: string) => Promise<void>;
  secondary?: { label: string; onClick: () => void };
}) {
  const [u, setU] = useState(props.setup ? "admin" : "");
  const [p, setP] = useState("");
  const [tok, setTok] = useState(props.setupToken?.initial ?? "");
  const needTok = props.setup && !!props.setupToken?.required;
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setErr(null);
    setBusy(true);
    try {
      if (props.setup) await props.onSetup(u, p, tok.trim());
      await props.onLogin(u, p);
    } catch (x) {
      setErr((x as Error).message);
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="oc-login-wrap">
      <form className="oc-login-card" onSubmit={submit}>
        <div className="oc-login-head"><span className="oc-mark">{props.mark ?? <Shield size={16} />}</span><h1>{props.product}</h1></div>
        <div className="oc-sub">
          {props.setup
            ? "First run: create the administrator account. Then add an operator and an approver - signing needs two different people."
            : "Sign in. Your role decides what you can change; separation of duties is enforced on every signature."}
        </div>
        {props.setup && props.setupBlocked && <div className="oc-notice oc-notice-error">{props.setupBlocked}</div>}
        {needTok && <label className="oc-field">Setup token (from the container log)<input className="oc-input oc-mono" autoComplete="off" value={tok} onChange={(e) => setTok(e.target.value)} /></label>}
        <label className="oc-field">Username<input className="oc-input" autoComplete="username" value={u} onChange={(e) => setU(e.target.value)} autoFocus /></label>
        <label className="oc-field">Password{props.setup && " (min 12 characters)"}<input className="oc-input" type="password" autoComplete={props.setup ? "new-password" : "current-password"} value={p} onChange={(e) => setP(e.target.value)} /></label>
        {err && <div className="oc-notice oc-notice-error">{err}</div>}
        <button className="oc-btn oc-btn-primary" type="submit" disabled={!u || !p || busy || (needTok && tok.trim().length < 10) || (props.setup && !!props.setupBlocked)}>{props.setup ? "Create admin" : "Sign in"}</button>
        {props.secondary && <button type="button" className="oc-btn-link" onClick={props.secondary.onClick}>{props.secondary.label}</button>}
      </form>
    </div>
  );
}

export function UserMenu({ me, onSignOut }: { me: OcMe; onSignOut: () => void }) {
  return (
    <span className="oc-user">
      <span className="oc-user-pill" title="Signed in">{me.username} <span className="oc-role">({me.role})</span></span>
      <button className="oc-btn oc-btn-sm" onClick={onSignOut} title="Sign out" aria-label="Sign out"><LogOut size={12} /></button>
    </span>
  );
}

// Footer of the side rail: the signed artefact the console is running on, and the console build.
export function RailFooter({ lines }: { lines: string[] }) {
  return <div className="oc-rail-footer">{lines.map((l) => <span key={l}>{l}</span>)}<span title="Console build (package version + commit)">version {APP_VERSION}</span></div>;
}

// ---- Delete all data (admin). Contract: GET /api/admin/data, POST /api/admin/data/{wipe,restore,cancel},
// POST /api/admin/data/backups/:name/delete; every POST carries the admin's password again.
export type OcBackup = { name: string; action: "wipe" | "restore"; by: string; requested_at: string; applied_at: string; files: number; bytes: number; restored_from?: string };
export type OcDataStatus = {
  product: string; keep: string[]; backups: OcBackup[]; restarts: boolean;
  pending: { action: string; by: string; at: string; from?: string } | null;
  failed: { action?: string; error: string; failed_at: string } | null;
};
export type DataAdapter = {
  status: () => Promise<OcDataStatus>;
  wipe: (password: string, confirm: string) => Promise<unknown>;
  restore: (from: string, password: string, confirm: string) => Promise<unknown>;
  cancel: (password: string) => Promise<unknown>;
  deleteBackup: (name: string, password: string) => Promise<unknown>;
  // Polled after a restart to know when the console is back.
  ping: () => Promise<unknown>;
};
const fmtBytes = (n: number) => (n < 1024 ? `${n} B` : n < 1_048_576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1_048_576).toFixed(1)} MB`);

export function DataSafetyPanel({ me, adapter, notes }: { me: OcMe; adapter: DataAdapter; notes?: ReactNode }) {
  const [st, setSt] = useState<OcDataStatus | null>(null);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [dlg, setDlg] = useState<{ kind: "wipe" | "restore" | "cancel" | "delete"; name?: string } | null>(null);
  const [pw, setPw] = useState("");
  const [typed, setTyped] = useState("");
  const [busy, setBusy] = useState(false);
  const [waiting, setWaiting] = useState(false);
  const reload = useCallback(() => adapter.status().then(setSt, (e: Error) => setMsg({ ok: false, text: e.message })), [adapter]);
  useEffect(() => { void reload(); }, [reload]);
  if (me.role !== "admin") return null;
  const product = st?.product ?? "";
  const close = () => { setDlg(null); setPw(""); setTyped(""); };
  // After a restart: poll until the console answers again, then reload into the setup wizard.
  const waitForRestart = () => {
    setWaiting(true);
    const started = Date.now();
    const tick = () => { setTimeout(() => { adapter.ping().then(() => window.location.reload(), () => (Date.now() - started < 180_000 ? tick() : setWaiting(false))); }, 3000); };
    tick();
  };
  const submit = async () => {
    if (!dlg) return;
    setBusy(true);
    try {
      if (dlg.kind === "wipe") await adapter.wipe(pw, typed);
      else if (dlg.kind === "restore") await adapter.restore(dlg.name!, pw, typed);
      else if (dlg.kind === "cancel") await adapter.cancel(pw);
      else await adapter.deleteBackup(dlg.name!, pw);
      const restarting = (dlg.kind === "wipe" || dlg.kind === "restore") && st?.restarts;
      setMsg({ ok: true, text: dlg.kind === "delete" ? `Deleted backup ${dlg.name}.` : dlg.kind === "cancel" ? "Pending request cancelled." : restarting ? "Request stored. The console is restarting to apply it; this page reloads when it is back." : "Request stored. It is applied the next time the console starts." });
      close();
      if (restarting) waitForRestart(); else void reload();
    } catch (e) { setMsg({ ok: false, text: (e as Error).message }); } finally { setBusy(false); }
  };
  const needsName = dlg?.kind === "wipe" || dlg?.kind === "restore";
  return (
    <section className="oc-panel oc-danger">
      <h3><Trash2 size={15} /> Delete all data</h3>
      {msg && <div className={`oc-notice ${msg.ok ? "oc-notice-ok" : "oc-notice-error"}`} style={{ marginBottom: 10 }}>{msg.text}</div>}
      {waiting && <div className="oc-notice" style={{ marginBottom: 10 }}>Waiting for the console to come back...</div>}
      <div className="oc-stack">
        <div className="oc-faint" style={{ fontSize: 12, lineHeight: 1.55 }}>
          Deletes accounts, policies, events and every other record, then the console restarts into the setup wizard.
          A verified backup is made first (in the data folder, under <span className="oc-mono">backups/</span>) and can be restored here.
          Kept: <span className="oc-mono">{(st?.keep ?? []).join(", ") || "-"}</span>. {notes}
        </div>
        {st?.pending && (
          <div className="oc-notice">
            Pending: {st.pending.action} requested by {st.pending.by} {new Date(st.pending.at).toLocaleString()}{st.pending.from ? ` (from ${st.pending.from})` : ""}. Applied at the next start.
            <button className="oc-btn oc-btn-sm" onClick={() => setDlg({ kind: "cancel" })}>Cancel request</button>
          </div>
        )}
        {st?.failed && <div className="oc-notice oc-notice-error">Last request failed {new Date(st.failed.failed_at).toLocaleString()}: {st.failed.error}. Nothing was deleted.</div>}
        <div><button className="oc-btn oc-btn-danger" disabled={!st || !!st.pending || waiting} onClick={() => setDlg({ kind: "wipe" })}><Trash2 size={12} /> Delete all data...</button></div>
        <div>
          <div className="oc-faint" style={{ fontSize: 11, textTransform: "uppercase", letterSpacing: "0.05em", marginBottom: 4 }}>Backups ({st?.backups.length ?? 0})</div>
          {!st?.backups.length ? <div className="oc-faint" style={{ fontSize: 12 }}>None yet.</div> : (
            <div className="oc-table-wrap">
              <table className="oc-table">
                <thead><tr><th>Made</th><th>Before</th><th>By</th><th>Size</th><th /></tr></thead>
                <tbody>
                  {st.backups.map((b) => (
                    <tr key={b.name}>
                      <td className="oc-mono" title={b.name}>{new Date(b.applied_at).toLocaleString()}</td>
                      <td>{b.action === "restore" ? `restore of ${b.restored_from}` : "delete"}</td>
                      <td>{b.by}</td>
                      <td className="oc-faint">{b.files} files, {fmtBytes(b.bytes)}</td>
                      <td><div className="oc-actions">
                        <button className="oc-btn oc-btn-sm" disabled={!!st.pending || waiting} title="Replace the current data with this backup (the current data is backed up first)" onClick={() => setDlg({ kind: "restore", name: b.name })}>Restore</button>
                        <button className="oc-btn oc-btn-sm" title="Delete this backup permanently" onClick={() => setDlg({ kind: "delete", name: b.name })}><Trash2 size={12} /></button>
                      </div></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
        {dlg && (
          <div className="oc-panel oc-danger" role="dialog" aria-label="confirm">
            <div className="oc-stack">
              <strong>
                {dlg.kind === "wipe" && `Delete all ${product} data?`}
                {dlg.kind === "restore" && `Restore backup ${dlg.name}?`}
                {dlg.kind === "cancel" && "Cancel the pending request?"}
                {dlg.kind === "delete" && `Delete backup ${dlg.name} permanently?`}
              </strong>
              <span className="oc-faint" style={{ fontSize: 12 }}>
                {dlg.kind === "wipe" && "Everyone is signed out, and the console restarts into the setup wizard. The backup lets you undo this."}
                {dlg.kind === "restore" && "The current data is backed up, then replaced by this backup, and the console restarts."}
                {dlg.kind === "delete" && "This cannot be undone."}
                {dlg.kind === "cancel" && "Nothing will be deleted."}
              </span>
              <label className="oc-field">Your password<input className="oc-input" type="password" autoComplete="current-password" value={pw} onChange={(e) => setPw(e.target.value)} autoFocus /></label>
              {needsName && <label className="oc-field">Type {product} to confirm<input className="oc-input oc-mono" value={typed} onChange={(e) => setTyped(e.target.value)} /></label>}
              <div className="oc-actions">
                <button className="oc-btn" onClick={close} disabled={busy}>Keep my data</button>
                <button className={`oc-btn ${dlg.kind === "cancel" ? "oc-btn-primary" : "oc-btn-danger"}`} disabled={busy || !pw || (needsName && typed.trim() !== product)} onClick={() => void submit()}>
                  {dlg.kind === "wipe" ? "Delete all data" : dlg.kind === "restore" ? "Restore" : dlg.kind === "cancel" ? "Cancel request" : "Delete backup"}
                </button>
              </div>
            </div>
          </div>
        )}
      </div>
    </section>
  );
}

export type AccountsAdapter = {
  list: () => Promise<OcUser[]>;
  create: (username: string, password: string, role: OcRole) => Promise<unknown>;
  setRole: (username: string, role: OcRole) => Promise<unknown>;
  remove: (username: string) => Promise<unknown>;
};

export function AccountsPanel({ me, adapter, description }: { me: OcMe; adapter: AccountsAdapter; description: ReactNode }) {
  const [users, setUsers] = useState<OcUser[]>([]);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [f, setF] = useState<{ username: string; password: string; role: OcRole }>({ username: "", password: "", role: "operator" });
  const reload = useCallback(() => adapter.list().then(setUsers, (e: Error) => setMsg({ ok: false, text: e.message })), [adapter]);
  useEffect(() => { void reload(); }, [reload]);
  const act = (fn: () => Promise<unknown>, ok: string) => fn().then(() => { setMsg({ ok: true, text: ok }); void reload(); }, (e: Error) => setMsg({ ok: false, text: e.message }));
  if (me.role !== "admin") {
    return <div className="oc-notice">Accounts are managed by the admin role. You are signed in as {me.username} ({me.role}).</div>;
  }
  const counts = OC_ROLES.map((r) => users.filter((u) => u.role === r).length);
  const twoPerson = counts[1] + counts[2] + counts[3] >= 2 && counts[2] + counts[3] >= 1;
  return (
    <div className="oc-stack">
      <div className="oc-desc"><strong>Accounts</strong>{description}</div>
      {msg && <div className={`oc-notice ${msg.ok ? "oc-notice-ok" : "oc-notice-error"}`}>{msg.text}</div>}
      {!twoPerson && <div className="oc-notice">Two-person rule: create at least one operator and one approver so drafts can be signed by someone else.</div>}
      <div className="oc-grid">
        <section className="oc-panel">
          <h3><Users size={15} /> Users ({users.length})</h3>
          <div className="oc-table-wrap">
            <table className="oc-table">
              <thead><tr><th>User</th><th>Role</th><th>Created</th><th /></tr></thead>
              <tbody>
                {users.map((u) => (
                  <tr key={u.username} className={u.username === me.username ? "oc-me" : ""}>
                    <td className="oc-mono">{u.username}{u.username === me.username && <span className="oc-faint"> (you)</span>}</td>
                    <td>
                      {u.username === me.username ? <span className={`oc-role-pill ${u.role}`}>{u.role}</span> : (
                        <select className="oc-input" style={{ width: 120 }} value={u.role} onChange={(e) => act(() => adapter.setRole(u.username, e.target.value as OcRole), `${u.username} is now ${e.target.value}. Their sessions were ended.`)}>
                          {OC_ROLES.map((r) => <option key={r} value={r}>{r}</option>)}
                        </select>
                      )}
                    </td>
                    <td className="oc-faint">{new Date(u.created_at).toLocaleDateString()}{u.created_by ? ` by ${u.created_by}` : ""}</td>
                    <td><div className="oc-actions">{u.username !== me.username && <button className="oc-btn oc-btn-sm" title={`Remove ${u.username}`} onClick={() => window.confirm(`Remove ${u.username}? Their sessions end immediately.`) && act(() => adapter.remove(u.username), `Removed ${u.username}.`)}><Trash2 size={12} /></button>}</div></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
        <section className="oc-panel">
          <h3><UserPlus size={15} /> Add user</h3>
          <div className="oc-stack">
            <label className="oc-field">Username<input className="oc-input" value={f.username} onChange={(e) => setF({ ...f, username: e.target.value.toLowerCase() })} /></label>
            <label className="oc-field">Password (min 12)<input className="oc-input" type="password" autoComplete="new-password" value={f.password} onChange={(e) => setF({ ...f, password: e.target.value })} /></label>
            <label className="oc-field">Role<select className="oc-input" value={f.role} onChange={(e) => setF({ ...f, role: e.target.value as OcRole })}>{OC_ROLES.map((r) => <option key={r} value={r}>{r}</option>)}</select></label>
            <button className="oc-btn oc-btn-primary" disabled={!f.username || f.password.length < 12} onClick={() => act(() => adapter.create(f.username, f.password, f.role), `Created ${f.username} (${f.role}).`).then(() => setF({ username: "", password: "", role: "operator" }))}>Create user</button>
            <ul className="oc-legend">{OC_ROLES.map((r) => <li key={r}><span className={`oc-role-pill ${r}`}>{r}</span> {ROLE_HELP[r]}</li>)}</ul>
          </div>
        </section>
      </div>
    </div>
  );
}
