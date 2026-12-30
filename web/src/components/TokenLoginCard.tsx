import { useState, type FormEvent, type ReactNode } from "react";
import { KeyRound } from "lucide-react";

interface TokenLoginCardProps {
  product: string;
  mark?: ReactNode;
  onLogin: (token: string) => Promise<void>;
  secondary?: { label: string; onClick: () => void };
}

/**
 * Full-screen token sign-in gate for token-mode consoles (e.g., per-cell control planes).
 * Reuses Obsidian Command login styles without modifying web/src/shared/.
 */
export function TokenLoginCard({ product, mark, onLogin, secondary }: TokenLoginCardProps) {
  const [token, setToken] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const trimmed = token.trim();
    if (!trimmed) return;
    setErr(null);
    setBusy(true);
    try {
      await onLogin(trimmed);
    } catch (x) {
      setErr((x as Error).message || "Authentication failed");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="oc-login-wrap">
      <form className="oc-login-card" onSubmit={submit}>
        <div className="oc-login-head">
          <span className="oc-mark">{mark ?? <KeyRound size={16} />}</span>
          <h1>{product}</h1>
        </div>
        <div className="oc-sub">
          Enter an operator, approver, or viewer token to access this cell console. Separation of duties is enforced on every signature.
        </div>
        <label className="oc-field">
          Access token
          <input
            className="oc-input oc-mono"
            type="password"
            autoComplete="off"
            placeholder="Paste operator, approver, or viewer token..."
            value={token}
            onChange={(e) => setToken(e.target.value)}
            autoFocus
          />
        </label>
        {err && <div className="oc-notice oc-notice-error">{err}</div>}
        <button className="oc-btn oc-btn-primary" type="submit" disabled={!token.trim() || busy}>
          Sign in
        </button>
        {secondary && (
          <button type="button" className="oc-btn-link" onClick={secondary.onClick}>
            {secondary.label}
          </button>
        )}
      </form>
    </div>
  );
}
