import { useEffect, useState } from "react";
import { Modal } from "./Modal";
import type { AuthIdentity, GateEvaluationResult } from "../types";

export type ActiveModal =
  | "scope"
  | "approve"
  | "manifest"
  | "upload"
  | "spiderfoot_connect"
  | "auth"
  | null;

interface ActionModalsProps {
  modal: ActiveModal;
  onClose: () => void;
  scopeYaml: string;
  gates: GateEvaluationResult | null;
  sfUrlDefault: string;
  authIdentity: AuthIdentity | null;
  bearerToken: string;
  busy: boolean;
  onSaveBearerToken: (token: string) => Promise<void> | void;
  onSaveScopeYaml: (yamlText: string) => Promise<void>;
  onApproveGate3: (payload: {
    expectedPolicyHash: string;
    approver: string;
    rationale: string;
  }) => Promise<void>;
  onIngestRawText: (rawText: string) => Promise<void>;
  onConnectSpiderFoot: (payload: {
    action: "test" | "pull";
    url: string;
    user: string;
    pass: string;
    scanId?: string;
  }) => Promise<{
    reachable?: boolean;
    authenticated?: boolean;
    scans?: Array<{ id: string; name: string; target: string; status: string }>;
    error?: string;
  }>;
}

export function ActionModals({
  modal,
  onClose,
  scopeYaml,
  gates,
  sfUrlDefault,
  authIdentity,
  bearerToken,
  busy,
  onSaveBearerToken,
  onSaveScopeYaml,
  onApproveGate3,
  onIngestRawText,
  onConnectSpiderFoot
}: ActionModalsProps) {
  const [draftYaml, setDraftYaml] = useState(scopeYaml);
  const [draftToken, setDraftToken] = useState(bearerToken);
  const [authError, setAuthError] = useState<string | null>(null);
  const [authBusy, setAuthBusy] = useState(false);
  const [approver, setApprover] = useState("Lead Security Architect");
  const [rationale, setRationale] = useState(
    "Verified passive OSINT matches signed scope.yaml; quarantined CDN/bogon/excluded assets."
  );
  const [uploadText, setUploadText] = useState("");
  const [sfUrl, setSfUrl] = useState(sfUrlDefault);
  const [sfUser, setSfUser] = useState("");
  const [sfPass, setSfPass] = useState("");
  const [sfStatus, setSfStatus] = useState("");
  const [sfScans, setSfScans] = useState<
    Array<{ id: string; name: string; target: string; status: string }>
  >([]);

  useEffect(() => {
    setDraftYaml(scopeYaml);
  }, [scopeYaml]);

  useEffect(() => {
    setDraftToken(bearerToken);
  }, [bearerToken]);

  useEffect(() => {
    setAuthError(null);
    setAuthBusy(false);
  }, [modal]);

  const manifestText = gates ? JSON.stringify(gates.gate4.manifest, null, 2) : "{}";

  const handleDownloadManifest = () => {
    if (!gates) return;
    const blob = new Blob([manifestText], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${gates.gate4.manifest.engagementId}-manifest.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <>
      <Modal
        open={modal === "scope"}
        title="Signed Scope Policy (scope.yaml)"
        subtitle="Defines L2/L3/L4 boundaries and deterministic gate thresholds"
        wide
        onClose={onClose}
      >
        <textarea
          className="textarea mono"
          rows={18}
          value={draftYaml}
          onChange={(e) => setDraftYaml(e.target.value)}
          spellCheck={false}
        />
        <div className="row-gap" style={{ justifyContent: "flex-end" }}>
          <button className="btn" onClick={onClose}>
            Cancel
          </button>
          <button
            className="btn btn-primary"
            disabled={busy || draftYaml.trim() === scopeYaml.trim()}
            onClick={async () => {
              await onSaveScopeYaml(draftYaml);
              onClose();
            }}
          >
            Save & Re-Evaluate Gates
          </button>
        </div>
      </Modal>

      <Modal
        open={modal === "approve"}
        title="Gate 3 Hash-Pinned Sign-Off"
        subtitle={`Candidate SHA-256: ${gates?.gate3.candidatePolicyHash ?? "-"}`}
        onClose={onClose}
      >
        {gates && (
          <div className="panel" style={{ padding: 10 }}>
            <div className="mono small">{gates.gate3.diff.summary}</div>
            <div className="small muted" style={{ marginTop: 4 }}>
              Admits {gates.gate3.candidateEndpoints.length} L4 endpoint(s) into active.nft.
            </div>
          </div>
        )}
        <label className="small muted">Approver</label>
        <input className="input" value={approver} onChange={(e) => setApprover(e.target.value)} />
        <label className="small muted">Sign-Off Rationale</label>
        <textarea
          className="textarea"
          rows={3}
          value={rationale}
          onChange={(e) => setRationale(e.target.value)}
        />
        <div className="row-gap" style={{ justifyContent: "flex-end" }}>
          <button className="btn" onClick={onClose}>
            Cancel
          </button>
          <button
            className="btn btn-emerald"
            disabled={
              busy || !gates || approver.trim().length < 2 || rationale.trim().length < 5
            }
            onClick={async () => {
              if (!gates) return;
              await onApproveGate3({
                expectedPolicyHash: gates.gate3.candidatePolicyHash,
                approver,
                rationale
              });
              onClose();
            }}
          >
            Approve Hash & Enforce nftables
          </button>
        </div>
      </Modal>

      <Modal
        open={modal === "manifest"}
        title="Gate 4 Canonical Manifest"
        subtitle={
          gates
            ? `${gates.gate4.manifest.estimatedTokens} / ${gates.gate4.manifest.tokenBudget} tokens | sha256=${gates.gate4.manifest.manifestSha256.slice(0, 14)}`
            : undefined
        }
        wide
        onClose={onClose}
      >
        <pre className="code-block">{manifestText}</pre>
        <div className="row-gap" style={{ justifyContent: "flex-end" }}>
          <button className="btn" onClick={handleDownloadManifest}>
            Download JSON
          </button>
          <button className="btn btn-primary" onClick={onClose}>
            Close
          </button>
        </div>
      </Modal>

      <Modal
        open={modal === "upload"}
        title="Ingest SpiderFoot Export (JSON / CSV)"
        subtitle="Deterministic normalizer strips raw RIR/cert blobs before Gate 1"
        onClose={onClose}
      >
        <textarea
          className="textarea mono"
          rows={10}
          placeholder="Paste SpiderFoot JSON array or CSV export..."
          value={uploadText}
          onChange={(e) => setUploadText(e.target.value)}
        />
        <div className="row-gap" style={{ justifyContent: "flex-end" }}>
          <button className="btn" onClick={onClose}>
            Cancel
          </button>
          <button
            className="btn btn-primary"
            disabled={busy || !uploadText.trim()}
            onClick={async () => {
              await onIngestRawText(uploadText);
              onClose();
            }}
          >
            Ingest & Compress
          </button>
        </div>
      </Modal>

      <Modal
        open={modal === "spiderfoot_connect"}
        title="Connect External SpiderFoot (Passive-Only)"
        subtitle="Uses HTTP Digest authentication; active probing modules remain locked off"
        onClose={onClose}
      >
        <input
          className="input mono"
          placeholder="https://spiderfoot.example.internal"
          value={sfUrl}
          onChange={(e) => setSfUrl(e.target.value)}
        />
        <div className="row-gap">
          <input
            className="input"
            style={{ flex: 1 }}
            placeholder="Digest username"
            value={sfUser}
            onChange={(e) => setSfUser(e.target.value)}
          />
          <input
            className="input"
            style={{ flex: 1 }}
            type="password"
            placeholder="Digest password"
            value={sfPass}
            onChange={(e) => setSfPass(e.target.value)}
          />
        </div>
        <div className="row-gap">
          <button
            className="btn btn-primary"
            disabled={busy || !sfUrl.trim()}
            onClick={async () => {
              setSfStatus("Connecting...");
              try {
                const res = await onConnectSpiderFoot({
                  action: "test",
                  url: sfUrl,
                  user: sfUser,
                  pass: sfPass
                });
                if (res.error) {
                  setSfStatus(res.error);
                } else {
                  setSfScans(res.scans ?? []);
                  setSfStatus(`Connected (passive-only). ${res.scans?.length ?? 0} scan(s) found.`);
                }
              } catch (err) {
                setSfStatus(err instanceof Error ? err.message : "Failed");
              }
            }}
          >
            Test & List Scans
          </button>
          <span className="pill pill-emerald">PASSIVE-ONLY LOCKED</span>
        </div>
        {sfStatus && <div className="small muted">{sfStatus}</div>}
        {sfScans.length > 0 && (
          <div className="stack-col">
            {sfScans.map((s) => (
              <div key={s.id} className="row-gap" style={{ justifyContent: "space-between" }}>
                <span className="mono small">
                  {s.name} ({s.target})
                </span>
                <button
                  className="btn btn-sm btn-emerald"
                  onClick={async () => {
                    await onConnectSpiderFoot({
                      action: "pull",
                      url: sfUrl,
                      user: sfUser,
                      pass: sfPass,
                      scanId: s.id
                    });
                    onClose();
                  }}
                >
                  Pull Scan
                </button>
              </div>
            ))}
          </div>
        )}
      </Modal>

      <Modal
        open={modal === "auth"}
        title="Control Plane Authentication (RBAC)"
        subtitle="Configure Bearer token when ARTREKHA_AUTH_MODE=token is enabled on the backend"
        onClose={onClose}
      >
        <div className="kv-grid">
          <span className="kv-key">Auth Mode</span>
          <span className="mono">{authIdentity?.authMode ?? "unknown"}</span>
          <span className="kv-key">Active User</span>
          <span className="mono">{authIdentity?.username ?? "-"}</span>
          <span className="kv-key">Role</span>
          <span className="mono">{authIdentity?.role ?? "-"}</span>
          <span className="kv-key">Source</span>
          <span className="mono">{authIdentity?.source ?? "-"}</span>
        </div>

        <label className="small muted">Bearer API Token</label>
        <input
          className="input mono"
          type="password"
          placeholder="Paste operator or approver Bearer token..."
          value={draftToken}
          onChange={(e) => setDraftToken(e.target.value)}
        />
        {authError && <div className="oc-notice oc-notice-error">{authError}</div>}

        <div className="row-gap" style={{ justifyContent: "flex-end" }}>
          <button
            className="btn"
            disabled={authBusy}
            onClick={async () => {
              setAuthError(null);
              setAuthBusy(true);
              try {
                setDraftToken("");
                await onSaveBearerToken("");
                onClose();
              } catch (err) {
                setAuthError(err instanceof Error ? err.message : "Sign-out failed");
              } finally {
                setAuthBusy(false);
              }
            }}
          >
            Clear Token
          </button>
          <button
            className="btn btn-primary"
            disabled={authBusy || !draftToken.trim()}
            onClick={async () => {
              setAuthError(null);
              setAuthBusy(true);
              try {
                await onSaveBearerToken(draftToken.trim());
                onClose();
              } catch (err) {
                setAuthError(err instanceof Error ? err.message : "Authentication failed");
              } finally {
                setAuthBusy(false);
              }
            }}
          >
            Save Token &amp; Re-Auth
          </button>
        </div>
      </Modal>
    </>
  );
}
