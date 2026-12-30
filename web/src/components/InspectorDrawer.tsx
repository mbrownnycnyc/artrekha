import { useState } from "react";
import { Play, RefreshCw, Square } from "lucide-react";
import { Drawer } from "./Drawer";
import { CellLink, HashLink } from "./ConsoleParts";
import { links } from "../route";
import { kindStyle, type ActivityPoint } from "../fleetActivity";
import { chartTheme } from "../chartTheme";
import type {
  AuditEvent,
  CanonicalAsset,
  ContainerInventoryItem,
  DeploymentArtifacts,
  GateEvaluationResult,
  PolicySnapshot,
  ResearchAuditEntry,
  RouterDecision
} from "../types";

export type InspectorTarget =
  | { kind: "container"; containerId: string }
  | { kind: "asset"; assetId: string }
  | { kind: "nftables" }
  | { kind: "research"; entryId: string }
  | { kind: "router"; requestId: string }
  | { kind: "audit" }
  | { kind: "event"; point: ActivityPoint }
  | null;

// Where each kind of fleet event is handled.
function eventLinks(p: ActivityPoint): Array<{ label: string; to: string }> {
  const cell = { label: `Open ${p.cellId}`, to: links.cell(p.cellId) };
  switch (p.kind) {
    case "candidate":
      return [{ label: "Review queue for this cell", to: links.to("review", { cell: p.cellId }) }, cell];
    case "allowed":
    case "denied":
      return [{ label: "Gate decisions for this cell", to: links.to("decisions", { cell: p.cellId, decision: p.kind === "denied" ? "denied" : "allowed" }) }, cell];
    case "drift":
      return [{ label: "Scope lifecycle", to: links.to("lifecycle") }, cell];
    default:
      return [{ label: "Scope lifecycle", to: links.to("lifecycle") }, { label: "Audit events for this hour", to: links.to("admin", { bucket: String(Math.floor(p.at / 3_600_000) * 3_600_000) }) }, cell];
  }
}

interface InspectorDrawerProps {
  target: InspectorTarget;
  onClose: () => void;
  containers: ContainerInventoryItem[];
  gates: GateEvaluationResult | null;
  activePolicy: PolicySnapshot | null;
  deploymentArtifacts: DeploymentArtifacts | null;
  researchAudit: ResearchAuditEntry[];
  routerHistory: RouterDecision[];
  auditEvents: AuditEvent[];
  busy: boolean;
  onContainerAction: (id: string, action: "start" | "stop" | "restart") => void;
  onOverrideWarn: (assetId: string, acknowledged: boolean) => void;
  onOpenApproveModal: () => void;
  onLockdown: () => void;
}

export function InspectorDrawer({
  target,
  onClose,
  containers,
  gates,
  activePolicy,
  deploymentArtifacts,
  researchAudit,
  routerHistory,
  auditEvents,
  busy,
  onContainerAction,
  onOverrideWarn,
  onOpenApproveModal,
  onLockdown
}: InspectorDrawerProps) {
  const [auditFilter, setAuditFilter] = useState("ALL");
  const [nftMode, setNftMode] = useState<"active" | "candidate">("active");
  const [artifactTab, setArtifactTab] = useState<"nftables" | "k8s" | "cilium" | "dns">("nftables");

  if (!target) {
    return null;
  }

  if (target.kind === "event") {
    const p = target.point;
    const style = kindStyle(chartTheme())[p.kind];
    return (
      <Drawer open title={style.label} subtitle={`fleet event | ${p.cellId}`} onClose={onClose}>
        <div className="row-gap">
          <span className="pill pill-slate">{p.kind}</span>
        </div>
        <div className="kv-grid">
          <span className="kv-key">Cell</span>
          <span><CellLink id={p.cellId} /></span>
          <span className="kv-key">When</span>
          <span className="mono">{new Date(p.at).toLocaleString()}</span>
          <span className="kv-key">Detail</span>
          <span>{p.label || "-"}</span>
        </div>
        <div className="stack-col">
          <strong className="small">Go to</strong>
          <div className="link-grid">
            {eventLinks(p).map((l) => <HashLink key={l.to} to={l.to}>{l.label}</HashLink>)}
          </div>
        </div>
      </Drawer>
    );
  }

  if (target.kind === "container") {
    const c = containers.find((item) => item.id === target.containerId || item.name === target.containerId);
    if (!c) {
      return null;
    }
    const isRunning = c.state === "running";
    return (
      <Drawer open title={c.name} subtitle={`container | ${c.zone}`} onClose={onClose}>
        <div className="row-gap">
          <span className={`pill ${isRunning ? "pill-emerald" : "pill-red"}`}>
            {c.state.toUpperCase()}
          </span>
          <span className="pill pill-slate">{c.role}</span>
        </div>

        <div className="kv-grid">
          <span className="kv-key">Image</span>
          <span className="mono">{c.image}</span>
          <span className="kv-key">Status</span>
          <span>{c.statusText}</span>
          <span className="kv-key">Networks</span>
          <span className="mono">{c.networks.join(", ") || "none"}</span>
          <span className="kv-key">Ports</span>
          <span className="mono">{c.ports.join(", ") || "none"}</span>
        </div>

        <div className="row-gap">
          {c.hardening.capDropAll && <span className="pill pill-cyan">cap_drop=ALL</span>}
          {c.hardening.readOnlyRootfs && <span className="pill pill-cyan">read_only</span>}
          {c.hardening.noNewPrivileges && <span className="pill pill-cyan">no-new-privs</span>}
          {c.hardening.memoryLimit && <span className="pill pill-slate">mem={c.hardening.memoryLimit}</span>}
        </div>

        <div className="row-gap" style={{ marginTop: 8 }}>
          {!isRunning ? (
            <button
              className="btn btn-emerald"
              disabled={busy}
              onClick={() => onContainerAction(c.id, "start")}
            >
              <Play size={13} /> Start
            </button>
          ) : (
            <button
              className="btn btn-danger"
              disabled={busy}
              onClick={() => onContainerAction(c.id, "stop")}
            >
              <Square size={13} /> Stop
            </button>
          )}
          <button
            className="btn"
            disabled={busy}
            onClick={() => onContainerAction(c.id, "restart")}
          >
            <RefreshCw size={13} /> Restart
          </button>
        </div>
      </Drawer>
    );
  }

  if (target.kind === "asset") {
    const a: CanonicalAsset | undefined = gates?.assets.find((item) => item.id === target.assetId);
    if (!a) {
      return null;
    }
    const pillClass =
      a.finalStatus === "ELIGIBLE"
        ? "pill-emerald"
        : a.finalStatus === "WARN_NEEDS_REVIEW"
          ? "pill-amber"
          : "pill-red";
    return (
      <Drawer open title={a.value} subtitle={`asset | id=${a.id}`} onClose={onClose}>
        <div className="row-gap">
          <span className={`pill ${pillClass}`}>{a.finalStatus}</span>
          {a.warnAcknowledged && <span className="pill pill-cyan">ACKED</span>}
          <span className="pill pill-slate">{a.kind}</span>
        </div>

        <div className="kv-grid">
          <span className="kv-key">Resolved IPs</span>
          <span className="mono">{a.resolvedIps.join(", ") || "-"}</span>
          <span className="kv-key">Ports</span>
          <span className="mono">
            {a.ports.map((p) => `${p.proto}/${p.port}`).join(", ") || "default:443"}
          </span>
          <span className="kv-key">Sources</span>
          <span className="mono">{a.sources.join(", ")}</span>
          <span className="kv-key">Events / FP</span>
          <span className="mono">
            {a.eventCount} events / {a.fpCount} fp
          </span>
          <span className="kv-key">Age</span>
          <span className="mono">{a.ageDays} days</span>
          {a.asn && (
            <>
              <span className="kv-key">ASN / Org</span>
              <span className="mono">
                {a.asn} {a.org ? `(${a.org})` : ""}
              </span>
            </>
          )}
        </div>

        {(a.gate1Reasons.length > 0 || a.gate2Reasons.length > 0) && (
          <div className="stack-col">
            <strong className="small">Gate Decision Reasons</strong>
            <pre className="code-block">
              {[...a.gate1Reasons, ...a.gate2Reasons].join("\n")}
            </pre>
          </div>
        )}

        {a.finalStatus === "WARN_NEEDS_REVIEW" && (
          <div className="row-gap">
            <button
              className={`btn ${a.warnAcknowledged ? "btn-danger" : "btn-primary"}`}
              disabled={busy}
              onClick={() => onOverrideWarn(a.id, !a.warnAcknowledged)}
            >
              {a.warnAcknowledged ? "Revoke Acknowledgement" : "Acknowledge Warning & Admit"}
            </button>
          </div>
        )}
      </Drawer>
    );
  }

  if (target.kind === "nftables") {
    const diff = gates?.gate3.diff;
    const nftText =
      nftMode === "active"
        ? activePolicy?.rulesText ?? "# none"
        : gates?.gate3.candidateRulesText ?? activePolicy?.rulesText ?? "# none";
    const tabCode =
      artifactTab === "nftables"
        ? nftText
        : artifactTab === "k8s"
          ? deploymentArtifacts?.k8sNetworkPolicyYaml ?? "# No Kubernetes NetworkPolicy artifact loaded"
          : artifactTab === "cilium"
            ? deploymentArtifacts?.ciliumNetworkPolicyYaml ?? "# No CiliumNetworkPolicy artifact loaded"
            : deploymentArtifacts?.scopedDnsConf ?? "# No Scoped DNS artifact loaded";

    return (
      <Drawer
        open
        title="Multi-Target Enforcement Policy"
        subtitle={`sha256=${(activePolicy?.sha256 ?? "").slice(0, 16)}`}
        onClose={onClose}
      >
        <div className="row-gap" style={{ justifyContent: "space-between" }}>
          <div className="row-gap">
            <span
              className={`pill ${
                activePolicy?.status === "ENFORCING" ? "pill-emerald" : "pill-red"
              }`}
            >
              {activePolicy?.status ?? "LOCKDOWN"}
            </span>
            {activePolicy?.signatureB64 && (
              <span className="pill pill-cyan">Ed25519 Signed</span>
            )}
          </div>
          {artifactTab === "nftables" && (
            <div className="row-gap">
              <button
                className={`btn btn-sm ${nftMode === "active" ? "btn-primary" : ""}`}
                onClick={() => setNftMode("active")}
              >
                Active
              </button>
              <button
                className={`btn btn-sm ${nftMode === "candidate" ? "btn-primary" : ""}`}
                onClick={() => setNftMode("candidate")}
              >
                Candidate
              </button>
            </div>
          )}
        </div>

        <div className="chip-strip">
          <button
            className={`btn btn-sm ${artifactTab === "nftables" ? "btn-primary" : ""}`}
            onClick={() => setArtifactTab("nftables")}
          >
            nftables + Sig
          </button>
          <button
            className={`btn btn-sm ${artifactTab === "k8s" ? "btn-primary" : ""}`}
            onClick={() => setArtifactTab("k8s")}
          >
            K8s NetworkPolicy
          </button>
          <button
            className={`btn btn-sm ${artifactTab === "cilium" ? "btn-primary" : ""}`}
            onClick={() => setArtifactTab("cilium")}
          >
            Cilium L7
          </button>
          <button
            className={`btn btn-sm ${artifactTab === "dns" ? "btn-primary" : ""}`}
            onClick={() => setArtifactTab("dns")}
          >
            Scoped DNS
          </button>
        </div>

        {diff && (
          <div className="kv-grid">
            <span className="kv-key">Diff Summary</span>
            <span className="mono">{diff.summary}</span>
            <span className="kv-key">Approved By</span>
            <span>{activePolicy?.approvedBy || "(pending sign-off)"}</span>
            <span className="kv-key">Signing Key FP</span>
            <span className="mono">{activePolicy?.signingKeyFingerprint || "-"}</span>
            <span className="kv-key">TTL Expires</span>
            <span className="mono">{activePolicy?.expiresAt || "none"}</span>
          </div>
        )}

        <pre className="code-block">{tabCode}</pre>

        {artifactTab === "nftables" && (deploymentArtifacts?.nftablesSigB64 || activePolicy?.signatureB64) && (
          <div className="stack-col">
            <strong className="small">Ed25519 Signature (.sig) &amp; Public Key</strong>
            <pre className="code-block" style={{ maxHeight: 130 }}>
              {[
                `sig=${activePolicy?.signatureB64 || deploymentArtifacts?.nftablesSigB64}`,
                deploymentArtifacts?.publicKeyPem || ""
              ]
                .filter(Boolean)
                .join("\n")}
            </pre>
          </div>
        )}

        <div className="row-gap">
          {gates && !gates.gate3.signoffCompleted && (
            <button className="btn btn-emerald" disabled={busy} onClick={onOpenApproveModal}>
              Approve Gate 3 Policy
            </button>
          )}
          <button className="btn btn-danger" disabled={busy} onClick={onLockdown}>
            Emergency Lockdown
          </button>
        </div>
      </Drawer>
    );
  }

  if (target.kind === "research") {
    const e = researchAudit.find((item) => item.id === target.entryId);
    if (!e) {
      return null;
    }
    return (
      <Drawer open title={e.reasonCode} subtitle={`argus | ${e.decision}`} onClose={onClose}>
        <span className={`pill ${e.decision === "ALLOWED" ? "pill-emerald" : "pill-red"}`}>
          {e.decision}
        </span>
        <div className="kv-grid">
          <span className="kv-key">URL</span>
          <span className="mono">{e.requestedUrl}</span>
          <span className="kv-key">Method</span>
          <span className="mono">{e.method}</span>
          <span className="kv-key">Pinned IP</span>
          <span className="mono">{e.resolvedIp || "-"}</span>
          <span className="kv-key">HTTP / Bytes</span>
          <span className="mono">
            {e.httpStatus ?? "-"} / {e.bytesRead ?? 0} B ({e.durationMs}ms)
          </span>
          <span className="kv-key">Detail</span>
          <span>{e.detail}</span>
        </div>
        {e.extractedPreview && (
          <div className="stack-col">
            <strong className="small">Extracted Prose Preview</strong>
            <pre className="code-block">{e.extractedPreview}</pre>
          </div>
        )}
      </Drawer>
    );
  }

  if (target.kind === "router") {
    const d = routerHistory.find((item) => item.requestId === target.requestId);
    if (!d) {
      return null;
    }
    return (
      <Drawer open title={d.choice} subtitle={`router | ${d.reasonCode}`} onClose={onClose}>
        <span
          className={`pill ${
            d.choice === "policy_block"
              ? "pill-red"
              : d.choice === "human_review"
                ? "pill-amber"
                : "pill-emerald"
          }`}
        >
          {d.choice} (conf={d.confidence.toFixed(2)})
        </span>
        <div className="kv-grid">
          <span className="kv-key">Noul Unsafe</span>
          <span className="mono">{String(d.noulUnsafeOrOutOfScope)}</span>
          <span className="kv-key">Fail-Closed</span>
          <span className="mono">{String(d.failClosed)}</span>
          <span className="kv-key">Target Hint</span>
          <span className="mono">{d.targetHint || "-"}</span>
          <span className="kv-key">Prompt</span>
          <span>{d.promptSummary}</span>
          <span className="kv-key">Rationale</span>
          <span>{d.rationale}</span>
        </div>
      </Drawer>
    );
  }

  const filtered = auditEvents.filter((ev) => auditFilter === "ALL" || ev.category === auditFilter);
  return (
    <Drawer open title={`Audit Ledger (${filtered.length})`} subtitle="append-only event log" onClose={onClose}>
      <select
        className="select"
        value={auditFilter}
        onChange={(e) => setAuditFilter(e.target.value)}
      >
        <option value="ALL">All Categories</option>
        <option value="scope">scope</option>
        <option value="spiderfoot">spiderfoot</option>
        <option value="gates">gates</option>
        <option value="nftables">nftables</option>
        <option value="k8s">k8s</option>
        <option value="runpod">runpod</option>
        <option value="auth">auth</option>
        <option value="research">research</option>
        <option value="container">container</option>
        <option value="router">router</option>
      </select>

      <div className="stack-col">
        {filtered.map((ev) => (
          <div key={ev.id} className="panel" style={{ padding: 10 }}>
            <div className="row-gap" style={{ justifyContent: "space-between" }}>
              <span className="mono small muted">{ev.timestamp.slice(11, 19)}Z</span>
              <span
                className={`pill ${
                  ev.outcome === "OK"
                    ? "pill-emerald"
                    : ev.outcome === "WARN"
                      ? "pill-amber"
                      : "pill-red"
                }`}
              >
                {ev.category}:{ev.action}
              </span>
            </div>
            <div className="small" style={{ marginTop: 4 }}>
              {ev.summary}
            </div>
          </div>
        ))}
      </div>
    </Drawer>
  );
}
