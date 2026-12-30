import { ChevronRight, KeyRound, Lock, LogIn, LogOut } from "lucide-react";
import { BicorneIcon } from "./BicorneIcon";
import { UserMenu } from "../shared/AuthUi";
import type { AuthIdentity, InventorySnapshot, PolicySnapshot } from "../types";
import { moduleOf, tabLabel } from "../modules";
import type { VcsSummary } from "../vcsRoute";

export type DrillView =
  | "fleet"
  | "cells"
  | "admin"
  | "accounts"
  | "lifecycle"
  | "review"
  | "opsec"
  | "root"
  | "gates"
  | "osi"
  | "steering"
  | "decisions"
  | "spend"
  | "containers"
  | "argus"
  | "router"
  | "runpod"
  | "changes"
  | "egress"
  | "recon";
export type DataMode = "mock" | "live";

interface HeaderBarProps {
  view: DrillView;
  onNavigate: (view: DrillView) => void;
  dataMode: DataMode;
  onChangeDataMode: (mode: DataMode) => void;
  inventory: InventorySnapshot | null;
  activePolicy: PolicySnapshot | null;
  authIdentity: AuthIdentity | null;
  hasBearerToken: boolean;
  engagementId: string;
  auditCount: number;
  onOpenScope: () => void;
  onOpenAuth: () => void;
  onOpenAudit: () => void;
  onLockdown: () => void;
  onExportBundle: () => void;
  busy: boolean;
  session: AuthIdentity | null;
  authMode: "off" | "token" | "accounts" | "none";
  onSignIn: () => void;
  onSignOut: () => void;
  // Fleet repo revision pill (version control).
  vcs?: VcsSummary | null;
  onOpenChanges?: () => void;
  // MOCK/LIVE toggle only when the server enables the mock feature (never in production).
  mockEnabled?: boolean;
}

// Deliberately minimal: where am I, which data am I looking at, who am I, and the
// one emergency action. Everything else lives inside a module.
export function HeaderBar({ view, onNavigate, dataMode, onChangeDataMode, authIdentity, hasBearerToken, onOpenAuth, onLockdown, busy, session, authMode, onSignIn, onSignOut, vcs, onOpenChanges, mockEnabled = false }: HeaderBarProps) {
  const mod = moduleOf(view);
  const needsToken = dataMode === "live" && authIdentity?.authMode === "token" && !hasBearerToken;
  const who = dataMode === "mock" ? "mock" : authIdentity ? `${authIdentity.username} (${authIdentity.role})` : "not signed in";

  return (
    <header className="header-bar header-simple">
      <div className="brand-group">
        <button className="brand-home" onClick={() => onNavigate("fleet")} aria-label="Fleet home">
          <span className="brand-icon"><BicorneIcon size={16} /></span>
          <span className="brand-title">Artrekha</span>
        </button>
        <div className="breadcrumbs" aria-label="Breadcrumb">
          <span>{mod.label}</span>
          <ChevronRight size={13} className="muted" />
          <span className="crumb-active">{tabLabel(view)}</span>
        </div>
      </div>

      <div className="header-actions">
        {mockEnabled && <div className="mode-toggle" role="group" aria-label="Data source">
          <button className={`mode-btn ${dataMode === "mock" ? "active-mock" : ""}`} onClick={() => onChangeDataMode("mock")} title="Client-side demo data">MOCK</button>
          <button className={`mode-btn ${dataMode === "live" ? "active-live" : ""}`} onClick={() => onChangeDataMode("live")} title="Live control-plane API">LIVE</button>
        </div>}
        {vcs && (
          <button
            className="pill pill-slate rev-pill"
            onClick={onOpenChanges}
            title={!vcs.available ? "Version control unavailable (git missing)" : vcs.dirty > 0 || vcs.unapproved ? `${vcs.dirty} uncommitted file(s)${vcs.unapproved ? "; HEAD not approved" : ""}. Open Fleet > Changes.` : "Fleet repo is committed and approved. Open Fleet > Changes."}
          >
            rev {vcs.shortHead ?? "none"}
            {vcs.available && (vcs.dirty > 0 || vcs.unapproved) && <span className="status-dot dot-amber" aria-label="uncommitted or unapproved changes" />}
          </button>
        )}
        {/* Operating mode, in the same place and style as ANTEX's "mode DECEIVE". */}
        <span className="small muted" title="ARTREKHA pursues the objective inside the scope two people signed; lockdown is shown by the Lockdown control and the lifecycle.">mode <span className="pill pill-primary">ACHIEVE</span></span>
        {/* Same identity control as the ANTEX console (shared/AuthUi). Token mode keeps a switch-token pill + sign-out button. */}
        {session ? (
          authMode === "token" ? (
            <span className="oc-user">
              <button
                className="pill pill-slate"
                style={{ cursor: "pointer" }}
                onClick={onOpenAuth}
                title="Switch access token"
              >
                <KeyRound size={12} /> {session.username} ({session.role})
              </button>
              <button
                className="oc-btn oc-btn-sm"
                onClick={onSignOut}
                title="Sign out"
                aria-label="Sign out"
              >
                <LogOut size={12} />
              </button>
            </span>
          ) : (
            <UserMenu me={session} onSignOut={onSignOut} />
          )
        ) : authMode === "accounts" || authMode === "token" ? (
          <button className="oc-btn oc-btn-sm" onClick={onSignIn} title="Sign in to use LIVE data"><LogIn size={12} /> Sign in</button>
        ) : (
          <button className={`pill ${needsToken ? "pill-amber" : "pill-slate"}`} style={{ cursor: "pointer" }} onClick={onOpenAuth} title="Identity and API token">
            <KeyRound size={12} /> {needsToken ? "Set token" : who}
          </button>
        )}
        <button className="btn btn-danger btn-sm" onClick={onLockdown} disabled={busy} title="Replace this cell's policy with a signed infra-only ruleset">
          <Lock size={13} /> Lockdown
        </button>
      </div>
    </header>
  );
}
