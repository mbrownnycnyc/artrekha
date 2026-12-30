import { StrictMode, Suspense, lazy, useCallback, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import "./shared/fonts.css";
import "./styles.css";
import "./fleet.css";
import "./setup/setup.css";
import "./shared/shared.css";
import { SetupWizard } from "./setup/SetupWizard";
import { getSetupToken, setSetupToken, setupApi } from "./setup/setupApi";
import { BicorneIcon } from "./components/BicorneIcon";
import { TokenLoginCard } from "./components/TokenLoginCard";
import { accountsApi, api, setApiBearerToken, type AuthStatus } from "./api";
import { LoginCard } from "./shared/AuthUi";
import type { AuthIdentity } from "./types";

const App = lazy(() => import("./AppRoot").then((m) => ({ default: m.AppRoot })));

// Order: first-run setup wizard (while open) -> sign-in (accounts or token mode) -> console.
// No API: fail closed with an error card instead of mounting the console UI.
type Phase =
  | { kind: "loading" }
  | { kind: "error"; message: string }
  | { kind: "setup" }
  | { kind: "login"; status: AuthStatus }
  | { kind: "console"; session: AuthIdentity | null; authMode: AuthStatus["mode"] | "none"; mock: boolean };

function Root() {
  const [phase, setPhase] = useState<Phase>({ kind: "loading" });

  const resolveAuth = useCallback(async () => {
    let status: AuthStatus;
    try {
      status = await accountsApi.status();
    } catch (err) {
      setPhase({
        kind: "error",
        message: err instanceof Error ? err.message : "Unable to reach the control-plane API."
      });
      return;
    }
    if (status.mode === "off") {
      setPhase({ kind: "console", session: null, authMode: "off", mock: status.features?.mock === true });
      return;
    }
    try {
      setPhase({ kind: "console", session: await api.getWhoami(), authMode: status.mode, mock: status.features?.mock === true });
    } catch {
      setPhase({ kind: "login", status });
    }
  }, []);

  useEffect(() => {
    let cancelled = false;
    setupApi
      .status()
      .then((s) => {
        if (cancelled) return;
        if (s.active && (s.status !== "SKIPPED" || window.location.hash === "#setup")) setPhase({ kind: "setup" });
        else void resolveAuth();
      })
      .catch(() => !cancelled && void resolveAuth());
    return () => {
      cancelled = true;
    };
  }, [resolveAuth]);

  if (phase.kind === "loading") return null;
  if (phase.kind === "error") {
    return (
      <div className="oc-login-wrap">
        <div className="oc-login-card">
          <div className="oc-login-head">
            <span className="oc-mark"><BicorneIcon size={16} /></span>
            <h1>Artrekha</h1>
          </div>
          <div className="oc-notice oc-notice-error">{phase.message}</div>
          <button type="button" className="oc-btn oc-btn-primary" onClick={() => void resolveAuth()}>
            Retry
          </button>
        </div>
      </div>
    );
  }
  if (phase.kind === "setup") {
    return (
      <SetupWizard
        onExit={() => {
          if (window.location.hash === "#setup") window.history.replaceState(null, "", "#fleet");
          void resolveAuth();
        }}
      />
    );
  }
  if (phase.kind === "login") {
    if (phase.status.mode === "token") {
      return (
        <TokenLoginCard
          product="Artrekha"
          mark={<BicorneIcon size={16} />}
          onLogin={async (token) => {
            setApiBearerToken("");
            await accountsApi.loginToken(token);
            await resolveAuth();
          }}
          secondary={phase.status.features?.mock ? { label: "Explore with demo data (MOCK)", onClick: () => setPhase({ kind: "console", session: null, authMode: "token", mock: true }) } : undefined}
        />
      );
    }
    return (
      <LoginCard
        product="Artrekha"
        setup={phase.status.setupNeeded}
        mark={<BicorneIcon size={16} />}
        setupToken={{ required: phase.status.setupNeeded && !phase.status.loopback, initial: getSetupToken() }}
        onSetup={async (u, p, t) => { await accountsApi.setup(u, p, t); setSetupToken(""); }}
        onLogin={async (u, p) => { await accountsApi.login(u, p); await resolveAuth(); }}
        secondary={phase.status.features?.mock ? { label: "Explore with demo data (MOCK)", onClick: () => setPhase({ kind: "console", session: null, authMode: "accounts", mock: true }) } : undefined}
      />
    );
  }
  return (
    <Suspense fallback={null}>
      <App
        session={phase.session}
        authMode={phase.authMode}
        mockEnabled={phase.mock}
        onSignIn={() => void accountsApi.status().then((status) => setPhase({ kind: "login", status }), () => void resolveAuth())}
        onSignOut={() => {
          setApiBearerToken("");
          void accountsApi.logout().finally(() => void resolveAuth());
        }}
        onAuthChanged={() => void resolveAuth()}
      />
    </Suspense>
  );
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <Root />
  </StrictMode>
);
