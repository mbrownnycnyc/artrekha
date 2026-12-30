import { useCallback, useEffect, useMemo, useState } from "react";
import { accountsApi, api, dataApi, getApiBearerToken, setApiBearerToken, type ManagedCellsStatus } from "./api";
import { AccountsPanel, DataSafetyPanel } from "./shared/AuthUi";
import type {
  AuditEvent,
  AuthIdentity,
  CandidateEntry,
  EnforcerStatus,
  FleetCellSummary,
  DeploymentArtifacts,
  GateEvaluationResult,
  IngestionReport,
  InventorySnapshot,
  PolicySnapshot,
  ResearchAuditEntry,
  ResearchContract,
  RouterDecision,
  RunPodActionName,
  RunPodProvisionRequest,
  RunPodStatusResponse,
  ScopePolicy,
  SpiderFootConnectionConfig
} from "./types";
import type { MockBundleState } from "./mock";
import { requireMock, type MockModule } from "./mockGate";
import { HeaderBar, type DataMode, type DrillView } from "./components/HeaderBar";
import { InspectorDrawer, type InspectorTarget } from "./components/InspectorDrawer";
import { ActionModals, type ActiveModal } from "./components/ActionModals";
import { ArchitectureMapView } from "./components/views/ArchitectureMapView";
import { GatesSankeyView, type DnsCorroborationRow } from "./components/views/GatesSankeyView";
import { OsiFirewallView } from "./components/views/OsiFirewallView";
import { ContainerIsolationView } from "./components/views/ContainerIsolationView";
import { ArgusRailView } from "./components/views/ArgusRailView";
import { PolicyRouterView } from "./components/views/PolicyRouterView";
import { RunPodView } from "./components/views/RunPodView";
import { ModuleTabs, SideNav } from "./components/SideNav";
import { CellsView } from "./components/views/FleetOverviewView";
import { FleetHomeView } from "./components/views/FleetHomeView";
import { ScopeLifecycleView } from "./components/views/ScopeLifecycleView";
import { ReviewQueueView } from "./components/views/ReviewQueueView";
import { OpsecView } from "./components/views/OpsecView";
import { SteeringView } from "./components/views/SteeringView";
import { SystemAdminView } from "./components/views/SystemAdminView";
import { buildLiveActivity } from "./fleetActivity";
import { VersionControlView } from "./components/VersionControlView";
import type { VcsSummary } from "./vcsRoute";
import { vcsApi } from "./api";
import { buildAppHash, parseAppHash, type AppNavigate, type RouteParams } from "./route";
import { MODULES } from "./modules";
import { useFeed } from "./feeds";
import { DecisionsView } from "./components/views/DecisionsView";
import { SpendView } from "./components/views/SpendView";
import { EgressPathsView } from "./components/views/EgressPathsView";
import { ReconPlannerView } from "./components/views/ReconPlannerView";

// Every tab of every module is a routable view (#view?key=value; legacy #/fleet/changes/<sha> still works).
const VALID_VIEWS: readonly DrillView[] = MODULES.flatMap((m) => m.tabs.map((t) => t.view));

export interface AppProps {
  session: AuthIdentity | null; // signed-in account (accounts or token mode), null for off/demo
  authMode: "off" | "token" | "accounts" | "none";
  onSignIn: () => void;
  onSignOut: () => void;
  onAuthChanged?: () => void;
  // The demo bundle, loaded by AppRoot only when the server reports features.mock. null = LIVE only.
  mock: MockModule | null;
}

export function App({ session, authMode, onSignIn, onSignOut, onAuthChanged, mock }: AppProps) {
  // Mock functions resolve to the loaded bundle; without it they throw (unreachable: every call is in a dataMode === "mock" branch).
  const { buildMockDeploymentArtifacts, createInitialMockState, mockApplyRunPodAction, mockClassifyPrompt, mockCorroborateDns, mockRunArgusTest, mockValidateAndProvisionRunPod, rebuildMockGates, createMockCandidates, createMockFleet, buildMockActivity, mockVcs, createMockDecisions, createMockSpend } = requireMock(mock);
  const [dataMode, setDataMode] = useState<DataMode>(mock && !session ? "mock" : "live");
  // In LIVE-only consoles there is no mock state; reads of it are all behind dataMode === "mock".
  const [mockState, setMockState] = useState<MockBundleState>(() => (mock ? createInitialMockState() : (null as unknown as MockBundleState)));

  const [vcsSummary, setVcsSummary] = useState<VcsSummary | null>(null);
  // Hash routing: #view?key=value (e.g. #cells?cell=cell-01, #review?source=spiderfoot, #/fleet/changes/<sha>).
  // Drill-downs push a history entry, so Back returns to the previous view or filter. Links are plain <a href>.
  const [hash, setHash] = useState(() => window.location.hash);
  const route = useMemo(() => parseAppHash<DrillView>(hash, VALID_VIEWS, "fleet"), [hash]);
  const view = route.view;
  const params: RouteParams = route.params;
  const navigate = useCallback<AppNavigate>((next, nextParams = {}) => {
    const target = buildAppHash(next, nextParams);
    if (window.location.hash !== target) window.history.pushState(null, "", target);
    setHash(target);
  }, []);
  const setView = useCallback((next: DrillView) => navigate(next), [navigate]);
  useEffect(() => {
    const onHash = () => setHash(window.location.hash);
    window.addEventListener("hashchange", onHash);
    window.addEventListener("popstate", onHash);
    const canDestroyCells =
    dataMode === "live" &&
    Boolean(authIdentity && (authIdentity.role === "operator" || authIdentity.role === "approver" || authIdentity.role === "admin"));

  const handleDestroyCell = async (
    cellId: string,
    payload: { confirmCellId: string; removeVolumes?: boolean }
  ) => {
    const res = await api.destroyCell(cellId, payload);
    await loadLive();
    return res;
  };

  return () => {
      window.removeEventListener("hashchange", onHash);
      window.removeEventListener("popstate", onHash);
    };
  }, []);
  const [mockFleet] = useState<FleetCellSummary[]>(() => (mock ? createMockFleet() : []));
  const [mockCandidates, setMockCandidates] = useState<CandidateEntry[]>(() => (mock ? createMockCandidates() : []));
  const [liveFleet, setLiveFleet] = useState<FleetCellSummary[]>([]);
  const [liveManagedCells, setLiveManagedCells] = useState<ManagedCellsStatus | null>(null);
  const [liveCandidates, setLiveCandidates] = useState<CandidateEntry[]>([]);
  const [inspector, setInspector] = useState<InspectorTarget>(null);
  // A new location closes the inspector; a new view starts at the top.
  useEffect(() => { setInspector(null); }, [hash]);
  useEffect(() => { window.scrollTo(0, 0); }, [view]);
  const [modal, setModal] = useState<ActiveModal>(null);
  const [busy, setBusy] = useState(false);
  const [banner, setBanner] = useState<{ kind: "ok" | "error"; text: string } | null>(null);
  const [bearerToken, setBearerTokenState] = useState<string>(() => getApiBearerToken());
  const [dnsCorroboration, setDnsCorroboration] = useState<DnsCorroborationRow[] | null>(null);

  const [liveAuthIdentity, setLiveAuthIdentity] = useState<AuthIdentity | null>(null);
  const [liveInventory, setLiveInventory] = useState<InventorySnapshot | null>(null);
  const [liveScope, setLiveScope] = useState<ScopePolicy | null>(null);
  const [liveScopeYaml, setLiveScopeYaml] = useState("");
  const [liveIngestion, setLiveIngestion] = useState<IngestionReport | null>(null);
  const [liveGates, setLiveGates] = useState<GateEvaluationResult | null>(null);
  const [liveActivePolicy, setLiveActivePolicy] = useState<PolicySnapshot | null>(null);
  const [liveDeploymentArtifacts, setLiveDeploymentArtifacts] = useState<DeploymentArtifacts | null>(null);
  const [liveRunPodStatus, setLiveRunPodStatus] = useState<RunPodStatusResponse | null>(null);
  const [liveSfConfig, setLiveSfConfig] = useState<SpiderFootConnectionConfig | null>(null);
  const [liveResearchContract, setLiveResearchContract] = useState<ResearchContract | null>(null);
  const [liveResearchAudit, setLiveResearchAudit] = useState<ResearchAuditEntry[]>([]);
  const [liveRouterHistory, setLiveRouterHistory] = useState<RouterDecision[]>([]);
  const [liveAuditEvents, setLiveAuditEvents] = useState<AuditEvent[]>([]);

  const loadLive = useCallback(async () => {
    try {
      const [who, inv, sc, gt, art, rp, rc, ra, rh, au] = await Promise.all([
        api.getWhoami(),
        api.getInventory(),
        api.getScope(),
        api.getGates(),
        api.getDeploymentArtifacts(),
        api.getRunPodStatus(),
        api.getResearchContract(),
        api.getResearchAudit(),
        api.getRouterHistory(),
        api.getAudit(150)
      ]);
      setLiveAuthIdentity(who);
      setLiveInventory(inv);
      setLiveScope(sc.scope);
      setLiveScopeYaml(sc.scopeYaml);
      setLiveIngestion(gt.ingestion);
      setLiveGates(gt.gates);
      setLiveActivePolicy(gt.activePolicy);
      setLiveDeploymentArtifacts(art.artifacts);
      setLiveRunPodStatus(rp);
      setLiveSfConfig(gt.spiderfootConfig);
      setLiveResearchContract(rc);
      setLiveResearchAudit(ra.entries);
      setLiveRouterHistory(rh.history);
      setLiveAuditEvents(au.events);
      // Fleet endpoints load independently: LIVE shows empty (never mock) data if they fail.
      const [fleetRes, candRes, managedRes] = await Promise.allSettled([
        api.getFleetStatus(),
        api.getCandidates(),
        api.getManagedCells()
      ]);
      setLiveFleet(fleetRes.status === "fulfilled" ? fleetRes.value.cells : []);
      setLiveCandidates(candRes.status === "fulfilled" ? candRes.value.candidates : []);
      setLiveManagedCells(managedRes.status === "fulfilled" ? managedRes.value : null);
    } catch (err) {
      if ((err as { status?: number })?.status === 401 && (authMode === "accounts" || authMode === "token")) {
        onAuthChanged?.();
        return;
      }
      const msg = err instanceof Error ? err.message : "Failed to load live control-plane API";
      setBanner({
        kind: "error",
        text: /unauthoriz|401|token|role/i.test(msg)
          ? `${msg} -- Sign in (accounts) or set a Bearer token (token mode) from the header.`
          : msg
      });
    }
  }, [authMode, onAuthChanged]);

  useEffect(() => {
    if (dataMode !== "live") {
      return;
    }
    void loadLive();
    const ev = new EventSource("/api/events");
    ev.addEventListener("change", () => {
      void loadLive();
    });
    ev.addEventListener("audit", () => {
      void api.getAudit(150).then((r) => setLiveAuditEvents(r.events)).catch(() => {});
    });
    const canDestroyCells =
    dataMode === "live" &&
    Boolean(authIdentity && (authIdentity.role === "operator" || authIdentity.role === "approver" || authIdentity.role === "admin"));

  const handleDestroyCell = async (
    cellId: string,
    payload: { confirmCellId: string; removeVolumes?: boolean }
  ) => {
    const res = await api.destroyCell(cellId, payload);
    await loadLive();
    return res;
  };

  return () => ev.close();
  }, [dataMode, loadLive]);

  // Header rev pill: MOCK shows demo data, LIVE reads the fleet repo (never demo data).
  useEffect(() => {
    setVcsSummary(null);
    if (dataMode === "mock") {
      const s = mockVcs.status;
      setVcsSummary({ available: true, shortHead: s.shortHead ?? null, dirty: s.dirty?.length ?? 0, unapproved: Boolean(s.unapproved) });
      return;
    }
    let off = false;
    const poll = () => vcsApi.status().then((s) => { if (!off) setVcsSummary({ available: s.available, shortHead: s.shortHead ?? null, dirty: s.dirty?.length ?? 0, unapproved: Boolean(s.unapproved) }); }).catch(() => { if (!off) setVcsSummary(null); });
    void poll();
    const t = window.setInterval(poll, 30_000);
    const canDestroyCells =
    dataMode === "live" &&
    Boolean(authIdentity && (authIdentity.role === "operator" || authIdentity.role === "approver" || authIdentity.role === "admin"));

  const handleDestroyCell = async (
    cellId: string,
    payload: { confirmCellId: string; removeVolumes?: boolean }
  ) => {
    const res = await api.destroyCell(cellId, payload);
    await loadLive();
    return res;
  };

  return () => { off = true; window.clearInterval(t); };
  }, [dataMode]);

  const authIdentity = dataMode === "mock" ? mockState.authIdentity : liveAuthIdentity;
  const inventory = dataMode === "mock" ? mockState.inventory : liveInventory;
  const scope = dataMode === "mock" ? mockState.scope : liveScope;
  const scopeYaml = dataMode === "mock" ? mockState.scopeYaml : liveScopeYaml;
  const ingestion = dataMode === "mock" ? mockState.ingestion : liveIngestion;
  const gates = dataMode === "mock" ? mockState.gates : liveGates;
  const activePolicy = dataMode === "mock" ? mockState.activePolicy : liveActivePolicy;
  const deploymentArtifacts =
    dataMode === "mock" ? mockState.deploymentArtifacts : liveDeploymentArtifacts;
  const runpodStatus = dataMode === "mock" ? mockState.runpodStatus : liveRunPodStatus;
  const sfConfig = dataMode === "mock" ? mockState.sfConfig : liveSfConfig;
  const researchContract = dataMode === "mock" ? mockState.researchContract : liveResearchContract;
  const researchAudit = dataMode === "mock" ? mockState.researchAudit : liveResearchAudit;
  const routerHistory = dataMode === "mock" ? mockState.routerHistory : liveRouterHistory;
  const auditEvents = dataMode === "mock" ? mockState.auditEvents : liveAuditEvents;
  // MOCK: the local cell mirrors the mock control-plane state so every view agrees.
  const fleetCells =
    dataMode === "mock"
      ? mockFleet.map((c) =>
          c.local && mockState.activePolicy
            ? {
                ...c,
                engagementId: mockState.scope.engagement_id,
                engagementName: mockState.scope.engagement_name,
                policy: {
                  status: mockState.activePolicy.status,
                  sha256: mockState.activePolicy.sha256,
                  endpoints: mockState.activePolicy.endpoints.length,
                  approvedBy: mockState.activePolicy.approvedBy ?? null,
                  expiresAt: mockState.activePolicy.expiresAt ?? null
                },
                gateway: {
                  state: "ENFORCING",
                  sha256: mockState.activePolicy.sha256,
                  detail: "signed bundle verified and loaded (mock)",
                  updatedAt: new Date().toISOString()
                },
                gateStatus: mockState.gates
                  ? { g1: mockState.gates.gate1.status, g2: mockState.gates.gate2.status, g3: mockState.gates.gate3.status, g4: mockState.gates.gate4.status }
                  : c.gateStatus,
                enforcer: c.enforcer
                  ? {
                      ...c.enforcer,
                      approvedHostCount: mockState.activePolicy.status === "ENFORCING" ? mockState.activePolicy.endpoints.length : 0,
                      recentDecisions: mockState.activePolicy.status === "ENFORCING" ? c.enforcer.recentDecisions : []
                    }
                  : null,
                pendingCandidates: mockCandidates.filter((x) => x.status === "PENDING" && x.cellId === c.cellId).length
              }
            : { ...c, pendingCandidates: mockCandidates.filter((x) => x.status === "PENDING" && x.cellId === c.cellId).length }
        )
      : liveFleet;
  const candidates = dataMode === "mock" ? mockCandidates : liveCandidates;
  // Chart feeds. MOCK reads the demo bundle; LIVE reads the server and shows empty states when it has nothing.
  const mockDecisions = useMemo(() => (mock ? createMockDecisions(mockFleet) : []), [mock, mockFleet]); // eslint-disable-line react-hooks/exhaustive-deps
  const mockSpend = useMemo(() => (mock ? createMockSpend(mockFleet) : null), [mock, mockFleet]); // eslint-disable-line react-hooks/exhaustive-deps
  const liveDecisions = useFeed(dataMode === "live" && view === "decisions", () => api.getDecisions(24).then((r) => r.decisions));
  const liveSpend = useFeed(dataMode === "live" && view === "spend", () => api.getSpend(24));
  const localCell = fleetCells.find((c) => c.local) ?? null;
  const fleetActivity = useMemo(
    () => (dataMode === "mock" ? buildMockActivity(fleetCells) : buildLiveActivity(fleetCells, auditEvents, candidates)),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [dataMode, fleetCells.map((c) => `${c.cellId}:${c.policy?.status}:${c.gateStatus?.g3}`).join("|"), auditEvents, candidates]
  );
  const localCellId = localCell?.cellId;
  const pendingCandidates = candidates.filter((c) => c.status === "PENDING");
  const localPending = pendingCandidates.filter((c) => !c.cellId || !localCellId || c.cellId === localCellId);
  const canDecide = authIdentity ? authIdentity.role === "operator" || authIdentity.role === "approver" : false;

  const handleDecideCandidate = (id: string, action: "promote" | "reject", note: string) => {
    if (dataMode === "mock") {
      const who = authIdentity?.username ?? "mock-operator";
      setMockCandidates((prev) =>
        prev.map((c) =>
          c.id === id
            ? { ...c, status: action === "promote" ? "PROMOTED" : "REJECTED", decidedBy: who, decidedAt: new Date().toISOString(), decisionNote: note }
            : c
        )
      );
      setBanner({
        kind: "ok",
        text: action === "promote"
          ? "Mock: promoted into the scope draft. Gate 3 now needs a different approver."
          : "Mock: candidate rejected."
      });
      return;
    }
    void runLiveAction(async () => {
      const res = await api.decideCandidate(id, action, note);
      const scanText = res.scan?.scanId ? ` Passive scan ${res.scan.scanId} started.` : res.scan?.error ? ` Scan not started: ${res.scan.error}` : "";
      setBanner({
        kind: "ok",
        text: `${res.candidate.value} ${res.candidate.status}.${res.scopeChanged ? " Scope draft widened; Gate-3 re-sign required." : ""}${scanText}`
      });
    });
  };

  const handleSyncEnforcer = () => {
    if (dataMode === "mock") {
      setBanner({ kind: "ok", text: "Mock: enforcer synced." });
      return;
    }
    void runLiveAction(async () => {
      const st: EnforcerStatus = await api.syncEnforcer();
      setBanner({ kind: st.connected ? "ok" : "error", text: st.connected ? `Enforcer synced (${st.driftRows.length} drift rows).` : `Enforcer: ${st.lastError}` });
    });
  };

  const appendMockAudit = (
    prev: MockBundleState,
    category: AuditEvent["category"],
    action: string,
    outcome: AuditEvent["outcome"],
    summary: string
  ): AuditEvent[] => [
    {
      id: `mock-a-${Date.now()}-${Math.random().toString(16).slice(2, 6)}`,
      timestamp: new Date().toISOString(),
      category,
      action,
      actor: "artrekha-mock",
      outcome,
      summary
    },
    ...prev.auditEvents
  ];

  const runLiveAction = async (fn: () => Promise<void>, successMessage?: string) => {
    setBusy(true);
    setBanner(null);
    try {
      await fn();
      if (successMessage) {
        setBanner({ kind: "ok", text: successMessage });
      }
      await loadLive();
    } catch (err) {
      setBanner({
        kind: "error",
        text: err instanceof Error ? err.message : "Action failed"
      });
    } finally {
      setBusy(false);
    }
  };

  const handleContainerAction = async (id: string, action: "start" | "stop" | "restart") => {
    if (dataMode === "mock") {
      setMockState((prev) => {
        const containers = prev.inventory.containers.map((c) => {
          if (c.id !== id && c.name !== id) return c;
          const up = action === "start" || action === "restart";
          return {
            ...c,
            state: up ? ("running" as const) : ("stopped" as const),
            statusText: up ? `Up (${action} in mock)` : "Stopped (mock)"
          };
        });
        const runningNames = new Set(
          containers.filter((c) => c.state === "running").map((c) => c.name)
        );
        const networks = prev.inventory.networks.map((n) => ({
          ...n,
          attachedContainers: containers
            .filter((c) => runningNames.has(c.name) && c.networks.includes(n.name))
            .map((c) => c.name)
        }));
        return {
          ...prev,
          inventory: { ...prev.inventory, containers, networks },
          auditEvents: appendMockAudit(
            prev,
            "container",
            `container_${action}`,
            "OK",
            `Mock container ${id} ${action}`
          )
        };
      });
      return;
    }
    await runLiveAction(async () => {
      await api.controlContainer(id, action);
    });
  };

  const handleStackAction = async (action: "up" | "down") => {
    if (dataMode === "mock") {
      setMockState((prev) => {
        const containers = prev.inventory.containers.map((c) => {
          const up = action === "up" && c.role !== "spiderfoot";
          return {
            ...c,
            state: up ? ("running" as const) : ("stopped" as const),
            statusText: up ? "Up (mock stack)" : "Stopped (mock stack)"
          };
        });
        const runningNames = new Set(
          containers.filter((c) => c.state === "running").map((c) => c.name)
        );
        const networks = prev.inventory.networks.map((n) => ({
          ...n,
          attachedContainers: containers
            .filter((c) => runningNames.has(c.name) && c.networks.includes(n.name))
            .map((c) => c.name)
        }));
        return {
          ...prev,
          inventory: { ...prev.inventory, containers, networks },
          auditEvents: appendMockAudit(prev, "container", `stack_${action}`, "OK", `Mock stack ${action}`)
        };
      });
      setBanner({ kind: "ok", text: `Mock stack ${action} completed.` });
      return;
    }
    await runLiveAction(async () => {
      await api.controlStack(action);
    }, `Stack ${action} completed.`);
  };

  const handleOverrideWarn = async (assetId: string, acknowledged: boolean) => {
    if (dataMode === "mock") {
      setMockState((prev) => {
        const assets = prev.gates.assets.map((a) =>
          a.id === assetId && a.finalStatus === "WARN_NEEDS_REVIEW"
            ? { ...a, warnAcknowledged: acknowledged }
            : a
        );
        const nextGates = rebuildMockGates(prev.scope, assets, prev.activePolicy);
        return {
          ...prev,
          gates: nextGates,
          auditEvents: appendMockAudit(
            prev,
            "gates",
            "override_warn",
            "WARN",
            `${acknowledged ? "Acknowledged" : "Revoked"} mock Gate-2 warning for ${assetId}`
          )
        };
      });
      return;
    }
    await runLiveAction(async () => {
      await api.overrideWarnAsset(assetId, acknowledged);
    }, "Updated Gate-2 warning status.");
  };

  const handleApproveGate3 = async (payload: {
    expectedPolicyHash: string;
    approver: string;
    rationale: string;
  }) => {
    if (dataMode === "mock") {
      setMockState((prev) => {
        const ttlMin = prev.scope.engagement_ttl_minutes ?? 240;
        const enforced: PolicySnapshot = {
          status: "ENFORCING",
          sha256: prev.gates.gate3.candidatePolicyHash,
          signatureB64: "bW9jay1lZDI1NTE5LWVuZm9yY2luZy1zaWduYXR1cmU=",
          signingKeyFingerprint: prev.activePolicy.signingKeyFingerprint,
          rulesText: prev.gates.gate3.candidateRulesText,
          endpoints: prev.gates.gate3.candidateEndpoints,
          l2Signature: prev.gates.gate3.candidateL2Signature,
          approvedBy: payload.approver,
          rationale: payload.rationale,
          appliedAt: new Date().toISOString(),
          expiresAt: new Date(Date.now() + ttlMin * 60_000).toISOString(),
          engagementId: prev.scope.engagement_id
        };
        const nextGates = rebuildMockGates(prev.scope, prev.gates.assets, enforced);
        return {
          ...prev,
          activePolicy: enforced,
          deploymentArtifacts: buildMockDeploymentArtifacts(prev.scope, enforced),
          gates: nextGates,
          auditEvents: appendMockAudit(
            prev,
            "nftables",
            "gate3_approve",
            "OK",
            `Mock Gate-3 signed off by ${payload.approver} (${enforced.endpoints.length} L4 endpoints)`
          )
        };
      });
      setBanner({ kind: "ok", text: "Mock Gate-3 approved and nftables + K8s policy enforcing." });
      return;
    }
    await runLiveAction(async () => {
      await api.approveGate3(payload);
    }, "Gate 3 approved, Ed25519 signed, and multi-target policies updated.");
  };

  const handleLockdown = async () => {
    if (dataMode === "mock") {
      setMockState((prev) => {
        const fresh = createInitialMockState();
        const lockdown: PolicySnapshot = {
          ...fresh.activePolicy,
          appliedAt: new Date().toISOString(),
          expiresAt: undefined,
          rationale: "Emergency lockdown triggered in Mock mode"
        };
        const nextGates = rebuildMockGates(prev.scope, prev.gates.assets, lockdown);
        return {
          ...prev,
          activePolicy: lockdown,
          deploymentArtifacts: buildMockDeploymentArtifacts(prev.scope, lockdown),
          gates: nextGates,
          auditEvents: appendMockAudit(
            prev,
            "nftables",
            "emergency_lockdown",
            "WARN",
            "Mock emergency LOCKDOWN applied (0 target endpoints)"
          )
        };
      });
      setBanner({ kind: "ok", text: "Applied fail-closed LOCKDOWN policy (Mock)." });
      return;
    }
    await runLiveAction(async () => {
      await api.triggerLockdown();
    }, "Applied fail-closed LOCKDOWN policy.");
  };

  const handleCorroborateDns = async () => {
    if (dataMode === "mock") {
      const res = mockCorroborateDns(mockState.gates.assets);
      setDnsCorroboration(res);
      setMockState((prev) => ({
        ...prev,
        auditEvents: appendMockAudit(
          prev,
          "gates",
          "corroborate_dns",
          "OK",
          `Mock DNS corroboration verified ${res.length} in-scope domain(s)`
        )
      }));
      setBanner({ kind: "ok", text: `Mock DNS corroboration completed (${res.length} domains).` });
      return;
    }
    await runLiveAction(async () => {
      const res = await api.corroborateDns();
      setDnsCorroboration(res.results);
      setBanner({
        kind: "ok",
        text: `Live DNS corroboration finished (${res.results.filter((r) => r.matchesPassive).length}/${res.results.length} matched).`
      });
    });
  };

  const handleProvisionRunPod = async (payload: RunPodProvisionRequest) => {
    if (dataMode === "mock") {
      const sim = mockValidateAndProvisionRunPod(mockState.runpodStatus, payload);
      setMockState((prev) => ({
        ...prev,
        runpodStatus: sim.nextStatus ?? prev.runpodStatus,
        auditEvents: appendMockAudit(
          prev,
          "runpod",
          sim.ok ? (payload.dryRun ? "dry_run" : "pod_created") : "provision_blocked",
          sim.ok ? "OK" : "BLOCKED",
          `[MOCK] ${sim.validation.reasonCode}: ${sim.validation.detail}`
        )
      }));
      setBanner({
        kind: sim.ok ? "ok" : "error",
        text: `RunPod ${sim.validation.reasonCode}: ${sim.validation.detail}`
      });
      return { ok: sim.ok, validation: sim.validation };
    }

    setBusy(true);
    setBanner(null);
    try {
      const res = await api.createRunPodPod(payload);
      setBanner({
        kind: res.ok ? "ok" : "error",
        text: `RunPod ${res.validation.reasonCode}: ${res.validation.detail}`
      });
      await loadLive();
      return { ok: res.ok, validation: res.validation };
    } catch (err) {
      const msg = err instanceof Error ? err.message : "RunPod request failed";
      setBanner({ kind: "error", text: msg });
      return {
        ok: false,
        validation: {
          ok: false,
          httpStatus: 500,
          reasonCode: "RUNPOD_REQUEST_ERROR",
          detail: msg
        }
      };
    } finally {
      setBusy(false);
    }
  };

  const handleRunPodAction = async (podId: string, action: RunPodActionName) => {
    if (dataMode === "mock") {
      setMockState((prev) => ({
        ...prev,
        runpodStatus: mockApplyRunPodAction(prev.runpodStatus, podId, action),
        auditEvents: appendMockAudit(
          prev,
          "runpod",
          `pod_${action}`,
          "OK",
          `Mock RunPod action ${action} applied to ${podId}`
        )
      }));
      setBanner({ kind: "ok", text: `Mock RunPod pod ${podId}: ${action} completed.` });
      return;
    }
    await runLiveAction(async () => {
      await api.triggerRunPodAction(podId, action);
    }, `RunPod action '${action}' sent to ${podId}.`);
  };

  const handleKillAllRunPods = async () => {
    if (dataMode === "mock") {
      setMockState((prev) => {
        const runningIds = prev.runpodStatus.pods.filter((p) => p.status === "RUNNING").map((p) => p.id);
        let next = prev.runpodStatus;
        for (const id of runningIds) {
          next = mockApplyRunPodAction(next, id, "stop");
        }
        return {
          ...prev,
          runpodStatus: next,
          auditEvents: appendMockAudit(
            prev,
            "runpod",
            "kill_all",
            "WARN",
            `Mock Kill-All stopped ${runningIds.length} running GPU pod(s)`
          )
        };
      });
      setBanner({ kind: "ok", text: "Stopped all running mock RunPod pods." });
      return;
    }
    await runLiveAction(async () => {
      const res = await api.killAllRunPods();
      setBanner({
        kind: res.errors.length > 0 ? "error" : "ok",
        text: `RunPod Kill-All: stopped ${res.stoppedIds.length} pod(s). ${res.errors.join("; ")}`
      });
    });
  };

  const handleExportBundle = async () => {
    setBusy(true);
    try {
      const bundle =
        dataMode === "mock"
          ? { exportedAt: new Date().toISOString(), mode: "mock", ...mockState }
          : await api.getExportBundle();
      const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `${scope?.engagement_id || "artrekha"}-${dataMode}-bundle.json`;
      a.click();
      URL.revokeObjectURL(url);
      setBanner({ kind: "ok", text: `Exported portable ${dataMode} bundle JSON.` });
    } catch (err) {
      setBanner({
        kind: "error",
        text: err instanceof Error ? err.message : "Export failed"
      });
    } finally {
      setBusy(false);
    }
  };

  const liveRuntimeSummary = liveInventory
    ? liveInventory.k8sReachable
      ? `Kubernetes connected (ns=${liveInventory.k8sNamespace || "artrekha-system"}, ${liveInventory.containers.length} pods)`
      : liveInventory.dockerSocketReachable
        ? `Docker Engine connected (${liveInventory.containers.length} containers)`
        : "No Docker/K8s runtime connected (0 workloads)"
    : "Connecting...";

  const canDestroyCells =
    dataMode === "live" &&
    Boolean(authIdentity && (authIdentity.role === "operator" || authIdentity.role === "approver" || authIdentity.role === "admin"));

  const handleDestroyCell = async (
    cellId: string,
    payload: { confirmCellId: string; removeVolumes?: boolean }
  ) => {
    const res = await api.destroyCell(cellId, payload);
    await loadLive();
    return res;
  };

  return (
    <div className="app-shell">
      <HeaderBar
        view={view}
        onNavigate={setView}
        mockEnabled={mock !== null}
        dataMode={dataMode}
        onChangeDataMode={(next) => {
          // LIVE needs an identity when the control plane runs with accounts or token auth.
          if (next === "live" && (authMode === "accounts" || authMode === "token") && !session) {
            onSignIn();
            return;
          }
          setBanner(null);
          setInspector(null);
          setDnsCorroboration(null);
          setDataMode(next);
        }}
        inventory={inventory}
        activePolicy={activePolicy}
        authIdentity={authIdentity}
        hasBearerToken={bearerToken.length > 0}
        engagementId={scope?.engagement_id ?? ""}
        auditCount={auditEvents.length}
        busy={busy}
        onOpenScope={() => setModal("scope")}
        onOpenAuth={() => setModal("auth")}
        onOpenAudit={() => setInspector({ kind: "audit" })}
        onLockdown={handleLockdown}
        onExportBundle={handleExportBundle}
        session={session}
        authMode={authMode}
        onSignIn={onSignIn}
        onSignOut={onSignOut}
        vcs={vcsSummary}
        onOpenChanges={() => setView("changes")}
      />

      <div className="app-body">
      <SideNav view={view} onNavigate={setView} pendingCandidates={pendingCandidates.length} footer={[`policy ${activePolicy?.sha256?.slice(0, 12) || "unsigned"}`, `engagement ${scope?.engagement_id || "-"}`]} />

      <main className="main-canvas">
        <ModuleTabs view={view} onNavigate={setView} />

        {banner && (
          <div className={`banner ${banner.kind === "error" ? "banner-error" : "banner-ok"}`}>
            <span>{banner.text}</span>
            <button className="btn btn-sm" onClick={() => setBanner(null)}>
              Dismiss
            </button>
          </div>
        )}

        {view === "fleet" && (
          <FleetHomeView
            cells={fleetCells}
            activity={fleetActivity}
            isMock={dataMode === "mock"}
            onNavigate={setView}
            onOpenCell={(cellId) => navigate("cells", { cell: cellId })}
            onInspectEvent={(point) => setInspector({ kind: "event", point })}
          />
        )}

        {view === "cells" && (
          <CellsView
            cells={fleetCells}
            params={params}
            isMock={dataMode === "mock"}
            managedCells={dataMode === "live" ? liveManagedCells : null}
            canDestroy={canDestroyCells}
            onDestroyCell={handleDestroyCell}
            onNavigate={setView}
            navigate={navigate}
          />
        )}

        {view === "changes" && (
          <VersionControlView
            isMock={dataMode === "mock"}
            mockData={mock ? mockVcs : null}
            me={authIdentity}
            selectedSha={params.sha ?? null}
            onSelectSha={(sha) => navigate("changes", { sha: sha ?? undefined })}
            onSummary={setVcsSummary}
          />
        )}

        {view === "accounts" && (
          session ? (
            <section className="view-stack">
            <AccountsPanel
              me={session}
              adapter={accountsApi}
              description="Viewer reads; operator drafts and operates; approver signs what someone else drafted (Gate 3); admin manages accounts. Machine tokens for cells stay in ARTREKHA_AUTH_TOKENS."
            />
            <DataSafetyPanel
              me={session}
              adapter={dataApi}
              notes="Fleet containers and cells keep running and are not removed; their Terraform state is kept so a new setup can manage or destroy them. The signing keys (separate keys volume) are kept. Gateways fail closed until a new policy is signed."
            />
            </section>
          ) : (
            <div className="notice">{authMode === "accounts" ? "Sign in to manage accounts." : `Accounts need ARTREKHA_AUTH_MODE=accounts (current: ${authMode}).`}{authMode === "accounts" && <button className="btn btn-sm" style={{ marginLeft: 8 }} onClick={onSignIn}>Sign in</button>}</div>
          )
        )}

        {view === "admin" && (
          <SystemAdminView
            engagementId={scope?.engagement_id ?? ""}
            activePolicy={activePolicy}
            auditEvents={auditEvents}
            busy={busy}
            isMock={dataMode === "mock"}
            params={params}
            navigate={navigate}
            onOpenScope={() => setModal("scope")}
            onOpenAuth={() => setModal("auth")}
            onOpenAudit={() => setInspector({ kind: "audit" })}
            onExportBundle={handleExportBundle}
            onOpenAccounts={authMode === "accounts" ? () => setView("accounts") : undefined}
          />
        )}

        {view === "lifecycle" && (
          <ScopeLifecycleView
            ingestion={ingestion}
            gates={gates}
            activePolicy={activePolicy}
            localCell={localCell}
            pendingCandidates={localPending}
            busy={busy}
            onNavigate={setView}
            onOpenApprove={() => setModal("approve")}
            onOpenRules={() => setInspector({ kind: "nftables" })}
            onSyncEnforcer={handleSyncEnforcer}
          />
        )}

        {view === "review" && (
          <ReviewQueueView
            isMock={dataMode === "mock"}
            candidates={candidates}
            busy={busy}
            canDecide={canDecide}
            onDecide={handleDecideCandidate}
            params={params}
            navigate={navigate}
          />
        )}

        {view === "decisions" && (
          <DecisionsView
            rows={dataMode === "mock" ? mockDecisions : liveDecisions.data}
            error={dataMode === "mock" ? null : liveDecisions.error}
            isMock={dataMode === "mock"}
            params={params}
            navigate={navigate}
          />
        )}

        {view === "spend" && (
          <SpendView
            report={dataMode === "mock" ? mockSpend : liveSpend.data}
            error={dataMode === "mock" ? null : liveSpend.error}
            isMock={dataMode === "mock"}
            navigate={navigate}
          />
        )}

        {view === "opsec" && <OpsecView isMock={dataMode === "mock"} canDecide={dataMode === "mock" || canDecide} mock={mock} params={params} navigate={navigate} />}
        {view === "steering" && <SteeringView isMock={dataMode === "mock"} canDecide={dataMode === "mock" || canDecide} mock={mock} params={params} navigate={navigate} />}
        {view === "egress" && <EgressPathsView isMock={dataMode === "mock"} canDecide={dataMode === "mock" || canDecide} mock={mock} params={params} navigate={navigate} />}
        {view === "recon" && <ReconPlannerView isMock={dataMode === "mock"} canDecide={dataMode === "mock" || canDecide} mock={mock} params={params} navigate={navigate} />}

        {view === "root" && (
          <ArchitectureMapView
            isMock={dataMode === "mock"}
            targetKind={inventory?.targetKind}
            dockerConnected={Boolean(inventory?.dockerSocketReachable)}
            k8sReachable={Boolean(inventory?.k8sReachable)}
            containers={inventory?.containers ?? []}
            ingestion={ingestion}
            gates={gates}
            activePolicy={activePolicy}
            runpodStatus={runpodStatus}
            busy={busy}
            navigate={navigate}
            onInspectContainer={(containerId) => setInspector({ kind: "container", containerId })}
            onContainerAction={handleContainerAction}
            onOpenApprove={() => setModal("approve")}
          />
        )}

        {view === "gates" && (
          <GatesSankeyView
            isMock={dataMode === "mock"}
            ingestion={ingestion}
            gates={gates}
            corroborationResult={dnsCorroboration}
            busy={busy}
            params={params}
            navigate={navigate}
            onIngestDemo={() => {
              if (dataMode === "mock") {
                const fresh = createInitialMockState();
                setMockState((prev) => ({
                  ...prev,
                  ingestion: fresh.ingestion,
                  gates: rebuildMockGates(prev.scope, fresh.gates.assets, prev.activePolicy),
                  auditEvents: appendMockAudit(
                    prev,
                    "spiderfoot",
                    "ingest_demo",
                    "OK",
                    "Reloaded mock passive OSINT fixture"
                  )
                }));
                setBanner({ kind: "ok", text: "Reloaded mock passive OSINT fixture." });
              }
            }}
            onCorroborateDns={handleCorroborateDns}
            onOpenUpload={() => setModal("upload")}
            onOpenConnect={() => setModal("spiderfoot_connect")}
            onOpenManifest={() => setModal("manifest")}
            onOpenApprove={() => setModal("approve")}
            onInspectAsset={(assetId) => setInspector({ kind: "asset", assetId })}
          />
        )}

        {view === "osi" && (
          <OsiFirewallView
            targetKind={inventory?.targetKind}
            scope={scope}
            gates={gates}
            activePolicy={activePolicy}
            localCellId={localCell?.cellId}
            busy={busy}
            params={params}
            navigate={navigate}
            onOpenScope={() => setModal("scope")}
            onOpenNftDrawer={() => setInspector({ kind: "nftables" })}
            onOpenApprove={() => setModal("approve")}
            onLockdown={handleLockdown}
            onInspectAsset={(assetId) => setInspector({ kind: "asset", assetId })}
          />
        )}

        {view === "containers" && (
          <ContainerIsolationView
            isMock={dataMode === "mock"}
            inventory={inventory}
            busy={busy}
            params={params}
            navigate={navigate}
            onStackAction={handleStackAction}
            onRefresh={() => (dataMode === "live" ? void loadLive() : undefined)}
            onInspectContainer={(containerId) => setInspector({ kind: "container", containerId })}
          />
        )}

        {view === "argus" && (
          <ArgusRailView
            contract={researchContract}
            auditEntries={researchAudit}
            busy={busy}
            params={params}
            navigate={navigate}
            onFetch={(payload) => {
              if (dataMode === "mock") {
                const entry = mockRunArgusTest(
                  payload.url,
                  payload.method,
                  payload.requester,
                  payload.purpose
                );
                setMockState((prev) => ({
                  ...prev,
                  researchAudit: [entry, ...prev.researchAudit],
                  auditEvents: appendMockAudit(
                    prev,
                    "research",
                    entry.decision === "ALLOWED" ? "argus_allowed" : "argus_blocked",
                    entry.decision === "ALLOWED" ? "OK" : "BLOCKED",
                    `Mock Argus ${entry.decision} [${entry.reasonCode}]: ${entry.requestedUrl}`
                  )
                }));
                setBanner({
                  kind: entry.decision === "ALLOWED" ? "ok" : "error",
                  text: `Mock Argus ${entry.decision} [${entry.reasonCode}]: ${entry.detail}`
                });
                return;
              }
              void runLiveAction(async () => {
                const res = await api.executeResearchFetch(payload);
                setBanner({
                  kind: res.ok ? "ok" : "error",
                  text: `Argus ${res.entry.decision} [${res.entry.reasonCode}]: ${res.entry.detail}`
                });
              });
            }}
            onInspectEntry={(entryId) => setInspector({ kind: "research", entryId })}
          />
        )}

        {view === "router" && (
          <PolicyRouterView
            history={routerHistory}
            busy={busy}
            params={params}
            navigate={navigate}
            onClassify={(prompt) => {
              if (dataMode === "mock") {
                const dec = mockClassifyPrompt(prompt);
                setMockState((prev) => ({
                  ...prev,
                  routerHistory: [dec, ...prev.routerHistory],
                  auditEvents: appendMockAudit(
                    prev,
                    "router",
                    "classify",
                    dec.choice === "policy_block" ? "BLOCKED" : dec.failClosed ? "WARN" : "OK",
                    `Mock Router ${dec.choice} (${dec.reasonCode})`
                  )
                }));
                return;
              }
              void runLiveAction(async () => {
                await api.classifyRoute(prompt);
              });
            }}
            onInspectDecision={(requestId) => setInspector({ kind: "router", requestId })}
          />
        )}

        {view === "runpod" && (
          <RunPodView
            isMock={dataMode === "mock"}
            status={runpodStatus}
            busy={busy}
            params={params}
            navigate={navigate}
            onRefresh={() => (dataMode === "live" ? void loadLive() : undefined)}
            onProvision={handleProvisionRunPod}
            onPodAction={handleRunPodAction}
            onKillAll={handleKillAllRunPods}
          />
        )}
      </main>
      </div>

      <InspectorDrawer
        target={inspector}
        onClose={() => setInspector(null)}
        containers={inventory?.containers ?? []}
        gates={gates}
        activePolicy={activePolicy}
        deploymentArtifacts={deploymentArtifacts}
        researchAudit={researchAudit}
        routerHistory={routerHistory}
        auditEvents={auditEvents}
        busy={busy}
        onContainerAction={handleContainerAction}
        onOverrideWarn={handleOverrideWarn}
        onOpenApproveModal={() => {
          setInspector(null);
          setModal("approve");
        }}
        onLockdown={handleLockdown}
      />

      <ActionModals
        modal={modal}
        onClose={() => setModal(null)}
        scopeYaml={scopeYaml}
        gates={gates}
        sfUrlDefault={sfConfig?.url ?? ""}
        authIdentity={authIdentity}
        bearerToken={bearerToken}
        busy={busy}
        onSaveBearerToken={async (tok) => {
          if (!tok) {
            onSignOut();
            return;
          }
          if (authMode === "token") {
            await accountsApi.loginToken(tok);
            setApiBearerToken("");
            setBearerTokenState("");
            onAuthChanged?.();
            if (dataMode === "live") {
              await loadLive();
            }
            return;
          }
          setApiBearerToken(tok);
          setBearerTokenState(tok);
          if (dataMode === "live") {
            await loadLive();
          }
        }}
        onSaveScopeYaml={async (yamlText) => {
          if (dataMode === "mock") {
            const enforceL2 = /enforce_l2:\s*true/i.test(yamlText);
            setMockState((prev) => {
              const nextScope: ScopePolicy = {
                ...prev.scope,
                l2: { ...prev.scope.l2, enforce_l2: enforceL2 }
              };
              const nextGates = rebuildMockGates(nextScope, prev.gates.assets, prev.activePolicy);
              return {
                ...prev,
                scope: nextScope,
                scopeYaml: yamlText,
                deploymentArtifacts: buildMockDeploymentArtifacts(nextScope, prev.activePolicy),
                gates: nextGates,
                auditEvents: appendMockAudit(prev, "scope", "update_scope", "OK", "Updated mock scope.yaml")
              };
            });
            setBanner({ kind: "ok", text: "Updated mock scope.yaml and recomputed Gates." });
            return;
          }
          await runLiveAction(async () => {
            await api.updateScopeYaml(yamlText);
          }, "Saved scope.yaml and recomputed Gates 1-4.");
        }}
        onApproveGate3={handleApproveGate3}
        onIngestRawText={async (rawText) => {
          if (dataMode === "mock") {
            setBanner({ kind: "error", text: "Switch top-bar toggle to LIVE to parse custom SpiderFoot exports via backend." });
            return;
          }
          await runLiveAction(async () => {
            await api.ingestSpiderFootText(rawText);
          }, "Uploaded SpiderFoot export ingested.");
        }}
        onConnectSpiderFoot={async (payload) => {
          if (dataMode === "mock") {
            return { error: "Switch top-bar toggle to LIVE to connect to an external SpiderFoot API." };
          }
          const res = await api.connectSpiderFoot(payload);
          await loadLive();
          return res;
        }}
      />
    </div>
  );
}
