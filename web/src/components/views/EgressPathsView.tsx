import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  CheckCircle,
  Info,
  Network,
  Plus,
  RefreshCw,
  Shield,
  SkipForward,
  Terminal,
  Timer,
  Trash2,
  Wifi,
  WifiOff,
  X,
} from "lucide-react";
import {
  egressApi,
  type EgressDiffDto,
  type EgressPathDto,
  type EgressPathType,
  type EgressPreviewDto,
  type EgressStateDto,
  type PathStrategyDto,
  type ServiceName,
  type StrategyMode,
} from "../../api";
import "../../egress.css";
import { KpiTile, Empty } from "../ConsoleParts";
import { EgressFlowPatchBay } from "./EgressFlowPatchBay";
import type { RouteParams, AppNavigate } from "../../route";
import type { MockModule } from "../../mockGate";

interface EgressPathsViewProps {
  isMock: boolean;
  canDecide: boolean;
  mock: MockModule | null;
  params: RouteParams;
  navigate: AppNavigate;
}

type Tab = "live" | "paths" | "strategies" | "bindings" | "preview" | "signoff";

const VALID_TABS: readonly Tab[] = ["live", "paths", "strategies", "bindings", "preview", "signoff"];
const ALL_PATH_TYPES: EgressPathType[] = ["direct", "vpn", "tor", "i2p", "lokinet", "mixnet", "socks-proxy"];
const ALL_STRATEGY_MODES: StrategyMode[] = ["single", "round-robin", "waterfall", "random", "timed-rotate"];
const ALL_SERVICES: ServiceName[] = [
  "nmap",
  "nuclei",
  "bbot",
  "spiderfoot",
  "curl",
  "httpx",
  "ffuf",
  "gobuster",
  "artex",
  "*",
];

const CGROUP_HEX: Record<string, string> = {
  nmap: "0x10001",
  nuclei: "0x10002",
  bbot: "0x10003",
  spiderfoot: "0x10004",
  curl: "0x10005",
  httpx: "0x10006",
  ffuf: "0x10007",
  gobuster: "0x10008",
  artex: "0x10009",
  "*": "default",
};

const SOCKS_OVERLAY_TYPES = new Set<EgressPathType>(["tor", "i2p", "mixnet", "socks-proxy"]);

function formatPathDetail(p: EgressPathDto): string {
  if (p.type === "direct") return "Cell WAN (no redirect)";
  if (p.type === "vpn" && p.vpn) return `${p.vpn.provider} ${p.vpn.region}`.trim();
  if (p.type === "tor" && p.tor) return `SOCKS :${p.tor.socksPort}${p.tor.exitCountry ? ` (${p.tor.exitCountry})` : ""}`;
  if (p.type === "i2p" && p.i2p) return `SOCKS :${p.i2p.socksPort}${p.i2p.outproxy ? ` (${p.i2p.outproxy})` : ""}`;
  if (p.type === "lokinet" && p.lokinet) {
    const iface = p.lokinet.mode === "tun" ? "lokitun0" : "SOCKS :1190";
    return `${p.lokinet.mode} (${iface})${p.lokinet.exitNode ? ` - ${p.lokinet.exitNode}` : ""}`;
  }
  if (p.type === "mixnet" && p.mixnet) return `Nym ${p.mixnet.provider} (${p.mixnet.nymClientAddr})`;
  if (p.type === "socks-proxy" && p.socks) return `${p.socks.host}:${p.socks.port}`;
  return p.healthCheck?.target || "-";
}

function pathListenerLabel(p: EgressPathDto): string {
  if (p.type === "lokinet" && p.lokinet?.mode === "tun") return "lokitun0";
  if (p.type === "direct" || !p.redsocksPort) return "direct";
  return `:${p.redsocksPort}`;
}

function isSocksWarningPath(p: EgressPathDto): boolean {
  if (p.type === "lokinet" && p.lokinet?.mode === "tun") return false;
  return SOCKS_OVERLAY_TYPES.has(p.type);
}

export function EgressPathsView({ isMock, canDecide, mock, params, navigate }: EgressPathsViewProps) {
  const [state, setState] = useState<EgressStateDto | null>(null);
  const [preview, setPreview] = useState<EgressPreviewDto | null>(null);
  const [diff, setDiff] = useState<EgressDiffDto | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  // Flow designer interactive state
  const [selectedService, setSelectedService] = useState<string>("nmap");
  const [strategyActiveIdx, setStrategyActiveIdx] = useState<Record<string, number>>({});
  const [countdownSec, setCountdownSec] = useState(42);
  const [stepNonce, setStepNonce] = useState(0);
  const [extraRequests, setExtraRequests] = useState(0);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const simClockRef = useRef<HTMLSpanElement>(null);

  // Add Path form state
  const [showAddPath, setShowAddPath] = useState(false);
  const [newLabel, setNewLabel] = useState("");
  const [newType, setNewType] = useState<EgressPathType>("vpn");
  const [newHealthTarget, setNewHealthTarget] = useState("1.1.1.1:443");
  const [vpnProvider, setVpnProvider] = useState("PIA");
  const [vpnRegion, setVpnRegion] = useState("us-east");
  const [vpnWgConfig, setVpnWgConfig] = useState("[Interface]\nPrivateKey = ...\n[Peer]\nEndpoint = 198.51.100.1:51820");
  const [torSocksPort, setTorSocksPort] = useState("9050");
  const [torControlPort, setTorControlPort] = useState("9051");
  const [torExitCountry, setTorExitCountry] = useState("");
  const [i2pSocksPort, setI2pSocksPort] = useState("4447");
  const [i2pOutproxy, setI2pOutproxy] = useState("");
  const [lokiMode, setLokiMode] = useState<"tun" | "socks">("tun");
  const [lokiExitNode, setLokiExitNode] = useState("");
  const [mixNymAddr, setMixNymAddr] = useState("127.0.0.1:1080");
  const [mixProvider, setMixProvider] = useState("nym");
  const [socksHost, setSocksHost] = useState("127.0.0.1");
  const [socksPort, setSocksPort] = useState("1080");

  // Add Strategy form state
  const [showAddStrategy, setShowAddStrategy] = useState(false);
  const [stratName, setStratName] = useState("");
  const [stratMode, setStratMode] = useState<StrategyMode>("round-robin");
  const [stratPaths, setStratPaths] = useState<string[]>([]);
  const [stratRotateAfter, setStratRotateAfter] = useState("30");

  // Add Binding quick form state
  const [bindService, setBindService] = useState<ServiceName>("httpx");
  const [bindStrategyId, setBindStrategyId] = useState("");

  const tab: Tab = VALID_TABS.includes(params.tab as Tab) ? (params.tab as Tab) : "live";
  const switchTab = (next: Tab) => {
    navigate("egress", { ...params, tab: next === "live" ? undefined : next });
  };

  const load = useCallback(async (resetMock = false) => {
    if (isMock) {
      if (!mock) return;
      setState((prev) => (resetMock || !prev ? mock.createMockEgressState() : prev));
      setError(null);
      return;
    }
    try {
      const s = await egressApi.get();
      setState(s);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }, [isMock, mock]);

  const loadPreview = useCallback(async () => {
    if (isMock && mock) {
      const ms = (state as ReturnType<typeof mock.createMockEgressState> | null) ?? mock.createMockEgressState();
      setPreview(mock.createMockEgressPreview({ ...ms, signedRevision: ms.signedRevision ?? 5, updatedAt: ms.updatedAt ?? "" }));
      return;
    }
    try {
      setPreview(await egressApi.preview());
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }, [isMock, mock, state]);

  const loadDiff = useCallback(async () => {
    if (isMock && mock) {
      setDiff(mock.createMockEgressDiff());
      return;
    }
    try {
      setDiff(await egressApi.diff());
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }, [isMock, mock]);

  useEffect(() => {
    setState(null);
    setPreview(null);
    setDiff(null);
    void load(true);
  }, [load]);

  useEffect(() => {
    if (tab === "preview") void loadPreview();
    if (tab === "signoff") void loadDiff();
  }, [tab, loadPreview, loadDiff]);

  useEffect(() => {
    if (!state) return;
    const hasRot = state.strategies.some((s) => s.paths.length > 1 && s.mode !== "single");
    if (!hasRot) return;
    const timer = setInterval(() => {
      setCountdownSec((prev) => (prev > 1 ? prev - 1 : 45));
    }, 1000);
    return () => clearInterval(timer);
  }, [state]);

  const pathMap = useMemo(() => new Map((state?.paths ?? []).map((p) => [p.id, p])), [state]);
  const stratMap = useMemo(() => new Map((state?.strategies ?? []).map((s) => [s.id, s])), [state]);

  const activePathForStrategy = useCallback((s: PathStrategyDto): EgressPathDto | undefined => {
    if (s.paths.length === 0) return undefined;
    const idx = (strategyActiveIdx[s.id] ?? 0) % s.paths.length;
    return pathMap.get(s.paths[idx]);
  }, [pathMap, strategyActiveIdx]);

  const handleSimClockTick = useCallback((clockText: string) => {
    if (simClockRef.current) simClockRef.current.textContent = clockText;
  }, []);

  const handlePacketDelivered = useCallback(() => {
    setExtraRequests((n) => n + 1);
  }, []);

  const handleSetBinding = useCallback(async (service: ServiceName, strategyId: string) => {
    if (!state) return;
    const stratName = stratMap.get(strategyId)?.name || strategyId;
    if (isMock) {
      const nextBindings = state.bindings.filter((b) => b.service !== service);
      nextBindings.push({ service, strategyId });
      setState({ ...state, bindings: nextBindings, revision: state.revision + 1 });
      setSelectedService(service);
      setNotice(`Bound ${service} to ${stratName} (mock: nothing sent)`);
      return;
    }
    setBusy(true);
    try {
      const res = await egressApi.setBinding({ service, strategyId });
      setSelectedService(service);
      setNotice(res.warnings.length > 0 ? res.warnings.join(" | ") : `Bound ${service} to ${stratName}`);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }, [isMock, load, state, stratMap]);

  const stepRotation = () => {
    if (!state) return;
    setStrategyActiveIdx((prev) => {
      const next = { ...prev };
      for (const s of state.strategies) {
        if (s.paths.length > 1 && s.mode !== "single") {
          next[s.id] = ((prev[s.id] ?? 0) + 1) % s.paths.length;
        }
      }
      return next;
    });
    setCountdownSec(45);
    setStepNonce((n) => n + 1);
  };

  const handleAddPath = async () => {
    if (!state) return;
    const payload: Record<string, unknown> = {
      label: newLabel.trim(),
      type: newType,
      healthCheck: { method: "tcp", target: newHealthTarget.trim() || "1.1.1.1:443", intervalSec: 60 },
    };
    if (newType === "vpn") {
      payload.vpn = { provider: vpnProvider.trim() || "WireGuard", region: vpnRegion.trim() || "custom", wireguardConfig: vpnWgConfig.trim() };
    } else if (newType === "tor") {
      payload.tor = {
        socksPort: Number.parseInt(torSocksPort, 10) || 9050,
        controlPort: Number.parseInt(torControlPort, 10) || 9051,
        ...(torExitCountry.trim() ? { exitCountry: torExitCountry.trim() } : {}),
      };
    } else if (newType === "i2p") {
      payload.i2p = {
        socksPort: Number.parseInt(i2pSocksPort, 10) || 4447,
        ...(i2pOutproxy.trim() ? { outproxy: i2pOutproxy.trim() } : {}),
      };
    } else if (newType === "lokinet") {
      payload.lokinet = {
        mode: lokiMode,
        ...(lokiExitNode.trim() ? { exitNode: lokiExitNode.trim() } : {}),
      };
    } else if (newType === "mixnet") {
      payload.mixnet = {
        nymClientAddr: mixNymAddr.trim() || "127.0.0.1:1080",
        provider: mixProvider.trim() || "nym",
      };
    } else if (newType === "socks-proxy") {
      payload.socks = {
        host: socksHost.trim(),
        port: Number.parseInt(socksPort, 10) || 1080,
      };
    }

    if (isMock) {
      const id = `p-mock-${state.paths.length + 1}`;
      const isTun = newType === "lokinet" && lokiMode === "tun";
      const created: EgressPathDto = {
        id,
        type: newType,
        label: newLabel.trim(),
        healthy: true,
        lastHealthAt: new Date().toISOString(),
        redsocksPort: newType === "direct" || isTun ? 0 : 12346 + state.paths.length,
        vpn: payload.vpn as EgressPathDto["vpn"],
        tor: payload.tor as EgressPathDto["tor"],
        i2p: payload.i2p as EgressPathDto["i2p"],
        lokinet: payload.lokinet as EgressPathDto["lokinet"],
        mixnet: payload.mixnet as EgressPathDto["mixnet"],
        socks: payload.socks as EgressPathDto["socks"],
        healthCheck: payload.healthCheck as EgressPathDto["healthCheck"],
        exitIp: "198.51.100.99",
        country: "LAB",
        latencyMs: newType === "mixnet" ? 320 : 45,
        requests: 0,
      };
      setState({ ...state, paths: [...state.paths, created], revision: state.revision + 1 });
      setNewLabel("");
      setShowAddPath(false);
      setNotice(`Added path '${created.label}' (mock: nothing sent)`);
      return;
    }

    setBusy(true);
    try {
      const res = await egressApi.addPath(payload);
      setNewLabel("");
      setShowAddPath(false);
      setNotice(res.warnings.length > 0 ? `Added '${res.path.label}'. Warning: ${res.warnings.join(" | ")}` : `Added egress path '${res.path.label}'`);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleRemovePath = async (p: EgressPathDto) => {
    if (!state) return;
    if (isMock) {
      setState({
        ...state,
        paths: state.paths.filter((x) => x.id !== p.id),
        strategies: state.strategies.map((s) => ({ ...s, paths: s.paths.filter((pid) => pid !== p.id) })).filter((s) => s.paths.length > 0),
        revision: state.revision + 1,
      });
      setNotice(`Removed path '${p.label}' (mock: nothing sent)`);
      return;
    }
    setBusy(true);
    try {
      await egressApi.removePath(p.id);
      setNotice(`Removed path '${p.label}'`);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleAddStrategy = async () => {
    if (!state) return;
    const rotateVal = stratMode === "round-robin" || stratMode === "timed-rotate"
      ? Math.max(1, Number.parseInt(stratRotateAfter, 10) || 30)
      : undefined;
    if (isMock) {
      const created: PathStrategyDto = {
        id: `s-mock-${state.strategies.length + 1}`,
        name: stratName.trim(),
        mode: stratMode,
        paths: stratPaths,
        rotateAfter: rotateVal,
      };
      setState({ ...state, strategies: [...state.strategies, created], revision: state.revision + 1 });
      setStratName("");
      setStratPaths([]);
      setShowAddStrategy(false);
      setNotice(`Added strategy '${created.name}' (mock: nothing sent)`);
      return;
    }
    setBusy(true);
    try {
      const res = await egressApi.addStrategy({ name: stratName.trim(), mode: stratMode, paths: stratPaths, rotateAfter: rotateVal });
      setStratName("");
      setStratPaths([]);
      setShowAddStrategy(false);
      setNotice(`Added strategy '${res.strategy.name}'`);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleUpdateStrategy = async (
    stratId: string,
    patch: { name?: string; mode?: StrategyMode; paths?: string[]; rotateAfter?: number }
  ) => {
    if (!state) return;
    const existing = stratMap.get(stratId);
    if (!existing) return;
    const nextMode = patch.mode ?? existing.mode;
    const rotateVal =
      patch.rotateAfter !== undefined
        ? patch.rotateAfter
        : nextMode === "round-robin" || nextMode === "timed-rotate"
          ? existing.rotateAfter ?? 30
          : undefined;
    if (isMock) {
      const updated: PathStrategyDto = {
        ...existing,
        ...patch,
        mode: nextMode,
        paths: patch.paths ?? existing.paths,
        rotateAfter: rotateVal,
      };
      setState({
        ...state,
        strategies: state.strategies.map((s) => (s.id === stratId ? updated : s)),
        revision: state.revision + 1,
      });
      setNotice(`Updated strategy '${updated.name}' (mock: nothing sent)`);
      return;
    }
    setBusy(true);
    try {
      const res = await egressApi.updateStrategy(stratId, { ...patch, rotateAfter: rotateVal });
      setNotice(`Updated strategy '${res.strategy.name}'`);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleAddPathToStrategy = async (stratId: string, pathId: string) => {
    const existing = stratMap.get(stratId);
    if (!existing) return;
    if (existing.paths.includes(pathId)) {
      setNotice(`Path '${pathMap.get(pathId)?.label || pathId}' is already in ${existing.name}`);
      return;
    }
    await handleUpdateStrategy(stratId, { paths: [...existing.paths, pathId] });
  };

  const handleRemoveStrategy = async (s: PathStrategyDto) => {
    if (!state) return;
    if (isMock) {
      setState({
        ...state,
        strategies: state.strategies.filter((x) => x.id !== s.id),
        bindings: state.bindings.filter((b) => b.strategyId !== s.id),
        revision: state.revision + 1,
      });
      setNotice(`Removed strategy '${s.name}' (mock: nothing sent)`);
      return;
    }
    setBusy(true);
    try {
      await egressApi.removeStrategy(s.id);
      setNotice(`Removed strategy '${s.name}'`);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleRemoveBinding = async (svc: ServiceName) => {
    if (!state) return;
    if (isMock) {
      setState({ ...state, bindings: state.bindings.filter((b) => b.service !== svc), revision: state.revision + 1 });
      setNotice(`Removed binding for ${svc} (mock: nothing sent)`);
      return;
    }
    setBusy(true);
    try {
      await egressApi.removeBinding(svc);
      setNotice(`Removed binding for ${svc}`);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleSignoff = async () => {
    if (isMock) {
      setNotice("Signed off egress policy revision (mock: nothing sent)");
      return;
    }
    setBusy(true);
    try {
      const res = await egressApi.signoff();
      setNotice(`Signed off egress policy revision ${res.signedRevision} by ${res.signedBy}`);
      await load();
      await loadDiff();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const openInspectorDrawer = () => {
    setDrawerOpen(true);
    void loadPreview();
  };

  if (!state) {
    return (
      <section className="view-stack">
        <div className="panel">
          {error ? <div className="notice notice-error">{error}</div> : "Loading egress router state..."}
        </div>
      </section>
    );
  }

  // Check whether nmap is bound to a SOCKS-only overlay (mixnet, i2p, tor, socks-proxy)
  const nmapBinding = state.bindings.find((b) => b.service === "nmap");
  const nmapStrategy = nmapBinding ? stratMap.get(nmapBinding.strategyId) : undefined;
  const nmapOverlayPaths = (nmapStrategy?.paths ?? [])
    .map((pid) => pathMap.get(pid))
    .filter((p): p is EgressPathDto => Boolean(p && isSocksWarningPath(p)));
  const safeNmapStrategy = state.strategies.find((s) =>
    s.paths.length > 0 && s.paths.every((pid) => {
      const p = pathMap.get(pid);
      return !p || !isSocksWarningPath(p);
    })
  );

  const redsocksCount = state.paths.filter((p) => p.type !== "direct" && !(p.type === "lokinet" && p.lokinet?.mode === "tun")).length;
  const healthyCount = state.paths.filter((p) => p.healthy).length;
  const rotatingBindings = state.bindings.filter((b) => {
    const m = stratMap.get(b.strategyId)?.mode;
    return m && m !== "single";
  }).length;
  const coveragePct = state.bindings.length > 0 ? Math.round((rotatingBindings / state.bindings.length) * 100) : 0;

  const totalRequests = state.paths.reduce((sum, p) => sum + (p.requests ?? 0), 0) + extraRequests;

  const TABS: Array<{ id: Tab; label: string }> = [
    { id: "live", label: "Live Flow" },
    { id: "paths", label: "Paths" },
    { id: "strategies", label: "Strategies" },
    { id: "bindings", label: "Bindings" },
    { id: "preview", label: "Policy preview" },
    { id: "signoff", label: "Sign-off" },
  ];

  return (
    <section className="view-stack">
      <div className="panel">
        <div className="panel-toolbar">
          <div className="segmented" role="tablist" aria-label="Egress Paths sections">
            {TABS.map((t) => (
              <button
                key={t.id}
                role="tab"
                aria-selected={tab === t.id}
                className={`seg-btn ${tab === t.id ? "active" : ""}`}
                onClick={() => switchTab(t.id)}
              >
                {t.label}
              </button>
            ))}
          </div>
          <span className="egress-sim-clock">
            <Timer size={13} /> Sim Clock: <span ref={simClockRef}>00:00.000</span>
            <span className="pill pill-amber pill-xs">10x</span>
          </span>
          <span className="pill pill-slate pill-xs mono">rev {state.revision}</span>
          <span className="pill pill-cyan pill-xs mono">
            next rotate 00:{String(countdownSec).padStart(2, "0")}
          </span>
          <button className="btn btn-ghost btn-sm" onClick={stepRotation} disabled={state.strategies.length === 0}>
            <SkipForward size={14} /> Step Rotation
          </button>
          <button className="btn btn-ghost btn-sm" onClick={openInspectorDrawer}>
            <Terminal size={14} /> Preview nftables
          </button>
          {isMock && <span className="pill pill-amber pill-xs">demo data</span>}
          <button className="btn btn-ghost btn-sm" onClick={() => void load(true)} aria-label="Refresh">
            <RefreshCw size={14} />
          </button>
        </div>
        <div className="notice">
          <Info size={13} /> Associate ARTEX tool cgroup slices (meta cgroup) with rotation strategies and egress paths (VPN, TOR, I2P, Lokinet, Nym mixnet, SOCKS5, or direct). Changes require approver sign-off before enforcing in nftables.
        </div>
        {error && <div className="notice notice-error">{error}</div>}
        {notice && <div className="notice">{notice}</div>}
      </div>

      {nmapOverlayPaths.length > 0 && (
        <div className="egress-warn-banner" role="alert">
          <div>
            <strong>OPSEC / Overlay Latency Warning:</strong>{" "}
            <span>
              nmap (cgroup 0x10001) is bound to {nmapStrategy?.name} which includes SOCKS overlay{" "}
              {nmapOverlayPaths.map((p) => `${p.label} (${p.type})`).join(", ")}. Use VPN, Lokinet tun mode, or direct for raw TCP/UDP scans.
            </span>
          </div>
          {canDecide && safeNmapStrategy && (
            <button className="btn btn-sm" onClick={() => void handleSetBinding("nmap", safeNmapStrategy.id)}>
              Switch nmap to {safeNmapStrategy.name}
            </button>
          )}
        </div>
      )}

      {/* TAB 1: LIVE FLOW (Stitch v2 5-column interactive 2D Patch Bay) */}
      {tab === "live" && (
        <>
          {state.paths.length === 0 ? (
            <div className="panel">
              <Empty>No egress paths configured yet. Add paths on the Paths tab to populate the flow designer.</Empty>
            </div>
          ) : (
            <EgressFlowPatchBay
              state={state}
              canDecide={canDecide}
              selectedService={selectedService}
              stepNonce={stepNonce}
              onSelectService={setSelectedService}
              onWireServiceToStrategy={(svc, stratId) => void handleSetBinding(svc, stratId)}
              onWireStrategyToPath={(stratId, pathId) => void handleAddPathToStrategy(stratId, pathId)}
              onSimClockTick={handleSimClockTick}
              onPacketDelivered={handlePacketDelivered}
              onFeedback={setNotice}
            />
          )}

          <div className="kpi-strip" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(150px, 1fr))" }}>
            <KpiTile label="Redsocks listeners" value={`${redsocksCount} / ${state.paths.length}`} caption="non-direct paths" tone="slate" />
            <KpiTile label="Total egress requests" value={totalRequests.toLocaleString()} caption={`${healthyCount}/${state.paths.length} healthy`} tone="cyan" />
            <KpiTile label="Rotation coverage" value={`${coveragePct}%`} caption={`${rotatingBindings}/${state.bindings.length} bindings rotating`} tone={healthyCount === state.paths.length ? "emerald" : "amber"} />
            <KpiTile label="Policy revision" value={`rev ${state.revision}`} caption="egress router state" tone="slate" />
          </div>
        </>
      )}

      {/* TAB 2: PATHS (3-column card grid + Add Path form supporting all 7 types) */}
      {tab === "paths" && (
        <div className="view-stack">
          <div className="panel">
            <div className="panel-head">
              <h3 className="panel-title"><Network size={14} /> Configured Egress Paths</h3>
              {canDecide && (
                <button className="btn btn-primary btn-sm" onClick={() => setShowAddPath((v) => !v)}>
                  <Plus size={14} /> {showAddPath ? "Close form" : "Add Egress Path"}
                </button>
              )}
            </div>

            {showAddPath && canDecide && (
              <div className="view-stack" style={{ marginTop: 12, paddingTop: 12, borderTop: "1px solid var(--border-subtle)" }}>
                <div className="egress-form-grid">
                  <label className="egress-field">
                    <span className="small muted">Label</span>
                    <input className="input" placeholder="e.g. Lokinet Exit or I2P Outproxy" value={newLabel} onChange={(e) => setNewLabel(e.target.value)} />
                  </label>
                  <label className="egress-field">
                    <span className="small muted">Path type</span>
                    <select className="select" value={newType} onChange={(e) => setNewType(e.target.value as EgressPathType)}>
                      {ALL_PATH_TYPES.map((t) => <option key={t} value={t}>{t}</option>)}
                    </select>
                  </label>
                  <label className="egress-field">
                    <span className="small muted">Health check target</span>
                    <input className="input mono" value={newHealthTarget} onChange={(e) => setNewHealthTarget(e.target.value)} />
                  </label>
                </div>

                {newType === "vpn" && (
                  <div className="view-stack">
                    <div className="egress-form-grid">
                      <label className="egress-field">
                        <span className="small muted">Provider</span>
                        <input className="input" value={vpnProvider} onChange={(e) => setVpnProvider(e.target.value)} />
                      </label>
                      <label className="egress-field">
                        <span className="small muted">Region</span>
                        <input className="input" value={vpnRegion} onChange={(e) => setVpnRegion(e.target.value)} />
                      </label>
                    </div>
                    <label className="egress-field">
                      <span className="small muted">WireGuard config</span>
                      <textarea className="textarea mono" rows={3} value={vpnWgConfig} onChange={(e) => setVpnWgConfig(e.target.value)} />
                    </label>
                  </div>
                )}

                {newType === "tor" && (
                  <div className="egress-form-grid">
                    <label className="egress-field">
                      <span className="small muted">TOR SOCKS port</span>
                      <input className="input mono" value={torSocksPort} onChange={(e) => setTorSocksPort(e.target.value)} />
                    </label>
                    <label className="egress-field">
                      <span className="small muted">Control port</span>
                      <input className="input mono" value={torControlPort} onChange={(e) => setTorControlPort(e.target.value)} />
                    </label>
                    <label className="egress-field">
                      <span className="small muted">Exit country (optional)</span>
                      <input className="input mono" placeholder="e.g. de, ch" value={torExitCountry} onChange={(e) => setTorExitCountry(e.target.value)} />
                    </label>
                  </div>
                )}

                {newType === "i2p" && (
                  <div className="egress-form-grid">
                    <label className="egress-field">
                      <span className="small muted">I2P SOCKS port</span>
                      <input className="input mono" value={i2pSocksPort} onChange={(e) => setI2pSocksPort(e.target.value)} />
                    </label>
                    <label className="egress-field">
                      <span className="small muted">Clearnet outproxy (optional)</span>
                      <input className="input mono" placeholder="e.g. exit.stormycloud.i2p" value={i2pOutproxy} onChange={(e) => setI2pOutproxy(e.target.value)} />
                    </label>
                  </div>
                )}

                {newType === "lokinet" && (
                  <div className="egress-form-grid">
                    <label className="egress-field">
                      <span className="small muted">Lokinet mode</span>
                      <select className="select" value={lokiMode} onChange={(e) => setLokiMode(e.target.value as "tun" | "socks")}>
                        <option value="tun">tun (lokitun0 virtual interface - nmap compatible)</option>
                        <option value="socks">socks (SOCKS5 :1190 via redsocks)</option>
                      </select>
                    </label>
                    <label className="egress-field">
                      <span className="small muted">Exit node (optional)</span>
                      <input className="input mono" placeholder="e.g. exit.loki" value={lokiExitNode} onChange={(e) => setLokiExitNode(e.target.value)} />
                    </label>
                  </div>
                )}

                {newType === "mixnet" && (
                  <div className="egress-form-grid">
                    <label className="egress-field">
                      <span className="small muted">Nym SOCKS5 client address</span>
                      <input className="input mono" value={mixNymAddr} onChange={(e) => setMixNymAddr(e.target.value)} />
                    </label>
                    <label className="egress-field">
                      <span className="small muted">Provider</span>
                      <input className="input" value={mixProvider} onChange={(e) => setMixProvider(e.target.value)} />
                    </label>
                  </div>
                )}

                {newType === "socks-proxy" && (
                  <div className="egress-form-grid">
                    <label className="egress-field">
                      <span className="small muted">SOCKS5 host</span>
                      <input className="input mono" value={socksHost} onChange={(e) => setSocksHost(e.target.value)} />
                    </label>
                    <label className="egress-field">
                      <span className="small muted">SOCKS5 port</span>
                      <input className="input mono" value={socksPort} onChange={(e) => setSocksPort(e.target.value)} />
                    </label>
                  </div>
                )}

                <div className="form-row">
                  <button className="btn btn-primary btn-sm" disabled={busy || !newLabel.trim()} onClick={() => void handleAddPath()}>
                    Save egress path
                  </button>
                </div>
              </div>
            )}
          </div>

          {state.paths.length === 0 ? (
            <div className="panel"><Empty>No egress paths configured.</Empty></div>
          ) : (
            <div className="egress-cards-3">
              {state.paths.map((p) => (
                <article key={p.id} className="egress-card">
                  <div className="view-stack">
                    <div className="egress-node-row">
                      <strong>{p.label}</strong>
                      <span className="pill pill-cyan pill-xs mono">{p.type}</span>
                    </div>
                    <div className="mono small muted">
                      {p.id} | {pathListenerLabel(p)}
                    </div>
                    <div className="mono small">{formatPathDetail(p)}</div>
                    <div className="small muted mono">
                      Exit: {p.exitIp || p.healthCheck?.target || "-"}{p.country ? ` (${p.country})` : ""}
                    </div>
                  </div>
                  <div className="egress-card-foot">
                    <span className={`pill pill-xs ${p.healthy ? "pill-emerald" : "pill-red"}`}>
                      {p.healthy ? <Wifi size={12} /> : <WifiOff size={12} />}
                      {p.healthy ? "healthy" : "down"}
                      {p.latencyMs !== undefined ? ` (${p.latencyMs}ms)` : ""}
                    </span>
                    {canDecide && (
                      <button className="btn btn-ghost btn-sm" disabled={busy} onClick={() => void handleRemovePath(p)} aria-label={`Delete ${p.label}`}>
                        <Trash2 size={14} />
                      </button>
                    )}
                  </div>
                </article>
              ))}
            </div>
          )}
        </div>
      )}

      {/* TAB 3: STRATEGIES (2-column cards + Add Strategy form) */}
      {tab === "strategies" && (
        <div className="view-stack">
          <div className="panel">
            <div className="panel-head">
              <h3 className="panel-title">Path Strategies &amp; Rotation Patterns</h3>
              {canDecide && (
                <button className="btn btn-primary btn-sm" onClick={() => setShowAddStrategy((v) => !v)}>
                  <Plus size={14} /> {showAddStrategy ? "Close form" : "Add Strategy"}
                </button>
              )}
            </div>

            {showAddStrategy && canDecide && (
              <div className="view-stack" style={{ marginTop: 12, paddingTop: 12, borderTop: "1px solid var(--border-subtle)" }}>
                <div className="egress-form-grid">
                  <label className="egress-field">
                    <span className="small muted">Strategy name</span>
                    <input className="input" placeholder="e.g. Quiet scan rotation" value={stratName} onChange={(e) => setStratName(e.target.value)} />
                  </label>
                  <label className="egress-field">
                    <span className="small muted">Mode</span>
                    <select className="select" value={stratMode} onChange={(e) => setStratMode(e.target.value as StrategyMode)}>
                      {ALL_STRATEGY_MODES.map((m) => <option key={m} value={m}>{m}</option>)}
                    </select>
                  </label>
                  {(stratMode === "round-robin" || stratMode === "timed-rotate") && (
                    <label className="egress-field">
                      <span className="small muted">Rotate after ({stratMode === "round-robin" ? "requests" : "seconds"})</span>
                      <input className="input mono" value={stratRotateAfter} onChange={(e) => setStratRotateAfter(e.target.value)} />
                    </label>
                  )}
                </div>
                <div className="egress-field">
                  <span className="small muted">Select paths in order</span>
                  <div className="egress-pool">
                    {state.paths.map((p) => {
                      const picked = stratPaths.includes(p.id);
                      return (
                        <button
                          key={p.id}
                          type="button"
                          className={`btn btn-sm ${picked ? "btn-primary" : "btn-ghost"}`}
                          onClick={() => setStratPaths((prev) => (picked ? prev.filter((x) => x !== p.id) : [...prev, p.id]))}
                        >
                          {p.label} ({p.type})
                        </button>
                      );
                    })}
                  </div>
                </div>
                <div className="form-row">
                  <button className="btn btn-primary btn-sm" disabled={busy || !stratName.trim() || stratPaths.length === 0} onClick={() => void handleAddStrategy()}>
                    Save strategy
                  </button>
                </div>
              </div>
            )}
          </div>

          {state.strategies.length === 0 ? (
            <div className="panel"><Empty>No strategies configured.</Empty></div>
          ) : (
            <div className="egress-cards-2">
              {state.strategies.map((s) => {
                const activeIdx = s.paths.length > 0 ? (strategyActiveIdx[s.id] ?? 0) % s.paths.length : 0;
                return (
                  <article key={s.id} className="egress-card">
                    <div className="view-stack">
                      <div className="egress-node-row">
                        <strong>{s.name}</strong>
                        {canDecide ? (
                          <select
                            className="select mono"
                            aria-label={`Mode for ${s.name}`}
                            value={s.mode}
                            disabled={busy}
                            onChange={(e) => void handleUpdateStrategy(s.id, { mode: e.target.value as StrategyMode })}
                          >
                            {ALL_STRATEGY_MODES.map((m) => (
                              <option key={m} value={m}>{m}</option>
                            ))}
                          </select>
                        ) : (
                          <span className="pill pill-primary pill-xs mono">{s.mode}</span>
                        )}
                      </div>
                      <div className="small muted mono">
                        Pool ({s.rotateAfter ? `rotate every ${s.rotateAfter}` : "static"})
                      </div>
                      <div className="egress-pool">
                        {s.paths.map((pid, idx) => (
                          <span key={`${pid}-${idx}`} className={`egress-pool-chip ${idx === activeIdx ? "active" : ""}`}>
                            {idx + 1}. {pathMap.get(pid)?.label || pid}
                            {canDecide && s.paths.length > 1 && (
                              <button
                                type="button"
                                className="btn btn-ghost btn-sm"
                                style={{ padding: "0 4px", marginLeft: 4 }}
                                disabled={busy}
                                aria-label={`Remove ${pathMap.get(pid)?.label || pid} from ${s.name}`}
                                onClick={() => void handleUpdateStrategy(s.id, { paths: s.paths.filter((_, i) => i !== idx) })}
                              >
                                x
                              </button>
                            )}
                          </span>
                        ))}
                        {canDecide && state.paths.some((p) => !s.paths.includes(p.id)) && (
                          <select
                            className="select mono"
                            aria-label={`Add path to ${s.name}`}
                            value=""
                            disabled={busy}
                            onChange={(e) => {
                              if (e.target.value) void handleAddPathToStrategy(s.id, e.target.value);
                            }}
                          >
                            <option value="">+ Add path...</option>
                            {state.paths
                              .filter((p) => !s.paths.includes(p.id))
                              .map((p) => (
                                <option key={p.id} value={p.id}>{p.label} ({p.type})</option>
                              ))}
                          </select>
                        )}
                      </div>
                    </div>
                    <div className="egress-card-foot">
                      <span className="small muted mono">
                        {state.bindings.filter((b) => b.strategyId === s.id).length} service(s) bound
                      </span>
                      {canDecide && (
                        <button className="btn btn-ghost btn-sm" disabled={busy} onClick={() => void handleRemoveStrategy(s)} aria-label={`Delete ${s.name}`}>
                          <Trash2 size={14} />
                        </button>
                      )}
                    </div>
                  </article>
                );
              })}
            </div>
          )}
        </div>
      )}

      {/* TAB 4: BINDINGS (Inline strategy selector + add binding) */}
      {tab === "bindings" && (
        <div className="panel">
          <div className="panel-head">
            <h3 className="panel-title">Service-to-Strategy Bindings</h3>
            <span className="small muted mono">* = default fallback for unbound cgroups</span>
          </div>

          {canDecide && state.strategies.length > 0 && (
            <div className="form-row" style={{ marginBottom: 12 }}>
              <select className="select" value={bindService} onChange={(e) => setBindService(e.target.value as ServiceName)} aria-label="Service">
                {ALL_SERVICES.map((svc) => <option key={svc} value={svc}>{svc === "*" ? "* (default)" : svc}</option>)}
              </select>
              <select className="select" value={bindStrategyId || state.strategies[0]?.id || ""} onChange={(e) => setBindStrategyId(e.target.value)} aria-label="Strategy">
                {state.strategies.map((s) => <option key={s.id} value={s.id}>{s.name} ({s.mode})</option>)}
              </select>
              <button
                className="btn btn-primary btn-sm"
                disabled={busy}
                onClick={() => void handleSetBinding(bindService, bindStrategyId || state.strategies[0].id)}
              >
                Bind service
              </button>
            </div>
          )}

          {state.bindings.length === 0 ? (
            <Empty>No service bindings configured.</Empty>
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr><th>Service</th><th>cgroup classid</th><th>Assigned strategy</th><th>Current active path</th><th>Exit IP</th>{canDecide && <th></th>}</tr>
                </thead>
                <tbody>
                  {state.bindings.map((b) => {
                    const strat = stratMap.get(b.strategyId);
                    const activeId = state.activePaths[b.service];
                    const activePath = (activeId ? pathMap.get(activeId) : undefined) ?? (strat ? activePathForStrategy(strat) : undefined);
                    return (
                      <tr key={b.service}>
                        <td className="mono"><strong>{b.service}</strong></td>
                        <td className="mono small muted">{CGROUP_HEX[b.service] ?? "default"}</td>
                        <td>
                          {canDecide ? (
                            <select
                              className="select"
                              aria-label={`Strategy for ${b.service}`}
                              value={b.strategyId}
                              disabled={busy}
                              onChange={(e) => void handleSetBinding(b.service, e.target.value)}
                            >
                              {state.strategies.map((s) => (
                                <option key={s.id} value={s.id}>{s.name} ({s.mode})</option>
                              ))}
                            </select>
                          ) : (
                            <span>{strat?.name || b.strategyId}</span>
                          )}
                        </td>
                        <td className="mono small">
                          {activePath ? (
                            <span style={{ color: "var(--accent-emerald)" }}>
                              {activePath.label} ({pathListenerLabel(activePath)})
                            </span>
                          ) : (
                            <span className="muted">(rotation pending)</span>
                          )}
                        </td>
                        <td className="mono small" style={{ color: "var(--accent-cyan)" }}>
                          {activePath?.exitIp || activePath?.healthCheck?.target || "-"}
                        </td>
                        {canDecide && (
                          <td>
                            <button className="btn btn-ghost btn-sm" disabled={busy} onClick={() => void handleRemoveBinding(b.service)} aria-label={`Remove ${b.service}`}>
                              <Trash2 size={14} />
                            </button>
                          </td>
                        )}
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* TAB 5: POLICY PREVIEW */}
      {tab === "preview" && (
        <div className="panel">
          <div className="panel-head">
            <h3 className="panel-title">Generated nftables &amp; Compose Overlay</h3>
            <button className="btn btn-ghost btn-sm" onClick={() => void loadPreview()}>
              <RefreshCw size={14} /> Refresh preview
            </button>
          </div>
          {preview ? (
            <div className="view-stack">
              {preview.unsigned && (
                <div className="egress-warn-banner">
                  <div>
                    <AlertTriangle size={14} />{" "}
                    <strong>Unsigned changes:</strong> revision {preview.revision} (last signed: {preview.signedRevision}). Review and approve on the Sign-off tab.
                  </div>
                  <button className="btn btn-sm" onClick={() => switchTab("signoff")}>Go to Sign-off</button>
                </div>
              )}
              <div>
                <div className="small muted" style={{ marginBottom: 6 }}>nftables rules (revision {preview.revision})</div>
                <pre className="code-block">{preview.nftRules}</pre>
              </div>
              {preview.composeOverlay && (
                <div>
                  <div className="small muted" style={{ marginBottom: 6 }}>Compose overlay</div>
                  <pre className="code-block">{preview.composeOverlay}</pre>
                </div>
              )}
            </div>
          ) : (
            <div className="small muted">Loading preview...</div>
          )}
        </div>
      )}

      {/* TAB 6: SIGN-OFF */}
      {tab === "signoff" && (
        <div className="panel">
          <div className="panel-head">
            <h3 className="panel-title"><Shield size={15} /> Egress Policy Sign-off</h3>
            <button className="btn btn-ghost btn-sm" onClick={() => void loadDiff()}>
              <RefreshCw size={14} /> Refresh diff
            </button>
          </div>
          <div className="notice">
            <Info size={13} /> Egress routing changes are included in the signed nftables policy bundle. An approver must sign off the differential roll-up below before changes take effect.
          </div>

          {!diff ? (
            <div className="small muted">Loading diff...</div>
          ) : !diff.hasChanges ? (
            <div className="notice">
              <CheckCircle size={15} style={{ color: "var(--accent-emerald)" }} />
              No unsigned changes. All egress routing is signed at revision {diff.revisionBefore}.
            </div>
          ) : (
            <div className="view-stack">
              <div className="egress-warn-banner">
                <div>
                  <AlertTriangle size={14} /> Changes pending sign-off: revision {diff.revisionBefore} -&gt; {diff.revisionAfter}
                </div>
              </div>
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr><th>Change</th><th>Details</th></tr>
                  </thead>
                  <tbody>
                    {diff.addedPaths.map((p) => (
                      <tr key={`+p-${p.id}`} className="row-added">
                        <td><span className="pill pill-emerald pill-xs">+ Path</span></td>
                        <td>{p.label} ({p.type})</td>
                      </tr>
                    ))}
                    {diff.removedPaths.map((p) => (
                      <tr key={`-p-${p.id}`} className="row-removed">
                        <td><span className="pill pill-red pill-xs">- Path</span></td>
                        <td>{p.label} ({p.type})</td>
                      </tr>
                    ))}
                    {diff.addedBindings.map((b) => (
                      <tr key={`+b-${b.service}`} className="row-added">
                        <td><span className="pill pill-emerald pill-xs">+ Binding</span></td>
                        <td className="mono">{b.service} -&gt; strategy {stratMap.get(b.strategyId)?.name || b.strategyId}</td>
                      </tr>
                    ))}
                    {diff.removedBindings.map((b) => (
                      <tr key={`-b-${b.service}`} className="row-removed">
                        <td><span className="pill pill-red pill-xs">- Binding</span></td>
                        <td className="mono">{b.service} -&gt; strategy {b.strategyId}</td>
                      </tr>
                    ))}
                    {diff.strategyChanges.map((change, idx) => (
                      <tr key={`s-${idx}`} className="row-amber">
                        <td><span className="pill pill-amber pill-xs">~ Strategy</span></td>
                        <td>{change}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              {canDecide && (
                <div className="form-row">
                  <button className="btn btn-primary" disabled={busy} onClick={() => void handleSignoff()}>
                    <Shield size={15} /> {busy ? "Signing..." : `Sign off revision ${diff.revisionAfter}`}
                  </button>
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* Slide-over Inspector Drawer (480px): Generated nftables & Compose Overlay */}
      {drawerOpen && (
        <div
          className="egress-drawer-backdrop"
          onClick={(e) => {
            if (e.target === e.currentTarget) setDrawerOpen(false);
          }}
        >
          <aside className="egress-drawer" aria-label="Generated IaC and nftables inspector">
            <div className="panel-head" style={{ paddingBottom: 10, borderBottom: "1px solid var(--border-subtle)" }}>
              <div>
                <h3 className="panel-title">Generated IaC &amp; nftables</h3>
                <div className="mono small muted">deploy/fleet/shared/egress/egress-cgroups.nft</div>
              </div>
              <button className="btn btn-ghost btn-sm" aria-label="Close inspector" onClick={() => setDrawerOpen(false)}>
                <X size={15} />
              </button>
            </div>
            <div>
              <div className="small mono" style={{ color: "var(--accent-primary-soft)", marginBottom: 6 }}>
                PER-CGROUP NFTABLES OUTPUT CHAIN
              </div>
              <pre className="code-block">{preview?.nftRules ?? "Loading nftables rules..."}</pre>
            </div>
            <div>
              <div className="small mono" style={{ color: "var(--accent-cyan)", marginBottom: 6 }}>
                COMPOSE.EGRESS-PATHS.YML (REDSOCKS SIDECARS)
              </div>
              <pre className="code-block">{preview?.composeOverlay || "# No redsocks sidecars required for current paths."}</pre>
            </div>
          </aside>
        </div>
      )}
    </section>
  );
}
