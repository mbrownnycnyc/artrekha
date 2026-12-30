import crypto from "node:crypto";
import type {
  EgressPath,
  EgressPathType,
  EgressRouterState,
  EgressSignedSnapshot,
  PathStrategy,
  ServiceBinding,
  ServiceName,
  StrategyMode,
} from "../types.js";

// ---------------------------------------------------------------------------
// Defaults
// ---------------------------------------------------------------------------

export function emptyEgressState(): EgressRouterState {
  return {
    paths: [],
    strategies: [],
    bindings: [],
    activePaths: {},
    revision: 0,
    updatedAt: new Date().toISOString(),
    updatedBy: "system",
    signedRevision: 0,
    signedSnapshot: null,
  };
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

const VALID_PATH_TYPES: EgressPathType[] = ["direct", "vpn", "tor", "i2p", "lokinet", "mixnet", "socks-proxy"];
const VALID_STRATEGY_MODES: StrategyMode[] = ["single", "round-robin", "waterfall", "random", "timed-rotate"];
const VALID_SERVICES: ServiceName[] = [
  "nmap", "nuclei", "bbot", "spiderfoot", "curl", "httpx", "ffuf", "gobuster", "artex", "hexstrike", "*",
];
export const EGRESS_TOOL_NAMES: string[] = VALID_SERVICES.filter(s => s !== "*" && s !== "artex" && s !== "hexstrike");

// Tools that do NOT work through SOCKS5 (no native support, proxychains adds latency).
const SOCKS_INCOMPATIBLE: Set<ServiceName> = new Set(["nmap"]);

export interface PathValidationResult {
  ok: boolean;
  errors: string[];
  warnings: string[];
}

export function validatePath(raw: unknown): PathValidationResult {
  const errors: string[] = [];
  const warnings: string[] = [];
  const r = (raw ?? {}) as Partial<EgressPath>;

  if (!r.label || typeof r.label !== "string" || r.label.trim().length === 0) {
    errors.push("label is required");
  }
  if (!r.type || !VALID_PATH_TYPES.includes(r.type)) {
    errors.push(`type must be one of: ${VALID_PATH_TYPES.join(", ")}`);
  }
  if (r.type === "tor") {
    if (!r.tor?.socksPort) errors.push("tor.socksPort is required");
    if (r.tor?.exitCountry) warnings.push("Pinning a TOR exit country reduces the anonymity set");
  }
  if (r.type === "vpn" && !r.vpn?.wireguardConfig) {
    errors.push("vpn.wireguardConfig is required");
  }
  if (r.type === "socks-proxy" && (!r.socks?.host || !r.socks?.port)) {
    errors.push("socks.host and socks.port are required");
  }
  if (r.type === "i2p") {
    if (!r.i2p?.socksPort) errors.push("i2p.socksPort is required");
    warnings.push(
      "I2P outproxies for clearnet are limited and unreliable. Best for reaching .i2p eepsites " +
      "or when you need a different anonymity fingerprint than TOR."
    );
  }
  if (r.type === "lokinet") {
    if (!r.lokinet?.mode) errors.push("lokinet.mode is required (socks or tun)");
    if (r.lokinet?.mode === "tun") {
      warnings.push(
        "Lokinet tun mode creates a virtual interface: all tools work natively (including nmap) " +
        "without SOCKS5. The cell gateway needs NET_ADMIN and the lokinet daemon running."
      );
    }
  }
  if (r.type === "mixnet") {
    if (!r.mixnet?.nymClientAddr) errors.push("mixnet.nymClientAddr is required");
    warnings.push(
      "Nym mixnet adds 200-500ms latency per packet. Valuable for C2 and attack launch " +
      "(timing decorrelation defeats beacon fingerprinting) but NOT for high-volume scanning."
    );
  }
  if (!r.healthCheck?.target) errors.push("healthCheck.target is required");

  return { ok: errors.length === 0, errors, warnings };
}

export function validateStrategy(raw: unknown, knownPathIds: Set<string>): { ok: boolean; errors: string[] } {
  const errors: string[] = [];
  const r = (raw ?? {}) as Partial<PathStrategy>;

  if (!r.name || typeof r.name !== "string") errors.push("name is required");
  if (!r.mode || !VALID_STRATEGY_MODES.includes(r.mode)) {
    errors.push(`mode must be one of: ${VALID_STRATEGY_MODES.join(", ")}`);
  }
  if (!Array.isArray(r.paths) || r.paths.length === 0) {
    errors.push("paths must be a non-empty array of path IDs");
  } else {
    for (const pid of r.paths) {
      if (!knownPathIds.has(pid)) errors.push(`path '${pid}' does not exist`);
    }
  }
  if ((r.mode === "round-robin" || r.mode === "timed-rotate") && (!r.rotateAfter || r.rotateAfter < 1)) {
    errors.push("rotateAfter is required for round-robin and timed-rotate modes");
  }

  return { ok: errors.length === 0, errors };
}

export function validateBinding(raw: unknown, knownStrategyIds: Set<string>): { ok: boolean; errors: string[] } {
  const errors: string[] = [];
  const r = (raw ?? {}) as Partial<ServiceBinding>;

  if (!r.service || !VALID_SERVICES.includes(r.service)) {
    errors.push(`service must be one of: ${VALID_SERVICES.join(", ")}`);
  }
  if (!r.strategyId || !knownStrategyIds.has(r.strategyId)) {
    errors.push(`strategyId '${r.strategyId}' does not exist`);
  }

  return { ok: errors.length === 0, errors };
}

/** Check if a binding creates a compatibility warning (e.g. nmap through mixnet). */
export function bindingWarnings(
  service: ServiceName,
  strategy: PathStrategy,
  paths: EgressPath[]
): string[] {
  const warnings: string[] = [];
  if (SOCKS_INCOMPATIBLE.has(service)) {
    const pathMap = new Map(paths.map((p) => [p.id, p]));
    const SOCKS_TYPES = new Set(["tor", "i2p", "mixnet", "socks-proxy"]);
    for (const pid of strategy.paths) {
      const pathObj = pathMap.get(pid);
      if (!pathObj) continue;
      // Lokinet tun mode uses a virtual interface, so nmap works natively.
      if (pathObj.type === "lokinet" && pathObj.lokinet?.mode === "tun") continue;
      if (SOCKS_TYPES.has(pathObj.type)) {
        warnings.push(
          `${service} does not natively support SOCKS5; routing through ${pathObj.label} (${pathObj.type}) ` +
          `requires proxychains and may break UDP scans or add significant latency.`
        );
      }
    }
  }
  return warnings;
}

// ---------------------------------------------------------------------------
// CRUD helpers (pure, return new state)
// ---------------------------------------------------------------------------

export function addPath(state: EgressRouterState, raw: unknown, actor: string): {
  ok: true; state: EgressRouterState; path: EgressPath; warnings: string[];
} | { ok: false; errors: string[]; warnings: string[] } {
  const validation = validatePath(raw);
  if (!validation.ok) return { ok: false, errors: validation.errors, warnings: validation.warnings };

  const r = raw as Partial<EgressPath>;
  const pathObj: EgressPath = {
    id: crypto.randomUUID().slice(0, 8),
    type: r.type!,
    label: r.label!.trim(),
    vpn: r.vpn,
    tor: r.tor,
    socks: r.socks,
    i2p: r.i2p,
    lokinet: r.lokinet,
    mixnet: r.mixnet,
    healthCheck: r.healthCheck ?? { method: "tcp", target: "1.1.1.1:443", intervalSec: 60 },
    healthy: false,
    lastHealthAt: null,
    redsocksPort: 12345 + state.paths.length + 1,
  };

  return {
    ok: true,
    state: {
      ...state,
      paths: [...state.paths, pathObj],
      revision: state.revision + 1,
      updatedAt: new Date().toISOString(),
      updatedBy: actor,
    },
    path: pathObj,
    warnings: validation.warnings,
  };
}

export function removePath(state: EgressRouterState, pathId: string, actor: string): EgressRouterState {
  return {
    ...state,
    paths: state.paths.filter((p) => p.id !== pathId),
    // Remove the path from any strategies that reference it.
    strategies: state.strategies.map((s) => ({
      ...s,
      paths: s.paths.filter((pid) => pid !== pathId),
    })).filter((s) => s.paths.length > 0),
    revision: state.revision + 1,
    updatedAt: new Date().toISOString(),
    updatedBy: actor,
  };
}

export function addStrategy(state: EgressRouterState, raw: unknown, actor: string): {
  ok: true; state: EgressRouterState; strategy: PathStrategy;
} | { ok: false; errors: string[] } {
  const knownPathIds = new Set(state.paths.map((p) => p.id));
  const validation = validateStrategy(raw, knownPathIds);
  if (!validation.ok) return { ok: false, errors: validation.errors };

  const r = raw as Partial<PathStrategy>;
  const stratObj: PathStrategy = {
    id: crypto.randomUUID().slice(0, 8),
    name: r.name!.trim(),
    mode: r.mode!,
    paths: r.paths!,
    rotateAfter: r.rotateAfter,
  };

  return {
    ok: true,
    state: {
      ...state,
      strategies: [...state.strategies, stratObj],
      revision: state.revision + 1,
      updatedAt: new Date().toISOString(),
      updatedBy: actor,
    },
    strategy: stratObj,
  };
}

export function updateStrategy(state: EgressRouterState, strategyId: string, raw: unknown, actor: string): {
  ok: true; state: EgressRouterState; strategy: PathStrategy;
} | { ok: false; notFound?: boolean; errors: string[] } {
  const existing = state.strategies.find((s) => s.id === strategyId);
  if (!existing) {
    return { ok: false, notFound: true, errors: [`strategy '${strategyId}' does not exist`] };
  }

  const r = (raw ?? {}) as Partial<PathStrategy>;
  const nextMode = r.mode ?? existing.mode;
  const needsRotateAfter = nextMode === "round-robin" || nextMode === "timed-rotate";
  const merged = {
    name: r.name !== undefined ? r.name : existing.name,
    mode: nextMode,
    paths: r.paths !== undefined ? r.paths : existing.paths,
    rotateAfter: r.rotateAfter !== undefined
      ? r.rotateAfter
      : (needsRotateAfter ? (existing.rotateAfter ?? 30) : undefined),
  };

  const knownPathIds = new Set(state.paths.map((p) => p.id));
  const validation = validateStrategy(merged, knownPathIds);
  if (!validation.ok) return { ok: false, errors: validation.errors };

  const updated: PathStrategy = {
    id: existing.id,
    name: merged.name.trim(),
    mode: merged.mode,
    paths: merged.paths,
    rotateAfter: merged.rotateAfter,
  };

  return {
    ok: true,
    state: {
      ...state,
      strategies: state.strategies.map((s) => (s.id === strategyId ? updated : s)),
      revision: state.revision + 1,
      updatedAt: new Date().toISOString(),
      updatedBy: actor,
    },
    strategy: updated,
  };
}

export function removeStrategy(state: EgressRouterState, strategyId: string, actor: string): EgressRouterState {
  return {
    ...state,
    strategies: state.strategies.filter((s) => s.id !== strategyId),
    bindings: state.bindings.filter((b) => b.strategyId !== strategyId),
    revision: state.revision + 1,
    updatedAt: new Date().toISOString(),
    updatedBy: actor,
  };
}

export function setBinding(state: EgressRouterState, raw: unknown, actor: string): {
  ok: true; state: EgressRouterState; warnings: string[];
} | { ok: false; errors: string[] } {
  const knownStrategyIds = new Set(state.strategies.map((s) => s.id));
  const validation = validateBinding(raw, knownStrategyIds);
  if (!validation.ok) return { ok: false, errors: validation.errors };

  const r = raw as ServiceBinding;
  const warnings: string[] = [];
  const strategy = state.strategies.find((s) => s.id === r.strategyId);
  if (strategy) {
    warnings.push(...bindingWarnings(r.service, strategy, state.paths));
  }

  // Replace existing binding for this service, or add new.
  const existing = state.bindings.filter((b) => b.service !== r.service);

  return {
    ok: true,
    state: {
      ...state,
      bindings: [...existing, { service: r.service, strategyId: r.strategyId }],
      revision: state.revision + 1,
      updatedAt: new Date().toISOString(),
      updatedBy: actor,
    },
    warnings,
  };
}

export function removeBinding(state: EgressRouterState, service: ServiceName, actor: string): EgressRouterState {
  return {
    ...state,
    bindings: state.bindings.filter((b) => b.service !== service),
    revision: state.revision + 1,
    updatedAt: new Date().toISOString(),
    updatedBy: actor,
  };
}

// ---------------------------------------------------------------------------
// nftables rule generation for per-service routing
// ---------------------------------------------------------------------------

// cgroup v2 classid mapping: each tool runs in its own cgroup slice.
// The cell gateway's nftables uses `meta cgroup` to match.
const CGROUP_CLASSID: Record<string, number> = {
  nmap: 0x10001,
  nuclei: 0x10002,
  bbot: 0x10003,
  spiderfoot: 0x10004,
  curl: 0x10005,
  httpx: 0x10006,
  ffuf: 0x10007,
  gobuster: 0x10008,
  artex: 0x10009,
  hexstrike: 0x1000a,
};

/** Generate the nftables rules for per-service egress routing. */
export function renderEgressNftRules(state: EgressRouterState): string {
  if (state.paths.length === 0 || state.bindings.length === 0) {
    return "# No egress paths configured; all traffic uses the default route.\n";
  }

  const lines: string[] = [
    "# Egress Router: per-service path routing (auto-generated, revision " + state.revision + ")",
    "# Each tool's cgroup classid is redirected to its assigned redsocks port.",
    "# Changes require re-signing the nftables policy.",
    "",
    "table inet artrekha_egress {",
    "  chain egress_route {",
    "    type nat hook output priority -100; policy accept;",
    "",
  ];

  const pathMap = new Map(state.paths.map((p) => [p.id, p]));
  const stratMap = new Map(state.strategies.map((s) => [s.id, s]));

  // Find the default (* wildcard) binding.
  const defaultBinding = state.bindings.find((b) => b.service === "*");

  for (const binding of state.bindings) {
    if (binding.service === "*") continue; // handled last
    const classid = CGROUP_CLASSID[binding.service];
    if (!classid) continue;

    const strategy = stratMap.get(binding.strategyId);
    if (!strategy || strategy.paths.length === 0) continue;

    // For the initial policy, use the first path in the strategy.
    // The egress-rotator sidecar handles runtime rotation.
    const activePath = pathMap.get(strategy.paths[0]);
    if (!activePath) continue;

    if (activePath.type === "direct") {
      lines.push(`    # ${binding.service} -> direct (no redirect)`);
      lines.push(`    meta cgroup ${classid} accept`);
    } else if (activePath.type === "lokinet" && activePath.lokinet?.mode === "tun") {
      // Lokinet tun mode: route via the lokinet virtual interface, no redsocks.
      lines.push(`    # ${binding.service} -> ${activePath.label} (lokinet tun)`);
      lines.push(`    meta cgroup ${classid} meta oifname "lokitun0" accept`);
    } else if (activePath.redsocksPort) {
      lines.push(`    # ${binding.service} -> ${activePath.label} (${activePath.type})`);
      lines.push(`    meta cgroup ${classid} tcp dport != { 12345-12399 } redirect to :${activePath.redsocksPort}`);
    }
    lines.push("");
  }

  // Default binding for unmatched services.
  if (defaultBinding) {
    const strategy = stratMap.get(defaultBinding.strategyId);
    const activePath = strategy ? pathMap.get(strategy.paths[0]) : null;
    if (activePath && activePath.type !== "direct" && activePath.redsocksPort) {
      lines.push(`    # default (*) -> ${activePath.label} (${activePath.type})`);
      lines.push(`    tcp dport != { 12345-12399 } redirect to :${activePath.redsocksPort}`);
    } else {
      lines.push("    # default (*) -> direct");
    }
  }

  lines.push("  }", "}", "");
  return lines.join("\n");
}

/** Generate the compose overlay for redsocks instances. */
export function renderEgressComposeOverlay(state: EgressRouterState): string {
  if (state.paths.length === 0) return "";

  const entries: string[] = [];

  for (const pathObj of state.paths) {
    if (pathObj.type === "direct") continue;

    let proxyServer = "";
    let proxyPort = "1080";
    let proxyType = "socks5";

    if (pathObj.type === "tor" && pathObj.tor) {
      proxyServer = "127.0.0.1";
      proxyPort = String(pathObj.tor.socksPort);
      proxyType = "socks5";
    } else if (pathObj.type === "socks-proxy" && pathObj.socks) {
      proxyServer = pathObj.socks.host;
      proxyPort = String(pathObj.socks.port);
      proxyType = "socks5";
    } else if (pathObj.type === "vpn" && pathObj.vpn) {
      proxyServer = "127.0.0.1";
      proxyPort = "1081";
      proxyType = "socks5";
    } else if (pathObj.type === "i2p" && pathObj.i2p) {
      proxyServer = "127.0.0.1";
      proxyPort = String(pathObj.i2p.socksPort);
      proxyType = "socks5";
    } else if (pathObj.type === "lokinet" && pathObj.lokinet) {
      if (pathObj.lokinet.mode === "tun") continue;
      proxyServer = "127.0.0.1";
      proxyPort = "1190";
      proxyType = "socks5";
    } else if (pathObj.type === "mixnet" && pathObj.mixnet) {
      proxyServer = pathObj.mixnet.nymClientAddr.split(":")[0] || "127.0.0.1";
      proxyPort = pathObj.mixnet.nymClientAddr.split(":")[1] || "1080";
      proxyType = "socks5";
    } else {
      continue;
    }

    entries.push(
      `  egress-${pathObj.id}:`,
      `    image: ncarlier/redsocks:latest`,
      `    network_mode: "service:cell-gateway"`,
      `    depends_on:`,
      `      cell-gateway:`,
      `        condition: service_healthy`,
      `    cap_drop: [ALL]`,
      `    read_only: true`,
      `    mem_limit: 64m`,
      `    cpus: "0.25"`,
      `    security_opt:`,
      `      - "no-new-privileges:true"`,
      `    restart: unless-stopped`,
      `    environment:`,
      `      PROXY_SERVER: "${proxyServer}"`,
      `      PROXY_PORT: "${proxyPort}"`,
      `      PROXY_TYPE: "${proxyType}"`,
      `      LOCAL_PORT: "${pathObj.redsocksPort}"`,
      "",
    );
  }

  if (entries.length === 0 && state.bindings.length === 0) return "";

  if (state.strategies.some((s) => s.mode !== "single")) {
    entries.push(
      `  egress-rotator:`,
      `    image: node:20-alpine`,
      `    network_mode: "service:cell-gateway"`,
      `    depends_on:`,
      `      cell-gateway:`,
      `        condition: service_healthy`,
      `    command: ["node", "/app/egress-rotator/rotator.mjs"]`,
      `    volumes:`,
      `      - ./egress-rotator:/app/egress-rotator:ro`,
      `    cap_drop: [ALL]`,
      `    cap_add: [NET_ADMIN]`,
      `    read_only: true`,
      `    mem_limit: 64m`,
      `    cpus: "0.25"`,
      `    security_opt:`,
      `      - "no-new-privileges:true"`,
      `    restart: unless-stopped`,
      `    environment:`,
      `      EGRESS_STATE_FILE: "/etc/artrekha/egress/state.json"`,
      `      ROTATE_INTERVAL_SEC: "5"`,
      "",
    );
  }

  const header = [
    "# Egress Router: redsocks + cgroup overlay (auto-generated, revision " + state.revision + ")",
    "",
    "services:",
    "  # cgroup v2 volume mount for per-tool egress routing (meta cgroup classid matching).",
    "  # The ARTEX tool launcher (egress-cgroup-launch.sh) creates sub-cgroups and sets classid.",
    "  artex:",
    "    volumes:",
    "      - /sys/fs/cgroup:/sys/fs/cgroup:rw",
  ];
  return [...header, "", ...entries].join("\n");
}

/** Sign off the current egress state: stamps the revision and saves a snapshot. */
export function signOffEgressState(state: EgressRouterState, actor: string): EgressRouterState {
  const snapshot: EgressSignedSnapshot = {
    revision: state.revision,
    paths: structuredClone(state.paths),
    strategies: structuredClone(state.strategies),
    bindings: structuredClone(state.bindings),
    signedAt: new Date().toISOString(),
    signedBy: actor,
    nftRules: renderEgressNftRules(state),
    composeOverlay: renderEgressComposeOverlay(state),
  };
  return {
    ...state,
    signedRevision: state.revision,
    signedSnapshot: snapshot,
  };
}

/** True when there are unsigned changes since the last sign-off. */
export function hasUnsignedChanges(state: EgressRouterState): boolean {
  return state.revision > state.signedRevision;
}

export interface EgressDiff {
  addedPaths: EgressPath[];
  removedPaths: EgressPath[];
  addedBindings: ServiceBinding[];
  removedBindings: ServiceBinding[];
  strategyChanges: string[];
  revisionBefore: number;
  revisionAfter: number;
  hasChanges: boolean;
}

/** Compute a diff between the last signed snapshot and the current state. */
export function diffEgressStates(before: EgressRouterState, after: EgressRouterState): EgressDiff {
  const beforePaths = before.signedSnapshot?.paths ?? before.paths;
  const afterPaths = after.paths;
  const beforeBindings = before.signedSnapshot?.bindings ?? before.bindings;
  const afterBindings = after.bindings;
  const beforeStrategies = before.signedSnapshot?.strategies ?? before.strategies;
  const afterStrategies = after.strategies;

  const beforePathIds = new Set(beforePaths.map((p) => p.id));
  const afterPathIds = new Set(afterPaths.map((p) => p.id));
  const beforeBindingKeys = new Set(beforeBindings.map((b) => `${b.service}:${b.strategyId}`));
  const afterBindingKeys = new Set(afterBindings.map((b) => `${b.service}:${b.strategyId}`));

  // Deep-diff strategies: detect renamed, repathed, or remode'd strategies
  const strategyChanges: string[] = [];
  const beforeStratMap = new Map(beforeStrategies.map((s) => [s.id, s]));
  const afterStratMap = new Map(afterStrategies.map((s) => [s.id, s]));
  for (const [sid, afterStrat] of afterStratMap) {
    const beforeStrat = beforeStratMap.get(sid);
    if (!beforeStrat) {
      strategyChanges.push(`+ Added strategy '${afterStrat.name}' (${afterStrat.mode})`);
    } else {
      if (beforeStrat.name !== afterStrat.name) {
        strategyChanges.push(`~ Strategy '${beforeStrat.name}' renamed to '${afterStrat.name}'`);
      }
      if (beforeStrat.mode !== afterStrat.mode) {
        strategyChanges.push(`~ Strategy '${afterStrat.name}' mode changed: ${beforeStrat.mode} -> ${afterStrat.mode}`);
      }
      const bPaths = beforeStrat.paths.join(",");
      const aPaths = afterStrat.paths.join(",");
      if (bPaths !== aPaths) {
        strategyChanges.push(`~ Strategy '${afterStrat.name}' paths changed`);
      }
      if (beforeStrat.rotateAfter !== afterStrat.rotateAfter) {
        strategyChanges.push(`~ Strategy '${afterStrat.name}' rotation interval: ${beforeStrat.rotateAfter ?? "none"} -> ${afterStrat.rotateAfter ?? "none"}`);
      }
    }
  }
  for (const [sid, beforeStrat] of beforeStratMap) {
    if (!afterStratMap.has(sid)) {
      strategyChanges.push(`- Removed strategy '${beforeStrat.name}'`);
    }
  }

  const addedPaths = afterPaths.filter((p) => !beforePathIds.has(p.id));
  const removedPaths = beforePaths.filter((p) => !afterPathIds.has(p.id));
  const addedBindings = afterBindings.filter((b) => !beforeBindingKeys.has(`${b.service}:${b.strategyId}`));
  const removedBindings = beforeBindings.filter((b) => !afterBindingKeys.has(`${b.service}:${b.strategyId}`));

  const hasChanges = addedPaths.length > 0 || removedPaths.length > 0 ||
    addedBindings.length > 0 || removedBindings.length > 0 || strategyChanges.length > 0;

  return {
    addedPaths,
    removedPaths,
    addedBindings,
    removedBindings,
    strategyChanges,
    revisionBefore: before.signedRevision,
    revisionAfter: after.revision,
    hasChanges,
  };
}
