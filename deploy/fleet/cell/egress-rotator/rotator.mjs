#!/usr/bin/env node
/**
 * ARTREKHA egress-rotator runtime sidecar.
 * Probes redsocks / tunnel endpoints and atomically swaps nftables cgroup rules
 * inside the cell network namespace according to active PathStrategy policies.
 */
import { execFile } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { promisify } from "node:util";
import { pathToFileURL } from "node:url";

const execFileAsync = promisify(execFile);

export const CGROUP_CLASSID = Object.freeze({
  nmap: 0x10001,
  nuclei: 0x10002,
  bbot: 0x10003,
  spiderfoot: 0x10004,
  curl: 0x10005,
  httpx: 0x10006,
  ffuf: 0x10007,
  gobuster: 0x10008,
  artex: 0x10009,
});

/**
 * Select the active egress path for a strategy across healthy candidates.
 * @param {{ id?: string; mode: string; paths: string[]; rotateAfter?: number }} strategy
 * @param {Array<{ id: string; type: string; label?: string; redsocksPort?: number; healthy?: boolean; lokinet?: { mode?: string }; weight?: number }>} poolPaths
 * @param {{ tickCount?: number; nowMs?: number; lastRotatedAtMs?: number; currentIndex?: number; rng?: () => number }} [tickState]
 */
export function selectActivePath(strategy, poolPaths, tickState = {}) {
  if (!Array.isArray(poolPaths) || poolPaths.length === 0) {
    return { path: null, nextIndex: 0, rotated: false, lastRotatedAtMs: tickState.lastRotatedAtMs ?? 0 };
  }

  const healthy = poolPaths.filter((p) => p && p.healthy !== false);
  const candidates = healthy.length > 0 ? healthy : poolPaths;
  const prevIdx = Math.max(0, tickState.currentIndex ?? 0) % candidates.length;
  const nowMs = tickState.nowMs ?? Date.now();
  const lastRotatedAtMs = tickState.lastRotatedAtMs ?? 0;

  if (strategy.mode === "single" || strategy.mode === "failover") {
    return {
      path: candidates[0],
      nextIndex: 0,
      rotated: prevIdx !== 0,
      lastRotatedAtMs,
    };
  }

  if (strategy.mode === "round-robin") {
    const stride = Math.max(1, Number(strategy.rotateAfter) || 1);
    const tickCount = Math.max(0, Number(tickState.tickCount) || 0);
    const nextIndex = Math.floor(tickCount / stride) % candidates.length;
    return {
      path: candidates[nextIndex],
      nextIndex,
      rotated: nextIndex !== prevIdx,
      lastRotatedAtMs: nextIndex !== prevIdx ? nowMs : lastRotatedAtMs,
    };
  }

  if (strategy.mode === "weighted-random") {
    const rng = typeof tickState.rng === "function" ? tickState.rng : Math.random;
    const weights = candidates.map((p) => Math.max(1, Number(p.weight) || 1));
    const total = weights.reduce((a, b) => a + b, 0);
    let r = Math.min(0.999999999, Math.max(0, Number(rng()))) * total;
    let nextIndex = candidates.length - 1;
    for (let i = 0; i < candidates.length; i += 1) {
      r -= weights[i];
      if (r < 0) {
        nextIndex = i;
        break;
      }
    }
    return {
      path: candidates[nextIndex],
      nextIndex,
      rotated: nextIndex !== prevIdx,
      lastRotatedAtMs: nowMs,
    };
  }

  if (strategy.mode === "timed-rotate") {
    const intervalSec = Math.max(1, Number(strategy.rotateAfter) || 60);
    const elapsedSec = (nowMs - lastRotatedAtMs) / 1000;
    if (lastRotatedAtMs === 0 || elapsedSec >= intervalSec) {
      const nextIndex = lastRotatedAtMs === 0 ? prevIdx : (prevIdx + 1) % candidates.length;
      return {
        path: candidates[nextIndex],
        nextIndex,
        rotated: nextIndex !== prevIdx || lastRotatedAtMs === 0,
        lastRotatedAtMs: nowMs,
      };
    }
    return {
      path: candidates[prevIdx],
      nextIndex: prevIdx,
      rotated: false,
      lastRotatedAtMs,
    };
  }

  return {
    path: candidates[0],
    nextIndex: 0,
    rotated: false,
    lastRotatedAtMs,
  };
}

function formatRuleForPath(service, activePath) {
  const comment = `# ${service} -> ${activePath.label || activePath.id} (${activePath.type})`;
  const prefix = service === "*" ? "   " : `    meta cgroup ${CGROUP_CLASSID[service]}`;

  if (service !== "*" && CGROUP_CLASSID[service] === undefined) {
    return null;
  }

  if (activePath.type === "direct") {
    return `${prefix} accept  ${comment}`;
  }
  if (activePath.type === "lokinet" && activePath.lokinet?.mode === "tun") {
    return service === "*"
      ? `    meta oifname "lokitun0" accept  ${comment}`
      : `    meta cgroup ${CGROUP_CLASSID[service]} meta oifname "lokitun0" accept  ${comment}`;
  }
  const port = Number(activePath.redsocksPort) || 12346;
  return service === "*"
    ? `    tcp dport != { 12345-12399 } redirect to :${port}  ${comment}`
    : `    meta cgroup ${CGROUP_CLASSID[service]} tcp dport != { 12345-12399 } redirect to :${port}  ${comment}`;
}

/**
 * Render an atomic `nft -f -` script to swap cgroup egress redirect rules without dropping rules mid-edit.
 */
export function renderAtomicNftSwap({
  tableName = "artrekha_egress",
  chainName = "egress_route",
  bindings = [],
  strategyById = new Map(),
  activePathByStrategy = new Map(),
} = {}) {
  const lines = [
    "#!/usr/sbin/nft -f",
    `# ARTREKHA egress-rotator atomic swap (${new Date().toISOString()})`,
    `table inet ${tableName} {`,
    `  chain ${chainName} {`,
    "    type nat hook output priority -100; policy accept;",
    "  }",
    "}",
    `flush chain inet ${tableName} ${chainName}`,
    `table inet ${tableName} {`,
    `  chain ${chainName} {`,
  ];

  // Specific services first, wildcard '*' catch-all last.
  const ordered = [...bindings].sort((a, b) => (a.service === "*" ? 1 : b.service === "*" ? -1 : 0));
  for (const b of ordered) {
    const strat = strategyById instanceof Map ? strategyById.get(b.strategyId) : strategyById?.[b.strategyId];
    const active = activePathByStrategy instanceof Map ? activePathByStrategy.get(b.strategyId) : activePathByStrategy?.[b.strategyId];
    if (!strat || !active) continue;
    const rule = formatRuleForPath(b.service, active);
    if (rule) lines.push(rule);
  }

  lines.push("  }", "}");
  return lines.join("\n") + "\n";
}

/**
 * Probe TCP connectivity for an egress path target ("host:port").
 */
export function probeTcpHealth(host, port, timeoutMs = 1500) {
  return new Promise((resolve) => {
    const start = Date.now();
    const socket = net.createConnection({ host, port: Number(port) });
    let settled = false;
    const finish = (ok, error) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve({ ok, latencyMs: Date.now() - start, ...(error ? { error } : {}) });
    };
    socket.setTimeout(timeoutMs);
    socket.once("connect", () => finish(true));
    socket.once("timeout", () => finish(false, "timeout"));
    socket.once("error", (err) => finish(false, err.message));
  });
}

function parseHostPort(target, fallbackPort = 443) {
  if (!target || typeof target !== "string") return { host: "127.0.0.1", port: fallbackPort };
  const idx = target.lastIndexOf(":");
  if (idx <= 0) return { host: target, port: fallbackPort };
  const port = Number.parseInt(target.slice(idx + 1), 10);
  return { host: target.slice(0, idx), port: Number.isFinite(port) && port > 0 ? port : fallbackPort };
}

async function applyNftAtomic(script) {
  return new Promise((resolve, reject) => {
    const child = execFile("nft", ["-f", "-"], { timeout: 5000 }, (err, stdout, stderr) => {
      if (err) reject(new Error(stderr || err.message));
      else resolve({ stdout, stderr });
    });
    child.stdin?.end(script);
  });
}

/**
 * Execute one rotation & health probe tick.
 */
export async function runRotationTick(options = {}) {
  const {
    stateFile = process.env.EGRESS_STATE_FILE || "/etc/artrekha/egress/state.json",
    state: inlineState,
    runtimeState = {},
    tickCount = 0,
    nowMs = Date.now(),
    dryRun = false,
    probeFn = probeTcpHealth,
    applyFn = applyNftAtomic,
  } = options;

  let egressState = inlineState;
  if (!egressState) {
    if (!fs.existsSync(stateFile)) {
      return { ok: false, skipped: true, reason: `state file missing: ${stateFile}` };
    }
    egressState = JSON.parse(fs.readFileSync(stateFile, "utf8"));
  }

  const paths = Array.isArray(egressState.paths) ? egressState.paths : [];
  const strategies = Array.isArray(egressState.strategies) ? egressState.strategies : [];
  const bindings = Array.isArray(egressState.bindings) ? egressState.bindings : [];

  const pathById = new Map();
  for (const p of paths) {
    let healthy = p.healthy !== false;
    if (p.type !== "direct" && !(p.type === "lokinet" && p.lokinet?.mode === "tun")) {
      const targetPort = Number(p.redsocksPort) || 12346;
      const probeTarget = p.healthCheck?.target ? parseHostPort(p.healthCheck.target, targetPort) : { host: "127.0.0.1", port: targetPort };
      const res = await probeFn("127.0.0.1", targetPort, 1000).catch(() => ({ ok: false }));
      if (!res.ok && probeTarget.host !== "127.0.0.1") {
        const remote = await probeFn(probeTarget.host, probeTarget.port, 1200).catch(() => ({ ok: false }));
        healthy = Boolean(remote.ok);
      } else {
        healthy = Boolean(res.ok);
      }
    }
    pathById.set(p.id, { ...p, healthy });
  }

  const strategyById = new Map(strategies.map((s) => [s.id, s]));
  const activePathByStrategy = new Map();
  if (!runtimeState.strategies) runtimeState.strategies = {};

  for (const s of strategies) {
    const pool = (s.paths || []).map((pid) => pathById.get(pid)).filter(Boolean);
    const prev = runtimeState.strategies[s.id] || { currentIndex: 0, lastRotatedAtMs: 0 };
    const picked = selectActivePath(s, pool, {
      tickCount,
      nowMs,
      currentIndex: prev.currentIndex,
      lastRotatedAtMs: prev.lastRotatedAtMs,
    });
    runtimeState.strategies[s.id] = {
      currentIndex: picked.nextIndex,
      lastRotatedAtMs: picked.lastRotatedAtMs,
      activePathId: picked.path?.id || null,
    };
    if (picked.path) activePathByStrategy.set(s.id, picked.path);
  }

  const nftScript = renderAtomicNftSwap({ bindings, strategyById, activePathByStrategy });
  if (!dryRun) {
    await applyFn(nftScript);
  }

  return {
    ok: true,
    dryRun,
    tickCount,
    activeCount: activePathByStrategy.size,
    nftScript,
    runtimeState,
  };
}

function isDirectExecution() {
  const argv1 = process.argv[1];
  if (!argv1) return false;
  try {
    return import.meta.url === pathToFileURL(path.resolve(argv1)).href;
  } catch {
    return false;
  }
}

async function main() {
  const args = new Set(process.argv.slice(2));
  const once = args.has("--once");
  const dryRun = args.has("--dry-run");
  const intervalSec = Math.max(1, Number.parseInt(process.env.ROTATE_INTERVAL_SEC || "5", 10) || 5);
  const runtimeState = {};
  let tickCount = 0;

  // eslint-disable-next-line no-constant-condition
  while (true) {
    try {
      const res = await runRotationTick({ tickCount, runtimeState, dryRun });
      if (dryRun && res.nftScript) {
        process.stdout.write(res.nftScript);
      } else {
        console.log(`[egress-rotator] tick=${tickCount} ok=${res.ok} active=${res.activeCount ?? 0}`);
      }
    } catch (err) {
      console.error(`[egress-rotator] tick=${tickCount} error=${err instanceof Error ? err.message : String(err)}`);
    }
    tickCount += 1;
    if (once) break;
    await new Promise((r) => setTimeout(r, intervalSec * 1000));
  }
}

if (isDirectExecution()) {
  void main();
}
