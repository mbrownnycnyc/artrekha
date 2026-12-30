import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { Cable, Clock, GripVertical, RotateCcw, Wand2 } from "lucide-react";
import type { EgressPathDto, EgressStateDto, PathStrategyDto, ServiceName } from "../../api";

interface NodePos {
  x: number;
  y: number;
}

interface WireEdge {
  id: string;
  from: string;
  to: string;
}

interface RenderedWire {
  id: string;
  from: string;
  to: string;
  d: string;
  color: string;
  endX: number;
  endY: number;
}

interface PacketStep {
  kind: "card" | "wire";
  nodeId?: string;
  wireId?: string;
}

interface ActivePacket {
  svcId: string;
  steps: PacketStep[];
  stepIdx: number;
  segStart: number | null;
  exitPathId: string | null;
}

type DragState =
  | { mode: "node"; nid: string; startMouseX: number; startMouseY: number; startX: number; startY: number }
  | { mode: "wire"; fromId: string; x1: number; y1: number; x2: number; y2: number };

const COL_X = [0, 232, 464, 696, 928] as const;
const PKT_PX_PER_SEC = 360;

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

const TOOL_DESC: Record<string, string> = {
  nmap: "SYN/port scanner",
  nuclei: "Template fuzzer",
  bbot: "OSINT recursive",
  spiderfoot: "OSINT HTTP recon",
  curl: "Ad-hoc HTTP probe",
  httpx: "HTTP prober",
  ffuf: "Web fuzzer",
  gobuster: "Dir brute-force",
  artex: "Agent C2 / core",
  "*": "Fallback catch-all",
};

const TIMED_ROTATIONS = [
  { id: "timed-120s", label: "Timed 120s", desc: "VPN pool swap" },
  { id: "timed-45s", label: "Timed 45s", desc: "Rapid recon" },
  { id: "timed-300s", label: "Timed 300s", desc: "TOR / Loki circuit" },
  { id: "timed-bypass", label: "No Timer", desc: "Static / per-req" },
] as const;

function timedNodeForStrategy(s: PathStrategyDto): string {
  if (s.mode === "single") return "timed:timed-bypass";
  if (s.mode === "timed-rotate") return (s.rotateAfter ?? 120) >= 100 ? "timed:timed-120s" : "timed:timed-45s";
  if (s.mode === "round-robin") return "timed:timed-45s";
  return "timed:timed-300s";
}

function listenerLabel(p: EgressPathDto): string {
  if (p.type === "lokinet" && p.lokinet?.mode === "tun") return "lokitun0";
  if (p.type === "direct" || !p.redsocksPort) return "direct";
  return `:${p.redsocksPort}`;
}

function buildDefaultLayout(state: EgressStateDto): Record<string, NodePos> {
  const pos: Record<string, NodePos> = {};
  state.bindings.forEach((b, i) => {
    pos[`svc:${b.service}`] = { x: COL_X[0], y: i * 96 };
  });
  state.strategies.forEach((s, i) => {
    pos[`strat:${s.id}`] = { x: COL_X[1], y: i * 116 };
  });
  TIMED_ROTATIONS.forEach((tr, i) => {
    pos[`timed:${tr.id}`] = { x: COL_X[2], y: i * 116 };
  });
  state.paths.forEach((p, i) => {
    pos[`path:${p.id}`] = { x: COL_X[3], y: i * 78 };
    pos[`exit:${p.id}`] = { x: COL_X[4], y: i * 78 };
  });
  return pos;
}

function buildDefaultWires(state: EgressStateDto): WireEdge[] {
  const out: WireEdge[] = [];
  const seen = new Set<string>();
  const add = (id: string, from: string, to: string) => {
    const key = `${from}->${to}`;
    if (seen.has(key)) return;
    seen.add(key);
    out.push({ id, from, to });
  };

  state.bindings.forEach((b, i) => {
    add(`w-svc-${i}`, `svc:${b.service}`, `strat:${b.strategyId}`);
  });

  state.strategies.forEach((s, i) => {
    const tNode = timedNodeForStrategy(s);
    add(`w-st-${i}`, `strat:${s.id}`, tNode);
    s.paths.forEach((pid, j) => {
      add(`w-tp-${i}-${j}`, tNode, `path:${pid}`);
    });
  });

  state.paths.forEach((p, i) => {
    add(`w-ex-${i}`, `path:${p.id}`, `exit:${p.id}`);
  });

  return out;
}

function formatSimClock(ms: number): string {
  const mins = Math.floor(ms / 60000);
  const secs = Math.floor((ms % 60000) / 1000);
  const remMs = Math.floor(ms % 1000);
  return `${String(mins).padStart(2, "0")}:${String(secs).padStart(2, "0")}.${String(remMs).padStart(3, "0")}`;
}

export interface EgressFlowPatchBayProps {
  state: EgressStateDto;
  canDecide: boolean;
  selectedService: string;
  stepNonce: number;
  onSelectService: (svc: string) => void;
  onWireServiceToStrategy: (svc: ServiceName, strategyId: string) => void;
  onWireStrategyToPath?: (strategyId: string, pathId: string) => void;
  onSimClockTick: (clockText: string) => void;
  onPacketDelivered: (pathId: string) => void;
  onFeedback: (msg: string) => void;
}

export function EgressFlowPatchBay({
  state,
  canDecide,
  selectedService,
  stepNonce,
  onSelectService,
  onWireServiceToStrategy,
  onWireStrategyToPath,
  onSimClockTick,
  onPacketDelivered,
  onFeedback,
}: EgressFlowPatchBayProps) {
  const [positions, setPositions] = useState<Record<string, NodePos>>(() => buildDefaultLayout(state));
  const [wires, setWires] = useState<WireEdge[]>(() => buildDefaultWires(state));
  const [renderedWires, setRenderedWires] = useState<RenderedWire[]>([]);
  const [previewWire, setPreviewWire] = useState<{ x1: number; y1: number; x2: number; y2: number } | null>(null);
  const [streamingServices, setStreamingServices] = useState<Set<string>>(() => new Set());
  const [deliveredDelta, setDeliveredDelta] = useState<Record<string, number>>({});
  const [localNote, setLocalNote] = useState("");

  const stageRef = useRef<HTMLDivElement>(null);
  const cardRefs = useRef<Record<string, HTMLDivElement | null>>({});
  const wirePathRefs = useRef<Record<string, SVGPathElement | null>>({});
  const pktLayerRef = useRef<SVGGElement>(null);

  const dragRef = useRef<DragState | null>(null);
  const positionsRef = useRef(positions);
  positionsRef.current = positions;
  const wiresRef = useRef(wires);
  wiresRef.current = wires;
  const stateRef = useRef(state);
  stateRef.current = state;

  const activePacketsRef = useRef<ActivePacket[]>([]);
  const streamIntervalsRef = useRef<Record<string, ReturnType<typeof setInterval>>>({});
  const streamingRef = useRef(streamingServices);
  streamingRef.current = streamingServices;
  const pktAnimRef = useRef<number | null>(null);
  const simClockMsRef = useRef(0);

  const topologyKey = useMemo(
    () =>
      JSON.stringify({
        b: state.bindings.map((x) => `${x.service}:${x.strategyId}`),
        s: state.strategies.map((x) => `${x.id}:${x.mode}:${x.paths.join(",")}`),
        p: state.paths.map((x) => x.id),
      }),
    [state.bindings, state.strategies, state.paths]
  );

  // Sync missing nodes & wires when underlying state topology changes.
  useEffect(() => {
    const defaultsPos = buildDefaultLayout(state);
    setPositions((prev) => {
      const next: Record<string, NodePos> = {};
      for (const [k, v] of Object.entries(defaultsPos)) {
        next[k] = prev[k] ?? v;
      }
      return next;
    });
    setWires(buildDefaultWires(state));
  }, [topologyKey]); // eslint-disable-line react-hooks/exhaustive-deps

  // When parent triggers Step Rotation, pulse a packet along the selected service if any.
  useEffect(() => {
    if (stepNonce === 0) return;
    setLocalNote("egress-rotator: atomic nftables swap executed");
    onFeedback("egress-rotator: atomic nftables swap executed");
  }, [stepNonce, onFeedback]);

  const stageHeight = useMemo(
    () =>
      Math.max(
        640,
        state.bindings.length * 102 + 30,
        state.strategies.length * 124 + 30,
        state.paths.length * 82 + 30
      ),
    [state.bindings.length, state.strategies.length, state.paths.length]
  );

  const wireColor = useCallback(
    (fromId: string) => {
      if (fromId.startsWith("svc:")) {
        return fromId === `svc:${selectedService}` ? "var(--accent-primary)" : "var(--text-muted)";
      }
      if (fromId.startsWith("strat:")) return "var(--accent-emerald)";
      if (fromId.startsWith("timed:")) return "var(--accent-amber)";
      if (fromId.startsWith("path:")) return "var(--accent-cyan)";
      return "var(--text-muted)";
    },
    [selectedService]
  );

  const getPortCoords = useCallback((nodeId: string, side: "in" | "out") => {
    const stage = stageRef.current;
    const card = cardRefs.current[nodeId];
    if (!stage || !card) return null;
    const sr = stage.getBoundingClientRect();
    const cr = card.getBoundingClientRect();
    return {
      x: (side === "out" ? cr.right : cr.left) - sr.left,
      y: cr.top + cr.height / 2 - sr.top,
    };
  }, []);

  const recomputeWires = useCallback(() => {
    const next: RenderedWire[] = [];
    for (const w of wiresRef.current) {
      const a = getPortCoords(w.from, "out");
      const b = getPortCoords(w.to, "in");
      if (!a || !b) continue;
      const dx = Math.max(40, Math.abs(b.x - a.x) * 0.5);
      next.push({
        id: w.id,
        from: w.from,
        to: w.to,
        d: `M ${a.x} ${a.y} C ${a.x + dx} ${a.y}, ${b.x - dx} ${b.y}, ${b.x} ${b.y}`,
        color: wireColor(w.from),
        endX: b.x,
        endY: b.y,
      });
    }
    setRenderedWires(next);
  }, [getPortCoords, wireColor]);

  useLayoutEffect(() => {
    const raf = requestAnimationFrame(recomputeWires);
    return () => cancelAnimationFrame(raf);
  }, [positions, wires, selectedService, state.paths.length, recomputeWires]);

  useEffect(() => {
    const onResize = () => requestAnimationFrame(recomputeWires);
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }, [recomputeWires]);

  // 60fps glowing packet animation loop (writes directly to <g ref={pktLayerRef}> to avoid React overhead)
  const renderPacketFrame = useCallback(
    (ts: number) => {
      const layer = pktLayerRef.current;
      const stage = stageRef.current;
      if (!layer || !stage) {
        pktAnimRef.current = null;
        return;
      }

      const sr = stage.getBoundingClientRect();
      const parts: string[] = [];
      const pkts = activePacketsRef.current;
      const pathById = new Map(stateRef.current.paths.map((p) => [p.id, p]));

      for (let i = pkts.length - 1; i >= 0; i--) {
        const pkt = pkts[i];
        if (pkt.segStart === null) pkt.segStart = ts;
        const step = pkt.steps[pkt.stepIdx];

        let dist = 180;
        if (step.kind === "wire" && step.wireId) {
          const pEl = wirePathRefs.current[step.wireId];
          if (pEl) dist = Math.max(40, pEl.getTotalLength());
        } else if (step.kind === "card" && step.nodeId) {
          const cEl = cardRefs.current[step.nodeId];
          if (cEl) dist = Math.max(80, cEl.getBoundingClientRect().width);
        }

        const duration = (dist / PKT_PX_PER_SEC) * 1000;
        const t = Math.min(1, (ts - pkt.segStart) / Math.max(16, duration));

        if (step.kind === "wire" && step.wireId) {
          const pEl = wirePathRefs.current[step.wireId];
          if (pEl) {
            const len = pEl.getTotalLength();
            const pt = pEl.getPointAtLength(len * t);
            parts.push(
              `<circle cx="${pt.x.toFixed(1)}" cy="${pt.y.toFixed(1)}" r="8" fill="#fca5a5" fill-opacity="0.35" filter="url(#pkt-glow)" />`,
              `<circle cx="${pt.x.toFixed(1)}" cy="${pt.y.toFixed(1)}" r="4.5" fill="#ffffff" stroke="#dc2626" stroke-width="2" filter="url(#pkt-glow)" />`
            );
          }
        } else if (step.kind === "card" && step.nodeId) {
          const cEl = cardRefs.current[step.nodeId];
          if (cEl) {
            const cr = cEl.getBoundingClientRect();
            const x = cr.left - sr.left + cr.width * t;
            const y = cr.top - sr.top;
            const h = cr.height;
            let beamColor = "#dc2626";
            if (step.nodeId.startsWith("strat:")) beamColor = "#10b981";
            else if (step.nodeId.startsWith("timed:")) beamColor = "#f59e0b";
            else if (step.nodeId.startsWith("path:")) beamColor = "#06b6d4";
            else if (step.nodeId.startsWith("exit:")) {
              const ep = pathById.get(step.nodeId.slice(5));
              beamColor = ep && (ep.latencyMs ?? 0) > 250 ? "#f59e0b" : "#10b981";
            }
            parts.push(
              `<rect x="${(x - 7).toFixed(1)}" y="${y.toFixed(1)}" width="14" height="${h.toFixed(1)}" rx="2" fill="${beamColor}" fill-opacity="0.45" filter="url(#pkt-glow)" />`,
              `<rect x="${(x - 1.5).toFixed(1)}" y="${y.toFixed(1)}" width="3" height="${h.toFixed(1)}" rx="1" fill="${beamColor}" filter="url(#pkt-glow)" />`
            );
          }
        }

        if (t >= 1) {
          if (pkt.stepIdx < pkt.steps.length - 1) {
            pkt.stepIdx += 1;
            pkt.segStart = ts;
          } else {
            if (pkt.exitPathId) {
              const pid = pkt.exitPathId;
              setDeliveredDelta((prev) => ({ ...prev, [pid]: (prev[pid] ?? 0) + 1 }));
              onPacketDelivered(pid);
            }
            pkts.splice(i, 1);
          }
        }
      }

      layer.innerHTML = parts.join("");

      if (pkts.length > 0 || streamingRef.current.size > 0) {
        simClockMsRef.current += 160;
        onSimClockTick(formatSimClock(simClockMsRef.current));
        pktAnimRef.current = requestAnimationFrame(renderPacketFrame);
      } else {
        pktAnimRef.current = null;
      }
    },
    [onPacketDelivered, onSimClockTick]
  );

  const spawnPacket = useCallback(
    (svcId: string) => {
      const steps: PacketStep[] = [];
      let curr = `svc:${svcId}`;
      const visited = new Set([curr]);
      steps.push({ kind: "card", nodeId: curr });

      for (let hop = 0; hop < 7; hop++) {
        const outgoing = wiresRef.current.filter((w) => w.from === curr && !visited.has(w.to));
        if (outgoing.length === 0) break;
        const chosen = outgoing[Math.floor(Math.random() * outgoing.length)];
        steps.push({ kind: "wire", wireId: chosen.id });
        steps.push({ kind: "card", nodeId: chosen.to });
        visited.add(chosen.to);
        curr = chosen.to;
      }

      if (steps.length <= 1) return;
      const exitStep = [...steps].reverse().find((s) => s.kind === "card" && s.nodeId?.startsWith("path:"));
      const exitPathId = exitStep?.nodeId ? exitStep.nodeId.slice(5) : null;

      activePacketsRef.current.push({
        svcId,
        steps,
        stepIdx: 0,
        segStart: null,
        exitPathId,
      });

      if (pktAnimRef.current === null) {
        pktAnimRef.current = requestAnimationFrame(renderPacketFrame);
      }
    },
    [renderPacketFrame]
  );

  const togglePacketStream = (svcId: string) => {
    onSelectService(svcId);
    setStreamingServices((prev) => {
      const next = new Set(prev);
      if (next.has(svcId)) {
        next.delete(svcId);
        const iv = streamIntervalsRef.current[svcId];
        if (iv) clearInterval(iv);
        delete streamIntervalsRef.current[svcId];
        const msg = `Stopped packet pulse for ${svcId}`;
        setLocalNote(msg);
        onFeedback(msg);
      } else {
        next.add(svcId);
        spawnPacket(svcId);
        streamIntervalsRef.current[svcId] = setInterval(() => spawnPacket(svcId), 1000);
        const msg = `Streaming ${svcId} pulse (1 pkt / 1.0s @ 360 px/s)`;
        setLocalNote(msg);
        onFeedback(msg);
      }
      return next;
    });
  };

  // Clean up intervals and rAF on unmount.
  useEffect(() => {
    return () => {
      for (const iv of Object.values(streamIntervalsRef.current)) clearInterval(iv);
      streamIntervalsRef.current = {};
      if (pktAnimRef.current !== null) cancelAnimationFrame(pktAnimRef.current);
    };
  }, []);

  // Global pointer listeners for 2D card dragging and wire creation/rerouting
  useEffect(() => {
    const onMove = (e: PointerEvent) => {
      const d = dragRef.current;
      const stage = stageRef.current;
      if (!d || !stage) return;
      const sr = stage.getBoundingClientRect();

      if (d.mode === "node") {
        const nx = Math.max(0, Math.min(sr.width - 196, d.startX + (e.clientX - d.startMouseX)));
        const ny = Math.max(0, Math.min(sr.height - 64, d.startY + (e.clientY - d.startMouseY)));
        setPositions((prev) => ({ ...prev, [d.nid]: { x: nx, y: ny } }));
      } else {
        setPreviewWire({ x1: d.x1, y1: d.y1, x2: e.clientX - sr.left, y2: e.clientY - sr.top });
      }
    };

    const onUp = (e: PointerEvent) => {
      const d = dragRef.current;
      if (!d) return;
      dragRef.current = null;
      setPreviewWire(null);

      if (d.mode === "wire") {
        const el = document.elementFromPoint(e.clientX, e.clientY) as HTMLElement | null;
        const card = el?.closest("[data-node-id]") as HTMLElement | null;
        const toId = card?.getAttribute("data-node-id");
        if (toId && toId !== d.fromId) {
          setWires((prev) => {
            // If linking svc -> strat, replace any prior svc -> strat wire for that service
            const filtered =
              d.fromId.startsWith("svc:") && toId.startsWith("strat:")
                ? prev.filter((w) => !(w.from === d.fromId && w.to.startsWith("strat:")))
                : prev.filter((w) => !(w.from === d.fromId && w.to === toId));
            return [...filtered, { id: `w-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`, from: d.fromId, to: toId }];
          });

          if (d.fromId.startsWith("svc:") && toId.startsWith("strat:")) {
            const svc = d.fromId.slice(4) as ServiceName;
            const stratId = toId.slice(6);
            onWireServiceToStrategy(svc, stratId);
          } else if (d.fromId.startsWith("strat:") && (toId.startsWith("path:") || toId.startsWith("exit:"))) {
            const stratId = d.fromId.slice(6);
            const pathId = toId.slice(toId.indexOf(":") + 1);
            onWireStrategyToPath?.(stratId, pathId);
          }

          const msg = `Wired ${d.fromId} -> ${toId}`;
          setLocalNote(msg);
          onFeedback(msg);
        }
      }
    };

    window.addEventListener("pointermove", onMove);
    window.addEventListener("pointerup", onUp);
    return () => {
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerup", onUp);
    };
  }, [onFeedback, onWireServiceToStrategy, onWireStrategyToPath]);

  const startWireFromPort = (e: React.PointerEvent, fromId: string) => {
    if (!canDecide) return;
    e.preventDefault();
    e.stopPropagation();
    const stage = stageRef.current;
    const pt = getPortCoords(fromId, "out");
    if (!stage || !pt) return;
    const sr = stage.getBoundingClientRect();
    dragRef.current = { mode: "wire", fromId, x1: pt.x, y1: pt.y, x2: e.clientX - sr.left, y2: e.clientY - sr.top };
    setPreviewWire({ x1: pt.x, y1: pt.y, x2: e.clientX - sr.left, y2: e.clientY - sr.top });
  };

  const startRelinkWire = (e: React.PointerEvent, wire: WireEdge) => {
    if (!canDecide) return;
    e.preventDefault();
    e.stopPropagation();
    const stage = stageRef.current;
    const pt = getPortCoords(wire.from, "out");
    if (!stage || !pt) return;
    const sr = stage.getBoundingClientRect();
    setWires((prev) => prev.filter((w) => w.id !== wire.id));
    dragRef.current = { mode: "wire", fromId: wire.from, x1: pt.x, y1: pt.y, x2: e.clientX - sr.left, y2: e.clientY - sr.top };
    setPreviewWire({ x1: pt.x, y1: pt.y, x2: e.clientX - sr.left, y2: e.clientY - sr.top });
  };

  const startDragNode = (e: React.PointerEvent, nid: string) => {
    if (e.button !== 0) return;
    e.preventDefault();
    if (nid.startsWith("svc:")) onSelectService(nid.slice(4));
    const p = positionsRef.current[nid] ?? { x: 0, y: 0 };
    dragRef.current = { mode: "node", nid, startMouseX: e.clientX, startMouseY: e.clientY, startX: p.x, startY: p.y };
  };

  const removeWire = (wireId: string) => {
    if (!canDecide) return;
    setWires((prev) => prev.filter((w) => w.id !== wireId));
    const msg = "Wire disconnected (drag from any port to re-link)";
    setLocalNote(msg);
    onFeedback(msg);
  };

  // Topological Barycenter Layout Cleaner to minimize wire crossings
  const cleanUpLayout = () => {
    const cols: string[][] = [
      state.bindings.map((b) => `svc:${b.service}`),
      state.strategies.map((s) => `strat:${s.id}`),
      TIMED_ROTATIONS.map((tr) => `timed:${tr.id}`),
      state.paths.map((p) => `path:${p.id}`),
      state.paths.map((p) => `exit:${p.id}`),
    ];

    const nextPos: Record<string, NodePos> = {};
    cols[0].forEach((nid, i) => {
      nextPos[nid] = { x: COL_X[0], y: i * 96 };
    });

    for (let c = 1; c < cols.length; c++) {
      const sorted = [...cols[c]].sort((a, b) => {
        const avgY = (id: string) => {
          const parents = wiresRef.current
            .filter((w) => w.to === id)
            .map((w) => nextPos[w.from]?.y ?? positionsRef.current[w.from]?.y)
            .filter((y): y is number => y !== undefined);
          return parents.length > 0 ? parents.reduce((acc, y) => acc + y, 0) / parents.length : 9999;
        };
        return avgY(a) - avgY(b);
      });
      const gapY = c >= 3 ? 78 : 116;
      sorted.forEach((nid, i) => {
        nextPos[nid] = { x: COL_X[c], y: i * gapY };
      });
    }

    setPositions(nextPos);
    const msg = "Layout cleaned: nodes aligned to minimize wire crossings";
    setLocalNote(msg);
    onFeedback(msg);
  };

  const resetLayout = () => {
    setPositions(buildDefaultLayout(state));
    setWires(buildDefaultWires(state));
    const msg = "Patch bay layout and wires reset to default";
    setLocalNote(msg);
    onFeedback(msg);
  };

  const previewPathD = previewWire
    ? (() => {
        const dx = Math.max(40, Math.abs(previewWire.x2 - previewWire.x1) * 0.5);
        return `M ${previewWire.x1} ${previewWire.y1} C ${previewWire.x1 + dx} ${previewWire.y1}, ${previewWire.x2 - dx} ${previewWire.y2}, ${previewWire.x2} ${previewWire.y2}`;
      })()
    : null;

  return (
    <div className="panel">
      <div className="panel-head" style={{ flexWrap: "wrap", gap: 8 }}>
        <span className="small muted">
          <Cable size={13} /> <strong>Drag any card</strong> to reposition it, or <strong>drag from any port / wire tip</strong> to chain horizontally across Patterns, Timed Rotation, and Egress Paths. Click a wire to disconnect.
        </span>
        <div className="form-row">
          <span className="mono small" style={{ color: "var(--accent-emerald)" }}>
            {localNote || "5 columns | horizontal wire chaining active"}
          </span>
          <button className="btn btn-ghost btn-sm" onClick={cleanUpLayout}>
            <Wand2 size={13} /> Clean Up Layout
          </button>
          <button className="btn btn-ghost btn-sm" onClick={resetLayout}>
            <RotateCcw size={13} /> Reset Layout
          </button>
        </div>
      </div>

      <div className="egress-blueprint-grid">
        <div className="egress-stage-header">
          <div className="egress-col-head"><span>1. Service (cgroup)</span><span className="mono">meta cgroup</span></div>
          <div className="egress-col-head"><span>2. Pattern</span><span className="mono" style={{ color: "var(--accent-primary-soft)" }}>mode</span></div>
          <div className="egress-col-head"><span style={{ color: "var(--accent-amber)" }}>3. Timed Rotation</span><span className="mono" style={{ color: "var(--accent-amber)" }}>interval</span></div>
          <div className="egress-col-head"><span>4. Egress Path</span><span className="mono">redsocks / tun</span></div>
          <div className="egress-col-head"><span>5. Exit IP</span><span className="mono">health</span></div>
        </div>

        <div className="egress-stage" ref={stageRef} style={{ height: stageHeight }}>
          {/* Wire SVG layer (z-index 10) */}
          <svg className="egress-stage-svg">
            {renderedWires.map((w) => (
              <g key={w.id}>
                <path
                  id={`wire-path-${w.id}`}
                  ref={(el) => {
                    wirePathRefs.current[w.id] = el;
                  }}
                  d={w.d}
                  fill="none"
                  stroke={w.color}
                  strokeWidth={2.2}
                  strokeOpacity={0.85}
                  className="egress-flow-line"
                  onClick={() => removeWire(w.id)}
                >
                  <title>Click wire to disconnect</title>
                </path>
                <circle
                  cx={w.endX - 6}
                  cy={w.endY}
                  r={5.5}
                  fill={w.color}
                  stroke="var(--bg-canvas)"
                  strokeWidth={1.5}
                  className="egress-wire-tip"
                  onPointerDown={(e) => startRelinkWire(e, { id: w.id, from: w.from, to: w.to })}
                >
                  <title>Drag wire tip to re-route</title>
                </circle>
              </g>
            ))}
            {previewPathD && (
              <path d={previewPathD} fill="none" stroke="var(--accent-primary)" strokeWidth={2.5} strokeDasharray="6 4" />
            )}
          </svg>

          {/* Draggable Node Cards layer (z-index 20) */}
          <div className="egress-stage-nodes">
            {/* 1. Services */}
            {state.bindings.map((b) => {
              const nid = `svc:${b.service}`;
              const pos = positions[nid] ?? { x: COL_X[0], y: 0 };
              const isSel = selectedService === b.service;
              const isStreaming = streamingServices.has(b.service);
              return (
                <div
                  key={nid}
                  ref={(el) => {
                    cardRefs.current[nid] = el;
                  }}
                  data-node-id={nid}
                  style={{ left: pos.x, top: pos.y, width: 196 }}
                  className={`egress-card-node svc ${isSel ? "selected" : ""}`}
                  onClick={() => onSelectService(b.service)}
                >
                  <div className="egress-drag-handle" onPointerDown={(e) => startDragNode(e, nid)}>
                    <span className="egress-node-row mono small">
                      <GripVertical size={13} className="muted" />
                      <strong>{b.service === "*" ? "* (default)" : b.service}</strong>
                    </span>
                    <span className="mono small muted">{CGROUP_HEX[b.service] ?? "default"}</span>
                  </div>
                  <div className="egress-node-row">
                    <span className="mono small muted">{TOOL_DESC[b.service] ?? "tool cgroup"}</span>
                    <button
                      type="button"
                      aria-pressed={isStreaming}
                      className={`egress-pulse-btn ${isStreaming ? "on" : ""}`}
                      onClick={(e) => {
                        e.stopPropagation();
                        togglePacketStream(b.service);
                      }}
                    >
                      <span className={`egress-dot ${isStreaming ? "egress-dot-canvas" : "egress-dot-primary"}`} />
                      <span>{isStreaming ? "Pulse ON" : "Send pkt"}</span>
                    </button>
                  </div>
                  <button
                    type="button"
                    aria-label={`Connect wire from ${b.service}`}
                    title="Drag wire to Pattern, Timed Rotation, or Path"
                    className="egress-port egress-port-out port-primary"
                    onPointerDown={(e) => startWireFromPort(e, nid)}
                  />
                </div>
              );
            })}

            {/* 2. Patterns / Strategies */}
            {state.strategies.map((s) => {
              const nid = `strat:${s.id}`;
              const pos = positions[nid] ?? { x: COL_X[1], y: 0 };
              const selBinding = state.bindings.find((b) => b.service === selectedService);
              const isHighlighted = selBinding?.strategyId === s.id;
              return (
                <div
                  key={nid}
                  ref={(el) => {
                    cardRefs.current[nid] = el;
                  }}
                  data-node-id={nid}
                  style={{ left: pos.x, top: pos.y, width: 196 }}
                  className={`egress-card-node strat ${isHighlighted ? "selected" : ""}`}
                >
                  <span className="egress-port egress-port-in port-muted" title="Input port" />
                  <div className="egress-drag-handle" onPointerDown={(e) => startDragNode(e, nid)}>
                    <span className="small"><strong>{s.name}</strong></span>
                    <GripVertical size={13} className="muted" />
                  </div>
                  <div className="egress-node-row">
                    <span className="pill pill-slate pill-xs mono">{s.mode}</span>
                    <span className="mono small muted">{s.rotateAfter || "static"}</span>
                  </div>
                  <button
                    type="button"
                    aria-label={`Connect wire from ${s.name}`}
                    title="Drag wire to Timed Rotation or Egress Path"
                    className="egress-port egress-port-out port-emerald"
                    onPointerDown={(e) => startWireFromPort(e, nid)}
                  />
                </div>
              );
            })}

            {/* 3. Timed Rotation */}
            {TIMED_ROTATIONS.map((tr) => {
              const nid = `timed:${tr.id}`;
              const pos = positions[nid] ?? { x: COL_X[2], y: 0 };
              return (
                <div
                  key={nid}
                  ref={(el) => {
                    cardRefs.current[nid] = el;
                  }}
                  data-node-id={nid}
                  style={{ left: pos.x, top: pos.y, width: 196 }}
                  className="egress-card-node timed"
                >
                  <span className="egress-port egress-port-in port-amber" title="Input port" />
                  <div className="egress-drag-handle" onPointerDown={(e) => startDragNode(e, nid)}>
                    <span className="small" style={{ color: "var(--accent-amber)" }}><strong>{tr.label}</strong></span>
                    <Clock size={13} className="muted" />
                  </div>
                  <div className="mono small muted">{tr.desc}</div>
                  <button
                    type="button"
                    aria-label={`Connect wire from ${tr.label}`}
                    title="Drag wire to Egress Path"
                    className="egress-port egress-port-out port-amber"
                    onPointerDown={(e) => startWireFromPort(e, nid)}
                  />
                </div>
              );
            })}

            {/* 4. Egress Paths */}
            {state.paths.map((p) => {
              const nid = `path:${p.id}`;
              const pos = positions[nid] ?? { x: COL_X[3], y: 0 };
              const isWired = wires.some((w) => w.to === nid);
              return (
                <div
                  key={nid}
                  ref={(el) => {
                    cardRefs.current[nid] = el;
                  }}
                  data-node-id={nid}
                  style={{ left: pos.x, top: pos.y, width: 196 }}
                  className={`egress-card-node path ${isWired ? "active" : ""}`}
                >
                  <span className="egress-port egress-port-in port-emerald" title="Input port" />
                  <div className="egress-drag-handle" onPointerDown={(e) => startDragNode(e, nid)}>
                    <span className="mono small"><strong>{p.label}</strong></span>
                    <span className="pill pill-cyan pill-xs mono">{p.type}</span>
                  </div>
                  <div className="mono small muted">
                    {listenerLabel(p)} | {p.country || p.id}
                  </div>
                  <button
                    type="button"
                    aria-label={`Connect wire from ${p.label}`}
                    title="Drag wire to Exit IP or chain to fallback Path"
                    className="egress-port egress-port-out port-cyan"
                    onPointerDown={(e) => startWireFromPort(e, nid)}
                  />
                </div>
              );
            })}

            {/* 5. Exit IP & Health */}
            {state.paths.map((p) => {
              const nid = `exit:${p.id}`;
              const pos = positions[nid] ?? { x: COL_X[4], y: 0 };
              const highLatency = (p.latencyMs ?? 0) > 250;
              const reqCount = (p.requests ?? 0) + (deliveredDelta[p.id] ?? 0);
              return (
                <div
                  key={nid}
                  ref={(el) => {
                    cardRefs.current[nid] = el;
                  }}
                  data-node-id={nid}
                  style={{ left: pos.x, top: pos.y, width: 192 }}
                  className="egress-card-node exit"
                >
                  <span className="egress-port egress-port-in port-cyan" title="Input port" />
                  <div className="egress-drag-handle" onPointerDown={(e) => startDragNode(e, nid)}>
                    <span className="mono small">{p.exitIp || p.healthCheck?.target || "-"}</span>
                    <span
                      className="mono small"
                      style={{
                        color: !p.healthy
                          ? "var(--accent-red)"
                          : highLatency
                            ? "var(--accent-amber)"
                            : "var(--accent-emerald)",
                      }}
                    >
                      {p.latencyMs !== undefined ? `${p.latencyMs}ms` : p.healthy ? "ok" : "down"}
                    </span>
                  </div>
                  <div className="mono small muted">{reqCount.toLocaleString()} req</div>
                </div>
              );
            })}
          </div>

          {/* Glowing Packet Pulse Overlay SVG (z-index 30) */}
          <svg className="egress-pkt-svg" aria-hidden="true">
            <defs>
              <filter id="pkt-glow" filterUnits="userSpaceOnUse" x="-100" y="-100" width="1600" height={stageHeight + 200}>
                <feGaussianBlur stdDeviation="4" result="blur" />
                <feMerge>
                  <feMergeNode in="blur" />
                  <feMergeNode in="SourceGraphic" />
                </feMerge>
              </filter>
            </defs>
            <g ref={pktLayerRef} />
          </svg>
        </div>
      </div>
    </div>
  );
}
