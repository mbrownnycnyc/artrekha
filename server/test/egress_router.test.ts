import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { describe, test } from "node:test";
import { pathToFileURL } from "node:url";
import express from "express";
import { loadConfig } from "../src/config.js";
import { parseScopeYaml } from "../src/engine/scope.js";
import { registerEgressRoutes } from "../src/routes/egress.js";
import { StateStore } from "../src/store.js";
import {
  addPath,
  addStrategy,
  diffEgressStates,
  emptyEgressState,
  hasUnsignedChanges,
  removeBinding,
  removePath,
  removeStrategy,
  renderEgressComposeOverlay,
  renderEgressNftRules,
  setBinding,
  signOffEgressState,
  updateStrategy,
  validatePath,
  validateStrategy,
  validateBinding,
} from "../src/engine/egressRouter.js";

describe("egressRouter", () => {
  // ---------------------------------------------------------------------------
  // Validation
  // ---------------------------------------------------------------------------

  test("validatePath rejects missing fields", () => {
    const result = validatePath({});
    assert.ok(!result.ok);
    assert.ok(result.errors.some((e) => e.includes("label")));
    assert.ok(result.errors.some((e) => e.includes("type")));
    assert.ok(result.errors.some((e) => e.includes("healthCheck")));
  });

  test("validatePath warns on mixnet latency", () => {
    const result = validatePath({
      label: "Nym",
      type: "mixnet",
      mixnet: { nymClientAddr: "127.0.0.1:1080", provider: "nym" },
      healthCheck: { target: "1.1.1.1:443" },
    });
    assert.ok(result.warnings.some((w) => w.includes("200-500ms")));
  });

  test("validatePath warns on pinned TOR exit country", () => {
    const result = validatePath({
      label: "TOR US",
      type: "tor",
      tor: { socksPort: 9050, exitCountry: "US" },
      healthCheck: { target: "1.1.1.1:443" },
    });
    assert.ok(result.ok);
    assert.ok(result.warnings.some((w) => w.includes("anonymity")));
  });

  test("validateStrategy rejects unknown path IDs", () => {
    const result = validateStrategy(
      { name: "test", mode: "single", paths: ["nonexistent"] },
      new Set(["real-id"])
    );
    assert.ok(!result.ok);
    assert.ok(result.errors.some((e) => e.includes("nonexistent")));
  });

  test("validateBinding rejects unknown service", () => {
    const result = validateBinding({ service: "badtool", strategyId: "s1" }, new Set(["s1"]));
    assert.ok(!result.ok);
  });

  // ---------------------------------------------------------------------------
  // CRUD
  // ---------------------------------------------------------------------------

  test("addPath increments revision and assigns redsocksPort", () => {
    const state = emptyEgressState();
    const result = addPath(state, {
      label: "PIA US-East",
      type: "vpn",
      vpn: { wireguardConfig: "...", provider: "PIA", region: "us-east" },
      healthCheck: { target: "1.1.1.1:443" },
    }, "op");
    assert.ok(result.ok);
    if (!result.ok) return;
    assert.equal(result.state.revision, 1);
    assert.equal(result.path.label, "PIA US-East");
    assert.ok(typeof result.path.redsocksPort === "number");
  });

  test("removePath cascades to strategies referencing it", () => {
    let state = emptyEgressState();
    const addResult = addPath(state, {
      label: "Path A",
      type: "direct",
      healthCheck: { target: "1.1.1.1:443" },
    }, "op");
    assert.ok(addResult.ok);
    if (!addResult.ok) return;
    state = addResult.state;

    const stratResult = addStrategy(state, {
      name: "Only A",
      mode: "single",
      paths: [addResult.path.id],
    }, "op");
    assert.ok(stratResult.ok);
    if (!stratResult.ok) return;
    state = stratResult.state;
    assert.equal(state.strategies.length, 1);

    state = removePath(state, addResult.path.id, "op");
    assert.equal(state.paths.length, 0);
    assert.equal(state.strategies.length, 0);
  });

  test("setBinding replaces existing binding for the same service", () => {
    let state = emptyEgressState();

    const p1 = addPath(state, { label: "P1", type: "direct", healthCheck: { target: "1.1.1.1:443" } }, "op");
    assert.ok(p1.ok); if (!p1.ok) return;
    state = p1.state;

    const s1 = addStrategy(state, { name: "S1", mode: "single", paths: [p1.path.id] }, "op");
    assert.ok(s1.ok); if (!s1.ok) return;
    state = s1.state;

    const s2 = addStrategy(state, { name: "S2", mode: "single", paths: [p1.path.id] }, "op");
    assert.ok(s2.ok); if (!s2.ok) return;
    state = s2.state;

    const b1 = setBinding(state, { service: "nmap", strategyId: s1.strategy.id }, "op");
    assert.ok(b1.ok); if (!b1.ok) return;
    state = b1.state;
    assert.equal(state.bindings.length, 1);

    const b2 = setBinding(state, { service: "nmap", strategyId: s2.strategy.id }, "op");
    assert.ok(b2.ok); if (!b2.ok) return;
    state = b2.state;
    assert.equal(state.bindings.length, 1);
    assert.equal(state.bindings[0].strategyId, s2.strategy.id);
  });

  // ---------------------------------------------------------------------------
  // nftables rendering
  // ---------------------------------------------------------------------------

  test("renderEgressNftRules outputs placeholder when no config", () => {
    const rules = renderEgressNftRules(emptyEgressState());
    assert.ok(rules.includes("No egress paths configured"));
  });

  test("renderEgressNftRules generates meta cgroup rules", () => {
    let state = emptyEgressState();
    const p = addPath(state, { label: "TOR", type: "tor", tor: { socksPort: 9050 }, healthCheck: { target: "1.1.1.1:443" } }, "op");
    assert.ok(p.ok); if (!p.ok) return;
    state = p.state;

    const s = addStrategy(state, { name: "tor-strat", mode: "single", paths: [p.path.id] }, "op");
    assert.ok(s.ok); if (!s.ok) return;
    state = s.state;

    const b = setBinding(state, { service: "nuclei", strategyId: s.strategy.id }, "op");
    assert.ok(b.ok); if (!b.ok) return;
    state = b.state;

    const rules = renderEgressNftRules(state);
    assert.ok(rules.includes("meta cgroup 65538"));
    assert.ok(rules.includes("redirect to"));
    assert.ok(rules.includes("nuclei"));
  });

  // ---------------------------------------------------------------------------
  // Compose overlay rendering
  // ---------------------------------------------------------------------------

  test("renderEgressComposeOverlay creates redsocks service entries", () => {
    let state = emptyEgressState();
    const p = addPath(state, { label: "SOCKS", type: "socks-proxy", socks: { host: "10.0.0.1", port: 1080 }, healthCheck: { target: "1.1.1.1:443" } }, "op");
    assert.ok(p.ok); if (!p.ok) return;
    state = p.state;

    const overlay = renderEgressComposeOverlay(state);
    assert.ok(overlay.includes("egress-"));
    assert.ok(overlay.includes("PROXY_SERVER"));
    assert.ok(overlay.includes("10.0.0.1"));
  });

  // ---------------------------------------------------------------------------
  // Sign-off and diff
  // ---------------------------------------------------------------------------

  test("sign-off stamps revision and creates snapshot", () => {
    let state = emptyEgressState();
    const p = addPath(state, { label: "Direct", type: "direct", healthCheck: { target: "1.1.1.1:443" } }, "op");
    assert.ok(p.ok); if (!p.ok) return;
    state = p.state;

    assert.ok(hasUnsignedChanges(state));
    const signed = signOffEgressState(state, "approver");
    assert.equal(signed.signedRevision, state.revision);
    assert.ok(signed.signedSnapshot !== null);
    assert.equal(signed.signedSnapshot!.signedBy, "approver");
    assert.equal(signed.signedSnapshot!.paths.length, 1);
    assert.ok(!hasUnsignedChanges(signed));
  });

  test("diff detects added paths after sign-off", () => {
    let state = emptyEgressState();
    const p1 = addPath(state, { label: "Path 1", type: "direct", healthCheck: { target: "1.1.1.1:443" } }, "op");
    assert.ok(p1.ok); if (!p1.ok) return;
    state = p1.state;

    state = signOffEgressState(state, "approver");

    const p2 = addPath(state, { label: "Path 2", type: "tor", tor: { socksPort: 9050 }, healthCheck: { target: "1.1.1.1:443" } }, "op");
    assert.ok(p2.ok); if (!p2.ok) return;
    state = p2.state;

    const theDiff = diffEgressStates(state, state);
    assert.ok(theDiff.hasChanges);
    assert.equal(theDiff.addedPaths.length, 1);
    assert.equal(theDiff.addedPaths[0].label, "Path 2");
    assert.equal(theDiff.removedPaths.length, 0);
  });

  test("diff detects removed bindings after sign-off", () => {
    let state = emptyEgressState();
    const p = addPath(state, { label: "P", type: "direct", healthCheck: { target: "1.1.1.1:443" } }, "op");
    assert.ok(p.ok); if (!p.ok) return;
    state = p.state;

    const s = addStrategy(state, { name: "S", mode: "single", paths: [p.path.id] }, "op");
    assert.ok(s.ok); if (!s.ok) return;
    state = s.state;

    const b = setBinding(state, { service: "nmap", strategyId: s.strategy.id }, "op");
    assert.ok(b.ok); if (!b.ok) return;
    state = b.state;

    state = signOffEgressState(state, "approver");
    state = removeBinding(state, "nmap", "op");

    const theDiff = diffEgressStates(state, state);
    assert.ok(theDiff.hasChanges);
    assert.equal(theDiff.removedBindings.length, 1);
    assert.equal(theDiff.removedBindings[0].service, "nmap");
  });

  test("diff detects strategy changes after sign-off", () => {
    let state = emptyEgressState();
    const p = addPath(state, { label: "P", type: "direct", healthCheck: { target: "1.1.1.1:443" } }, "op");
    assert.ok(p.ok); if (!p.ok) return;
    state = p.state;

    const s = addStrategy(state, { name: "Original", mode: "single", paths: [p.path.id] }, "op");
    assert.ok(s.ok); if (!s.ok) return;
    state = s.state;

    state = signOffEgressState(state, "approver");

    // Add a new strategy after sign-off
    const s2 = addStrategy(state, { name: "New strat", mode: "round-robin", paths: [p.path.id], rotateAfter: 60 }, "op");
    assert.ok(s2.ok); if (!s2.ok) return;
    state = s2.state;

    const theDiff = diffEgressStates(state, state);
    assert.ok(theDiff.hasChanges);
    assert.ok(theDiff.strategyChanges.some((c) => c.includes("New strat")));
  });

  test("no changes after sign-off with no subsequent edits", () => {
    let state = emptyEgressState();
    const p = addPath(state, { label: "P", type: "direct", healthCheck: { target: "1.1.1.1:443" } }, "op");
    assert.ok(p.ok); if (!p.ok) return;
    state = p.state;

    state = signOffEgressState(state, "approver");

    const theDiff = diffEgressStates(state, state);
    assert.ok(!theDiff.hasChanges);
  });

  // ---------------------------------------------------------------------------
  // Signed snapshot nftRules content (policy bundle integration)
  // ---------------------------------------------------------------------------

  test("signed snapshot contains rendered nftRules and composeOverlay", () => {
    let state = emptyEgressState();
    const p = addPath(state, { label: "TOR-C2", type: "tor", tor: { socksPort: 9050 }, healthCheck: { target: "1.1.1.1:443" } }, "op");
    assert.ok(p.ok); if (!p.ok) return;
    state = p.state;

    const s = addStrategy(state, { name: "c2-strat", mode: "single", paths: [p.path.id] }, "op");
    assert.ok(s.ok); if (!s.ok) return;
    state = s.state;

    const b = setBinding(state, { service: "artex", strategyId: s.strategy.id }, "op");
    assert.ok(b.ok); if (!b.ok) return;
    state = b.state;

    const signed = signOffEgressState(state, "approver");
    assert.ok(signed.signedSnapshot !== null);
    const nft = signed.signedSnapshot!.nftRules;
    assert.ok(nft.includes("table inet artrekha_egress"));
    assert.ok(nft.includes("meta cgroup 65545")); // artex = 0x10009
    assert.ok(nft.includes("redirect to"));
    assert.ok(nft.includes(`redirect to :${p.path.redsocksPort}`));
    assert.ok(nft.includes("artex -> TOR-C2 (tor)"));

    const overlay = signed.signedSnapshot!.composeOverlay;
    assert.ok(overlay.includes("PROXY_SERVER"));
    assert.ok(overlay.includes("9050"));
  });

  test("signed snapshot nftRules include revision comment", () => {
    let state = emptyEgressState();
    const p = addPath(state, { label: "X", type: "direct", healthCheck: { target: "1.1.1.1:443" } }, "op");
    assert.ok(p.ok); if (!p.ok) return;
    state = p.state;

    const s = addStrategy(state, { name: "s", mode: "single", paths: [p.path.id] }, "op");
    assert.ok(s.ok); if (!s.ok) return;
    state = s.state;

    const b = setBinding(state, { service: "nmap", strategyId: s.strategy.id }, "op");
    assert.ok(b.ok); if (!b.ok) return;
    state = b.state;

    const signed = signOffEgressState(state, "approver");
    assert.ok(signed.signedSnapshot!.nftRules.includes(`revision ${state.revision}`));
  });

  // ---------------------------------------------------------------------------
  // I2P / Lokinet / Mixnet path types
  // ---------------------------------------------------------------------------

  test("validatePath accepts i2p with socksPort", () => {
    const result = validatePath({
      label: "I2P",
      type: "i2p",
      i2p: { socksPort: 4447 },
      healthCheck: { target: "1.1.1.1:443" },
    });
    assert.ok(result.ok);
    assert.ok(result.warnings.some((w) => w.includes("outprox")));
  });

  test("validatePath accepts lokinet tun mode", () => {
    const result = validatePath({
      label: "Lokinet",
      type: "lokinet",
      lokinet: { mode: "tun" },
      healthCheck: { target: "1.1.1.1:443" },
    });
    assert.ok(result.ok);
    assert.ok(result.warnings.some((w) => w.includes("tun")));
  });

  test("validatePath rejects lokinet without mode", () => {
    const result = validatePath({
      label: "Lokinet",
      type: "lokinet",
      lokinet: {},
      healthCheck: { target: "1.1.1.1:443" },
    });
    assert.ok(!result.ok);
    assert.ok(result.errors.some((e) => e.includes("mode")));
  });

  test("renderEgressNftRules outputs lokinet tun oifname rule", () => {
    let state = emptyEgressState();
    const p = addPath(state, {
      label: "Lokinet-tun",
      type: "lokinet",
      lokinet: { mode: "tun" },
      healthCheck: { target: "1.1.1.1:443" },
    }, "op");
    assert.ok(p.ok); if (!p.ok) return;
    state = p.state;

    const s = addStrategy(state, { name: "loki-strat", mode: "single", paths: [p.path.id] }, "op");
    assert.ok(s.ok); if (!s.ok) return;
    state = s.state;

    const b = setBinding(state, { service: "nmap", strategyId: s.strategy.id }, "op");
    assert.ok(b.ok); if (!b.ok) return;
    state = b.state;

    const rules = renderEgressNftRules(state);
    assert.ok(rules.includes("lokitun0"));
    assert.ok(rules.includes("meta cgroup 65537")); // nmap = 0x10001
    assert.ok(!rules.includes("redirect to")); // tun mode, no redsocks
  });

  test("renderEgressComposeOverlay skips lokinet tun (no redsocks needed)", () => {
    let state = emptyEgressState();
    const p = addPath(state, {
      label: "Lokinet-tun",
      type: "lokinet",
      lokinet: { mode: "tun" },
      healthCheck: { target: "1.1.1.1:443" },
    }, "op");
    assert.ok(p.ok); if (!p.ok) return;
    state = p.state;

    const overlay = renderEgressComposeOverlay(state);
    assert.equal(overlay, "");
  });

  test("mixnet warning mentions C2 and timing decorrelation", () => {
    const result = validatePath({
      label: "Nym",
      type: "mixnet",
      mixnet: { nymClientAddr: "127.0.0.1:1080", provider: "nym" },
      healthCheck: { target: "1.1.1.1:443" },
    });
    assert.ok(result.ok);
    assert.ok(result.warnings.some((w) => w.includes("C2") && w.includes("timing decorrelation")));
  });

  // ---------------------------------------------------------------------------
  // Multiple bindings with default wildcard
  // ---------------------------------------------------------------------------

  test("renderEgressNftRules includes default wildcard binding", () => {
    let state = emptyEgressState();
    const p = addPath(state, {
      label: "VPN-default",
      type: "vpn",
      vpn: { wireguardConfig: "...", provider: "PIA", region: "us-east" },
      healthCheck: { target: "1.1.1.1:443" },
    }, "op");
    assert.ok(p.ok); if (!p.ok) return;
    state = p.state;

    const s = addStrategy(state, { name: "vpn-strat", mode: "single", paths: [p.path.id] }, "op");
    assert.ok(s.ok); if (!s.ok) return;
    state = s.state;

    const b = setBinding(state, { service: "*", strategyId: s.strategy.id }, "op");
    assert.ok(b.ok); if (!b.ok) return;
    state = b.state;

    const rules = renderEgressNftRules(state);
    assert.ok(rules.includes("default (*) -> VPN-default (vpn)"));
    assert.ok(rules.includes("redirect to"));
  });

  test("Helm chart wires egress router overlay template, values, and cgroups nft file", () => {
    const repoRoot = path.resolve(process.cwd(), "..");
    const helmDir = path.join(repoRoot, "deploy", "helm", "artex-fleet");
    const values = fs.readFileSync(path.join(helmDir, "values.yaml"), "utf8");
    const cellYaml = fs.readFileSync(path.join(helmDir, "templates", "cell.yaml"), "utf8");
    const cellEgressYaml = fs.readFileSync(path.join(helmDir, "templates", "cell-egress.yaml"), "utf8");
    const cgroupsNft = fs.readFileSync(path.join(helmDir, "files", "egress-cgroups.nft"), "utf8");

    assert.ok(values.includes("redsocks: ncarlier/redsocks:latest"));
    assert.ok(values.includes("egressRouter:"));
    assert.ok(cellEgressYaml.includes("cell-egress-cgroups"));
    assert.ok(cellEgressYaml.includes("files/egress-cgroups.nft"));
    assert.ok(cellYaml.includes("$egressOn"));
    assert.ok(cellYaml.includes("egress-{{ .id }}"));
    assert.ok(cellYaml.includes("readOnlyRootFilesystem: true"));
    assert.ok(cellYaml.includes("ARTREKHA_EGRESS_CGROUPS"));
    assert.ok(cgroupsNft.includes("table inet artrekha_egress"));
  });

  test("updateStrategy edits mode and pool and PUT /api/egress/strategies/:id persists", async (t) => {
    let state = emptyEgressState();
    const p1 = addPath(state, { label: "TOR-1", type: "tor", tor: { socksPort: 9050, controlPort: 9051 }, healthCheck: { target: "check.torproject.org:443" } }, "op");
    assert.ok(p1.ok); if (!p1.ok) return; state = p1.state;
    const p2 = addPath(state, { label: "I2P-1", type: "i2p", i2p: { socksPort: 4447 }, healthCheck: { target: "127.0.0.1:4447" } }, "op");
    assert.ok(p2.ok); if (!p2.ok) return; state = p2.state;
    const s = addStrategy(state, { name: "pool-1", mode: "single", paths: [p1.path.id] }, "op");
    assert.ok(s.ok); if (!s.ok) return; state = s.state;

    const u = updateStrategy(state, s.strategy.id, { mode: "round-robin", paths: [p1.path.id, p2.path.id], rotateAfter: 10 }, "op");
    assert.ok(u.ok); if (!u.ok) return;
    assert.equal(u.strategy.mode, "round-robin");
    assert.deepEqual(u.strategy.paths, [p1.path.id, p2.path.id]);
    assert.equal(u.strategy.rotateAfter, 10);

    const missing = updateStrategy(state, "does-not-exist", { mode: "single" }, "op");
    assert.equal(missing.ok, false);
    if (!missing.ok) assert.equal(missing.notFound, true);

    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "artrekha-egress-put-"));
    const repoRoot = path.resolve(process.cwd(), "..");
    const env: Record<string, string> = {
      DATA_DIR: path.join(tmp, "data"),
      POLICY_OUTPUT_DIR: path.join(tmp, "policy"),
      ARTREKHA_KEYS_DIR: path.join(tmp, "keys"),
      GATEWAY_STATUS_FILE: path.join(tmp, "gw.json"),
      ARTREKHA_SETUP_WIZARD: "off",
      ARTREKHA_AUTH_MODE: "token",
      ARTREKHA_AUTH_TOKENS: "op-tok:operator:bob",
      SCOPE_POLICY_FILE: path.join(repoRoot, "scope.example.yaml"),
    };
    const saved: Record<string, string | undefined> = {};
    for (const [k, v] of Object.entries(env)) {
      saved[k] = process.env[k];
      process.env[k] = v;
    }

    const config = loadConfig();
    const scopeYaml = fs.readFileSync(config.scopePolicyFile, "utf8");
    const scope = parseScopeYaml(scopeYaml);
    const store = new StateStore(config.dataDir, {
      scope,
      scopeYaml,
      ingestion: null,
      assets: [],
      warnAcknowledgedIds: [],
      gates: null,
      activePolicy: {
        status: "LOCKDOWN",
        sha256: "0".repeat(64),
        rulesText: "",
        endpoints: [],
        l2Signature: "none",
        appliedAt: new Date().toISOString(),
        engagementId: scope.engagement_id,
      },
      researchAudit: [],
      routerHistory: [],
      spiderfootConfig: { mode: "demo", url: "", allowActive: false, configuredCredentials: false },
      candidateQueue: [],
    });
    store.updateState((draft) => { draft.egressRouter = state; }, "seed");

    const app = express();
    app.use(express.json());
    const router = express.Router();
    registerEgressRoutes(router, { config, store });
    app.use("/api", router);

    const server: http.Server = await new Promise((resolve) => {
      const srv = app.listen(0, "127.0.0.1", () => resolve(srv));
    });
    t.after(() => {
      server.close();
      for (const [k, v] of Object.entries(saved)) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
      }
      fs.rmSync(tmp, { recursive: true, force: true });
    });

    const port = (server.address() as { port: number }).port;
    const headers = { Authorization: "Bearer op-tok", "Content-Type": "application/json" };

    const putRes = await fetch(`http://127.0.0.1:${port}/api/egress/strategies/${s.strategy.id}`, {
      method: "PUT",
      headers,
      body: JSON.stringify({ mode: "timed-rotate", paths: [p1.path.id, p2.path.id], rotateAfter: 45 }),
    });
    assert.equal(putRes.status, 200);
    const body = await putRes.json() as { strategy: { mode: string; paths: string[]; rotateAfter: number } };
    assert.equal(body.strategy.mode, "timed-rotate");
    assert.deepEqual(body.strategy.paths, [p1.path.id, p2.path.id]);
    assert.equal(body.strategy.rotateAfter, 45);

    const notFoundRes = await fetch(`http://127.0.0.1:${port}/api/egress/strategies/nope`, {
      method: "PUT",
      headers,
      body: JSON.stringify({ mode: "single" }),
    });
    assert.equal(notFoundRes.status, 404);
  });

  test("egress-rotator: selectActivePath covers all 5 modes, atomic nft swap, and compose overlay", async () => {
    const repoRoot = path.resolve(process.cwd(), "..");
    const rotatorPath = path.join(repoRoot, "deploy", "fleet", "cell", "egress-rotator", "rotator.mjs");
    const rotator = await import(pathToFileURL(rotatorPath).href) as {
      selectActivePath: (
        strategy: { id?: string; mode: string; paths: string[]; rotateAfter?: number },
        pool: Array<{ id: string; type: string; label?: string; redsocksPort?: number; healthy?: boolean }>,
        tick?: { tickCount?: number; nowMs?: number; lastRotatedAtMs?: number; currentIndex?: number; rng?: () => number }
      ) => { path: { id: string; type: string; redsocksPort?: number } | null; nextIndex: number; rotated: boolean; lastRotatedAtMs: number };
      renderAtomicNftSwap: (opts: {
        bindings: Array<{ service: string; strategyId: string }>;
        strategyById: Map<string, { id: string; mode: string; paths: string[] }>;
        activePathByStrategy: Map<string, { id: string; type: string; label?: string; redsocksPort?: number }>;
      }) => string;
      runRotationTick: (opts: {
        state: unknown;
        dryRun?: boolean;
        tickCount?: number;
        probeFn?: () => Promise<{ ok: boolean; latencyMs: number }>;
      }) => Promise<{ ok: boolean; nftScript?: string }>;
    };

    const pA = { id: "p1", type: "tor", label: "TOR-A", redsocksPort: 12346, healthy: true };
    const pB = { id: "p2", type: "i2p", label: "I2P-B", redsocksPort: 12347, healthy: true };
    const pC = { id: "p3", type: "vpn", label: "VPN-C", redsocksPort: 12348, healthy: false };

    assert.equal(rotator.selectActivePath({ mode: "single", paths: ["p1", "p2"] }, [pA, pB]).path?.id, "p1");
    assert.equal(rotator.selectActivePath({ mode: "failover", paths: ["p3", "p2"] }, [pC, pB]).path?.id, "p2");
    assert.equal(rotator.selectActivePath({ mode: "round-robin", paths: ["p1", "p2"], rotateAfter: 1 }, [pA, pB], { tickCount: 0 }).path?.id, "p1");
    assert.equal(rotator.selectActivePath({ mode: "round-robin", paths: ["p1", "p2"], rotateAfter: 1 }, [pA, pB], { tickCount: 1 }).path?.id, "p2");
    assert.equal(rotator.selectActivePath({ mode: "weighted-random", paths: ["p1", "p2"] }, [pA, pB], { rng: () => 0.8 }).path?.id, "p2");
    const timedNotDue = rotator.selectActivePath(
      { mode: "timed-rotate", paths: ["p1", "p2"], rotateAfter: 60 },
      [pA, pB],
      { nowMs: 120_000, lastRotatedAtMs: 100_000, currentIndex: 0 }
    );
    assert.equal(timedNotDue.rotated, false);
    assert.equal(timedNotDue.path?.id, "p1");
    const timedDue = rotator.selectActivePath(
      { mode: "timed-rotate", paths: ["p1", "p2"], rotateAfter: 60 },
      [pA, pB],
      { nowMs: 170_000, lastRotatedAtMs: 100_000, currentIndex: 0 }
    );
    assert.equal(timedDue.rotated, true);
    assert.equal(timedDue.path?.id, "p2");

    const stratMap = new Map([["s1", { id: "s1", mode: "round-robin", paths: ["p1", "p2"] }]]);
    const activeMap = new Map([["s1", pB]]);
    const nft = rotator.renderAtomicNftSwap({
      bindings: [{ service: "nmap", strategyId: "s1" }, { service: "*", strategyId: "s1" }],
      strategyById: stratMap,
      activePathByStrategy: activeMap,
    });
    assert.ok(nft.includes("flush chain inet artrekha_egress egress_route"));
    assert.ok(nft.includes("meta cgroup 65537 tcp dport != { 12345-12399 } redirect to :12347"));
    assert.ok(nft.includes("tcp dport != { 12345-12399 } redirect to :12347"));

    // Compose overlay includes egress-rotator only when non-single strategy exists.
    let state = emptyEgressState();
    const ap1 = addPath(state, { label: "TOR-A", type: "tor", tor: { socksPort: 9050, controlPort: 9051 }, healthCheck: { target: "127.0.0.1:9050" } }, "op");
    assert.ok(ap1.ok); if (!ap1.ok) return; state = ap1.state;
    const ap2 = addPath(state, { label: "I2P-B", type: "i2p", i2p: { socksPort: 4447 }, healthCheck: { target: "127.0.0.1:4447" } }, "op");
    assert.ok(ap2.ok); if (!ap2.ok) return; state = ap2.state;
    const singleStrat = addStrategy(state, { name: "static", mode: "single", paths: [ap1.path.id] }, "op");
    assert.ok(singleStrat.ok); if (!singleStrat.ok) return;
    assert.ok(!renderEgressComposeOverlay(singleStrat.state).includes("egress-rotator:"));

    const rrStrat = addStrategy(state, { name: "rotate", mode: "round-robin", paths: [ap1.path.id, ap2.path.id], rotateAfter: 5 }, "op");
    assert.ok(rrStrat.ok); if (!rrStrat.ok) return;
    const bindRes = setBinding(rrStrat.state, { service: "httpx", strategyId: rrStrat.strategy.id }, "op");
    assert.ok(bindRes.ok); if (!bindRes.ok) return;
    const compose = renderEgressComposeOverlay(bindRes.state);
    assert.ok(compose.includes("egress-rotator:"));
    assert.ok(compose.includes("NET_ADMIN"));

    const tickRes = await rotator.runRotationTick({
      state: bindRes.state,
      dryRun: true,
      tickCount: 5,
      probeFn: async () => ({ ok: true, latencyMs: 3 }),
    });
    assert.equal(tickRes.ok, true);
    assert.ok((tickRes.nftScript ?? "").includes("table inet artrekha_egress"));

    const helmCell = fs.readFileSync(path.join(repoRoot, "deploy", "helm", "artex-fleet", "templates", "cell.yaml"), "utf8");
    const helmValues = fs.readFileSync(path.join(repoRoot, "deploy", "helm", "artex-fleet", "values.yaml"), "utf8");
    assert.ok(helmValues.includes("rotatorEnabled: false"));
    assert.ok(helmCell.includes("$c.egressRouter.rotatorEnabled"));
    assert.ok(helmCell.includes("name: egress-rotator"));
  });
});
