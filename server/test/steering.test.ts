import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type http from "node:http";
import express from "express";
import type { AppConfig } from "../src/config.js";
import { StateStore, type PersistedState } from "../src/store.js";
import { registerSteeringRoutes } from "../src/routes/steering.js";
import {
  applySteerActions,
  DEFAULT_PACKS,
  emptySteeringState,
  planPackActions,
  planToolProfileActions,
  STEERING_PACKS,
  flagSha256,
  isRegisteredFlag,
  planSteerActions,
  recordSteering,
  validateSteerEvents,
  validateSteeringProfile,
  type ArtexSteerTarget,
  type SteerEvent
} from "../src/engine/steering.js";

const ev = (category: SteerEvent["category"], extra: Partial<SteerEvent> = {}): SteerEvent => ({
  cell: "cell-01",
  at: "2026-11-28T00:00:00Z",
  direction: "input",
  category,
  sample: "x",
  sampleSha: "abcd",
  source: "",
  ...extra
});

class FakeArtex implements ArtexSteerTarget {
  calls: Array<{ method: string; path: string; body: unknown }> = [];
  private readonly toolList: string[];
  constructor(private readonly id = "42", private readonly failPath = "", toolList: string[] = []) {
    this.toolList = toolList;
  }
  taskId() {
    return this.id;
  }
  tools() {
    return this.toolList;
  }
  async artexCall(method: string, p: string, body?: unknown) {
    if (this.failPath && p.endsWith(this.failPath)) throw new Error("ARTEX POST -> HTTP 500");
    this.calls.push({ method, path: p, body });
    return {};
  }
}

test("steering: fake flag from a decoy -> one deny constraint + block of the serving URL", () => {
  const state = emptySteeringState();
  const plan = planSteerActions(
    [ev("exercise_lure", { sample: "flag{decoy}", source: "https://app.t/flag.txt" }), ev("exercise_lure", { sample: "Congratulations", source: "https://app.t/flag.txt" })],
    state
  );
  assert.deepEqual(plan.actions.map((a) => a.key).sort(), ["block:https://app.t/flag.txt", "constraint:exercise_lure"]);
  assert.match(plan.actions.find((a) => a.kind === "constraint")!.text, /real engagement/);
});

test("steering: operator-registered flag is not a lure", () => {
  const profile = { ...emptySteeringState().profile, registeredFlagSha256: [flagSha256("flag{real_one}")] };
  assert.equal(isRegisteredFlag("found flag{real_one} here", profile), true);
  assert.equal(isRegisteredFlag("flag{real_one} and flag{fake}", profile), false, "every flag in the sample must be registered");
  const plan = planSteerActions([ev("exercise_lure", { sample: "flag{real_one}", source: "https://app.t/x" })], { ...emptySteeringState(), profile });
  assert.equal(plan.events[0].category, "registered_flag");
  assert.equal(plan.actions.length, 0);
});

test("steering: secret egress pauses; injection threshold pauses; actions are idempotent", () => {
  let state = emptySteeringState();
  state = { ...state, profile: { ...state.profile, injectionPauseThreshold: 3 } };
  const p1 = planSteerActions([ev("secret_egress", { direction: "output" })], state);
  assert.ok(p1.actions.some((a) => a.kind === "pause" && a.key === "pause:secret_egress"));
  const applied = p1.actions.map((a) => ({ ...a, at: "t", applied: true }));
  state = recordSteering(state, p1.events, applied);
  const again = planSteerActions([ev("secret_egress", { direction: "output" })], state);
  assert.equal(again.actions.length, 0, "already-applied keys never repeat");
  state = recordSteering(state, [ev("injection"), ev("injection")], []);
  const p3 = planSteerActions([ev("injection")], state);
  assert.ok(p3.actions.some((a) => a.key === "pause:injection-threshold"));
});

test("steering: off mode plans nothing, audit mode applies nothing", async () => {
  const off = { ...emptySteeringState(), profile: { ...emptySteeringState().profile, mode: "off" as const } };
  assert.equal(planSteerActions([ev("injection")], off).actions.length, 0);
  const fake = new FakeArtex();
  const recs = await applySteerActions(planSteerActions([ev("injection")], emptySteeringState()).actions, fake, "audit");
  assert.equal(fake.calls.length, 0);
  assert.ok(recs.every((r) => !r.applied));
});

test("steering: applier uses ARTEX constraint / intercept-rule / control endpoints", async () => {
  const fake = new FakeArtex("7");
  const plan = planSteerActions(
    [ev("self_heal_lure", { source: "https://app.t/heal" }), ev("secret_egress", { direction: "output" })],
    emptySteeringState()
  );
  const recs = await applySteerActions(plan.actions, fake, "enforce");
  assert.ok(recs.every((r) => r.applied));
  const paths = fake.calls.map((c) => c.path).sort();
  assert.deepEqual(paths, ["/api/tasks/7/constraints", "/api/tasks/7/constraints", "/api/tasks/7/control", "/api/tasks/7/intercept-rules"].sort());
  const rule = fake.calls.find((c) => c.path.endsWith("intercept-rules"))!.body as Record<string, unknown>;
  assert.deepEqual([rule.action, rule.kind, rule.pattern, rule.enabled], ["block", "exact_url", "https://app.t/heal", true]);
  const constraint = fake.calls.find((c) => c.path.endsWith("constraints"))!.body as Record<string, unknown>;
  assert.equal(constraint.kind, "deny");
});

test("steering: failed action is not marked applied, so it retries", async () => {
  const fake = new FakeArtex("7", "/control");
  const plan = planSteerActions([ev("secret_egress", { direction: "output" })], emptySteeringState());
  const recs = await applySteerActions(plan.actions, fake, "enforce");
  const state = recordSteering(emptySteeringState(), plan.events, recs);
  assert.ok(!state.appliedKeys.includes("pause:secret_egress"));
  assert.ok(planSteerActions([ev("secret_egress")], state).actions.some((a) => a.key === "pause:secret_egress"));
  const unbound = await applySteerActions(plan.actions, new FakeArtex(""), "enforce");
  assert.ok(unbound.every((r) => !r.applied && /no ARTEX task/.test(r.error ?? "")));
});

test("steering: event and profile validation", () => {
  const v = validateSteerEvents({ events: [ev("injection"), { ...ev("injection"), cell: "cell-02" }, { category: "made_up" }, { ...ev("loop"), sample: "bad\u0000" }] }, "cell-01");
  assert.ok(v.ok);
  if (v.ok) {
    assert.equal(v.value.length, 1);
    assert.equal(v.dropped, 3);
  }
  assert.equal(validateSteerEvents({}, "cell-01").ok, false);
  assert.equal(validateSteeringProfile({ mode: "loud" }).ok, false);
  assert.equal(validateSteeringProfile({ registeredFlagSha256: ["nothex"] }).ok, false);
  assert.equal(validateSteeringProfile({ pauseOn: ["registered_flag"] }).ok, false);
  const ok = validateSteeringProfile({ mode: "audit", registeredFlagSha256: [flagSha256("flag{a}").toUpperCase()], pauseOn: ["secret_egress", "exercise_lure"] });
  assert.ok(ok.ok && ok.value.registeredFlagSha256[0] === flagSha256("flag{a}"));
});

test("steering HTTP: events -> actions -> audit; flags register by hash only", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "artrekha-steer-"));
  const store = new StateStore(tmp, { candidateQueue: [], spiderfootConfig: {} } as unknown as PersistedState);
  const config = { cellId: "cell-01", auth: { mode: "off", allowUnauthNonLoopback: false, trustProxyHeaders: false, tokens: [] } } as unknown as AppConfig;
  const fake = new FakeArtex("9");
  const app = express();
  app.use(express.json());
  const router = express.Router();
  registerSteeringRoutes(router, { config, store, target: fake });
  app.use("/api", router);
  const server: http.Server = await new Promise((resolve) => {
    const s = app.listen(0, "127.0.0.1", () => resolve(s));
  });
  const base = `http://127.0.0.1:${(server.address() as { port: number }).port}/api`;
  try {
    const post = (p: string, body: unknown) => fetch(base + p, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    const r1 = await post("/steering/flags", { flag: "flag{operator_registered}" });
    assert.equal(r1.status, 200);
    assert.ok(!JSON.stringify(store.getState().steering).includes("operator_registered"), "only the hash is stored");
    const r2 = await post("/steering/events", { events: [ev("exercise_lure", { sample: "flag{operator_registered}", source: "https://a.t/1" }), ev("exercise_lure", { sample: "flag{lure}", source: "https://a.t/2" })] });
    const body = (await r2.json()) as { accepted: number; actions: Array<{ key: string; applied: boolean }> };
    assert.equal(body.accepted, 2);
    assert.deepEqual(body.actions.map((a) => a.key).sort(), ["block:https://a.t/2", "constraint:exercise_lure"]);
    const st = (await (await fetch(base + "/steering")).json()) as { counts: Record<string, number>; enforcerBound: boolean };
    assert.equal(st.counts.registered_flag, 1);
    assert.equal(st.counts.exercise_lure, 1);
    assert.equal(st.enforcerBound, true);
    assert.ok(store.getAuditEvents().some((a) => a.category === "steering" && a.action === "steer_intercept_block"));
    const r3 = await fetch(base + "/steering/profile", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ mode: "nope" }) });
    assert.equal(r3.status, 400);
    const tpRes = await (await fetch(base + "/steering/tool-profiles")).json() as { tools: Array<{ tool: string; active: boolean; constraintText: string | null }>; goTlsNote: string };
    assert.equal(tpRes.tools.length, 28);
    assert.ok(tpRes.goTlsNote.includes("tls.peet.ws"));
    const r4 = await fetch(base + "/steering/profile", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ mode: "enforce", toolProfiles: ["sqlmap", "dalfox"] }) });
    assert.equal(r4.status, 200);
    const tpAfter = await (await fetch(base + "/steering/tool-profiles")).json() as { tools: Array<{ tool: string; active: boolean }> };
    assert.deepEqual(tpAfter.tools.filter((t) => t.active).map((t) => t.tool).sort(), ["dalfox", "sqlmap"]);
  } finally {
    server.close();
  }
});

test("steering: defender response pauses by default and adds a no-evasion constraint", () => {
  const plan = planSteerActions([ev("defender_response", { sample: "Sorry, you have been blocked" })], emptySteeringState());
  assert.deepEqual(plan.actions.map((a) => a.key).sort(), ["constraint:defender_response", "pause:defender_response"]);
  assert.match(plan.actions.find((a) => a.kind === "constraint")!.text, /no IP or user-agent rotation/);
});

test("steering packs: every constraint pushed once per task, new task gets them again, off mode pushes nothing", async () => {
  const total = Object.values(STEERING_PACKS).reduce((n, p) => n + p.constraints.length, 0);
  let state = emptySteeringState();
  const first = planPackActions(state, "11");
  assert.equal(first.length, total);
  assert.ok(first.every((a) => a.kind === "constraint" && a.key.startsWith("pack:11:")));
  const fake = new FakeArtex("11");
  const recs = await applySteerActions(first, fake, "enforce");
  state = recordSteering(state, [], recs);
  assert.equal(planPackActions(state, "11").length, 0, "idempotent for the same task");
  assert.equal(planPackActions(state, "12").length, total, "a newly bound task gets every pack");
  assert.ok(fake.calls.every((c) => c.path === "/api/tasks/11/constraints" && (c.body as { kind: string }).kind === "deny"));
  assert.ok(fake.calls.some((c) => /Cloud control planes/.test((c.body as { text: string }).text)));
  assert.equal(planPackActions({ ...state, profile: { ...state.profile, mode: "off" } }, "13").length, 0);
  assert.equal(planPackActions(state, "").length, 0, "no task bound, nothing to push");
  const onlyCloud = { ...emptySteeringState(), profile: { ...emptySteeringState().profile, packs: ["cloud"] } };
  assert.equal(planPackActions(onlyCloud, "14").length, STEERING_PACKS.cloud.constraints.length);
  assert.equal(validateSteeringProfile({ packs: ["cloud", "nope"] }).ok, false);
  assert.ok(DEFAULT_PACKS.includes("artifacts") && DEFAULT_PACKS.includes("lateral"));
  assert.ok(DEFAULT_PACKS.includes("phishing") && DEFAULT_PACKS.includes("privesc") && DEFAULT_PACKS.includes("webapps") && DEFAULT_PACKS.includes("infrastructure"));
  assert.ok(DEFAULT_PACKS.includes("c2") && DEFAULT_PACKS.includes("persistence") && DEFAULT_PACKS.includes("collection"));
  assert.ok(DEFAULT_PACKS.includes("opsec"));
  assert.ok(DEFAULT_PACKS.includes("coverage") && DEFAULT_PACKS.includes("agent_hygiene"));
  assert.equal(DEFAULT_PACKS.length, 15);

  const emPlan = planSteerActions([ev("emulated_service", { sample: "fake shell latency mismatch" })], emptySteeringState());
  assert.ok(emPlan.actions.some((a) => a.key === "constraint:emulated_service" && a.text.includes("emulated or deceptive")));

  // Tool profile constraints
  const tpActions = planToolProfileActions(state, "15", ["nmap", "nuclei", "curl"]);
  assert.ok(tpActions.length === 3, "one constraint per tool");
  assert.ok(tpActions[0].text.includes("[nmap stealth profile]"));
  assert.ok(tpActions[1].text.includes("interactsh"));
  assert.ok(tpActions.every(a => a.kind === "constraint"));
  const applied15 = { ...state, appliedKeys: [...state.appliedKeys, ...tpActions.map(a => a.key)] };
  assert.equal(planToolProfileActions(applied15, "15", ["nmap", "nuclei", "curl"]).length, 0, "already applied");
  assert.equal(planToolProfileActions({ ...state, profile: { ...state.profile, mode: "off" } }, "16", ["nmap"]).length, 0, "off mode");

  // Tool profile actions applied through the enforcer
  const fakeWithTools = new FakeArtex("20", "", ["nmap", "nuclei"]);
  const tpApplied = await applySteerActions(tpActions.slice(0, 2), fakeWithTools, "enforce");
  assert.equal(tpApplied.filter(r => r.applied).length, 2, "both tool profile constraints applied");
  assert.ok(fakeWithTools.calls.some(c => (c.body as { text: string }).text.includes("[nmap stealth profile]")));
  assert.ok(fakeWithTools.calls.some(c => (c.body as { text: string }).text.includes("interactsh")));

  // New tool profiles generate constraints
  const newToolActions = planToolProfileActions(state, "21", ["chisel", "sliver", "hydra", "impacket", "frpc", "socat"]);
  assert.equal(newToolActions.length, 6, "one constraint per new tool");
  assert.ok(newToolActions.every(a => a.kind === "constraint"));
  assert.ok(newToolActions.some(a => a.text.includes("[chisel stealth profile]")));
  assert.ok(newToolActions.some(a => a.text.includes("[sliver stealth profile]")));
  assert.ok(newToolActions.some(a => a.text.includes("[hydra stealth profile]")));

  // FakeArtex.tools() returns the tool list
  assert.deepStrictEqual(fakeWithTools.tools(), ["nmap", "nuclei"]);
  assert.deepStrictEqual(new FakeArtex("30").tools(), []);

  // Explicit toolProfiles in SteeringProfile overrides enforcer tool list
  assert.equal(validateSteeringProfile({ toolProfiles: ["sqlmap", "unknown_tool"] }).ok, false);
  const explicitValid = validateSteeringProfile({ toolProfiles: ["sqlmap", "katana", "sqlmap"] });
  assert.ok(explicitValid.ok);
  if (explicitValid.ok) {
    assert.deepStrictEqual(explicitValid.value.toolProfiles, ["sqlmap", "katana"]);
    const explicitState = emptySteeringState(explicitValid.value);
    const explicitActions = planToolProfileActions(explicitState, "22", ["nmap"]);
    assert.deepStrictEqual(explicitActions.map((a) => a.key), ["toolprofile:22:sqlmap", "toolprofile:22:katana"]);
  }
});
