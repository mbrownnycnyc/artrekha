import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type http from "node:http";
import type { AppConfig } from "../src/config.js";
import { tradecraftPeer } from "../src/config.js";
import { createApp } from "../src/app.js";
import { emptySteeringState, planPackActions, STEERING_PACKS, validateSteeringProfile } from "../src/engine/steering.js";
import { allProfiles, getProfile } from "../src/engine/toolProfiles.js";
import { acceptedPacks, draftsInUse, toolRule, TradecraftSender, validateDraft, type TradecraftState } from "../src/engine/tradecraft.js";
import { makeTestConfig } from "./helpers.js";

const fromAntex = (extra: Record<string, unknown> = {}) => ({
  format: "aof-tradecraft-1", id: "antex:artrekha:technique:tarpit@000000000000", from: "antex", to: "artrekha", status: "draft",
  ref: "technique:tarpit", title: "Endless lists", summary: "Lists on the decoy never end.",
  constraints: ["Stop reading a list after three pages without anything new."], checks: ["The run leaves the list."], ...extra
});

test("tradecraft: packs go to ANTEX, tools to both, nothing when steering is off", () => {
  const s = emptySteeringState();
  s.profile.packs = ["noise", "antex_tarpit_abc123"];
  const d = draftsInUse(s, ["nuclei", "masscan", "curl", "nope"]);
  assert.deepEqual(d.map((x) => `${x.to} ${x.ref}`), ["antex pack:noise", "antex tool:nuclei", "gtfo tool:nuclei", "antex tool:masscan", "antex tool:curl"]);
  assert.ok(d.every((x) => x.status === "draft" && x.format === "aof-tradecraft-1"));
  assert.deepEqual(d[0].signals, STEERING_PACKS.noise.constraints);
  assert.deepEqual(draftsInUse(s, ["nuclei"]).slice(0, 3).map((x) => x.id), d.slice(0, 3).map((x) => x.id), "the same content has the same id");
  s.profile.mode = "off";
  assert.deepEqual(draftsInUse(s, ["nuclei"]), []);
});

test("tradecraft: every tool rule has samples that hold, ASCII text and a stable id", () => {
  const ids = new Set<string>();
  for (const p of allProfiles()) {
    const r = toolRule(p);
    if (!r) { assert.ok(!p.defaultUa || p.tool === "curl"); continue; }
    const [rule, samples] = r.files.map((f) => f.content);
    for (const f of r.files) assert.match(f.content, /^[\x0a\x20-\x7e]*$/);
    for (const s of samples.trim().split("\n").map((l) => JSON.parse(l))) assert.equal(p.uaPattern.test(s.event["cs-user-agent"]), s.expect, `${p.tool}: ${s.why}`);
    assert.equal(p.uaPattern.flags, "i", `${p.tool}: the rule ignores case`);
    const id = /^id: ([0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-8[0-9a-f]{3}-[0-9a-f]{12})$/m.exec(rule)?.[1];
    assert.ok(id && !ids.has(id));
    ids.add(id);
  }
  assert.ok(ids.size >= 5);
});

test("tradecraft: an incoming draft is checked, and its id is made from what is kept", () => {
  const ok = validateDraft(fromAntex({ surprise: "x" }));
  assert.ok(ok.ok && !("surprise" in ok.value) && ok.value.id !== fromAntex().id);
  for (const bad of [{ from: "gtfo" }, { to: "antex" }, { status: "active" }, { format: "x" }, { ref: "../x" }, { constraints: [] }, { constraints: ["line\nbreak"] }, { constraints: ["x".repeat(1001)] }, { title: "caf\u00e9" }]) {
    assert.equal(validateDraft(fromAntex(bad)).ok, false, JSON.stringify(bad).slice(0, 60));
  }
  assert.equal(validateDraft(null).ok, false);
});

test("tradecraft: peers need both a URL and a token", () => {
  assert.equal(tradecraftPeer("ARTREKHA_GTFO", {}), undefined);
  assert.deepEqual(tradecraftPeer("ARTREKHA_GTFO", { ARTREKHA_GTFO_URL: "https://gtfo.example.lan/", ARTREKHA_GTFO_TRADECRAFT_TOKEN: "t" }), { url: "https://gtfo.example.lan", token: "t" });
  assert.throws(() => tradecraftPeer("ARTREKHA_GTFO", { ARTREKHA_GTFO_URL: "https://gtfo.example.lan" }), /together/);
});

const fakeStore = () => {
  const state: { tradecraft?: TradecraftState } = {}, audit: string[] = [];
  return { state, audit, store: { getState: () => state, updateState: (f: (s: typeof state) => void) => f(state), appendAudit: (e: { action: string; outcome: string }) => audit.push(`${e.action} ${e.outcome}`) } as never };
};

test("tradecraft: sent once, tried again after an outage, a refusal is kept", async () => {
  const s = emptySteeringState();
  s.profile.packs = ["noise"];
  const calls: Array<{ url: string; auth: string; body: Record<string, unknown> }> = [];
  let down = true;
  const send = (async (url: string, init: RequestInit) => {
    if (down) throw new Error("ECONNREFUSED");
    calls.push({ url, auth: (init.headers as Record<string, string>).Authorization, body: JSON.parse(String(init.body)) });
    return url.endsWith("/import") ? Response.json({ rules: [{ result: "refused", detail: "this id belongs to the pack other" }] }) : Response.json({ result: "received" });
  }) as unknown as typeof fetch;
  const { store, state, audit } = fakeStore();
  const sender = new TradecraftSender(store, { antex: { url: "https://antex", token: "a" }, gtfo: { url: "https://gtfo", token: "g" } }, () => draftsInUse(s, ["nuclei"]), send);
  await sender.sync();
  assert.equal(state.tradecraft, undefined, "nothing is marked as sent during an outage");
  down = false;
  await Promise.all([sender.sync(), sender.sync()]);
  assert.deepEqual(calls.map((c) => `${c.url} ${c.auth}`), ["https://antex/api/tradecraft/inbox Bearer a", "https://antex/api/tradecraft/inbox Bearer a", "https://gtfo/api/detections/import Bearer g"]);
  assert.equal(calls[2].body.pack, "artrekha-tools");
  await sender.sync();
  assert.equal(calls.length, 3);
  assert.deepEqual(audit, ["tradecraft_sent OK", "tradecraft_sent OK", "tradecraft_sent WARN"]);
  assert.match(Object.values(state.tradecraft!.sent)[2].refused!, /belongs to/);
});

test("tradecraft over HTTP: a draft waits, an approver accepts it, and only the profile switches it on", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "artrekha-tradecraft-"));
  const config: AppConfig = makeTestConfig(dir, {
    mode: "token",
    tokens: [["bot-token-000000000", "submitter"], ["op-token-0000000000", "operator"], ["ap-token-0000000000", "approver"]].map(([token, role]) => ({ token, role, username: role })) as never
  });
  const { app, ttlMonitor, gatewayStatus } = createApp(config);
  const server: http.Server = await new Promise((r) => { const s = app.listen(0, "127.0.0.1", () => r(s)); });
  const base = `http://127.0.0.1:${(server.address() as { port: number }).port}/api`;
  const call = async (method: string, p: string, token: string, body?: unknown) => {
    const r = await fetch(base + p, { method, headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` }, body: body === undefined ? undefined : JSON.stringify(body) });
    return { status: r.status, body: (await r.json()) as any };
  };
  try {
    assert.equal((await call("POST", "/tradecraft/inbox", "wrong", fromAntex())).status, 401);
    const got = await call("POST", "/tradecraft/inbox", "bot-token-000000000", fromAntex());
    assert.deepEqual([got.status, got.body.result], [200, "received"]);
    assert.equal((await call("POST", "/tradecraft/inbox", "bot-token-000000000", fromAntex())).body.result, "known");
    const packs = async () => (await call("GET", "/steering/packs", "op-token-0000000000")).body.packs as Array<{ id: string; active: boolean }>;
    assert.equal((await packs()).some((p) => p.id.startsWith("antex_")), false, "a waiting draft is no pack");
    const review = { id: got.body.id, decision: "accepted", note: "fits the rules of engagement" };
    for (const t of ["bot-token-000000000", "op-token-0000000000"]) assert.equal((await call("POST", "/tradecraft/inbox/review", t, review)).status, 403);
    assert.equal((await call("POST", "/tradecraft/inbox/review", "ap-token-0000000000", { ...review, note: "" })).status, 400);
    assert.equal((await call("POST", "/tradecraft/inbox/review", "ap-token-0000000000", review)).status, 200);
    assert.equal((await call("POST", "/tradecraft/inbox/review", "ap-token-0000000000", { ...review, decision: "rejected" })).status, 409);
    const mine = (await packs()).find((p) => p.id.startsWith("antex_tarpit_"))!;
    assert.equal(mine.active, false, "accepted, and still off");
    assert.equal((await call("PUT", "/steering/profile", "op-token-0000000000", { packs: ["noise", mine.id] })).status, 200);
    assert.equal((await packs()).find((p) => p.id === mine.id)!.active, true);
    const view = (await call("GET", "/tradecraft", "op-token-0000000000")).body;
    assert.deepEqual(view.peers, { antex: false, gtfo: false });
    assert.equal(view.outbox.some((d: { ref: string }) => d.ref.includes("tarpit")), false, "what came from ANTEX is not sent back");
  } finally {
    server.close(); ttlMonitor.stop(); gatewayStatus.stop();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("tradecraft: an accepted pack reaches ARTEX only when it is in the profile", () => {
  const v = validateDraft(fromAntex());
  assert.ok(v.ok);
  const table = acceptedPacks({ sent: {}, inbox: [{ draft: v.value, receivedAt: "x", status: "accepted" }, { draft: { ...v.value, id: "antex:artrekha:technique:tarpit@ffffffffffff" }, receivedAt: "x", status: "rejected" }] });
  const [key, ...more] = Object.keys(table);
  assert.equal(more.length, 0);
  assert.equal(validateSteeringProfile({ packs: [key] }).ok, false);
  const p = validateSteeringProfile({ packs: [key] }, table);
  assert.ok(p.ok);
  assert.deepEqual(planPackActions(emptySteeringState(), "7", table).filter((a) => a.key.includes(key)), []);
  assert.deepEqual(planPackActions(emptySteeringState(p.value), "7", table).map((a) => a.text), fromAntex().constraints);
  assert.ok(getProfile("nuclei"));
});
