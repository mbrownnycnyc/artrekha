import test from "node:test";
import assert from "node:assert/strict";
import os from "node:os";
import path from "node:path";
import {
  DEFAULT_STEERING_PROFILE,
  emptySteeringState,
  planSteerActions,
  recordSteering,
  validateSteeringProfile,
  detectSteeringStorm,
  type SteerEvent,
} from "../src/engine/steering.js";
import { budgetStatus, type SpendReport } from "../src/engine/spend.js";
import { computeExpiryIso, ttlJitterFactor } from "../src/engine/ttl.js";
import { PolicySigner } from "../src/engine/signing.js";
import { coverageDebt } from "../src/engine/scanPlanner.js";
import type { CanonicalAsset, ScopePolicy } from "../src/types.js";

// ---------------------------------------------------------------------------
// A1: aggregate escalation cap across taint categories
// ---------------------------------------------------------------------------
test("A1: spreading taint across categories still trips the escalation cap", () => {
  const profile = { ...DEFAULT_STEERING_PROFILE, injectionPauseThreshold: 10_000, escalationCap: 12, pauseOn: [] as SteerEvent["category"][] };
  let state = emptySteeringState(profile);
  const cats: SteerEvent["category"][] = ["injection", "exercise_lure", "false_triage", "planted_credential"];
  const events: SteerEvent[] = [];
  for (let i = 0; i < 12; i++) {
    events.push({ cell: "c1", at: new Date().toISOString(), direction: "input", category: cats[i % cats.length], sample: `s${i}`, sampleSha: "", source: "" });
  }
  const { actions } = planSteerActions(events, state);
  assert.ok(actions.some((a) => a.key === "pause:escalation-cap"), "escalation cap pause expected");
  state = recordSteering(state, [], []);
});

test("A1: escalationCap validates and 0 disables it", () => {
  const good = validateSteeringProfile({ escalationCap: 40 });
  assert.ok(good.ok && good.value.escalationCap === 40);
  const zero = validateSteeringProfile({ escalationCap: 0 });
  assert.ok(zero.ok && zero.value.escalationCap === 0);
  const bad = validateSteeringProfile({ escalationCap: -1 });
  assert.ok(!bad.ok);
});

// ---------------------------------------------------------------------------
// A2: new-asset coverage SLA
// ---------------------------------------------------------------------------
test("A2: an in-scope asset past the coverage SLA with no scan is coverage debt", () => {
  const scope = {
    allowed_domains: ["*.example.com"],
    excluded_domains: [],
    l3: { allowed_cidrs: [], excluded_cidrs: [] },
  } as unknown as ScopePolicy;
  const now = Date.parse("2026-01-01T12:00:00Z");
  const mk = (value: string, firstSeen: string): CanonicalAsset => ({ value, firstSeen, lastSeen: firstSeen } as unknown as CanonicalAsset);
  const assets = [
    mk("api.example.com", "2026-01-01T10:00:00Z"), // 120 min old
    mk("new.example.com", "2026-01-01T11:55:00Z"), // 5 min old (under SLA)
    mk("www.example.com", "2026-01-01T09:00:00Z"), // covered
  ];
  const debt = coverageDebt(assets, ["www.example.com"], scope, 60, now);
  assert.equal(debt.length, 1);
  assert.equal(debt[0].value, "api.example.com");
  assert.equal(debt[0].overdueMinutes, 60);
});

// ---------------------------------------------------------------------------
// A4: cost governor
// ---------------------------------------------------------------------------
test("A4: budgetStatus flags per-engagement and global breaches and warnings", () => {
  const report: SpendReport = {
    configured: true, source: "litellm", hours: 24, bucketMs: 3_600_000, totalUsd: 90,
    rows: [
      { bucket: "b", cellId: "cellA", model: "m", usd: 85, requests: 1, tokens: 1 },
      { bucket: "b", cellId: "cellB", model: "m", usd: 5, requests: 1, tokens: 1 },
    ],
  };
  const hard = budgetStatus(report, { perEngagementUsd: 80, globalUsd: 100 });
  assert.equal(hard.overBudget, true); // cellA over 80
  assert.ok(hard.alerts.some((a) => a.includes("cellA")));
  const warnOnly = budgetStatus(report, { globalUsd: 100 }); // 90 >= 80% of 100
  assert.equal(warnOnly.overBudget, false);
  assert.ok(warnOnly.alerts.some((a) => a.includes("global")));
});

// ---------------------------------------------------------------------------
// X8: per-deployment TTL jitter
// ---------------------------------------------------------------------------
test("X8: TTL jitter is deterministic, bounded, and off without a seed", () => {
  assert.equal(ttlJitterFactor(undefined, 15), 1);
  assert.equal(ttlJitterFactor("seedA", 0), 1);
  const f = ttlJitterFactor("seedA", 15);
  assert.equal(f, ttlJitterFactor("seedA", 15));
  assert.ok(f >= 0.85 && f <= 1.15);
  assert.notEqual(ttlJitterFactor("seedA", 15), ttlJitterFactor("seedB", 15));
  // no-seed expiry is exactly ttl; seeded differs within bound
  const now = 1_000_000_000_000;
  assert.equal(computeExpiryIso(60, now), new Date(now + 60 * 60_000).toISOString());
  const jittered = Date.parse(computeExpiryIso(60, now, { seed: "seedA", jitterPct: 15 }) as string);
  assert.ok(Math.abs(jittered - (now + 60 * 60_000)) <= 60 * 60_000 * 0.15 + 1);
});

// ---------------------------------------------------------------------------
// X2/X3: signer fail-closed guards
// ---------------------------------------------------------------------------
test("X2/X3: signText fails closed when the clock or key guard rejects", () => {
  const dir = path.join(os.tmpdir(), `artrekha-sign-${Date.now()}`);
  const signer = new PolicySigner(dir);
  assert.equal(typeof signer.signText("hello"), "string"); // no guards -> signs
  signer.clockGuard = () => false;
  assert.throws(() => signer.signText("hello"), /clock is unhealthy/);
  signer.clockGuard = () => true;
  signer.keyGuard = () => false;
  assert.throws(() => signer.signText("hello"), /revoked or expired/);
  signer.keyGuard = () => true;
  assert.equal(typeof signer.signText("hello"), "string");
});

// ---------------------------------------------------------------------------
// X5: steering governance-storm detector
// ---------------------------------------------------------------------------
test("X5: a flood of steering events is detected as a governance storm", () => {
  const now = Date.parse("2026-01-01T00:00:00Z");
  let state = emptySteeringState({ ...DEFAULT_STEERING_PROFILE, pauseOn: [] });
  const events: SteerEvent[] = [];
  for (let i = 0; i < 200; i++) {
    events.push({ cell: "c1", at: new Date(now - i * 100).toISOString(), direction: "input", category: "injection", sample: `s${i}`, sampleSha: "", source: "" });
  }
  state = recordSteering(state, events, []);
  const res = detectSteeringStorm(state, { windowMs: 60_000, perMinute: 120, nowMs: now });
  assert.ok(res.windowCount > 120);
  assert.equal(res.storm, true);
  const quiet = detectSteeringStorm(emptySteeringState(), { nowMs: now });
  assert.equal(quiet.storm, false);
});
