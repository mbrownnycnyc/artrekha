import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type http from "node:http";
import { createApp } from "../src/app.js";
import { decisionsFromAudit } from "../src/engine/decisions.js";
import { aggregateSpend, fetchSpend } from "../src/engine/spend.js";
import type { AuditEvent } from "../src/types.js";
import { makeTestConfig } from "./helpers.js";

const ev = (over: Partial<AuditEvent>): AuditEvent => ({ id: "e1", timestamp: new Date().toISOString(), category: "fleet", action: "artex_target_allowed", actor: "artex-enforcer", outcome: "OK", summary: "", ...over });

test("decisions: structured details win, old events are parsed from the summary", () => {
  const rows = decisionsFromAudit(
    [
      ev({ id: "a", timestamp: "2026-11-29T10:00:00Z", summary: "x", details: { pendingId: 7, toolName: "Bash", hosts: ["a.example"], reason: "in policy" } }),
      ev({ id: "b", timestamp: "2026-11-29T11:00:00Z", action: "artex_target_denied", outcome: "BLOCKED", summary: "ARTEX #9 WebFetch [x.example, y.example]: Outside signed scope" }),
      ev({ id: "c", category: "auth", action: "login" }),
      ev({ id: "d", action: "artex_scope_drift" })
    ],
    "cell-01"
  );
  assert.deepEqual(rows.map((r) => r.id), ["b", "a"], "newest first, other events ignored");
  assert.deepEqual(rows[0], { id: "b", at: "2026-11-29T11:00:00Z", cellId: "cell-01", pendingId: 9, tool: "WebFetch", hosts: ["x.example", "y.example"], decision: "denied", reason: "Outside signed scope" });
  assert.equal(rows[1].pendingId, 7);
  assert.equal(decisionsFromAudit([ev({ timestamp: "2020-01-01T00:00:00Z" })], "c", Date.parse("2026-01-01")).length, 0, "since filter");
});

test("spend: logs are bucketed per cell (key alias) and model", () => {
  const rows = aggregateSpend(
    [
      { startTime: "2026-11-29T10:05:00Z", model: "claude-sonnet", spend: 0.25, total_tokens: 100, metadata: { user_api_key_alias: "cell-02" } },
      { startTime: "2026-11-29T10:55:00Z", model: "claude-sonnet", spend: 0.5, total_tokens: 50, metadata: { user_api_key_alias: "cell-02" } },
      { startTime: "2026-11-29T10:30:00Z", model: "artex-private", spend: 0, total_tokens: 10 },
      { startTime: "garbage", model: "x", spend: 9 }
    ],
    "cell-01",
    3_600_000
  );
  assert.equal(rows.length, 2);
  const c2 = rows.find((r) => r.cellId === "cell-02")!;
  assert.deepEqual([c2.usd, c2.requests, c2.tokens, c2.bucket], [0.75, 2, 150, "2026-11-29T10:00:00.000Z"]);
  assert.equal(rows.find((r) => r.cellId === "cell-01")!.model, "artex-private", "unlabelled logs belong to this cell");
});

test("spend: not connected -> empty report with an explanation; connected -> aggregated; errors are reported", async () => {
  const off = await fetchSpend({ url: "", key: "", defaultCell: "cell-01", hours: 24 });
  assert.equal(off.configured, false);
  assert.deepEqual(off.rows, []);
  assert.match(off.error ?? "", /OPSEC_LLM_URL/);

  const now = Date.parse("2026-11-29T12:00:00Z");
  const seen: string[] = [];
  const ok = await fetchSpend({
    url: "http://litellm:4000",
    key: "sk-x",
    defaultCell: "cell-01",
    hours: 24,
    now,
    fetchImpl: (async (url: string, init?: RequestInit) => {
      seen.push(`${url} ${(init?.headers as Record<string, string>).Authorization}`);
      return new Response(JSON.stringify([{ startTime: "2026-11-29T09:10:00Z", model: "m", spend: 1.5 }, { startTime: "2026-11-20T09:10:00Z", model: "old", spend: 9 }]), { status: 200 });
    }) as unknown as typeof fetch
  });
  assert.equal(ok.rows.length, 1);
  assert.equal(ok.totalUsd, 1.5);
  assert.match(seen[0], /\/spend\/logs\?start_date=2026-11-28&end_date=2026-11-30&summarize=false Bearer sk-x/);

  const denied = await fetchSpend({ url: "http://l", key: "k", defaultCell: "c", hours: 24, fetchImpl: (async () => new Response("no", { status: 403 })) as unknown as typeof fetch });
  assert.match(denied.error ?? "", /HTTP 403/);
  const down = await fetchSpend({ url: "http://l", key: "k", defaultCell: "c", hours: 24, fetchImpl: (async () => { throw new Error("ECONNREFUSED"); }) as unknown as typeof fetch });
  assert.match(down.error ?? "", /ECONNREFUSED/);
  const long = await fetchSpend({ url: "http://l", key: "k", defaultCell: "c", hours: 500, fetchImpl: (async () => new Response("[]", { status: 200 })) as unknown as typeof fetch });
  assert.equal(long.bucketMs, 86_400_000, "windows over 72h are bucketed by day");
});

test("endpoints: /api/fleet/decisions, /api/fleet/spend and /api/audit filters are read-only and viewer-level", async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "artrekha-charts-"));
  const config = makeTestConfig(tmpDir, { mode: "off" });
  const { app, store, ttlMonitor } = createApp(config);
  store.appendAudit({ category: "fleet", action: "artex_target_denied", actor: "artex-enforcer", outcome: "BLOCKED", summary: "ARTEX #3 Bash [evil.example]: Outside signed scope", details: { pendingId: 3, toolName: "Bash", hosts: ["evil.example"], reason: "Outside signed scope" } });
  store.appendAudit({ category: "scope", action: "update_scope", actor: "carol", outcome: "OK", summary: "edit" });
  const server: http.Server = await new Promise((resolve) => {
    const s = app.listen(0, "127.0.0.1", () => resolve(s));
  });
  t.after(async () => {
    ttlMonitor.stop();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });
  const base = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
  const dec = await fetch(`${base}/api/fleet/decisions?hours=1`).then((r) => r.json());
  assert.equal(dec.cellId, "cell-test");
  assert.equal(dec.decisions.length, 1);
  assert.equal(dec.decisions[0].decision, "denied");
  assert.deepEqual(dec.decisions[0].hosts, ["evil.example"]);

  const spend = await fetch(`${base}/api/fleet/spend`).then((r) => r.json());
  assert.equal(spend.configured, false);
  assert.deepEqual(spend.rows, []);

  const byActor = await fetch(`${base}/api/audit?actor=carol`).then((r) => r.json());
  assert.ok(byActor.events.length === 1 && byActor.events[0].action === "update_scope");
  const byCat = await fetch(`${base}/api/audit?category=fleet&outcome=BLOCKED`).then((r) => r.json());
  assert.equal(byCat.events.length, 1);
  const all = await fetch(`${base}/api/audit`).then((r) => r.json());
  assert.ok(all.events.length >= 2);
});
