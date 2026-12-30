import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { describe, test } from "node:test";
import express from "express";
import { loadConfig } from "../src/config.js";
import {
  checkFallbackHealth,
  emptyFallbackState,
  fallbackStatusOf,
  recordFallbackEvent,
} from "../src/engine/fallback.js";
import { parseScopeYaml } from "../src/engine/scope.js";
import { registerFallbackRoutes } from "../src/routes/fallback.js";
import { StateStore } from "../src/store.js";

describe("fallback", () => {
  test("emptyFallbackState has sane defaults", () => {
    const state = emptyFallbackState();
    assert.equal(state.enabled, false);
    assert.equal(state.events.length, 0);
    assert.equal(state.healthy, false);
  });

  test("recordFallbackEvent adds events and caps at 200", () => {
    let state = emptyFallbackState();
    for (let idx = 0; idx < 210; idx++) {
      state = recordFallbackEvent(state, {
        cell: "cell-01",
        originalModel: "artex-planner",
        fallbackModel: "artex-private",
        reason: "content_policy_refusal",
        outcome: "success",
        latencyMs: 150,
      });
    }
    assert.ok(state.events.length <= 200);
    assert.ok(state.events.length >= 199);
  });

  test("recordFallbackEvent generates unique IDs", () => {
    let state = emptyFallbackState();
    state = recordFallbackEvent(state, { cell: "c1" });
    state = recordFallbackEvent(state, { cell: "c1" });
    const ids = state.events.map((e) => e.id);
    assert.notEqual(ids[0], ids[1]);
  });

  test("recordFallbackEvent defaults missing fields", () => {
    let state = emptyFallbackState();
    state.model = "artex-private";
    state = recordFallbackEvent(state, { cell: "c1" });
    assert.equal(state.events[0].cell, "c1");
    assert.equal(state.events[0].originalModel, "primary");
    assert.equal(state.events[0].fallbackModel, "artex-private");
    assert.equal(state.events[0].reason, "content_policy_refusal");
    assert.equal(state.events[0].outcome, "success");
  });

  test("fallbackStatusOf computes summary from state", () => {
    let state = emptyFallbackState();
    state.enabled = true;
    state.model = "artex-private";
    state.healthy = true;
    state = recordFallbackEvent(state, { cell: "c1", outcome: "success" });
    state = recordFallbackEvent(state, { cell: "c1", outcome: "refused" });
    state = recordFallbackEvent(state, { cell: "c1", outcome: "success" });

    const status = fallbackStatusOf(state);
    assert.equal(status.enabled, true);
    assert.equal(status.healthy, true);
    assert.equal(status.totalFallbacks, 3);
    assert.equal(status.totalSuccess, 2);
    assert.equal(status.totalRefused, 1);
  });

  test("checkFallbackHealth returns state with updated timestamp", async () => {
    const state = emptyFallbackState();
    state.baseUrl = "http://127.0.0.1:1/nonexistent";
    const result = await checkFallbackHealth(state, "");
    assert.ok(result.lastHealthCheck !== null);
    assert.equal(result.healthy, false);
  });

  test("routes: config defaults fill empty baseUrl/model and toggle/events work", async (t) => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "artrekha-fb-"));
    const repoRoot = path.resolve(process.cwd(), "..");
    const env: Record<string, string> = {
      DATA_DIR: path.join(tmp, "data"),
      POLICY_OUTPUT_DIR: path.join(tmp, "policy"),
      ARTREKHA_KEYS_DIR: path.join(tmp, "keys"),
      GATEWAY_STATUS_FILE: path.join(tmp, "gw.json"),
      ARTREKHA_SETUP_WIZARD: "off",
      ARTREKHA_AUTH_MODE: "token",
      ARTREKHA_AUTH_TOKENS: "sub-tok:submitter:sink,op-tok:operator:bob",
      SCOPE_POLICY_FILE: path.join(repoRoot, "scope.example.yaml"),
      PRIVATE_LLM_BASE_URL: "https://demo.trycloudflare.com/v1/",
      PRIVATE_LLM_MODEL: "artex-private",
    };
    const saved: Record<string, string | undefined> = {};
    for (const [k, v] of Object.entries(env)) {
      saved[k] = process.env[k];
      process.env[k] = v;
    }

    const config = loadConfig();
    assert.equal(config.privateLlmBaseUrl, "https://demo.trycloudflare.com/v1");
    assert.equal(config.privateLlmModel, "artex-private");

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

    const app = express();
    app.use(express.json());
    const router = express.Router();
    registerFallbackRoutes(router, { config, store });
    app.use("/api", router);

    const server: http.Server = await new Promise((resolve) => {
      const s = app.listen(0, "127.0.0.1", () => resolve(s));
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
    const base = `http://127.0.0.1:${port}`;

    const opHeaders = { Authorization: "Bearer op-tok", "Content-Type": "application/json" };
    const subHeaders = { Authorization: "Bearer sub-tok", "Content-Type": "application/json" };

    const initial = await fetch(`${base}/api/steering/fallback`, { headers: opHeaders }).then((r) => r.json()) as {
      enabled: boolean; baseUrl: string; model: string; totalFallbacks: number;
    };
    assert.equal(initial.enabled, false);
    assert.equal(initial.baseUrl, "https://demo.trycloudflare.com/v1");
    assert.equal(initial.model, "artex-private");
    assert.equal(initial.totalFallbacks, 0);

    const toggled = await fetch(`${base}/api/steering/fallback/toggle`, {
      method: "PUT",
      headers: opHeaders,
      body: JSON.stringify({ enabled: true }),
    }).then((r) => r.json()) as { enabled: boolean; baseUrl: string };
    assert.equal(toggled.enabled, true);
    assert.equal(toggled.baseUrl, "https://demo.trycloudflare.com/v1");

    const posted = await fetch(`${base}/api/steering/fallback/events`, {
      method: "POST",
      headers: subHeaders,
      body: JSON.stringify({
        events: [{ originalModel: "artex-worker", reason: "ContentPolicyViolationError", outcome: "success", latencyMs: 1234 }],
      }),
    }).then((r) => r.json()) as { accepted: number };
    assert.equal(posted.accepted, 1);

    const after = await fetch(`${base}/api/steering/fallback`, { headers: opHeaders }).then((r) => r.json()) as {
      totalFallbacks: number; totalSuccess: number; recentEvents: Array<{ cell: string; fallbackModel: string }>;
    };
    assert.equal(after.totalFallbacks, 1);
    assert.equal(after.totalSuccess, 1);
    assert.equal(after.recentEvents[0].cell, config.cellId);
    assert.equal(after.recentEvents[0].fallbackModel, "artex-private");
  });
});
