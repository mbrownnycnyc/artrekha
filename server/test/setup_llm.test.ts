// LiteLLM upstream (provider, model, key) and SpiderFoot placement in the setup wizard.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  buildTfvars,
  cellSubnets,
  defaultAnswers,
  ensureSecrets,
  litellmModel,
  providerNeedsKey,
  setupPaths,
  spiderfootUrlFrom,
  upgradeAnswers,
  validateAnswers,
  validateCellSubnetBase,
  validateUserSecrets
} from "../src/setup/plan.js";
import { listModels } from "../src/setup/models.js";

const repoRoot = path.resolve(process.cwd(), "..");
const raw = (over: Record<string, unknown> = {}) => {
  const base = defaultAnswers(repoRoot);
  return { ...base, ...over, cell: { ...base.cell, operator: "bob", approver: "carol" } };
};

test("a model is required, and the key only where the provider's authentication needs one", () => {
  const noModel = validateAnswers(raw(), repoRoot);
  assert.equal(noModel.ok, false);
  if (!noModel.ok) assert.ok(noModel.errors.some((e) => /model is required/i.test(e)));

  const a = validateAnswers(raw({ models: { ...defaultAnswers(repoRoot).models, model: "claude-sonnet-5-5" } }), repoRoot);
  assert.equal(a.ok, true);

  assert.equal(providerNeedsKey("anthropic"), true);
  assert.equal(providerNeedsKey("openai"), true);
  assert.equal(providerNeedsKey("openai-compatible"), false);

  const pw = { spiderfootPassword: "Correct-Horse-1" };
  assert.equal(validateUserSecrets(pw, null, "anthropic").ok, false);
  assert.equal(validateUserSecrets(pw, null, "openai").ok, false);
  assert.equal(validateUserSecrets(pw, null, "openai-compatible").ok, true);
  assert.equal(validateUserSecrets({ ...pw, modelApiKey: "sk-test-0123456789" }, null, "openai").ok, true);
});

test("openai-compatible needs a base URL; model strings get the LiteLLM provider prefix", () => {
  const m = { ...defaultAnswers(repoRoot).models, provider: "openai-compatible", model: "qwen3-coder" };
  const noBase = validateAnswers(raw({ models: m }), repoRoot);
  assert.equal(noBase.ok, false);
  assert.equal(validateAnswers(raw({ models: { ...m, baseUrl: "http://10.0.0.5:8000/v1" } }), repoRoot).ok, true);

  assert.equal(litellmModel("anthropic", "claude-sonnet-5-5"), "anthropic/claude-sonnet-5-5");
  assert.equal(litellmModel("openai", "gpt-5"), "openai/gpt-5");
  assert.equal(litellmModel("openai-compatible", "openai/qwen3"), "openai/qwen3");
});

test("SpiderFoot: an existing server by IP, optional port, default 5001", () => {
  assert.equal(spiderfootUrlFrom("10.0.0.20"), "http://10.0.0.20:5001");
  assert.equal(spiderfootUrlFrom("10.0.0.20:8443"), "http://10.0.0.20:8443");
  assert.equal(spiderfootUrlFrom("https://sf.lab.internal"), "https://sf.lab.internal:5001");
  assert.equal(spiderfootUrlFrom("not a host"), null);

  const sf = { mode: "external", address: "", adminUser: "sfadmin" };
  assert.equal(validateAnswers(raw({ models: { ...defaultAnswers(repoRoot).models, model: "m1" }, spiderfoot: sf }), repoRoot).ok, false);
  // An existing server keeps its own password, so no 12-character minimum there.
  assert.equal(validateUserSecrets({ modelApiKey: "sk-test-0123456789", spiderfootPassword: "short" }, null, "anthropic", "external").ok, true);
  assert.equal(validateUserSecrets({ modelApiKey: "sk-test-0123456789", spiderfootPassword: "short" }, null, "anthropic", "bundled").ok, false);
});

test("tfvars carry the LiteLLM upstream and the SpiderFoot choice", () => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "artrekha-llm-"));
  try {
    const v = validateAnswers(
      raw({
        models: { ...defaultAnswers(repoRoot).models, provider: "openai", model: "gpt-5", fastModel: "gpt-5-mini" },
        spiderfoot: { mode: "external", address: "10.0.0.20", adminUser: "sfadmin" }
      }),
      repoRoot
    );
    assert.equal(v.ok, true);
    if (!v.ok) return;
    const s = ensureSecrets(null, { modelApiKey: "sk-test-0123456789", spiderfootPassword: "short", privateLlmApiKey: "" });
    const vars = buildTfvars(v.value, s, setupPaths(repoRoot, dataDir, "docker")) as { shared: Record<string, unknown> };
    assert.equal(vars.shared.llm_api_base, "https://api.openai.com/v1");
    assert.equal(vars.shared.llm_worker_model, "openai/gpt-5");
    assert.equal(vars.shared.llm_planner_model, "openai/gpt-5");
    assert.equal(vars.shared.llm_fast_model, "openai/gpt-5-mini");
    assert.equal(vars.shared.spiderfoot_mode, "external");
    assert.equal(vars.shared.spiderfoot_url, "http://10.0.0.20:5001");
    assert.equal("anthropic_api_key" in vars.shared, false);
  } finally {
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});

test("answers saved by the previous wizard upgrade to the Anthropic models it deployed", () => {
  const old = defaultAnswers(repoRoot) as unknown as Record<string, unknown>;
  const legacy = {
    ...old,
    models: { workerModel: "artex-worker", privateModel: "", privateBaseUrl: "" },
    spiderfoot: { adminUser: "sfadmin" }
  } as unknown as Parameters<typeof upgradeAnswers>[0];
  const up = upgradeAnswers(legacy);
  assert.equal(up.models.provider, "anthropic");
  assert.equal(up.models.model, "claude-sonnet-5-5");
  assert.equal(up.models.plannerModel, "claude-opus-5-5");
  assert.equal(up.models.fastModel, "claude-haiku-5-5");
  assert.equal(up.models.source, "bundled");
  assert.equal(up.spiderfoot.mode, "bundled");
  assert.equal(up.fallback.enabled, false);
  assert.equal(up.fallback.maxRetries, 2);
  assert.equal(up.docker.cellSubnetBase, "10.78.0.0/24");
  // Bare octets from pre-CIDR saves are migrated.
  const bare = upgradeAnswers({ docker: { context: "default", cellSubnetBase: "10.78" } } as any);
  assert.equal(bare.docker.cellSubnetBase, "10.78.0.0/24");
  // A current answer set is left as it is.
  const cur = upgradeAnswers({ ...defaultAnswers(repoRoot), models: { ...defaultAnswers(repoRoot).models, provider: "openai", model: "gpt-5" } });
  assert.equal(cur.models.model, "gpt-5");
  assert.equal(cur.models.plannerModel, "");
});

test("cellSubnetBase validation and subnet computation", () => {
  assert.equal(validateCellSubnetBase("10.78.0.0/24"), null);
  assert.equal(validateCellSubnetBase("10.100.0.0/24"), null);
  assert.ok(validateCellSubnetBase("172.20.0.0/24"));
  assert.ok(validateCellSubnetBase("203.0.113.0/24"));
  assert.ok(validateCellSubnetBase("10.77.0.0/24"));
  assert.ok(validateCellSubnetBase("10.76.0.0/24"));
  assert.ok(validateCellSubnetBase("abc"));
  assert.ok(validateCellSubnetBase("10.254.0.0/24"));
  assert.ok(validateCellSubnetBase("10.78"), "bare octets without CIDR rejected");
  const sn = cellSubnets("10.78.0.0/24", 1);
  assert.equal(sn.dbSubnet, "10.78.1.0/24");
  assert.equal(sn.svcSubnet, "10.79.1.0/24");
  assert.equal(sn.wanSubnet, "10.80.1.0/24");
  assert.equal(sn.enforcerUrl, "http://10.79.1.2:8787");
  const sn2 = cellSubnets("10.200.0.0/24", 5);
  assert.equal(sn2.dbSubnet, "10.200.5.0/24");
  assert.equal(sn2.svcSubnet, "10.201.5.0/24");
  assert.equal(sn2.wanSubnet, "10.202.5.0/24");
  // Docker validation rejects 172.x (Docker default pool)
  const dkr = validateAnswers({ ...raw(), docker: { context: "default", cellSubnetBase: "172.20.0.0/24" } }, repoRoot);
  assert.equal(dkr.ok, false);
});

test("model listing refuses bad input before any network call", async () => {
  assert.equal((await listModels("bogus", "", "")).ok, false);
  assert.equal((await listModels("anthropic", "", "")).ok, false);
  assert.equal((await listModels("openai-compatible", "", "")).ok, false);
});
