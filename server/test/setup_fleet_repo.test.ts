import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { FleetRepo } from "../src/engine/vcs.js";
import { checkLocalDockerEndpoint, defaultAnswers, setupPaths } from "../src/setup/plan.js";
import { childEnv, type ExecFn } from "../src/setup/runner.js";
import { SetupWizard } from "../src/setup/wizard.js";
import type { WizardAnswers } from "../src/setup/types.js";

const repoRoot = path.resolve(process.cwd(), "..");
const userSecrets = { modelApiKey: "sk-ant-test-0123456789abcdef", spiderfootPassword: "Correct-Horse-1" };

function answers(): WizardAnswers {
  const base = defaultAnswers(repoRoot);
  // The wizard has no default model: the owner picks one. Tests use a fixed id.
  return { ...base, models: { ...base.models, model: "claude-sonnet-5-5" }, cell: { ...base.cell, operator: "bob", approver: "carol" } };
}

const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), "artrekha-fleetseed-"));

// Passes every preflight check (socket proxy endpoint included).
const okExec: ExecFn = async (argv) => {
  const joined = argv.join(" ");
  const out = (stdout: string) => ({ code: 0, stdout, stderr: "", timedOut: false });
  if (joined.includes("context inspect")) return out("tcp://docker-socket-proxy:2375\n");
  if (joined.startsWith("docker info")) return out("linux 6.8.0 27.3.1\n");
  if (joined.includes("compose version")) return out("2.29.7\n");
  if (joined.includes("PROBE_NFT")) return out("PROBE_NFT_OK\n");
  return out("ok");
};

async function runStep(wiz: SetupWizard, id: string): Promise<{ status: string; log: string }> {
  const p = wiz.preview(id)!;
  assert.equal(p.blockedBy, null, `${id} blocked`);
  const r = wiz.run(id, p.previewHash);
  assert.ok(r.ok);
  await wiz.current;
  const v = wiz.view().steps.find((s) => s.id === id)!;
  return { status: v.status, log: v.log };
}

function walk(dir: string): string[] {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.name === ".git" ? [] : e.isDirectory() ? walk(path.join(dir, e.name)) : [path.join(dir, e.name)]));
}

test("wizard write-config commits fleet.yaml and cell.yaml once, with no secrets", async (t) => {
  const dataDir = tmp();
  t.after(() => fs.rmSync(dataDir, { recursive: true, force: true }));
  const repo = new FleetRepo({ dataDir });
  if (!(await repo.available())) return t.skip("git is not installed");
  const wiz = new SetupWizard({
    dataDir,
    repoRoot,
    mode: "auto",
    exec: okExec,
    delay: async () => undefined,
    onConfigWritten: async (a) => {
      const out = await repo.seedFromWizard(a);
      return out.committed ? `fleet repo: committed ${out.sha?.slice(0, 7)}` : "fleet repo: no changes to commit";
    }
  });
  assert.ok(wiz.setAnswers(answers(), userSecrets).ok);
  assert.equal((await runStep(wiz, "preflight")).status, "ok");
  const first = await runStep(wiz, "write-config");
  assert.equal(first.status, "ok");
  assert.match(first.log, /fleet repo: committed [0-9a-f]{7}/);

  const commits = (await repo.log()).commits;
  assert.equal(commits.length, 1);
  assert.equal(commits[0].subject, "Initial fleet from setup wizard");
  assert.equal(commits[0].author, "setup-wizard");
  assert.ok(fs.existsSync(path.join(repo.dir, "fleet.yaml")));
  assert.ok(fs.existsSync(path.join(repo.dir, "cells", "cell-01", "cell.yaml")));

  // Not one generated secret value (or the user's keys) may be in the repo working tree or history.
  const secrets = JSON.parse(fs.readFileSync(path.join(dataDir, "setup", "secrets.json"), "utf8")) as Record<string, unknown>;
  const values: string[] = [];
  const collect = (o: unknown): void => {
    if (typeof o === "string" && o.length >= 8) values.push(o);
    else if (o && typeof o === "object") Object.values(o).forEach(collect);
  };
  collect(secrets);
  assert.ok(values.length > 10);
  const files = walk(repo.dir).map((f) => fs.readFileSync(f, "utf8"));
  const history = (await repo.show(commits[0].sha)).diff;
  for (const v of values) {
    for (const body of [...files, history]) assert.equal(body.includes(v), false, "a secret value reached the fleet repo");
  }

  // Re-running write-config (same answers) adds no second commit.
  const second = await runStep(wiz, "write-config");
  assert.equal(second.status, "ok");
  assert.match(second.log, /no changes to commit/);
  assert.equal((await repo.log()).commits.length, 1);
});

test("wizard write-config still succeeds when git is unavailable (logged note)", async (t) => {
  const dataDir = tmp();
  t.after(() => fs.rmSync(dataDir, { recursive: true, force: true }));
  const repo = new FleetRepo({ dataDir, gitBin: "git-binary-that-does-not-exist-xyz" });
  const wiz = new SetupWizard({
    dataDir,
    repoRoot,
    mode: "auto",
    exec: okExec,
    delay: async () => undefined,
    onConfigWritten: async (a) => {
      await repo.seedFromWizard(a);
      return "unreachable";
    }
  });
  assert.ok(wiz.setAnswers(answers(), userSecrets).ok);
  assert.equal((await runStep(wiz, "preflight")).status, "ok");
  const res = await runStep(wiz, "write-config");
  assert.equal(res.status, "ok", res.log);
  assert.match(res.log, /fleet repo not updated: git is not installed/);
  assert.ok(fs.existsSync(setupPaths(repoRoot, dataDir, "docker").tfvarsPath), "tfvars were still written");
});

test("socket proxy deployment: endpoint check, state under data/tfstate, DOCKER_HOST reaches children", () => {
  assert.equal(checkLocalDockerEndpoint("tcp://docker-socket-proxy:2375\n"), null);
  assert.equal(checkLocalDockerEndpoint("tcp://127.0.0.1:2375"), null);
  assert.notEqual(checkLocalDockerEndpoint("tcp://203.0.113.9:2375"), null, "an arbitrary remote engine is refused");
  assert.notEqual(checkLocalDockerEndpoint("ssh://ops@host"), null);
  const p = setupPaths("/stage", "/data", "docker");
  assert.equal(p.tfstatePath, path.join("/data", "tfstate", "docker.tfstate"));
  const saved = process.env.DOCKER_HOST;
  process.env.DOCKER_HOST = "tcp://docker-socket-proxy:2375";
  try {
    assert.equal(childEnv({}).DOCKER_HOST, "tcp://docker-socket-proxy:2375");
  } finally {
    if (saved === undefined) delete process.env.DOCKER_HOST;
    else process.env.DOCKER_HOST = saved;
  }
});
