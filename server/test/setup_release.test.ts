import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { buildTfvars, defaultAnswers, ensureSecrets, setupPaths } from "../src/setup/plan.js";
import type { ExecFn } from "../src/setup/runner.js";
import { SetupWizard } from "../src/setup/wizard.js";
import type { WizardAnswers } from "../src/setup/types.js";

const realRoot = path.resolve(process.cwd(), "..");
const userSecrets = { modelApiKey: "sk-ant-test-0123456789abcdef", spiderfootPassword: "Correct-Horse-1" };

function answers(): WizardAnswers {
  const base = defaultAnswers(realRoot);
  return { ...base, models: { ...base.models, model: "claude-sonnet-5-5" }, cell: { ...base.cell, operator: "bob", approver: "carol" } };
}

// Enough of a Docker host for 'Check access' to pass.
const okExec: ExecFn = async (argv) => {
  const j = argv.join(" ");
  if (j.includes("context inspect")) return { code: 0, stdout: "unix:///var/run/docker.sock\n", stderr: "", timedOut: false };
  if (j.startsWith("docker info")) return { code: 0, stdout: "linux 6.8.0 27.3.1\n", stderr: "", timedOut: false };
  if (j.includes("compose version")) return { code: 0, stdout: "2.29.7\n", stderr: "", timedOut: false };
  if (j.includes("PROBE_NFT")) return { code: 0, stdout: "PROBE_NFT_OK\n", stderr: "", timedOut: false };
  return { code: 0, stdout: "ok\n", stderr: "", timedOut: false };
};

test("a release that changes the deploy inputs re-opens the deploy from 'Write configuration'", async () => {
  // A private copy of the staged deploy/ tree, so the test can change a compose file.
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "artrekha-release-root-"));
  fs.cpSync(path.join(realRoot, "deploy"), path.join(root, "deploy"), { recursive: true, filter: (src) => !src.includes(`${path.sep}.terraform`) });
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "artrekha-release-"));
  const wiz = new SetupWizard({ dataDir, repoRoot: root, mode: "auto", exec: okExec, delay: async () => undefined });
  assert.equal(wiz.setAnswers(answers(), userSecrets).ok, true);

  for (const id of ["preflight", "write-config"]) {
    const r = wiz.run(id, wiz.preview(id)!.previewHash);
    assert.ok(r.ok, `${id}: ${!r.ok ? r.error : ""}`);
    await wiz.current;
    const st = wiz.view().steps.find((s) => s.id === id)!;
    assert.equal(st.status, "ok", `${id}:\n${st.log}`);
  }
  assert.equal(wiz.view().releaseChanged, false);
  assert.equal(wiz.preview("iac-init")!.blockedBy, null);

  // New release: a compose file changed.
  const compose = path.join(root, "deploy", "fleet", "shared", "compose.shared.yml");
  fs.appendFileSync(compose, "\n# release 2\n");
  const v = wiz.view();
  assert.equal(v.releaseChanged, true);
  assert.equal(v.steps.find((s) => s.id === "preflight")!.status, "ok", "read-only checks before it stay passed");
  assert.equal(v.steps.find((s) => s.id === "write-config")!.status, "pending");
  assert.match(wiz.preview("iac-init")!.blockedBy ?? "", /write-config/, "later steps wait for the new configuration");

  // Running 'Write configuration' again records the new release.
  const r = wiz.run("write-config", wiz.preview("write-config")!.previewHash);
  assert.ok(r.ok);
  await wiz.current;
  assert.equal(wiz.view().releaseChanged, false);
  assert.equal(wiz.view().steps.find((s) => s.id === "write-config")!.status, "ok");
});

test("bundled Tyk runs as the owner of tyk-apps/ (uid:gid of the console process)", () => {
  const compose = fs.readFileSync(path.join(realRoot, "deploy", "fleet", "shared", "compose.shared.yml"), "utf8");
  const gw = compose.slice(compose.indexOf("  tyk-gateway:"), compose.indexOf("\n  ", compose.indexOf("ipv4_address: 10.77.0.10")));
  assert.match(gw, /user: "\$\{TYK_RUN_AS:-1000:1000\}"/);

  const a = answers();
  const p = setupPaths(realRoot, fs.mkdtempSync(path.join(os.tmpdir(), "artrekha-runas-")), "docker");
  const tf = buildTfvars(a, ensureSecrets(null, userSecrets), p) as { shared: { tyk_run_as: string } };
  const expected = `${process.getuid?.() ?? 1000}:${process.getgid?.() ?? 1000}`;
  assert.equal(tf.shared.tyk_run_as, expected);

  const mainTf = fs.readFileSync(path.join(realRoot, "deploy", "iac", "terraform", "docker", "main.tf"), "utf8");
  assert.match(mainTf, /TYK_RUN_AS\s+= var\.shared\.tyk_run_as/);
});
