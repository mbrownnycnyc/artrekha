import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { buildSteps, checkCellRunning, defaultAnswers, ensureSecrets, setupPaths } from "../src/setup/plan.js";
import type { WizardAnswers } from "../src/setup/types.js";

const repoRoot = path.resolve(process.cwd(), "..");
const secrets = ensureSecrets(null, { modelApiKey: "sk-ant-test-0123456789abcdef", spiderfootPassword: "Correct-Horse-1" });

function answers(): WizardAnswers {
  const base = defaultAnswers(repoRoot);
  return { ...base, models: { ...base.models, model: "claude-sonnet-5-5" }, cell: { ...base.cell, operator: "bob", approver: "carol" } };
}

function steps() {
  return buildSteps(answers(), secrets, setupPaths(repoRoot, fs.mkdtempSync(path.join(os.tmpdir(), "artrekha-cellup-")), "docker"), null);
}

test("Apply never tears the cell down outside Terraform, and checks the cell is running afterwards", () => {
  const apply = steps().find((s) => s.id === "iac-apply")!;
  const downs = apply.commands.filter((c) => c.argv.includes("down"));
  assert.deepEqual(downs, [], "a compose down before tofu apply leaves an unchanged cell stopped");
  const last = apply.commands.at(-1)!;
  assert.deepEqual(last.argv.slice(-4), ["ps", "--all", "--format", "{{.Service}} {{.State}} {{.Health}}"]);
  assert.ok(last.check);
});

test("Set up ARTEX fails fast when the cell is not running, and waits at most 10 times for the token", () => {
  const boot = steps().find((s) => s.id === "artex-bootstrap")!;
  assert.ok(boot.commands[0].check, "first command checks the cell is running");
  assert.match(boot.commands[0].check!("artex-db running healthy\n") ?? "", /cell-gateway does not exist; artex does not exist; control-plane does not exist/);
  assert.equal(boot.commands[1].retry?.attempts, 10);
  const stdin = boot.commands[2].stdinFromPrevious!(["cell-gateway running healthy\n", `Setup token for the /setup page: ${"a".repeat(32)}\n`]);
  assert.match(stdin, /"setupToken":"a{32}"/, "the token comes from the log command, not the ps check");
});

test("checkCellRunning: running and healthy passes; restarting, unhealthy or missing fails with the log to read", () => {
  const ok = "artex running \ncell-gateway running healthy\ncontrol-plane running healthy\ncell-dns running \n";
  assert.equal(checkCellRunning(ok), null);
  // The host on 2026-12-13: control-plane crash-looping on EACCES writing its signing key.
  const looping = "artex running \ncell-gateway running healthy\ncontrol-plane restarting \n";
  assert.equal(checkCellRunning(looping, "artex-cell-01"), "control-plane is restarting. Its log says why: docker logs artex-cell-01-control-plane-1");
  assert.match(checkCellRunning("artex running \r\ncell-gateway running healthy\r\ncontrol-plane running starting\r\n") ?? "", /control-plane is starting/);
  assert.match(checkCellRunning("") ?? "", /cell-gateway does not exist/);
});

test("the cell control plane can write its keys and policy volumes, and has a healthcheck", () => {
  const dockerfile = fs.readFileSync(path.join(repoRoot, "docker", "control-plane.Dockerfile"), "utf8");
  const base = dockerfile.slice(dockerfile.indexOf("AS runtime-base"), dockerfile.indexOf("USER node"));
  assert.match(base, /mkdir -p -m 0700 \/etc\/artrekha\/keys/);
  assert.match(base, /\/etc\/artrekha\/policy/);
  assert.match(base, /chown -R node:node \/app \/etc\/artrekha/);
  const compose = fs.readFileSync(path.join(repoRoot, "deploy", "fleet", "cell", "compose.cell.yml"), "utf8");
  const cp = compose.slice(compose.indexOf("  control-plane:"), compose.indexOf("\nnetworks:"));
  assert.match(cp, /cp_keys:\/etc\/artrekha\/keys/);
  assert.match(cp, /healthcheck:\n\s+test: \["CMD", "wget", "-q", "-O", "\/dev\/null", "http:\/\/127\.0\.0\.1:8790\/api\/health"\]/);
});

test("Terraform brings a cell (and the shared stack) back up whenever its project resource is replaced", () => {
  const mainTf = fs.readFileSync(path.join(repoRoot, "deploy", "iac", "terraform", "docker", "main.tf"), "utf8");
  const cellUp = mainTf.slice(mainTf.indexOf('resource "terraform_data" "cell_up"'));
  assert.match(cellUp, /replace_triggered_by = \[terraform_data\.cell_project\[each\.key\]\]/);
  assert.match(cellUp, /local\.cell_files\[each\.key\],/, "the compose file list is part of the trigger");
  assert.match(cellUp, / down --remove-orphans --timeout 30 && docker compose .* up -d --build --wait/);
  const sharedUp = mainTf.slice(mainTf.indexOf('resource "terraform_data" "shared_up"'), mainTf.indexOf("# ---- cells"));
  assert.match(sharedUp, /replace_triggered_by = \[terraform_data\.shared_project\]/);
});
