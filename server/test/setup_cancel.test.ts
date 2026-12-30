import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { defaultAnswers } from "../src/setup/plan.js";
import { runCommands, type ExecFn } from "../src/setup/runner.js";
import { SetupWizard } from "../src/setup/wizard.js";
import type { WizardAnswers } from "../src/setup/types.js";

const repoRoot = path.resolve(process.cwd(), "..");
const userSecrets = { modelApiKey: "sk-ant-test-0123456789abcdef", spiderfootPassword: "Correct-Horse-1" };

function answers(): WizardAnswers {
  const base = defaultAnswers(repoRoot);
  return { ...base, models: { ...base.models, model: "claude-sonnet-5-5" }, cell: { ...base.cell, operator: "bob", approver: "carol" } };
}

// A command that runs until the owner cancels it (like a long tofu apply).
function hangingExec(seen: string[][]): ExecFn {
  return (argv, opts) => {
    seen.push(argv);
    return new Promise((resolve) => {
      if (opts.signal?.aborted) return resolve({ code: null, stdout: "", stderr: "", timedOut: false, cancelled: true });
      opts.signal?.addEventListener("abort", () => resolve({ code: 143, stdout: "partial\n", stderr: "", timedOut: false, cancelled: true }), { once: true });
    });
  };
}

test("runCommands: cancel stops the running command and starts nothing after it", async () => {
  const seen: string[][] = [];
  const ctl = new AbortController();
  const lines: string[] = [];
  const pending = runCommands(
    [
      { argv: ["tofu", "apply"], timeoutMs: 60_000, label: "apply" },
      { argv: ["docker", "ps"], timeoutMs: 1000, label: "after" }
    ],
    {},
    (l) => lines.push(l),
    hangingExec(seen),
    async () => undefined,
    undefined,
    ctl.signal
  );
  ctl.abort();
  const out = await pending;
  assert.equal(out.ok, false);
  assert.equal(out.cancelled, true);
  assert.deepEqual(seen, [["tofu", "apply"]], "the second command never ran");
  assert.ok(lines.some((l) => l.startsWith("CANCELLED")));
});

test("wizard: cancel ends the running step as failed with a CANCELLED line; nothing running is a 409", async () => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "artrekha-cancel-"));
  const seen: string[][] = [];
  const wiz = new SetupWizard({ dataDir, repoRoot, mode: "auto", exec: hangingExec(seen), delay: async () => undefined });
  assert.equal(wiz.setAnswers(answers(), userSecrets).ok, true);

  const idle = wiz.cancel();
  assert.ok(!idle.ok && idle.status === 409);

  const r = wiz.run("preflight", wiz.preview("preflight")!.previewHash);
  assert.ok(r.ok);
  // Let the first command start.
  await new Promise((res) => setTimeout(res, 20));
  const c = wiz.cancel();
  assert.ok(c.ok && c.step === "preflight");
  await wiz.current;
  const v = wiz.view();
  assert.equal(v.running, null);
  const step = v.steps.find((s) => s.id === "preflight")!;
  assert.equal(step.status, "failed");
  assert.match(step.log, /CANCELLED/);
  assert.equal(seen.length, 1, "no command after the cancelled one ran");
});
