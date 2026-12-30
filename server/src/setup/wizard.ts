import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {
  buildSteps,
  buildTfvars,
  defaultAnswers,
  ensureSecrets,
  macvlanConfigFromEnv,
  maskText,
  previewHash,
  secretValues,
  setupPaths,
  upgradeAnswers,
  validateAnswers,
  validateUserSecrets,
  vaultSecretsFromEnv
} from "./plan.js";
import { checkDockerArgv, checkFleetCompose, type GuardPolicy } from "./containerGuard.js";
import { runCommands, spawnExec, type ExecFn } from "./runner.js";
import type { PlannedStep, SetupState, StepResult, WizardAnswers, WizardSecrets } from "./types.js";

const MAX_LOG = 200 * 1024;

function atomicWrite(file: string, content: string, mode: number): void {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.tmp`;
  fs.writeFileSync(tmp, content, { encoding: "utf8", mode });
  fs.renameSync(tmp, file);
  try {
    fs.chmodSync(file, mode);
  } catch {
    // Windows ignores POSIX modes; the data dir's ACL applies there.
  }
}

function readJson<T>(file: string): T | null {
  try {
    return fs.existsSync(file) ? (JSON.parse(fs.readFileSync(file, "utf8")) as T) : null;
  } catch {
    return null;
  }
}

export class SetupWizard {
  private readonly stateFile: string;
  private readonly secretsFile: string;
  private state: SetupState;
  private secrets: WizardSecrets | null;
  private running: string | null = null;
  public readonly token: string;

  constructor(
    private readonly opts: {
      dataDir: string;
      repoRoot: string;
      mode: "auto" | "off" | "reopen";
      exec?: ExecFn;
      delay?: (ms: number) => Promise<void>;
      token?: string;
      // Called after write-config (answers only, no secrets). Used to commit them to the fleet repo.
      onConfigWritten?: (answers: WizardAnswers) => Promise<string>;
    }
  ) {
    const dir = path.join(opts.dataDir, "setup");
    this.stateFile = path.join(dir, "state.json");
    this.secretsFile = path.join(dir, "secrets.json");
    this.state = readJson<SetupState>(this.stateFile) ?? {
      status: "UNCONFIGURED",
      answers: null,
      steps: {},
      observedPubkeySha256: "",
      updatedAt: new Date().toISOString()
    };
    this.secrets = readJson<WizardSecrets>(this.secretsFile);
    if (this.state.answers) this.state.answers = upgradeAnswers(this.state.answers);
    // A run cut short by a restart is not running any more.
    for (const r of Object.values(this.state.steps)) {
      if (r.status === "running") {
        r.status = "failed";
        r.log += "\n! interrupted by a console restart";
      }
    }
    this.token = opts.token ?? crypto.randomBytes(18).toString("base64url");
  }

  // The wizard accepts changes only while setup is not finished (or was explicitly reopened).
  public isActive(): boolean {
    if (this.opts.mode === "off") return false;
    if (this.opts.mode === "reopen") return true;
    return this.state.status !== "COMPLETE" && this.state.status !== "SKIPPED";
  }

  public checkToken(candidate: string): boolean {
    const a = Buffer.from(candidate);
    const b = Buffer.from(this.token);
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  }

  public publicStatus() {
    return { mode: this.opts.mode, status: this.state.status, active: this.isActive() };
  }

  private save(): void {
    this.state.updatedAt = new Date().toISOString();
    atomicWrite(this.stateFile, JSON.stringify(this.state, null, 2), 0o600);
  }

  private saveSecrets(): void {
    if (this.secrets) atomicWrite(this.secretsFile, JSON.stringify(this.secrets, null, 2), 0o600);
  }

  private answers(): WizardAnswers {
    return this.state.answers ?? defaultAnswers(this.opts.repoRoot);
  }

  private paths() {
    return setupPaths(this.opts.repoRoot, this.opts.dataDir, this.answers().target);
  }

  private tfvarsContent(): string | null {
    if (!this.state.answers || !this.secrets) return null;
    return JSON.stringify(buildTfvars(this.state.answers, this.secrets, this.paths()), null, 2);
  }

  public steps(): PlannedStep[] {
    const tfvars = this.tfvarsContent();
    const p = this.paths();
    return buildSteps(this.answers(), this.secrets, p, tfvars ? { path: p.tfvarsPath, content: tfvars, secret: true } : null);
  }

  public view() {
    const masks = secretValues(this.secrets);
    const stale = this.releaseStale();
    return {
      ...this.publicStatus(),
      answers: this.answers(),
      hasModelKey: Boolean(this.secrets?.modelApiKey),
      hasSpiderfootPassword: Boolean(this.secrets?.spiderfootPassword),
      hasPrivateLlmKey: Boolean(this.secrets?.privateLlmApiKey),
      hasTykAdminSecret: Boolean(this.secrets?.tykExternalSecret),
      vaultSecretsVolume: vaultSecretsFromEnv().volume,
      pinnedPubkeySha256: this.secrets?.pinnedPubkeySha256 ?? "",
      observedPubkeySha256: this.state.observedPubkeySha256,
      running: this.running,
      releaseChanged: stale,
      steps: this.steps().map((s) => {
        const r = this.state.steps[s.id];
        return {
          id: s.id,
          title: s.title,
          description: s.description,
          expect: s.expect,
          status: this.effectiveStatus(s.id, stale),
          startedAt: r?.startedAt,
          finishedAt: r?.finishedAt,
          log: maskText(r?.log ?? "", masks)
        };
      }),
      // After setup: where the operator and approver sign in. Tokens are shown once, here.
      handoff: this.state.status === "COMPLETE" || this.state.steps["verify"]?.status === "ok" ? this.handoff() : null
    };
  }

  private handoff() {
    const a = this.answers();
    const s = this.secrets;
    const macvlan = a.target === "docker" ? macvlanConfigFromEnv() : null;
    const macvlanUrls = Boolean(macvlan?.network && macvlan.prefix);
    return {
      cellId: a.cell.cellId,
      consoleUrl:
        a.target === "docker"
          ? macvlanUrls
            ? `http://${macvlan!.prefix}.${120 + a.cell.index}:8790`
            : `http://127.0.0.1:${18800 + a.cell.index}`
          : `kubectl -n artex-${a.cell.cellId} port-forward svc/control-plane ${18800 + a.cell.index}:8790`,
      artexUrl:
        a.target === "docker"
          ? macvlanUrls
            ? `http://${macvlan!.prefix}.${20 + a.cell.index}:8787`
            : `http://127.0.0.1:${18700 + a.cell.index}`
          : `kubectl -n artex-${a.cell.cellId} port-forward deploy/cell ${18700 + a.cell.index}:8787`,
      operator: { name: a.cell.operator, token: s?.cell.operatorToken ?? "" },
      approver: { name: a.cell.approver, token: s?.cell.approverToken ?? "" },
      viewerToken: s?.cell.viewerToken ?? "",
      artexLogin: { username: "ARTEX", password: s?.cell.artexAdminPassword ?? "" }
    };
  }

  /** The saved upstream key, used server side only (model listing); never returned to the browser. */
  public savedModelKey(): string {
    return this.secrets?.modelApiKey ?? "";
  }

  public setAnswers(rawAnswers: unknown, rawSecrets: unknown): { ok: true } | { ok: false; errors: string[] } {
    if (this.running) return { ok: false, errors: [`step '${this.running}' is still running`] };
    const va = validateAnswers(rawAnswers, this.opts.repoRoot);
    const vs = validateUserSecrets(
      rawSecrets,
      this.secrets,
      va.ok ? va.value.models.provider : "anthropic",
      va.ok ? va.value.spiderfoot.mode : "bundled",
      va.ok ? va.value.models.source : "bundled",
      va.ok ? va.value.tyk.mode : "bundled"
    );
    const errors = [...(va.ok ? [] : va.errors), ...(vs.ok ? [] : vs.errors)];
    if (!va.ok || !vs.ok) return { ok: false, errors };
    const prevTarget = this.state.answers?.target;
    this.state.answers = va.value;
    this.secrets = ensureSecrets(this.secrets, {
      modelApiKey: vs.modelApiKey,
      spiderfootPassword: vs.spiderfootPassword,
      privateLlmApiKey: vs.privateLlmApiKey,
      tykAdminSecret: vs.tykAdminSecret
    });
    if (prevTarget && prevTarget !== va.value.target) this.secrets.pinnedPubkeySha256 = "";
    // Changed answers invalidate everything from write-config on; checks stay valid.
    const keep = this.state.steps["preflight"];
    this.state.steps = keep && prevTarget === va.value.target ? { preflight: keep } : {};
    this.state.status = "IN_PROGRESS";
    this.saveSecrets();
    this.save();
    return { ok: true };
  }

  private extraHashMaterial(step: PlannedStep): string {
    // Applying must apply the plan the user just read: bind the confirmation to the plan file.
    if (step.id === "iac-apply" || step.id === "iac-apply-pin") {
      const plan = this.paths().tfplanPath;
      return fs.existsSync(plan) ? crypto.createHash("sha256").update(fs.readFileSync(plan)).digest("hex") : "no-plan";
    }
    return "";
  }

  public preview(stepId: string) {
    const step = this.steps().find((s) => s.id === stepId);
    if (!step) return null;
    const masks = secretValues(this.secrets);
    return {
      id: step.id,
      title: step.title,
      description: step.description,
      expect: step.expect,
      env: Object.fromEntries(Object.entries(step.env).map(([k, v]) => [k, maskText(v, masks)])),
      commands: step.commands.map((c) => ({
        label: c.label,
        argv: c.argv.map((x) => maskText(x, masks)),
        stdin: c.stdinPreview ? maskText(c.stdinPreview, masks) : null,
        expectFailure: Boolean(c.expectFailure),
        retry: c.retry ? `${c.retry.attempts} tries, ${c.retry.describe}` : null,
        check: c.checkDescribe ?? null
      })),
      files: step.files.map((f) => ({ path: f.path, content: f.secret ? maskText(f.content, masks) : f.content })),
      internal: step.internal ?? null,
      blockedBy: this.blockedBy(stepId),
      previewHash: previewHash(step, this.extraHashMaterial(step))
    };
  }

  // Fingerprint of what a deploy is built from: the staged compose files and the IaC module (and the
  // Helm chart on Kubernetes). A new release that changes them makes the last deploy stale.
  public releaseFingerprint(): string {
    const p = this.paths();
    const roots = [p.fleetDir, p.tfModuleDir, ...(this.answers().target === "kubernetes" ? [p.chartDir] : [])];
    const h = crypto.createHash("sha256");
    const walk = (dir: string) => {
      let names: string[] = [];
      try {
        names = fs.readdirSync(dir).sort();
      } catch {
        return;
      }
      for (const n of names) {
        if (n.startsWith(".") || n.includes(".tfstate")) continue;
        const full = path.join(dir, n);
        let st: fs.Stats;
        try {
          st = fs.statSync(full);
        } catch {
          continue;
        }
        if (st.isDirectory()) walk(full);
        else if (st.isFile()) h.update(`${path.relative(p.repoRoot, full)}\0`).update(fs.readFileSync(full));
      }
    };
    for (const r of roots) walk(r);
    return h.digest("hex");
  }

  // The deploy inputs changed since 'Write configuration' ran (or it ran before releases were
  // stamped): that step and every step after it must run again so Apply rolls out the new release.
  private releaseStale(): boolean {
    const wc = this.state.steps["write-config"];
    if (!wc || wc.status !== "ok" || !this.state.answers) return false;
    return wc.release !== this.releaseFingerprint();
  }

  // Status as the owner sees it: stale steps count as pending.
  private effectiveStatus(stepId: string, stale = this.releaseStale()): StepResult["status"] {
    const r = this.state.steps[stepId];
    if (!r) return "pending";
    if (stale && r.status !== "running") {
      const ids = this.steps().map((s) => s.id);
      if (ids.indexOf(stepId) >= ids.indexOf("write-config")) return "pending";
    }
    return r.status;
  }

  private blockedBy(stepId: string): string | null {
    const ids = this.steps().map((s) => s.id);
    const idx = ids.indexOf(stepId);
    if (idx < 0) return "unknown step";
    if (!this.state.answers && stepId !== "preflight") return "answer the wizard questions first";
    const stale = this.releaseStale();
    for (const prev of ids.slice(0, idx)) {
      if (this.effectiveStatus(prev, stale) !== "ok") return `'${prev}' has not completed`;
    }
    return null;
  }

  public run(stepId: string, confirmHash: string): { ok: true } | { ok: false; status: number; error: string } {
    if (this.running) return { ok: false, status: 409, error: `step '${this.running}' is still running` };
    const step = this.steps().find((s) => s.id === stepId);
    if (!step) return { ok: false, status: 404, error: "unknown step" };
    const blocked = this.blockedBy(stepId);
    if (blocked) return { ok: false, status: 409, error: `blocked: ${blocked}` };
    const expected = previewHash(step, this.extraHashMaterial(step));
    if (confirmHash !== expected) {
      return { ok: false, status: 409, error: "The step changed since you reviewed it. Review it again and confirm." };
    }
    this.running = stepId;
    this.abort = new AbortController();
    const result: StepResult = { status: "running", startedAt: new Date().toISOString(), log: "", previewHash: expected };
    if (stepId === "write-config") result.release = this.releaseFingerprint();
    this.state.steps[stepId] = result;
    // Re-running a step invalidates the steps after it (read-only checks excepted).
    if (stepId !== "preflight") {
      const ids = this.steps().map((s) => s.id);
      for (const later of ids.slice(ids.indexOf(stepId) + 1)) delete this.state.steps[later];
    }
    if (this.state.status === "UNCONFIGURED") this.state.status = "IN_PROGRESS";
    this.save();
    void this.execute(step, result);
    return { ok: true };
  }

  // Test hook: resolves when the current run ends.
  public current: Promise<void> = Promise.resolve();
  private abort: AbortController | null = null;

  // The owner stops the deploy where it is: the running command gets SIGTERM (tofu/terraform save
  // their state), no later command starts, and the step ends as failed with a CANCELLED line.
  public cancel(): { ok: true; step: string } | { ok: false; status: number; error: string } {
    if (!this.running || !this.abort) return { ok: false, status: 409, error: "no step is running" };
    this.abort.abort();
    return { ok: true, step: this.running };
  }

  private execute(step: PlannedStep, result: StepResult): Promise<void> {
    const masks = () => secretValues(this.secrets);
    const log = (line: string) => {
      if (result.log.length < MAX_LOG) result.log += `${maskText(line, masks())}\n`;
    };
    this.current = (async () => {
      try {
        if (step.internal === "write-config") {
          const content = this.tfvarsContent();
          if (!content) throw new Error("answers are missing");
          const p = this.paths();
          fs.mkdirSync(p.generatedDir, { recursive: true });
          atomicWrite(p.tfvarsPath, content, 0o600);
          log(`wrote ${p.tfvarsPath} (mode 0600)`);
          if (this.opts.onConfigWritten && this.state.answers) {
            try {
              log(await this.opts.onConfigWritten(this.state.answers));
            } catch (e) {
              // Version control is best effort: a missing git must not block setup.
              log(`fleet repo not updated: ${e instanceof Error ? e.message : String(e)}`);
            }
          }
        }
        if (step.internal === "pin-key") {
          const observed = this.state.observedPubkeySha256;
          if (!/^[0-9a-f]{64}$/.test(observed) || !this.secrets) throw new Error("no key fingerprint recorded; run 'Confirm fail-closed start' first");
          this.secrets.pinnedPubkeySha256 = observed;
          this.saveSecrets();
          const content = this.tfvarsContent();
          atomicWrite(this.paths().tfvarsPath, content ?? "", 0o600);
          log(`pinned_pubkey_sha256 = ${observed}`);
        }
        // Container spec guard: never hand the engine a spec that mounts the host outside the allowlist,
        // is privileged, or joins the host pid/network namespace. Checked before any plan/apply of the fleet.
        const a = this.answers();
        const p = this.paths();
        const policy: GuardPolicy = { allowedRoots: [p.dataDir, p.fleetDir, a.artexSrc] };
        const touchesFleet = step.commands.some((c) => ["tofu", "terraform"].includes(c.argv[0]) && c.argv.some((x) => x === "plan" || x === "apply"));
        if (a.target === "docker" && touchesFleet) {
          const bad = checkFleetCompose(p.fleetDir, { ARTEX_SRC: a.artexSrc, TYK_APPS_DIR: path.join(p.generatedDir, "tyk-apps") }, policy);
          if (bad.length) {
            for (const b of bad) log(`REFUSED: ${b}`);
            throw new Error("container spec guard refused the fleet compose files (see REFUSED lines)");
          }
          log("container spec guard: fleet compose files have no host binds outside the allowlist, no privileged, no host pid/network");
        }
        const signal = this.abort?.signal;
        if (signal?.aborted) throw new Error("CANCELLED: stopped by the owner before any command ran.");
        const out = await runCommands(step.commands, step.env, log, this.opts.exec ?? spawnExec, this.opts.delay, (argv) => checkDockerArgv(argv, policy), signal);
        if (out.ok && step.internal === "record-pubkey") {
          const sha = /^([0-9a-f]{64})\b/m.exec(out.outputs[out.outputs.length - 1] ?? "")?.[1] ?? "";
          if (!sha) throw new Error("could not read the public key fingerprint");
          this.state.observedPubkeySha256 = sha;
          log(`observed signing key fingerprint ${sha}`);
        }
        result.status = out.ok ? "ok" : "failed";
      } catch (err) {
        log(`! ${err instanceof Error ? err.message : String(err)}`);
        result.status = "failed";
      } finally {
        result.finishedAt = new Date().toISOString();
        this.spendPlanAfterFailedApply(step.id, result, log);
        this.running = null;
        this.abort = null;
        this.save();
      }
    })();
    return this.current;
  }

  // A failed apply may have changed real state part-way (a container started, a file written), so
  // the saved plan no longer matches and terraform/tofu refuses it as stale. Mark the plan step as
  // spent: Apply is then blocked until the plan is run and reviewed again, and the console offers
  // that as the next action instead of a Retry that can only fail the same way.
  private spendPlanAfterFailedApply(stepId: string, result: StepResult, log: (line: string) => void): void {
    const planId = ({ "iac-apply": "iac-plan", "iac-apply-pin": "iac-plan-pin" } as Record<string, string>)[stepId];
    if (!planId || result.status !== "failed") return;
    const plan = this.state.steps[planId];
    if (plan?.status !== "ok") return;
    log(`Next: fix the cause above, then run '${planId}' again (the saved plan is spent; Apply re-enables after a new plan).`);
    plan.status = "failed";
    plan.log += "\n! Spent: the apply that used this plan failed part-way. Run this step again to plan what remains.\n";
  }

  public complete(): { ok: true } | { ok: false; error: string } {
    const stale = this.releaseStale();
    if (this.effectiveStatus("verify", stale) !== "ok") return { ok: false, error: "Finish 'Verify containment' first." };
    // Every verification step must pass (containment, then noise ceiling + steering).
    const pendingVerify = this.steps().find((step) => step.id.startsWith("verify") && this.effectiveStatus(step.id, stale) !== "ok");
    if (pendingVerify) return { ok: false, error: `Finish '${pendingVerify.title}' first.` };
    this.state.status = "COMPLETE";
    this.state.completedAt = new Date().toISOString();
    this.save();
    return { ok: true };
  }

  public skip(): void {
    this.state.status = "SKIPPED";
    this.save();
  }
}
