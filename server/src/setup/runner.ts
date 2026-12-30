import { spawn } from "node:child_process";
import type { PlannedCommand } from "./types.js";

// The wizard can start these programs and nothing else. Arguments are passed as an array
// (no shell), so a value typed into the wizard can never become a second command.
export const ALLOWED_BINARIES = new Set(["docker", "kubectl", "terraform", "tofu"]);

const MAX_CAPTURE = 256 * 1024;

// Environment passed to child processes: what the tools need to find their config, plus the
// step's own variables. The console's own secrets (tokens, keys) are not inherited.
const PASSTHROUGH_ENV = [
  "PATH", "Path", "PATHEXT", "SystemRoot", "SYSTEMROOT", "windir", "TEMP", "TMP", "TMPDIR",
  "HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "ProgramData", "ProgramFiles", "ProgramFiles(x86)",
  "XDG_CONFIG_HOME", "XDG_RUNTIME_DIR", "DOCKER_CONFIG", "DOCKER_CERT_PATH", "SSH_AUTH_SOCK",
  // The Synology bootstrap points the engine at the socket proxy (tcp://docker-socket-proxy:2375).
  "DOCKER_HOST", "DOCKER_TLS_VERIFY",
  // BuildKit through the proxy needs its GRPC + SESSION endpoints (ARTREKHA_PROXY_BUILDKIT); 0 = classic builder.
  "DOCKER_BUILDKIT", "COMPOSE_DOCKER_CLI_BUILD", "COMPOSE_BAKE",
  "KUBECONFIG", "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "https_proxy", "http_proxy", "no_proxy",
  "TF_PLUGIN_CACHE_DIR", "TF_CLI_CONFIG_FILE", "LANG", "LC_ALL"
];

export function childEnv(extra: Record<string, string>): NodeJS.ProcessEnv {
  const out: NodeJS.ProcessEnv = {};
  for (const k of PASSTHROUGH_ENV) {
    if (process.env[k] !== undefined) out[k] = process.env[k];
  }
  return { ...out, ...extra };
}

export interface CommandResult {
  code: number | null;
  stdout: string;
  stderr: string;
  timedOut: boolean;
  error?: string;
  cancelled?: boolean;
}

// signal: the owner cancelled the run; the child gets SIGTERM so tofu/terraform can save state.
export type ExecFn = (argv: string[], opts: { env: NodeJS.ProcessEnv; stdin?: string; timeoutMs: number; signal?: AbortSignal }) => Promise<CommandResult>;

export const spawnExec: ExecFn = (argv, opts) =>
  new Promise((resolve) => {
    const [bin, ...args] = argv;
    if (!bin || !ALLOWED_BINARIES.has(bin)) {
      resolve({ code: null, stdout: "", stderr: "", timedOut: false, error: `binary '${bin}' is not allowed` });
      return;
    }
    let stdout = "";
    let stderr = "";
    let timedOut = false;
    let cancelled = false;
    if (opts.signal?.aborted) {
      resolve({ code: null, stdout: "", stderr: "", timedOut: false, cancelled: true, error: "cancelled by the owner" });
      return;
    }
    const child = spawn(bin, args, { env: opts.env, shell: false, windowsHide: true, stdio: ["pipe", "pipe", "pipe"] });
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill();
    }, opts.timeoutMs);
    const onAbort = () => {
      cancelled = true;
      child.kill("SIGTERM");
    };
    opts.signal?.addEventListener("abort", onAbort, { once: true });
    const done = (r: CommandResult) => {
      clearTimeout(timer);
      opts.signal?.removeEventListener("abort", onAbort);
      resolve(cancelled ? { ...r, cancelled: true, error: r.error ?? "cancelled by the owner" } : r);
    };
    child.stdout.on("data", (d: Buffer) => {
      if (stdout.length < MAX_CAPTURE) stdout += d.toString("utf8");
    });
    child.stderr.on("data", (d: Buffer) => {
      if (stderr.length < MAX_CAPTURE) stderr += d.toString("utf8");
    });
    child.on("error", (err: NodeJS.ErrnoException) => {
      const msg = err.code === "ENOENT" ? `'${bin}' is not installed or not on PATH for the console process` : err.message;
      done({ code: null, stdout, stderr, timedOut, error: msg });
    });
    child.on("close", (code) => {
      done({ code, stdout, stderr, timedOut });
    });
    child.stdin.end(opts.stdin ?? "");
  });

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

export interface StepRunOutcome {
  ok: boolean;
  outputs: string[];
  cancelled?: boolean;
}

// Runs a step's commands in order. Stops at the first command that does not end as expected.
export async function runCommands(
  commands: PlannedCommand[],
  env: Record<string, string>,
  log: (line: string) => void,
  exec: ExecFn = spawnExec,
  delay: (ms: number) => Promise<void> = sleep,
  // Returns violations for an argv; any violation refuses the command (container spec guard).
  guard?: (argv: string[]) => string[],
  // Aborted when the owner cancels: the running command is stopped and nothing after it starts.
  signal?: AbortSignal
): Promise<StepRunOutcome> {
  const outputs: string[] = [];
  const childEnvironment = childEnv(env);
  const cancelledOutcome = (): StepRunOutcome => {
    log("CANCELLED: stopped by the owner; nothing after this point ran.");
    return { ok: false, outputs, cancelled: true };
  };
  for (const cmd of commands) {
    if (signal?.aborted) return cancelledOutcome();
    const stdin = cmd.stdinFromPrevious ? cmd.stdinFromPrevious(outputs) : cmd.stdin;
    log(`$ ${cmd.argv.join(" ")}${cmd.stdinPreview ? `  < ${cmd.stdinPreview}` : ""}`);
    log(`# ${cmd.label}`);
    const refused = guard ? guard(cmd.argv) : [];
    if (refused.length) {
      for (const r of refused) log(`REFUSED: ${r}`);
      return { ok: false, outputs };
    }
    const attempts = cmd.retry ? Math.max(1, cmd.retry.attempts) : 1;
    let res: CommandResult = { code: null, stdout: "", stderr: "", timedOut: false };
    let accepted = false;
    for (let i = 1; i <= attempts; i++) {
      res = await exec(cmd.argv, { env: childEnvironment, stdin, timeoutMs: cmd.timeoutMs, signal });
      const succeeded = res.code === 0 && !res.error;
      accepted = cmd.retry ? succeeded && cmd.retry.until(res.stdout) : succeeded;
      if (accepted || i === attempts || res.cancelled || signal?.aborted) break;
      log(`  waiting ${cmd.retry?.describe ?? ""} (attempt ${i}/${attempts})`);
      await delay(cmd.retry?.delayMs ?? 0);
    }
    if (res.cancelled || signal?.aborted) {
      if (res.stdout.trim()) log(res.stdout.trimEnd());
      if (res.stderr.trim()) log(res.stderr.trimEnd());
      return cancelledOutcome();
    }
    if (res.stdout.trim()) log(res.stdout.trimEnd());
    if (res.stderr.trim()) log(res.stderr.trimEnd());
    if (res.error) log(`! ${res.error}`);
    if (res.timedOut) log(`! timed out after ${Math.round(cmd.timeoutMs / 1000)}s`);
    outputs.push(res.stdout);

    if (cmd.bestEffort) {
      if (!accepted) log("  (best-effort cleanup; continuing)");
      continue;
    }
    if (cmd.expectFailure) {
      if (res.code === 0 && !res.error) {
        log("FAIL: this command succeeded, but containment requires it to fail.");
        return { ok: false, outputs };
      }
      log("PASS: blocked as required.");
      continue;
    }
    if (accepted && cmd.check) {
      const problem = cmd.check(res.stdout);
      if (problem) {
        log(`FAIL: ${problem}`);
        return { ok: false, outputs };
      }
      log(`PASS: ${cmd.checkDescribe ?? "output accepted"}`);
    }
    if (!accepted) {
      if (cmd.retry?.soft && res.code === 0) {
        log("  (condition not met; continuing)");
        continue;
      }
      log(`FAIL: exit code ${res.code ?? "none"}`);
      return { ok: false, outputs };
    }
  }
  return { ok: true, outputs };
}
