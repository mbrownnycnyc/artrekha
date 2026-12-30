// Server-side guard for container specs the wizard hands to the Docker engine.
//
// Why: the Docker endpoint (socket proxy on the NAS) lets the console create containers, and a
// container with a host bind mount, --privileged, or the host PID/network namespace is root on the
// NAS. This guard cannot make that impossible (a caller that bypasses the console can still talk to
// the proxy); it makes sure ARTREKHA itself never asks for it. It refuses:
//   - host bind mounts whose source is outside the allowlist (data root, fleet files, ARTEX source)
//   - privileged: true
//   - pid: host, network_mode: host (also ipc/userns/uts host)
// Pure functions, no I/O except reading compose YAML in checkFleetCompose.
import fs from "node:fs";
import path from "node:path";
import yaml from "js-yaml";

export interface GuardPolicy {
  /** Absolute directories under which host bind mounts are allowed. */
  allowedRoots: string[];
}

// Docker Compose v2.24+ supports !override and !reset merge tags. Unwrap them to their
// underlying value so checkComposeDoc still inspects every bind mount and host-mode flag.
export const COMPOSE_YAML_SCHEMA = yaml.DEFAULT_SCHEMA.extend(
  (["scalar", "sequence", "mapping"] as const).flatMap((kind) =>
    ["!override", "!reset"].map((tag) => new yaml.Type(tag, { kind, construct: (d: unknown) => d }))
  )
);

// Normalise to forward slashes; Windows drive paths compare case-insensitively (dev hosts only).
function norm(p: string): { v: string; ci: boolean } {
  const s = p.replace(/\\/g, "/");
  const ci = /^[A-Za-z]:\//.test(s);
  return { v: path.posix.normalize(s), ci };
}

const isAbs = (p: string) => p.startsWith("/") || /^[A-Za-z]:[\\/]/.test(p);

export function isUnderAllowed(source: string, roots: string[]): boolean {
  if (!isAbs(source)) return false;
  const s = norm(source);
  if (s.v.split("/").includes("..")) return false;
  return roots.some((r) => {
    if (!isAbs(r)) return false;
    const root = norm(r);
    const a = root.ci || s.ci ? s.v.toLowerCase() : s.v;
    const b = root.ci || s.ci ? root.v.toLowerCase() : root.v;
    const base = b.replace(/\/+$/, "");
    if (base === "") return false; // never allow "/" as a root
    return a === base || a.startsWith(base + "/");
  });
}

// A short-syntax volume source is a host path (bind) when it looks like a path; otherwise a named volume.
const looksLikePath = (src: string) => src.startsWith("/") || src.startsWith(".") || src.startsWith("~") || /^[A-Za-z]:[\\/]/.test(src);

function bindViolation(source: string, where: string, policy: GuardPolicy): string | null {
  if (isUnderAllowed(source, policy.allowedRoots)) return null;
  return `${where}: host bind mount '${source}' is outside the allowed roots (${policy.allowedRoots.join(", ")})`;
}

// ---------------------------------------------------------------------------
// docker run / create argv
// ---------------------------------------------------------------------------

export function checkDockerArgv(argv: string[], policy: GuardPolicy): string[] {
  if (argv[0] !== "docker") return [];
  const rest = argv.slice(1);
  const iRun = rest[0] === "container" ? 1 : 0;
  if (rest[iRun] !== "run" && rest[iRun] !== "create") return [];
  const out: string[] = [];
  const args = rest.slice(iRun + 1);
  const val = (i: number, a: string, long: string): { v: string; skip: number } | null => {
    if (a === long) return { v: args[i + 1] ?? "", skip: 1 };
    if (a.startsWith(long + "=")) return { v: a.slice(long.length + 1), skip: 0 };
    return null;
  };
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--privileged" || a === "--privileged=true") out.push("docker run: --privileged is refused");
    for (const flag of ["--pid", "--network", "--net", "--ipc", "--userns", "--uts"]) {
      const r = val(i, a, flag);
      if (r && r.v === "host") out.push(`docker run: ${flag}=host is refused`);
      if (r) i += r.skip;
    }
    let src: string | null = null;
    const v = val(i, a, "--volume") ?? (a === "-v" ? { v: args[i + 1] ?? "", skip: 1 } : null);
    if (v) {
      const first = v.v.split(":")[0];
      // Windows drive "C:\x:/y": rejoin the drive letter.
      const source = /^[A-Za-z]$/.test(first) ? v.v.split(":").slice(0, 2).join(":") : first;
      if (looksLikePath(source)) src = source;
      i += v.skip;
    }
    const m = val(i, a, "--mount");
    if (m) {
      const kv = Object.fromEntries(m.v.split(",").map((p) => { const j = p.indexOf("="); return j < 0 ? [p, ""] : [p.slice(0, j), p.slice(j + 1)]; }));
      if (kv["type"] === "bind") src = kv["source"] ?? kv["src"] ?? "";
      i += m.skip;
    }
    if (src !== null) {
      const viol = bindViolation(src, "docker run", policy);
      if (viol) out.push(viol);
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// Compose files
// ---------------------------------------------------------------------------

type Obj = Record<string, unknown>;
const isObj = (x: unknown): x is Obj => typeof x === "object" && x !== null && !Array.isArray(x);

// Compose-style interpolation: ${VAR}, ${VAR:-d}, ${VAR-d}, ${VAR:?msg}; $$ is a literal $.
// Defaults may nest (${A:-${B:-x}}): resolve the innermost expression first, until none are left.
export function interpolate(text: string, env: Record<string, string>): string {
  const re = /\$\$|\$\{([A-Za-z_][A-Za-z0-9_]*)(?:(:?[-?])((?:(?!\$\{)[^}])*))?\}/g;
  let cur = text;
  for (let i = 0; i < 8; i++) {
    const next = cur.replace(re, (m, name?: string, op?: string, arg?: string) => {
      if (m === "$$") return "\u0000";
      const val = env[name as string];
      const unset = val === undefined || (op?.startsWith(":") === true && val === "");
      if (!unset) return val as string;
      if (op?.endsWith("-")) return arg ?? "";
      return ""; // unset and no default (or :? error): resolves to empty, which the allowlist then rejects
    });
    if (next === cur) break;
    cur = next;
  }
  return cur.replace(/\u0000/g, "$");
}

export function checkComposeDoc(doc: unknown, composeDir: string, env: Record<string, string>, policy: GuardPolicy, file = "compose"): string[] {
  const out: string[] = [];
  if (!isObj(doc) || !isObj(doc.services)) return out;
  const resolveSource = (raw: string) => {
    const s = interpolate(raw, env);
    if (s === "" ) return s;
    if (isAbs(s)) return s;
    if (s.startsWith("~")) return s; // home-relative: never inside an allowed root
    return path.posix.normalize(norm(composeDir).v + "/" + s.replace(/\\/g, "/"));
  };
  for (const [name, svcRaw] of Object.entries(doc.services)) {
    if (!isObj(svcRaw)) continue;
    const where = `${file} service '${name}'`;
    if (svcRaw.privileged === true || String(svcRaw.privileged).toLowerCase() === "true") out.push(`${where}: privileged: true is refused`);
    if (typeof svcRaw.pid === "string" && interpolate(svcRaw.pid, env) === "host") out.push(`${where}: pid: host is refused`);
    for (const key of ["network_mode", "ipc", "userns_mode", "uts"]) {
      const v = svcRaw[key];
      if (typeof v === "string" && interpolate(v, env) === "host") out.push(`${where}: ${key}: host is refused`);
    }
    for (const vol of Array.isArray(svcRaw.volumes) ? svcRaw.volumes : []) {
      if (typeof vol === "string") {
        const first = interpolate(vol, env).split(":")[0];
        const raw = vol.split(":")[0];
        // Decide path-vs-named on the raw text: "${DIR}/x" is a path even if DIR is unset.
        if (looksLikePath(raw) || raw.startsWith("$")) {
          const v = bindViolation(resolveSource(raw), where, policy);
          if (v) out.push(v);
        } else if (first === "") out.push(`${where}: empty volume source`);
      } else if (isObj(vol) && vol.type === "bind") {
        const v = bindViolation(resolveSource(String(vol.source ?? "")), where, policy);
        if (v) out.push(v);
      }
    }
  }
  return out;
}

// Reads every compose*.yml under <fleetDir>/shared and <fleetDir>/cell and checks it.
export function checkFleetCompose(fleetDir: string, env: Record<string, string>, policy: GuardPolicy): string[] {
  const out: string[] = [];
  for (const sub of ["shared", "cell"]) {
    const dir = path.join(fleetDir, sub);
    let names: string[] = [];
    try {
      names = fs.readdirSync(dir).filter((n) => /^compose.*\.ya?ml$/.test(n));
    } catch {
      continue;
    }
    for (const n of names) {
      try {
        out.push(...checkComposeDoc(yaml.load(fs.readFileSync(path.join(dir, n), "utf8"), { schema: COMPOSE_YAML_SCHEMA }), dir, env, policy, `${sub}/${n}`));
      } catch (e) {
        out.push(`${sub}/${n}: cannot be parsed (${e instanceof Error ? e.message : String(e)}); refusing to deploy a spec that was not checked`);
      }
    }
  }
  return out;
}
