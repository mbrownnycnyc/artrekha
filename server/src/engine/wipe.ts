// Delete all data, safely. Kept IDENTICAL in ANTEX/platform/src/control/wipe.ts and
// ARTREKHA/server/src/engine/wipe.ts (node built-ins only, so it runs under both toolchains).
//
// The console (admin, password, typed product name) or a reset script only WRITES a request file
// (<data>/wipe-request.json). The request is applied at the next start, before anything else reads
// the data dir, so nothing is deleted under a running server:
//   1. copy every entry except the keep-list into <data>/backups/<action>-<time>/ and verify the copy
//      (file count and bytes) - if that fails, nothing is deleted;
//   2. delete those entries (the data dir itself stays: it is usually a mounted volume);
//   3. for a restore, copy the chosen backup back in;
//   4. keep the newest `maxBackups` backups.
// The keep-list (signing keys, shared secrets, infrastructure state, the backups themselves) is
// decided by the product; everything else is "data". The result is recorded in BACKUP.json and
// <data>/backups/wipe.log; a failed request is renamed to wipe-failed.json with the reason.
import { appendFileSync, cpSync, existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { join, parse, relative, resolve, sep } from "node:path";

export const WIPE_REQUEST = "wipe-request.json";
export const WIPE_FAILED = "wipe-failed.json";
export const BACKUPS = "backups";
const NAME = /^(wipe|restore)-\d{8}T\d{6}Z$/;

export type WipeAction = "wipe" | "restore";
export type WipeRequest = { action: WipeAction; by: string; at: string; from?: string; reason?: string };
export type BackupInfo = { name: string; action: WipeAction; by: string; requested_at: string; applied_at: string; files: number; bytes: number; restored_from?: string };
export type WipeResult = { applied: false } | { applied: true; action: WipeAction; backup: string; files: number; bytes: number } | { applied: false; error: string };

const stampOf = (d: Date) => d.toISOString().replace(/[-:]/g, "").replace(/\.\d+Z$/, "Z");

function tally(dir: string): { files: number; bytes: number } {
  let files = 0, bytes = 0;
  const walk = (d: string) => {
    for (const e of readdirSync(d, { withFileTypes: true })) {
      const p = join(d, e.name);
      if (e.isDirectory()) walk(p);
      else if (e.isFile()) { files++; bytes += statSync(p).size; }
    }
  };
  if (existsSync(dir)) walk(dir);
  return { files, bytes };
}

// Top-level directories that are never a data dir. A top-level mount such as /data (the container
// layout) is fine: only the entries inside the data dir are ever deleted, never the dir itself.
const SYSTEM_DIRS = new Set(["app", "bin", "boot", "dev", "etc", "home", "lib", "lib32", "lib64", "libx32", "media", "mnt", "nix", "opt",
  "proc", "root", "run", "sbin", "srv", "sys", "tmp", "usr", "var", "users", "windows", "program files", "program files (x86)", "programdata"]);

export function assertSafeDir(dataDir: string): string {
  const full = resolve(dataDir);
  const parts = full.slice(parse(full).root.length).split(sep).filter(Boolean);
  if (parts.length === 0 || (parts.length === 1 && SYSTEM_DIRS.has(parts[0].toLowerCase()))) throw new Error(`refusing to wipe a root-like data dir: ${full}`);
  return full;
}

// The top-level names under dataDir that hold any of `paths` (e.g. a TLS cert kept under the data dir).
export function topLevelUnder(dataDir: string, paths: (string | undefined | null)[]): string[] {
  const out: string[] = [];
  for (const p of paths) {
    if (!p) continue;
    const rel = relative(resolve(dataDir), resolve(p));
    if (!rel || rel.startsWith("..") || resolve(rel) === rel) continue;
    out.push(rel.split(/[\\/]/)[0]);
  }
  return out;
}

export function requestWipe(dataDir: string, req: WipeRequest): void {
  const full = assertSafeDir(dataDir);
  if (req.action === "restore" && !(req.from && NAME.test(req.from) && existsSync(join(full, BACKUPS, req.from)))) throw new Error("no such backup to restore");
  const tmp = join(full, WIPE_REQUEST + ".tmp");
  writeFileSync(tmp, JSON.stringify(req, null, 1), { mode: 0o600 });
  renameSync(tmp, join(full, WIPE_REQUEST));
}

export function pendingWipe(dataDir: string): WipeRequest | null {
  try { return JSON.parse(readFileSync(join(dataDir, WIPE_REQUEST), "utf8")) as WipeRequest; } catch { return null; }
}
export function failedWipe(dataDir: string): (WipeRequest & { error: string; failed_at: string }) | null {
  try { return JSON.parse(readFileSync(join(dataDir, WIPE_FAILED), "utf8")); } catch { return null; }
}
export function cancelWipe(dataDir: string): boolean {
  if (!existsSync(join(dataDir, WIPE_REQUEST))) return false;
  rmSync(join(dataDir, WIPE_REQUEST), { force: true });
  return true;
}

export function listBackups(dataDir: string): BackupInfo[] {
  const root = join(dataDir, BACKUPS);
  if (!existsSync(root)) return [];
  const out: BackupInfo[] = [];
  for (const name of readdirSync(root)) {
    if (!NAME.test(name)) continue;
    try { out.push({ ...(JSON.parse(readFileSync(join(root, name, "BACKUP.json"), "utf8")) as BackupInfo), name }); } catch { /* incomplete backup: not listed */ }
  }
  // Newest first by the timestamp in the name (not the whole name: "wipe-" would sort above "restore-").
  const ts = (n: string) => n.slice(n.indexOf("-") + 1);
  return out.sort((a, b) => ts(b.name).localeCompare(ts(a.name)));
}

export function deleteBackup(dataDir: string, name: string): void {
  if (!NAME.test(name) || !existsSync(join(dataDir, BACKUPS, name))) throw new Error("no such backup");
  if (pendingWipe(dataDir)?.from === name) throw new Error("a pending restore uses this backup");
  rmSync(join(dataDir, BACKUPS, name), { recursive: true, force: true });
}

// Apply a pending request. Call it once at start, before the data dir is read.
export function applyPendingWipe(dataDir: string, o: { keep: string[]; maxBackups?: number; now?: () => Date; log?: (s: string) => void }): WipeResult {
  const full = resolve(dataDir);
  const reqPath = join(full, WIPE_REQUEST);
  if (!existsSync(reqPath)) return { applied: false };
  const log = o.log ?? (() => {});
  let req: WipeRequest | null = null;
  try {
    assertSafeDir(full);
    req = JSON.parse(readFileSync(reqPath, "utf8")) as WipeRequest;
    if (req.action !== "wipe" && req.action !== "restore") throw new Error(`unknown action ${String(req.action)}`);
    const now = (o.now ?? (() => new Date()))();
    const name = `${req.action}-${stampOf(now)}`;
    const keep = new Set([...o.keep, BACKUPS, WIPE_REQUEST, WIPE_FAILED, WIPE_REQUEST + ".tmp"]);
    const source = req.action === "restore" ? join(full, BACKUPS, String(req.from ?? "")) : null;
    if (source && !(req.from && NAME.test(req.from) && existsSync(join(source, "BACKUP.json")))) throw new Error(`backup ${req.from} not found`);

    // 1. Back up, then verify the copy before touching anything.
    const entries = readdirSync(full).filter((e) => !keep.has(e));
    const dest = join(full, BACKUPS, name);
    mkdirSync(dest, { recursive: true, mode: 0o700 });
    let want = { files: 0, bytes: 0 };
    for (const e of entries) {
      const st = statSync(join(full, e));
      const t = st.isDirectory() ? tally(join(full, e)) : st.isFile() ? { files: 1, bytes: st.size } : { files: 0, bytes: 0 };
      want = { files: want.files + t.files, bytes: want.bytes + t.bytes };
      cpSync(join(full, e), join(dest, e), { recursive: true, preserveTimestamps: true });
    }
    const got = tally(dest);
    if (got.files !== want.files || got.bytes !== want.bytes) {
      rmSync(dest, { recursive: true, force: true });
      throw new Error(`backup verification failed (${got.files}/${want.files} files, ${got.bytes}/${want.bytes} bytes); nothing was deleted`);
    }
    const info: BackupInfo = { name, action: req.action, by: req.by, requested_at: req.at, applied_at: now.toISOString(), files: got.files, bytes: got.bytes, ...(req.from ? { restored_from: req.from } : {}) };
    writeFileSync(join(dest, "BACKUP.json"), JSON.stringify(info, null, 1), { mode: 0o600 });

    // 2. Delete. 3. Restore.
    for (const e of entries) rmSync(join(full, e), { recursive: true, force: true });
    if (source) for (const e of readdirSync(source)) if (e !== "BACKUP.json" && !keep.has(e)) cpSync(join(source, e), join(full, e), { recursive: true, preserveTimestamps: true });
    rmSync(reqPath, { force: true });
    rmSync(join(full, WIPE_FAILED), { force: true });

    // 4. Retention (never the backup just made).
    const max = Math.max(1, o.maxBackups ?? 3);
    for (const b of listBackups(full).slice(max)) if (b.name !== name) rmSync(join(full, BACKUPS, b.name), { recursive: true, force: true });
    const line = `${now.toISOString()} ${req.action} by ${req.by}: backed up ${got.files} files (${got.bytes} bytes) to ${BACKUPS}/${name}${req.from ? `, restored ${req.from}` : ""}`;
    appendFileSync(join(full, BACKUPS, "wipe.log"), line + "\n");
    log(line);
    return { applied: true, action: req.action, backup: name, files: got.files, bytes: got.bytes };
  } catch (e) {
    const error = (e as Error).message;
    try {
      writeFileSync(join(full, WIPE_FAILED), JSON.stringify({ ...(req ?? {}), error, failed_at: new Date().toISOString() }, null, 1), { mode: 0o600 });
      rmSync(reqPath, { force: true });
    } catch { /* read-only data dir: leave the request for the next start */ }
    log(`wipe request NOT applied: ${error}`);
    return { applied: false, error };
  }
}
