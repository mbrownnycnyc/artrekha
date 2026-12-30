// Built-in version control: the fleet repo (a plain git repo on the data volume).
// Every call runs `git` through execFile with fixed argv (no shell). Approvals are Ed25519-signed
// git notes (refs/notes/artrekha-approvals). Secrets never enter the repo or git config.
import { execFile } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import yaml from "js-yaml";
import type { PolicySigner } from "./signing.js";
import type { WizardAnswers } from "../setup/types.js";

export const APPROVAL_REF = "artrekha-approvals";
const EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";
const MAX_FILE_BYTES = 256 * 1024;
const GIT_TIMEOUT_MS = 30_000;
const PUSH_TIMEOUT_MS = 90_000;

export class VcsError extends Error {
  constructor(public readonly status: number, message: string, public readonly available = true) {
    super(message);
  }
}

export interface DirtyFile { path: string; status: string }
export interface ApprovalNote { sha: string; approver: string; signed_at: string; signature: string; key_fingerprint: string }
export interface CommitSummary {
  sha: string;
  short: string;
  author: string;
  authorEmail: string;
  date: string;
  subject: string;
  body: string;
  files: Array<{ path: string; added: number | null; deleted: number | null }>;
  approval: (ApprovalNote & { verified: boolean }) | null;
  applied: Array<{ tag: string; target: string; n: number }>;
  revertedBy: string | null;
  reverts: string | null;
  state: "committed" | "approved" | "applied" | "reverted";
}
export interface RemoteConfig { url: string; pushMode: "manual"; lastPush: { at: string; by: string; ok: boolean; detail: string } | null }

// ---------------- path allowlist ----------------

const SEG = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
export function validateManagedPath(raw: unknown): string {
  if (typeof raw !== "string" || !raw || raw.length > 200) throw new VcsError(400, "path required");
  if (raw.includes("\\") || raw.includes("\0") || raw.startsWith("/") || /^[A-Za-z]:/.test(raw)) throw new VcsError(400, "path must be relative with forward slashes");
  const segs = raw.split("/");
  if (segs.some((s) => s === "" || s === "." || s === ".." || s.toLowerCase() === ".git")) throw new VcsError(400, "path not allowed");
  if (raw === ".artrekha/README.md" || raw === "fleet.yaml") return raw;
  const ok =
    (segs.length === 3 && segs[0] === "cells" && SEG.test(segs[1]) && (segs[2] === "cell.yaml" || segs[2] === "scope.yaml")) ||
    (segs.length === 2 && segs[0] === "steering" && SEG.test(segs[1]) && /\.ya?ml$/.test(segs[1]));
  if (!ok) throw new VcsError(400, "path is not a managed file (fleet.yaml, cells/<id>/cell.yaml|scope.yaml, steering/*.yaml, .artrekha/README.md)");
  return raw;
}

// ---------------- secret guard ----------------

const SECRET_PATTERNS: Array<{ name: string; re: RegExp }> = [
  { name: "private key block", re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/ },
  { name: "LLM/API key (sk-)", re: /\bsk-[A-Za-z0-9_-]{20,}/ },
  { name: "GitLab/GitHub token", re: /\b(glpat-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{30,})/ },
  { name: "Slack token", re: /\bxox[abprs]-[A-Za-z0-9-]{10,}/ },
  { name: "AWS access key id", re: /\bAKIA[0-9A-Z]{16}\b/ },
  { name: "JWT", re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\./ },
  { name: "inline credential (use a secret:// reference)", re: /\b(password|passwd|secret|token|api[_-]?key|private[_-]?key|bearer)\b["']?\s*[:=](?!\/\/)\s*["']?(?!secret:\/\/|\$\{|<|\*|null\b|true\b|false\b)[^\s"'#,}]{8,}/i }
];
const SECRET_FILES = /(^|\/)(\.env(\..*)?|secrets?\.json|[^/]*\.(pem|key|p12|pfx))$/i;

export function scanForSecrets(diffText: string, files: string[]): string[] {
  const hits: string[] = [];
  for (const f of files) if (SECRET_FILES.test(f)) hits.push(`${f}: secret-bearing file name`);
  let cur = "";
  for (const line of diffText.split("\n")) {
    if (line.startsWith("+++ ")) { cur = line.replace(/^\+\+\+ (b\/)?/, ""); continue; }
    if (!line.startsWith("+")) continue;
    for (const p of SECRET_PATTERNS) if (p.re.test(line)) hits.push(`${cur}: ${p.name}`);
  }
  return [...new Set(hits)];
}

// ---------------- helpers ----------------

function cleanIdent(s: string): string {
  return s.replace(/[<>\r\n\0]/g, "").trim().slice(0, 64) || "unknown";
}
function emailOf(user: string): string {
  return `${user.replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 64) || "unknown"}@artrekha.local`;
}
const SHA_RE = /^[0-9a-f]{7,40}$/;
const TARGET_RE = /^[a-z0-9][a-z0-9._-]{0,40}$/;
const lockTails = new Map<string, Promise<unknown>>();

export interface FleetRepoOptions {
  dataDir: string;
  // Secrets live with the signing keys, outside the data dir (the ARTEX layout: /app/keys, not /app/data).
  keysDir?: string;
  signer?: PolicySigner;
  gitBin?: string; // default "git" (found on PATH)
}

export class FleetRepo {
  public readonly dir: string;
  private readonly hooksDir: string;
  private readonly secretsFile: string;
  private readonly legacySecretsFile: string;
  private readonly remoteFile: string;
  private readonly git: string;
  private gitOk: boolean | null = null;
  // Masked record of recent git invocations (diagnostics; never holds a token).
  public readonly commandLog: string[] = [];

  constructor(private readonly opts: FleetRepoOptions) {
    this.dir = path.join(opts.dataDir, "fleet-repo");
    this.hooksDir = path.join(opts.dataDir, "vcs", "empty-hooks");
    this.remoteFile = path.join(opts.dataDir, "vcs", "remote.json");
    this.legacySecretsFile = path.join(opts.dataDir, "secrets", "vcs-remote-token");
    this.secretsFile = opts.keysDir ? path.join(opts.keysDir, "vcs-remote-token") : this.legacySecretsFile;
    this.git = opts.gitBin || "git";
  }

  // ---- low level ----
  private baseArgs(extra: string[]): string[] {
    return [
      "-c", `core.hooksPath=${this.hooksDir}`,
      "-c", "protocol.file.allow=never",
      "-c", "core.autocrlf=false",
      "-c", "core.quotepath=false",
      "-c", "commit.gpgsign=false",
      "-c", "credential.helper=",
      ...extra
    ];
  }

  private mask(text: string, secrets: string[]): string {
    let out = text;
    for (const s of secrets) if (s) out = out.split(s).join("***");
    return out;
  }

  private run(args: string[], o: { cwd?: string; timeoutMs?: number; secrets?: string[]; allowFail?: boolean; ident?: string; extraC?: string[] } = {}): Promise<{ code: number; out: string; err: string }> {
    const secrets = o.secrets ?? [];
    const c: string[] = [...(o.extraC ?? [])];
    if (o.ident) c.push("-c", `user.name=${cleanIdent(o.ident)}`, "-c", `user.email=${emailOf(o.ident)}`);
    const argv = this.baseArgs([...c, ...args]);
    fs.mkdirSync(this.hooksDir, { recursive: true });
    this.commandLog.push(this.mask(`git ${argv.join(" ")}`, secrets));
    if (this.commandLog.length > 100) this.commandLog.shift();
    return new Promise((resolve, reject) => {
      execFile(this.git, argv, {
        cwd: o.cwd ?? this.dir,
        timeout: o.timeoutMs ?? GIT_TIMEOUT_MS,
        maxBuffer: 16 * 1024 * 1024,
        windowsHide: true,
        env: { ...process.env, GIT_TERMINAL_PROMPT: "0", GIT_CONFIG_NOSYSTEM: "1", LC_ALL: "C" }
      }, (err, stdout, stderr) => {
        const code = err ? (typeof (err as { code?: unknown }).code === "number" ? ((err as { code: number }).code) : 1) : 0;
        if (err && (err as { code?: unknown }).code === "ENOENT") { this.gitOk = false; reject(new VcsError(503, "git is not installed", false)); return; }
        const res = { code, out: String(stdout), err: this.mask(String(stderr), secrets) };
        if (code !== 0 && !o.allowFail) reject(new VcsError(500, `git ${args[0]} failed: ${(res.err || res.out).trim().slice(0, 600)}`));
        else resolve(res);
      });
    });
  }

  private async locked<T>(fn: () => Promise<T>): Promise<T> {
    const prev = lockTails.get(this.dir) ?? Promise.resolve();
    const next = prev.catch(() => undefined).then(fn);
    lockTails.set(this.dir, next.catch(() => undefined));
    return next;
  }

  public async available(): Promise<boolean> {
    if (this.gitOk === null) {
      try {
        fs.mkdirSync(this.opts.dataDir, { recursive: true });
        const r = await this.run(["--version"], { cwd: this.opts.dataDir, allowFail: true });
        this.gitOk = r.code === 0;
      } catch {
        this.gitOk = false;
      }
    }
    return this.gitOk;
  }

  private async need(): Promise<void> {
    if (!(await this.available())) throw new VcsError(503, "git is not installed on this host", false);
  }

  public isInitialized(): boolean {
    return fs.existsSync(path.join(this.dir, ".git"));
  }

  // ---- init ----
  public async init(): Promise<void> {
    await this.need();
    if (this.isInitialized()) return;
    fs.mkdirSync(this.hooksDir, { recursive: true });
    fs.mkdirSync(this.dir, { recursive: true });
    await this.run(["init", "-q"]);
    await this.run(["symbolic-ref", "HEAD", "refs/heads/main"]);
    fs.mkdirSync(path.join(this.dir, "cells"), { recursive: true });
    fs.mkdirSync(path.join(this.dir, "steering"), { recursive: true });
    fs.mkdirSync(path.join(this.dir, ".artrekha"), { recursive: true });
    fs.writeFileSync(path.join(this.dir, "cells", ".gitkeep"), "");
    fs.writeFileSync(path.join(this.dir, "steering", ".gitkeep"), "");
    fs.writeFileSync(path.join(this.dir, ".artrekha", "README.md"), "# Fleet repo\n\nManaged by ARTREKHA. Edit through the console (Fleet > Changes) or by merge request.\nNo secrets here: values are `secret://name` references.\n");
    if (!fs.existsSync(path.join(this.dir, "fleet.yaml"))) fs.writeFileSync(path.join(this.dir, "fleet.yaml"), "# Fleet estate (shared services, network plan, budgets)\nversion: 1\ncells: []\n");
  }

  // ---- reads ----
  private async head(): Promise<string | null> {
    const r = await this.run(["rev-parse", "--verify", "-q", "HEAD"], { allowFail: true });
    return r.code === 0 ? r.out.trim() : null;
  }

  private async resolveSha(raw: string): Promise<string> {
    if (!SHA_RE.test(raw)) throw new VcsError(400, "invalid commit id");
    const r = await this.run(["rev-parse", "--verify", "-q", `${raw}^{commit}`], { allowFail: true });
    if (r.code !== 0) throw new VcsError(404, "unknown commit");
    return r.out.trim();
  }

  public async status() {
    if (!(await this.available())) return { available: false as const, reason: "git is not installed on this host" };
    if (!this.isInitialized()) return { available: true as const, initialized: false, branch: "main", head: null, dirty: [] as DirtyFile[], applied: {} as Record<string, string>, unapproved: false, remote: await this.remoteView() };
    const head = await this.head();
    const st = await this.run(["status", "--porcelain=v1", "-uall"]);
    const dirty: DirtyFile[] = st.out.split("\n").filter(Boolean).map((l) => ({ status: l.slice(0, 2).trim() || "?", path: l.slice(3) }));
    const applied = await this.appliedRevisions();
    let unapproved = false;
    if (head) unapproved = !(await this.approvalOf(head));
    return { available: true as const, initialized: true, branch: "main", head, shortHead: head ? head.slice(0, 7) : null, dirty, applied, unapproved, remote: await this.remoteView() };
  }

  private parseApproval(raw: string, sha: string): (ApprovalNote & { verified: boolean }) | null {
    try {
      const n = JSON.parse(raw.trim()) as ApprovalNote;
      if (!n || n.sha !== sha || !n.approver || !n.signature) return null;
      const verified = this.opts.signer ? this.opts.signer.verifyText(approvalPayload(n.sha, n.approver, n.signed_at), n.signature) : false;
      return { ...n, verified };
    } catch {
      return null;
    }
  }

  private async approvalOf(sha: string): Promise<(ApprovalNote & { verified: boolean }) | null> {
    const r = await this.run(["notes", `--ref=${APPROVAL_REF}`, "show", sha], { allowFail: true });
    return r.code === 0 ? this.parseApproval(r.out, sha) : null;
  }

  private async appliedRevisions(): Promise<Record<string, string>> {
    const out: Record<string, string> = {};
    for (const t of await this.appliedTags()) {
      if (!out[t.target] || t.n > Number(out[t.target].split("#")[1] ?? 0)) out[t.target] = `${t.sha}#${t.n}`;
    }
    return Object.fromEntries(Object.entries(out).map(([k, v]) => [k, v.split("#")[0]]));
  }

  private async appliedTags(): Promise<Array<{ tag: string; target: string; n: number; sha: string }>> {
    const r = await this.run(["for-each-ref", "--format=%(refname:short) %(objectname) %(*objectname)", "refs/tags/applied"], { allowFail: true });
    const rows: Array<{ tag: string; target: string; n: number; sha: string }> = [];
    for (const l of r.out.split("\n").filter(Boolean)) {
      const [tag, obj, peeled] = l.split(" ");
      const m = /^applied\/([^/]+)\/(\d+)$/.exec(tag);
      if (m) rows.push({ tag, target: m[1], n: Number(m[2]), sha: peeled || obj });
    }
    return rows;
  }

  public async log(limit = 100) {
    if (!(await this.available())) return { available: false as const, commits: [] as CommitSummary[] };
    if (!this.isInitialized() || !(await this.head())) return { available: true as const, commits: [] as CommitSummary[] };
    const n = Math.max(1, Math.min(500, Math.floor(limit) || 100));
    const meta = await this.run(["log", `-n${n}`, `--notes=${APPROVAL_REF}`, "--format=%x1e%H%x1f%an%x1f%ae%x1f%aI%x1f%s%x1f%b%x1f%N"]);
    const stats = await this.run(["log", `-n${n}`, "--numstat", "--format=%x1e%H"]);
    const statMap = new Map<string, CommitSummary["files"]>();
    for (const rec of stats.out.split("\x1e").filter(Boolean)) {
      const lines = rec.split("\n").filter((x) => x.trim());
      statMap.set(lines[0].trim(), lines.slice(1).map((l) => {
        const [a, d, ...p] = l.split("\t");
        return { path: p.join("\t"), added: a === "-" ? null : Number(a), deleted: d === "-" ? null : Number(d) };
      }));
    }
    const tags = await this.appliedTags();
    const commits: CommitSummary[] = [];
    for (const rec of meta.out.split("\x1e").filter(Boolean)) {
      const [sha, author, authorEmail, date, subject, body, note] = rec.split("\x1f");
      const approval = note?.trim() ? this.parseApproval(note, sha) : null;
      const m = /This reverts commit ([0-9a-f]{40})/.exec(body ?? "");
      commits.push({
        sha, short: sha.slice(0, 7), author, authorEmail, date, subject, body: (body ?? "").trim(),
        files: statMap.get(sha) ?? [], approval, revertedBy: null, reverts: m ? m[1] : null,
        applied: tags.filter((t) => t.sha === sha).map((t) => ({ tag: t.tag, target: t.target, n: t.n })),
        state: "committed"
      });
    }
    const bySha = new Map(commits.map((c) => [c.sha, c]));
    for (const c of commits) if (c.reverts && bySha.has(c.reverts)) bySha.get(c.reverts)!.revertedBy = c.sha;
    for (const c of commits) c.state = c.revertedBy ? "reverted" : c.applied.length ? "applied" : c.approval?.verified ? "approved" : "committed";
    return { available: true as const, commits };
  }

  public async show(rawSha: string) {
    await this.need();
    const sha = await this.resolveSha(rawSha);
    const info = (await this.log(500)).commits.find((c) => c.sha === sha);
    const diff = await this.run(["show", "--format=", "--no-color", "--patch", "--stat", sha]);
    return { available: true as const, commit: info ?? null, diff: diff.out };
  }

  public async workingDiff() {
    if (!(await this.available())) return { available: false as const, diff: "" };
    if (!this.isInitialized()) return { available: true as const, diff: "" };
    await this.run(["add", "--intent-to-add", "-A"], { allowFail: true });
    const base = (await this.head()) ?? EMPTY_TREE;
    const r = await this.run(["diff", "--no-color", base]);
    return { available: true as const, diff: r.out };
  }

  // ---- files ----
  public async readFile(rawPath: string): Promise<{ path: string; content: string; exists: boolean }> {
    const p = validateManagedPath(rawPath);
    await this.need();
    const f = path.join(this.dir, ...p.split("/"));
    return fs.existsSync(f) ? { path: p, content: fs.readFileSync(f, "utf8"), exists: true } : { path: p, content: "", exists: false };
  }

  public async writeFile(rawPath: string, content: unknown): Promise<{ path: string; bytes: number }> {
    const p = validateManagedPath(rawPath);
    if (typeof content !== "string") throw new VcsError(400, "content must be a string");
    if (Buffer.byteLength(content, "utf8") > MAX_FILE_BYTES) throw new VcsError(413, "file too large");
    await this.need();
    return this.locked(async () => {
      await this.init();
      const f = path.join(this.dir, ...p.split("/"));
      fs.mkdirSync(path.dirname(f), { recursive: true });
      fs.writeFileSync(f, content, "utf8");
      return { path: p, bytes: Buffer.byteLength(content, "utf8") };
    });
  }

  // ---- commit / revert ----
  public async commit(message: unknown, author: string): Promise<{ sha: string; short: string }> {
    const msg = typeof message === "string" ? message.trim() : "";
    if (msg.length < 3) throw new VcsError(400, "a commit message is required (at least 3 characters)");
    if (msg.length > 2000) throw new VcsError(400, "commit message too long");
    await this.need();
    return this.locked(async () => {
      await this.init();
      await this.run(["add", "-A"]);
      const names = (await this.run(["diff", "--cached", "--name-only"])).out.split("\n").filter(Boolean);
      if (names.length === 0) throw new VcsError(409, "nothing to commit");
      const staged = (await this.run(["diff", "--cached", "-U0", "--no-color"])).out;
      const hits = scanForSecrets(staged, names);
      if (hits.length) {
        await this.run(["reset", "-q"], { allowFail: true });
        throw new VcsError(422, `SECRET_GUARD: refused, content looks like a secret (${hits.slice(0, 5).join("; ")}). Use secret://name references.`);
      }
      await this.run(["commit", "-q", "-m", msg], { ident: author });
      const sha = (await this.head())!;
      return { sha, short: sha.slice(0, 7) };
    });
  }

  public async revert(rawSha: string, author: string): Promise<{ sha: string; short: string; reverted: string }> {
    await this.need();
    const target = await this.resolveSha(rawSha);
    return this.locked(async () => {
      const dirty = (await this.run(["status", "--porcelain=v1"])).out.trim();
      if (dirty) throw new VcsError(409, "commit or discard pending changes before reverting");
      const r = await this.run(["revert", "--no-edit", target], { ident: author, allowFail: true });
      if (r.code !== 0) {
        await this.run(["revert", "--abort"], { allowFail: true });
        throw new VcsError(409, `revert failed (conflict?): ${r.err.trim().slice(0, 300)}`);
      }
      const sha = (await this.head())!;
      return { sha, short: sha.slice(0, 7), reverted: target };
    });
  }

  // ---- approvals / applied ----
  public async approve(rawSha: string, approver: string, authMode: "off" | "token" | "accounts"): Promise<ApprovalNote & { verified: boolean }> {
    await this.need();
    if (!this.opts.signer) throw new VcsError(500, "signing key unavailable");
    const sha = await this.resolveSha(rawSha);
    return this.locked(async () => {
      if (await this.approvalOf(sha)) throw new VcsError(409, "commit is already approved");
      const authorName = (await this.run(["log", "-1", "--format=%an", sha])).out.trim();
      if (authMode !== "off" && approver.trim().toLowerCase() === authorName.toLowerCase()) {
        throw new VcsError(403, `SOD_VIOLATION: Approver '${approver}' cannot approve their own commit`);
      }
      const signed_at = new Date().toISOString();
      const note: ApprovalNote = {
        sha, approver, signed_at,
        signature: this.opts.signer!.signText(approvalPayload(sha, approver, signed_at)),
        key_fingerprint: this.opts.signer!.getFingerprint()
      };
      await this.run(["notes", `--ref=${APPROVAL_REF}`, "add", "-m", JSON.stringify(note), sha], { ident: approver });
      return { ...note, verified: true };
    });
  }

  // Called by the deploy flow once a target runs this commit. Only approved commits qualify.
  public async markApplied(rawSha: string, target: string, actor = "deploy"): Promise<{ tag: string; sha: string }> {
    await this.need();
    if (!TARGET_RE.test(target)) throw new VcsError(400, "invalid target (lowercase letters, digits, . _ -)");
    const sha = await this.resolveSha(rawSha);
    return this.locked(async () => {
      const ap = await this.approvalOf(sha);
      if (!ap || !ap.verified) throw new VcsError(409, "only an approved commit can be applied");
      const n = Math.max(0, ...(await this.appliedTags()).filter((t) => t.target === target).map((t) => t.n)) + 1;
      const tag = `applied/${target}/${n}`;
      await this.run(["tag", tag, sha], { ident: actor });
      return { tag, sha };
    });
  }

  // ---- remote ----
  private readRemote(): RemoteConfig {
    try {
      return JSON.parse(fs.readFileSync(this.remoteFile, "utf8")) as RemoteConfig;
    } catch {
      return { url: "", pushMode: "manual", lastPush: null };
    }
  }
  private writeRemote(c: RemoteConfig): void {
    fs.mkdirSync(path.dirname(this.remoteFile), { recursive: true });
    fs.writeFileSync(this.remoteFile, JSON.stringify(c, null, 2), "utf8");
  }
  private readToken(): string {
    for (const f of [this.secretsFile, this.legacySecretsFile]) {
      try { const v = fs.readFileSync(f, "utf8").trim(); if (v) return v; } catch { /* try the next location */ }
    }
    return "";
  }

  private async remoteView() {
    const c = this.readRemote();
    let ahead: number | null = null;
    if (c.url && this.isInitialized()) {
      const r = await this.run(["rev-list", "--count", "refs/remotes/origin/main..main"], { allowFail: true });
      ahead = r.code === 0 ? Number(r.out.trim()) : null;
    }
    return { url: c.url, pushMode: c.pushMode, hasToken: Boolean(this.readToken()), lastPush: c.lastPush, ahead, behind: null as number | null };
  }

  public async getRemote() {
    if (!(await this.available())) return { available: false as const };
    return { available: true as const, ...(await this.remoteView()) };
  }

  public async setRemote(input: { url?: unknown; token?: unknown; clearToken?: unknown }) {
    await this.need();
    const url = String(input.url ?? "").trim();
    if (url && !/^https?:\/\/[^\s@/]+(:\d+)?(\/[^\s]*)?$/.test(url)) throw new VcsError(400, "remote url must be http(s)://host/path with no embedded credentials");
    const cfg = this.readRemote();
    cfg.url = url;
    this.writeRemote(cfg);
    if (input.clearToken === true) { fs.rmSync(this.secretsFile, { force: true }); fs.rmSync(this.legacySecretsFile, { force: true }); }
    if (typeof input.token === "string" && input.token.trim()) {
      const tok = input.token.trim();
      if (!/^[\x21-\x7e]{8,300}$/.test(tok)) throw new VcsError(400, "token has an invalid format");
      fs.mkdirSync(path.dirname(this.secretsFile), { recursive: true });
      fs.writeFileSync(this.secretsFile, tok, { encoding: "utf8", mode: 0o600 });
      try { fs.chmodSync(this.secretsFile, 0o600); } catch { /* Windows: the data dir ACL applies */ }
      if (this.secretsFile !== this.legacySecretsFile) fs.rmSync(this.legacySecretsFile, { force: true }); // migrated out of data/
    }
    return this.getRemote();
  }

  public async push(actor: string) {
    await this.need();
    const cfg = this.readRemote();
    if (!cfg.url) throw new VcsError(409, "no remote configured");
    if (!this.isInitialized() || !(await this.head())) throw new VcsError(409, "no commits to push");
    const token = this.readToken();
    const header = token ? `Authorization: Basic ${Buffer.from(`artrekha:${token}`).toString("base64")}` : "";
    const secrets = token ? [token, Buffer.from(`artrekha:${token}`).toString("base64"), header] : [];
    return this.locked(async () => {
      const refs = (await this.run(["for-each-ref", "--format=%(refname)", "refs/notes", "refs/tags/applied"])).out.split("\n").filter(Boolean);
      const specs = ["refs/heads/main:refs/heads/main", ...refs.map((r) => `${r}:${r}`)];
      // The URL is passed per command; it is never written into the repo config.
      const r = await this.run(["push", "--porcelain", cfg.url, ...specs], {
        timeoutMs: PUSH_TIMEOUT_MS, secrets, allowFail: true,
        extraC: [...(header ? ["-c", `http.extraHeader=${header}`] : []), "-c", "protocol.allow=never", "-c", "protocol.https.allow=always", "-c", "protocol.http.allow=always"]
      });
      const detail = this.mask((r.err || r.out).trim(), secrets).slice(0, 600);
      cfg.lastPush = { at: new Date().toISOString(), by: actor, ok: r.code === 0, detail };
      this.writeRemote(cfg);
      if (r.code !== 0) throw new VcsError(502, `push failed: ${detail}`);
      // Record what the remote now has, so ahead/behind can be shown.
      await this.run(["update-ref", "refs/remotes/origin/main", "main"], { allowFail: true });
      return { ok: true, pushed: specs.length, detail };
    });
  }

  // ---- wizard seeding ----
  public async seedFromWizard(a: WizardAnswers, actor = "setup-wizard"): Promise<{ committed: boolean; sha?: string }> {
    await this.need();
    await this.locked(() => this.init());
    const cellId = a.cell.cellId;
    const fleet = {
      version: 1,
      target: a.target,
      iac: a.iac,
      shared_services: {
        litellm: {
          provider: a.models.provider,
          base_url: a.models.baseUrl || null,
          models: {
            default_alias: a.models.workerModel,
            model: a.models.model,
            planner: a.models.plannerModel || a.models.model,
            fast: a.models.fastModel || a.models.model,
            private_model: a.models.privateModel || null,
            private_base_url: a.models.privateBaseUrl || null
          },
          master_key: "secret://litellm-master-key",
          db_password: "secret://litellm-db-password"
        },
        tyk:
          a.tyk?.mode === "external"
            ? { mode: "external", gateway: a.tyk.gatewayAddress, admin_url: a.tyk.adminUrl, shim_host: a.tyk.shimHost, gateway_secret: "secret://tyk-external-secret" }
            : { mode: "bundled", gateway_secret: "secret://tyk-gw-secret", redis_password: "secret://tyk-redis-password" },
        spiderfoot: { mode: a.spiderfoot.mode, address: a.spiderfoot.mode === "external" ? a.spiderfoot.address : null, admin_user: a.spiderfoot.adminUser, password: "secret://spiderfoot-password" },
        model_api_key: "secret://model-api-key"
      },
      kubernetes: a.target === "kubernetes" ? { namespace_prefix: "artex-", service_cidr: a.kubernetes.serviceCidr, storage_class: a.kubernetes.storageClass, image_registry: a.kubernetes.imageRegistry, image_tag: a.kubernetes.imageTag } : null,
      cells: [cellId]
    };
    const cell = {
      cell_id: cellId,
      index: a.cell.index,
      operator: a.cell.operator,
      approver: a.cell.approver,
      llm_budget_usd: a.cell.llmBudgetUsd,
      engagement_ttl_minutes: a.cell.ttlMinutes,
      egress_ip: a.cell.egressIp || null,
      tokens: { operator: `secret://cell-${cellId}-operator-token`, approver: `secret://cell-${cellId}-approver-token`, viewer: `secret://cell-${cellId}-viewer-token` }
    };
    await this.writeFile("fleet.yaml", yaml.dump(fleet, { lineWidth: 120, noRefs: true }));
    await this.writeFile(`cells/${cellId}/cell.yaml`, yaml.dump(cell, { lineWidth: 120, noRefs: true }));
    try {
      const first = !(await this.head());
      const out = await this.commit(first ? "Initial fleet from setup wizard" : "Update fleet from setup wizard", actor);
      return { committed: true, sha: out.sha };
    } catch (e) {
      if (e instanceof VcsError && e.status === 409) return { committed: false };
      throw e;
    }
  }
}

export function approvalPayload(sha: string, approver: string, signedAt: string): string {
  return `artrekha-approval\n${sha}\n${approver}\n${signedAt}`;
}

export function newFleetRepo(dataDir: string, signer?: PolicySigner): FleetRepo {
  return new FleetRepo({ dataDir, signer });
}
