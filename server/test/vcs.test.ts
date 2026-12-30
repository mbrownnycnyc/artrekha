import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type http from "node:http";
import { createApp } from "../src/app.js";
import { PolicySigner } from "../src/engine/signing.js";
import { FleetRepo, VcsError, approvalPayload, validateManagedPath } from "../src/engine/vcs.js";
import { defaultAnswers } from "../src/setup/plan.js";
import { makeTestConfig } from "./helpers.js";

function tmp(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), "artrekha-vcs-"));
}
function mkRepo(dir: string, gitBin?: string): { repo: FleetRepo; signer: PolicySigner } {
  const signer = new PolicySigner(path.join(dir, "keys"));
  return { repo: new FleetRepo({ dataDir: path.join(dir, "data"), signer, gitBin }), signer };
}
async function rejects(p: Promise<unknown>, status: number, re?: RegExp): Promise<void> {
  await assert.rejects(p, (e: unknown) => {
    assert.ok(e instanceof VcsError, `expected VcsError, got ${String(e)}`);
    assert.equal(e.status, status);
    if (re) assert.match(e.message, re);
    return true;
  });
}

test("vcs: init on demand, managed layout, commit author is the signed-in user", async (t) => {
  const dir = tmp();
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const { repo } = mkRepo(dir);
  assert.equal((await repo.status()).available, true);
  assert.equal(repo.isInitialized(), false);
  await repo.writeFile("cells/cell-01/cell.yaml", "cell_id: cell-01\noperator: dana\n");
  assert.equal(repo.isInitialized(), true);
  for (const f of ["fleet.yaml", ".artrekha/README.md", "cells", "steering"]) assert.ok(fs.existsSync(path.join(repo.dir, f)), f);
  const st0 = await repo.status();
  assert.ok(st0.available && st0.dirty.length >= 3);
  const wd = await repo.workingDiff();
  assert.match(wd.diff, /cell_id: cell-01/);
  await rejects(repo.commit("  ", "dana"), 400, /message is required/);
  const c = await repo.commit("Add cell-01", "dana");
  assert.match(c.sha, /^[0-9a-f]{40}$/);
  const log = await repo.log();
  assert.ok(log.available && log.commits.length === 1);
  assert.equal(log.commits[0].author, "dana");
  assert.equal(log.commits[0].authorEmail, "dana@artrekha.local");
  assert.equal(log.commits[0].subject, "Add cell-01");
  assert.equal(log.commits[0].state, "committed");
  assert.ok(log.commits[0].files.some((f) => f.path === "cells/cell-01/cell.yaml" && f.added === 2));
  await rejects(repo.commit("nothing changed", "dana"), 409, /nothing to commit/);
  const shown = await repo.show(c.sha.slice(0, 8));
  assert.match(shown.diff, /\+operator: dana/);
  const st = await repo.status();
  assert.ok(st.available && st.dirty.length === 0 && st.head === c.sha && st.unapproved === true);
  // the data dir's hooks dir exists and is empty (hooks are disabled)
  assert.deepEqual(fs.readdirSync(path.join(dir, "data", "vcs", "empty-hooks")), []);
});

test("vcs: separation of duties, signed approval note, applied tags", async (t) => {
  const dir = tmp();
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const { repo, signer } = mkRepo(dir);
  await repo.writeFile("fleet.yaml", "version: 1\nbudget: 50\n");
  const c = await repo.commit("Set budget", "dana");
  await rejects(repo.approve(c.sha, "dana", "accounts"), 403, /SOD_VIOLATION/);
  await rejects(repo.markApplied(c.sha, "cell-01"), 409, /approved/);
  const note = await repo.approve(c.sha, "lee", "accounts");
  assert.equal(note.approver, "lee");
  assert.equal(note.verified, true);
  assert.equal(note.key_fingerprint, signer.getFingerprint());
  await rejects(repo.approve(c.sha, "kim", "accounts"), 409, /already approved/);
  // the stored git note is the JSON from the spec and verifies against the signing key
  const raw = fs.readFileSync(path.join(repo.dir, ".git", "refs", "notes", "artrekha-approvals"), "utf8").trim();
  assert.match(raw, /^[0-9a-f]{40}$/);
  const log = await repo.log();
  const ap = log.commits[0].approval!;
  assert.deepEqual(Object.keys(ap).sort(), ["approver", "key_fingerprint", "sha", "signature", "signed_at", "verified"]);
  assert.equal(signer.verifyText(approvalPayload(ap.sha, ap.approver, ap.signed_at), ap.signature), true);
  assert.equal(signer.verifyText(approvalPayload(ap.sha, "mallory", ap.signed_at), ap.signature), false);
  assert.equal(log.commits[0].state, "approved");
  // applied tags count up per target
  assert.equal((await repo.markApplied(c.sha, "cell-01")).tag, "applied/cell-01/1");
  assert.equal((await repo.markApplied(c.sha, "cell-01")).tag, "applied/cell-01/2");
  await rejects(repo.markApplied(c.sha, "Bad Target"), 400);
  const st = await repo.status();
  assert.ok(st.available && st.applied["cell-01"] === c.sha && st.unapproved === false);
  assert.equal((await repo.log()).commits[0].state, "applied");
  // auth mode "off" cannot tell people apart, so SoD is not enforced there (same as scope signing)
  await repo.writeFile("fleet.yaml", "version: 1\nbudget: 60\n");
  const c2 = await repo.commit("Raise budget", "local-operator");
  assert.equal((await repo.approve(c2.sha, "local-operator", "off")).verified, true);
});

test("vcs: secret guard refuses keys and tokens, allows secret:// references", async (t) => {
  const dir = tmp();
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const { repo } = mkRepo(dir);
  const bad = [
    "key: sk-abcdefghijklmnopqrstuvwxyz0123456789\n",
    "x: |\n  -----BEGIN PRIVATE KEY-----\n  abc\n",
    "password: hunter2hunter2\n",
    "token: glpat-abcdefghijklmnopqrstuv\n"
  ];
  for (const content of bad) {
    await repo.writeFile("fleet.yaml", content);
    await rejects(repo.commit("add secret", "dana"), 422, /SECRET_GUARD/);
  }
  // refused commits leave nothing staged or committed
  assert.equal((await repo.log()).commits.length, 0);
  await repo.writeFile("fleet.yaml", "password: secret://model-api-key\ntoken: secret://cell-01-operator-token\n");
  assert.ok((await repo.commit("references only", "dana")).sha);
  await repo.writeFile("steering/rules.yaml", "api_key: ${KEY}\n");
  assert.ok((await repo.commit("placeholder", "dana")).sha);
});

test("vcs: path traversal and non-managed paths are refused", async (t) => {
  const dir = tmp();
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const { repo } = mkRepo(dir);
  for (const p of ["../x.yaml", "cells/../../x.yaml", "/etc/passwd", "C:/Windows/x.yaml", ".git/config", "cells/a/.git/config", "cells\\a\\cell.yaml", "cells/a/other.yaml", "src/app.ts", "steering/x.sh", "", "cells//cell.yaml", ".artrekha/other"]) {
    assert.throws(() => validateManagedPath(p), (e: unknown) => e instanceof VcsError && e.status === 400, p);
    await rejects(repo.writeFile(p, "x"), 400);
    await rejects(repo.readFile(p), 400);
  }
  assert.equal(validateManagedPath("cells/cell-01/scope.yaml"), "cells/cell-01/scope.yaml");
  assert.equal(validateManagedPath("steering/rules.yaml"), "steering/rules.yaml");
  assert.equal(repo.isInitialized(), false);
});

test("vcs: revert creates a new commit that undoes one", async (t) => {
  const dir = tmp();
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const { repo } = mkRepo(dir);
  await repo.writeFile("fleet.yaml", "version: 1\n");
  await repo.commit("base", "dana");
  await repo.writeFile("fleet.yaml", "version: 1\nbudget: 99\n");
  const bad = await repo.commit("Raise budget", "dana");
  await repo.writeFile("fleet.yaml", "version: 1\nbudget: 99\n# uncommitted\n");
  await rejects(repo.revert(bad.sha, "lee"), 409, /pending changes/);
  fs.writeFileSync(path.join(repo.dir, "fleet.yaml"), "version: 1\nbudget: 99\n");
  const rev = await repo.revert(bad.sha, "lee");
  assert.equal(rev.reverted, bad.sha);
  assert.equal(fs.readFileSync(path.join(repo.dir, "fleet.yaml"), "utf8"), "version: 1\n");
  const log = (await repo.log()).commits;
  assert.equal(log.length, 3);
  assert.equal(log[0].author, "lee");
  assert.equal(log[0].reverts, bad.sha);
  assert.equal(log.find((c) => c.sha === bad.sha)!.state, "reverted");
  assert.equal(log[0].state, "committed");
});

test("vcs: remote token is never stored in the repo or git config and is masked in logs", async (t) => {
  const dir = tmp();
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const { repo } = mkRepo(dir);
  await rejects(repo.setRemote({ url: "https://user:pw@gitlab.example/x.git" }), 400);
  await rejects(repo.setRemote({ url: "file:///tmp/x" }), 400);
  await repo.writeFile("fleet.yaml", "version: 1\n");
  await repo.commit("base", "dana");
  const token = "glpat-TOPSECRETTOKEN12345";
  const view = await repo.setRemote({ url: "http://127.0.0.1:1/example/fleet.git", token });
  assert.ok(view.available && view.hasToken === true);
  assert.equal(JSON.stringify(view).includes(token), false);
  assert.ok(fs.existsSync(path.join(dir, "data", "secrets", "vcs-remote-token")));
  let msg = "";
  try { await repo.push("dana"); } catch (e) { msg = e instanceof Error ? e.message : String(e); }
  assert.match(msg, /push failed/);
  assert.equal(msg.includes(token), false);
  const b64 = Buffer.from(`artrekha:${token}`).toString("base64");
  assert.equal(repo.commandLog.some((l) => l.includes(token) || l.includes(b64)), false);
  assert.ok(repo.commandLog.some((l) => l.includes("http.extraHeader=")), "header is passed at push time");
  // nothing under the repo (config, refs, objects) or the remote.json mentions the token
  const walk = (d: string): string[] => fs.readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(path.join(d, e.name)) : [path.join(d, e.name)]));
  for (const f of [...walk(repo.dir), path.join(dir, "data", "vcs", "remote.json")]) {
    const body = fs.readFileSync(f);
    assert.equal(body.includes(token) || body.includes(b64), false, f);
  }
  assert.equal(fs.readFileSync(path.join(repo.dir, ".git", "config"), "utf8").includes("extraHeader"), false);
  const last = (await repo.getRemote());
  assert.ok(last.available && last.lastPush && last.lastPush.ok === false);
  assert.equal(JSON.stringify(last).includes(token), false);
});

test("vcs: missing git reports unavailable instead of throwing", async (t) => {
  const dir = tmp();
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const { repo } = mkRepo(dir, "git-binary-that-does-not-exist-xyz");
  assert.equal(await repo.available(), false);
  assert.deepEqual((await repo.status()).available, false);
  assert.equal((await repo.log()).available, false);
  assert.equal((await repo.workingDiff()).available, false);
  assert.equal((await repo.getRemote()).available, false);
  await assert.rejects(repo.commit("message", "dana"), (e: unknown) => e instanceof VcsError && e.status === 503 && e.available === false);
});

test("vcs: wizard answers seed the first commit with no secrets", async (t) => {
  const dir = tmp();
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const { repo } = mkRepo(dir);
  const answers = defaultAnswers(dir);
  const out = await repo.seedFromWizard(answers);
  assert.equal(out.committed, true);
  const log = (await repo.log()).commits;
  assert.equal(log.length, 1);
  assert.equal(log[0].subject, "Initial fleet from setup wizard");
  assert.equal(log[0].author, "setup-wizard");
  const cellYaml = fs.readFileSync(path.join(repo.dir, "cells", answers.cell.cellId, "cell.yaml"), "utf8");
  assert.match(cellYaml, /secret:\/\//);
  assert.match(fs.readFileSync(path.join(repo.dir, "fleet.yaml"), "utf8"), /secret:\/\/litellm-master-key/);
  assert.equal((await repo.seedFromWizard(answers)).committed, false);
});

test("vcs routes: role gating, audit category, SoD and applied over HTTP", async (t) => {
  const dir = tmp();
  const config = makeTestConfig(dir, { mode: "accounts" });
  const { app, ttlMonitor, store } = createApp(config);
  const server: http.Server = await new Promise((resolve) => {
    const s = app.listen(0, "127.0.0.1", () => resolve(s));
  });
  t.after(async () => {
    ttlMonitor.stop();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    fs.rmSync(dir, { recursive: true, force: true });
  });
  const base = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
  const call = (method: string, p: string, body?: unknown, cookie = "") =>
    fetch(base + p, { method, headers: { "Content-Type": "application/json", ...(cookie ? { Cookie: cookie } : {}) }, body: body === undefined ? undefined : JSON.stringify(body) });
  const login = async (u: string, pw: string) => {
    const r = await call("POST", "/api/auth/login", { username: u, password: pw });
    assert.equal(r.status, 200);
    return (r.headers.get("set-cookie") ?? "").split(";")[0];
  };
  assert.equal((await call("POST", "/api/auth/setup", { username: "root-admin", password: "admin-password-123" })).status, 201);
  const admin = await login("root-admin", "admin-password-123");
  for (const [u, role] of [["dana", "operator"], ["lee", "approver"], ["vic", "viewer"]]) {
    assert.equal((await call("POST", "/api/users", { username: u, password: `${u}-password-1234`, role }, admin)).status, 201);
  }
  const dana = await login("dana", "dana-password-1234");
  const lee = await login("lee", "lee-password-1234");
  const vic = await login("vic", "vic-password-1234");

  // unauthenticated
  assert.equal((await call("GET", "/api/vcs/status")).status, 401);
  // viewer reads, cannot write
  const st = (await call("GET", "/api/vcs/status", undefined, vic).then((r) => r.json())) as { available: boolean; initialized: boolean };
  assert.equal(st.available, true);
  assert.equal((await call("GET", "/api/vcs/log", undefined, vic)).status, 200);
  assert.equal((await call("GET", "/api/vcs/diff", undefined, vic)).status, 200);
  assert.equal((await call("GET", "/api/vcs/remote", undefined, vic)).status, 200);
  assert.equal((await call("PUT", "/api/vcs/files/fleet.yaml", { content: "x: 1\n" }, vic)).status, 403);
  assert.equal((await call("POST", "/api/vcs/commit", { message: "nope" }, vic)).status, 403);
  assert.equal((await call("POST", "/api/vcs/push", {}, vic)).status, 403);
  // operator stages and commits; cannot approve or set the remote
  assert.equal((await call("PUT", "/api/vcs/files/..%2Fx.yaml", { content: "x" }, dana)).status, 400);
  assert.equal((await call("PUT", "/api/vcs/files/fleet.yaml", { content: "version: 1\nbudget: 5\n" }, dana)).status, 200);
  assert.match(((await call("GET", "/api/vcs/diff", undefined, vic).then((r) => r.json())) as { diff: string }).diff, /budget: 5/);
  assert.equal((await call("GET", "/api/vcs/files/fleet.yaml", undefined, vic).then((r) => r.json()) as { content: string }).content, "version: 1\nbudget: 5\n");
  assert.equal((await call("POST", "/api/vcs/commit", {}, dana)).status, 400);
  const commit = (await call("POST", "/api/vcs/commit", { message: "Budget 5" }, dana).then((r) => r.json())) as { sha: string };
  assert.match(commit.sha, /^[0-9a-f]{40}$/);
  assert.equal((await call("POST", `/api/vcs/commits/${commit.sha}/approve`, {}, dana)).status, 403, "operator role cannot approve");
  assert.equal((await call("PUT", "/api/vcs/remote", { url: "https://gitlab.example/x.git" }, lee)).status, 403, "remote is admin only");
  assert.equal((await call("PUT", "/api/vcs/remote", { url: "https://gitlab.example/x.git", token: "glpat-abcdefghijklmnop" }, admin)).status, 200);
  // approver approves (a different person than the author); applied needs approver+
  assert.equal((await call("POST", `/api/vcs/commits/${commit.sha}/applied`, { target: "cell-01" }, dana)).status, 403);
  assert.equal((await call("POST", `/api/vcs/commits/${commit.sha}/applied`, { target: "cell-01" }, lee)).status, 409, "unapproved cannot be applied");
  const ap = await call("POST", `/api/vcs/commits/${commit.sha}/approve`, {}, lee);
  assert.equal(ap.status, 201);
  assert.equal(((await ap.json()) as { verified: boolean }).verified, true);
  assert.equal((await call("POST", `/api/vcs/commits/${commit.sha}/applied`, { target: "cell-01" }, lee)).status, 201);
  // SoD over HTTP: an approver who authored a commit cannot approve it
  await call("PUT", "/api/vcs/files/fleet.yaml", { content: "version: 1\nbudget: 6\n" }, lee);
  const c2 = (await call("POST", "/api/vcs/commit", { message: "Budget 6" }, lee).then((r) => r.json())) as { sha: string };
  assert.equal((await call("POST", `/api/vcs/commits/${c2.sha}/approve`, {}, lee)).status, 403);
  // revert is operator+
  assert.equal((await call("POST", `/api/vcs/commits/${c2.sha}/revert`, {}, vic)).status, 403);
  assert.equal((await call("POST", `/api/vcs/commits/${c2.sha}/revert`, {}, dana)).status, 201);
  const log = (await call("GET", "/api/vcs/log?limit=10", undefined, vic).then((r) => r.json())) as { commits: Array<{ state: string; author: string }> };
  assert.equal(log.commits.length, 3);
  assert.deepEqual(log.commits.map((c) => c.author), ["dana", "lee", "dana"]);
  const detail = (await call("GET", `/api/vcs/commits/${commit.sha}`, undefined, vic).then((r) => r.json())) as { diff: string };
  assert.match(detail.diff, /budget: 5/);
  assert.equal((await call("GET", "/api/vcs/commits/not-a-sha", undefined, vic)).status, 400);
  // every mutation was audited under category "vcs"
  const actions = store.getAuditEvents(200).filter((e) => e.category === "vcs").map((e) => e.action);
  for (const a of ["stage_file", "commit", "approve", "revert", "mark_applied", "set_remote"]) assert.ok(actions.includes(a), a);
  assert.equal(JSON.stringify(store.getAuditEvents(200)).includes("glpat-abcdefghijklmnop"), false);
});

test("vcs: the remote token lives in the keys dir (ARTEX layout), and a token left in data/ is migrated", async (t) => {
  const dir = tmp();
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const dataDir = path.join(dir, "data"), keysDir = path.join(dir, "keys");
  const legacy = path.join(dataDir, "secrets", "vcs-remote-token");
  fs.mkdirSync(path.dirname(legacy), { recursive: true });
  fs.writeFileSync(legacy, "glpat-legacy-0123456789");
  const repo = new FleetRepo({ dataDir, keysDir, signer: new PolicySigner(keysDir) });
  assert.equal((await repo.getRemote()).available && (await repo.getRemote() as { hasToken?: boolean }).hasToken, true, "the token left in data/ is still read");
  await repo.setRemote({ url: "http://127.0.0.1:1/example/fleet.git", token: "glpat-new-0123456789" });
  assert.equal(fs.readFileSync(path.join(keysDir, "vcs-remote-token"), "utf8"), "glpat-new-0123456789");
  assert.equal(fs.existsSync(legacy), false, "no secret remains under data/");
});