// MOCK data for Fleet > Changes. Used only when the console is in MOCK mode; LIVE never reads this.
import type { VcsCommit, VcsRemoteView, VcsStatus } from "../types";

const H = 3_600_000;
const now = Date.now();
const at = (hoursAgo: number) => new Date(now - hoursAgo * H).toISOString();
const sha = (n: number) => `${n.toString(16).padStart(2, "0")}${"a1b2c3d4e5f60718293a4b5c6d7e8f9012345678".slice(2)}`.slice(0, 40);

function commit(n: number, hoursAgo: number, author: string, subject: string, files: Array<[string, number, number]>, extra: Partial<VcsCommit> = {}): VcsCommit {
  const full = sha(n);
  return {
    sha: full, short: full.slice(0, 7), author, authorEmail: `${author}@artrekha.local`, date: at(hoursAgo), subject, body: "",
    files: files.map(([path, added, deleted]) => ({ path, added, deleted })),
    approval: null, applied: [], revertedBy: null, reverts: null, state: "committed", ...extra
  };
}
const approval = (c: string, approver: string, hoursAgo: number) => ({ sha: c, approver, signed_at: at(hoursAgo), signature: "bW9jay1zaWduYXR1cmU=", key_fingerprint: "mock0f1e2d3c4b5a", verified: true });

const log: VcsCommit[] = [
  commit(7, 0.5, "dana", "Raise cell-02 LLM budget to 60 USD", [["cells/cell-02/cell.yaml", 1, 1]]),
  commit(6, 3, "lee", "Revert \"Open egress IP for cell-03\"", [["cells/cell-03/cell.yaml", 0, 1]], { reverts: sha(5) }),
  commit(5, 9, "dana", "Open egress IP for cell-03", [["cells/cell-03/cell.yaml", 1, 0]], { revertedBy: sha(6), state: "reverted", approval: approval(sha(5), "lee", 8) }),
  commit(4, 20, "dana", "Add steering pack: noise ceiling", [["steering/noise.yaml", 14, 0]], { state: "applied", approval: approval(sha(4), "lee", 19), applied: [{ tag: "applied/cell-01/2", target: "cell-01", n: 2 }] }),
  commit(3, 27, "dana", "Add cell-02", [["cells/cell-02/cell.yaml", 12, 0], ["fleet.yaml", 1, 0]], { state: "applied", approval: approval(sha(3), "lee", 26), applied: [{ tag: "applied/cell-02/1", target: "cell-02", n: 1 }] }),
  commit(2, 40, "dana", "Set shared model to artex-worker", [["fleet.yaml", 2, 1]], { state: "approved", approval: approval(sha(2), "lee", 39) }),
  commit(1, 48, "setup-wizard", "Initial fleet from setup wizard", [["fleet.yaml", 22, 0], ["cells/cell-01/cell.yaml", 12, 0], [".artrekha/README.md", 4, 0]], { state: "applied", approval: approval(sha(1), "lee", 47), applied: [{ tag: "applied/cell-01/1", target: "cell-01", n: 1 }] })
];

const diffFor = (c: VcsCommit) =>
  c.files.map((f) => `diff --git a/${f.path} b/${f.path}\n--- a/${f.path}\n+++ b/${f.path}\n@@ -1,3 +1,3 @@\n context line\n${f.deleted ? "-llm_budget_usd: 40\n" : ""}${f.added ? "+llm_budget_usd: 60\n" : ""} context line\n`).join("");

const status: VcsStatus = {
  available: true, initialized: true, branch: "main", head: log[0].sha, shortHead: log[0].short, unapproved: true,
  applied: { "cell-01": sha(4), "cell-02": sha(3) },
  dirty: [{ path: "cells/cell-01/scope.yaml", status: "M" }, { path: "steering/rules.yaml", status: "A" }],
  remote: { url: "https://gitlab.example.lan/example/fleet-repo.git", pushMode: "manual", hasToken: true, lastPush: { at: at(26), by: "dana", ok: true, detail: "mock push" }, ahead: 4, behind: null }
};

const remote: VcsRemoteView = status.remote!;

export const mockVcs = {
  status,
  log,
  remote,
  workingDiff: "diff --git a/cells/cell-01/scope.yaml b/cells/cell-01/scope.yaml\n--- a/cells/cell-01/scope.yaml\n+++ b/cells/cell-01/scope.yaml\n@@ -4,3 +4,4 @@\n allowed_domains:\n   - acme-lab.example\n+  - portal.acme-lab.example\n excluded_domains: []\ndiff --git a/steering/rules.yaml b/steering/rules.yaml\nnew file mode 100644\n--- /dev/null\n+++ b/steering/rules.yaml\n@@ -0,0 +1,3 @@\n+- id: no-bulk-download\n+  note: capture one redacted record only\n+  pause_on: secret_egress\n",
  diffFor
};
