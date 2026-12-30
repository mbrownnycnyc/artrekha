# STRAT: ARTREKHA built-in version control (git), with GitLab integration

Status: adopted 2026-11-29. MVP = local `git`, clearly visible in the Fleet module.
Companion: `STRAT-DURABLE-DEPLOYMENT.md`.

## 1. Goal

Every change to the fleet (shared services, cells, scopes, steering, versions) is a commit in a
git repository that ARTREKHA owns. The console shows what changed, who changed it, who approved
it, and which commit is running where. GitLab is an optional remote, not a requirement.

## 2. The fleet repo

Location: `${ARTREKHA_DATA_DIR}/fleet-repo` (a normal non-bare git repo on the data volume).
Created by the first-run wizard; the wizard's answers are the first commit.

```
fleet.yaml                  estate: shared service versions/digests, network plan, budgets
cells/<cellId>/cell.yaml    one file per cell: ids, subnets, model/budget, TTL, operator/approver
cells/<cellId>/scope.yaml   the reviewed scope (the signed policy references this commit)
steering/*.yaml             steering rules / course corrections
.artrekha/README.md         "managed by ARTREKHA; edit through the console or by MR"
```

No secrets: values are `secret://name` references (resolved from the wizard's setup workspace, `data/setup/`, 0600; the git remote token lives in `keys/`). A pre-commit
check in the server refuses commits whose content matches the secret patterns already used by
the opsec scanner.

## 3. Model

- **Branch**: `main` only in the MVP, linear history. Console edits stage into a working tree;
  "Commit" records them with the signed-in user as author
  (`<username> <username@artrekha.local>`) and a required message.
- **Approval**: an approver (not the author: same SoD rule as scope signing) approves a commit
  hash. Approval is stored as a git note (`refs/notes/artrekha-approvals`) holding the Ed25519
  signature from the existing signing module, so history and approvals travel together.
- **Apply**: only approved commits are applyable. Apply renders IaC from that commit, runs plan,
  shows it, then applies. On success the server creates tag `applied/<target>/<n>` and stamps
  containers with `com.artrekha.rev=<sha>`.
- **Revert / rollback**: "Revert" makes a new commit undoing one; "Roll back" applies an earlier
  approved commit. Both go through approval.
- **Drift**: compares the applied revision per target with HEAD (pending changes) and with the
  container labels actually running (out-of-band drift).

## 4. Server (MVP)

`server/src/engine/vcs.ts` wraps the `git` binary via `execFile` (no shell, fixed argv,
`GIT_TERMINAL_PROMPT=0`, `-c core.hooksPath=/dev/null`, `-c protocol.file.allow=never`), repo path fixed by config.
Routes under `/api/vcs` (all audited, category `vcs`):

| Method | Path | Role | Purpose |
|--------|------|------|---------|
| GET | `/api/vcs/status` | viewer | branch, HEAD, dirty files, applied revisions, remote state |
| GET | `/api/vcs/log?limit=` | viewer | commits with author, approvals, applied tags |
| GET | `/api/vcs/commits/:sha` | viewer | message, stats, unified diff |
| GET | `/api/vcs/diff` | viewer | working-tree diff |
| GET/PUT | `/api/vcs/files/*path` | viewer / operator | read / stage-edit one managed file (path allowlist) |
| POST | `/api/vcs/commit` | operator | commit staged changes |
| POST | `/api/vcs/commits/:sha/approve` | approver (SoD) | sign and attach approval note |
| POST | `/api/vcs/commits/:sha/revert` | operator | create a revert commit |
| GET/PUT | `/api/vcs/remote` | viewer / admin | GitLab remote config (URL, push mode); token stored in secrets |
| POST | `/api/vcs/push` | operator | push `main`, notes and tags to the remote |

The Docker image installs `git`. If `git` is missing, the API reports `vcs: unavailable` and the
UI says so instead of failing.

## 5. UI (Fleet module, "Changes")

- Header: a revision pill next to the mode pill: `rev 1a2b3c4` plus a dot that is amber when
  there are uncommitted or unapproved changes and red when running containers drift from it.
- Fleet > **Changes** tab: three panes stacked, ARTREKHA style:
  1. *Pending*: uncommitted files with diff, message box, Commit.
  2. *History*: Plotly timeline of commits (x = time, markers by state: committed / approved /
     applied / reverted); clicking a marker drills into that commit's diff; table below with
     author, approver, applied-to, actions (Approve, Revert, Apply).
  3. *Remote*: GitLab mirror status (ahead/behind, last push), configure button (admin).
- Every cell, scope and service view links to "History of this file".

## 6. GitLab integration (phases)

| Phase | Behaviour |
|-------|-----------|
| V0 (MVP) | Local git only. |
| V1 | Push mirror: after commit/approve/apply, push `main`, notes and tags to `gitlab.example.lan/example/<fleet-repo>` with a project access token (scope `write_repository`). |
| V2 | Pull: ARTREKHA fetches `main`; commits made by MR in GitLab appear in History as unapproved until an ARTREKHA approver approves them. |
| V3 | GitLab CI builds images and validates renders (`tofu validate`, opsec scan) on every MR; managed Terraform state; image digests written back by MR. |

ARTREKHA remains the approver of record in every phase: a GitLab merge never applies by itself.

## 7. Non-goals (MVP)

Branches, merge conflict UI, multi-repo, git LFS, signed git commits (approvals are signed
notes instead).
