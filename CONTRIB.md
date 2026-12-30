# Contributing to ARTREKHA

ARTREKHA is the governed fleet manager for ARTEX cells (scope lifecycle, enforcement, steering,
signed policy, fleet version control). Its console is the red variant of the Obsidian Command design;
ANTEX (the deception platform, `../ANTEX`) is the blue variant. Read `README.md`, `ARCHITECTURE.md`,
`DESIGN.md` and `docs/STRAT-*.md` first.

> **Where to contribute:** this project's public home is **GitHub**. Open an issue or a pull request
> here, against the `main` branch. This guide is written for the GitHub workflow; everything you need
> as a contributor is in this repository.

## Ground rules

1. **Never modify ARTEX from here.** `../ARTEX` is the attacker harness under test. ARTREKHA builds
   it, runs it in cells and governs it; changes to ARTEX belong in its own repo.
2. **Signed policy and separation of duties are the product.** Roles are `viewer < operator <
   approver < admin` (plus a machine-only `submitter`). Whoever drafts or commits cannot approve
   their own change. Do not add a path that signs, approves or applies without going through
   `server/src/engine/auth.ts` and the signing module.
3. **No secrets in git, ever.** Not in code, fixtures, docs, the fleet repo or commit messages.
   Use `secret://name` references and the data root (`data/secrets/`). `.gitignore` covers `.env*`,
   keys, `*.tfvars`, `data/`, `runtime/`, state and backups: do not weaken it, and do not commit
   with `-f`. Test fixtures that look like keys must be obviously fake, and every example address
   must be a documentation placeholder (`example.lan`, RFC 5737 ranges such as `192.0.2.0/24`).
4. **Mock data only behind the feature flag.** `ARTREKHA_FEATURES=mock` is the only way mock data,
   the MOCK/LIVE toggle or demo links appear. Production builds must not show them.
   - Everything mock lives in `web/src/mock/` and is loaded only through `web/src/mockGate.ts`
     (dynamic `import()`). Never add a static, non-type import of `web/src/mock/*` from outside that
     folder.
   - LIVE reads only from the server and must render a clear empty state when there is no data.
5. **ASCII only** in code, logs, scripts and docs (no emoji or typographic punctuation).
6. **Containers are fail-closed.** The wizard's container guard (`server/src/setup/containerGuard.ts`)
   refuses privileged containers, host namespaces and bind mounts outside the data root, the
   ARTEX source and the fleet dir. Do not loosen it to make a deploy work; fix the deploy.

## Toolchain

Node tooling runs from a Python venv with Node installed by `nodeenv`; never the global Node, and
Python only inside a venv. Create one on your checkout:

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install nodeenv
.venv\Scripts\python -m nodeenv --python-virtualenv --node=26.4.0 --prebuilt
.venv\Scripts\Activate.ps1
npm ci
```

Linux/macOS: `source .venv/bin/activate` instead of `Activate.ps1`.

## Everyday commands

| Task | Command |
|------|---------|
| Typecheck everything | `npm run typecheck` |
| Server tests | `Set-Location server; node --test --import tsx test/*.test.ts` |
| Build web + server | `npm run build` |
| Run the console | `npm run dev` (serves `web/dist`; build the web first) then http://127.0.0.1:8790 |
| Web dev server | `Set-Location web; npm run dev` |
| Delete local data (fresh wizard) | `pwsh tools/Reset-ArtrekhaData.ps1 -DataDir ./data -Confirm:$false`, then restart (bash: `tools/reset-artrekha-data.sh --data-dir ./data --yes`); or Accounts > Delete all data |

Every behaviour change needs a test in `server/test/` (node test runner). Wizard, auth, setup-token,
version-control and guard changes especially. Run the whole suite before you open a PR; it must be green.

Run a scratch server for UI work with its own data dir so you never touch live data:

```powershell
$env:DATA_DIR = "$env:TEMP\artrekha-scratch"; $env:CONTROL_PLANE_PORT = "8983"
$env:ARTREKHA_AUTH_MODE = "off"; $env:ARTREKHA_SETUP_WIZARD = "off"; $env:ARTREKHA_FEATURES = "mock"
npm run dev
```

## Web console conventions

- Design tokens come from `DESIGN.md` (red primary). Charts take colours from `web/src/chartTheme.ts`
  (`tok()` reads the CSS tokens); do not hard-code colours in charts.
- `web/src/shared/*` is **byte-identical with `../ANTEX/web/src/shared/*`**. Change it in both repos in
  the same change, then run `../ANTEX/tools/Test-SharedUi.ps1` (or `test-shared-ui.sh`). Product
  differences go through props, not forks.
- Drill-downs are hash routes (`web/src/route.ts`): every chart click sets params or navigates, every
  entity mention is an `<a href>` link, Back must work, and filters show as removable chips.
- No horizontal scroll at 390px width.

## Deployment, IaC and scripts

- Deployment targets are Docker Compose (a Synology-NAS-oriented stack under `deploy/synology/`, the
  root `docker-compose.yml` for a Linux host with `nftables`) and Kubernetes (Kustomize base and a
  Helm v3 chart under `deploy/k8s` and `deploy/helm`). `deploy/fleet`, `deploy/iac/terraform` and the
  compose files are the source of truth; do not hand-edit rendered or generated output.
- Some targets run an older Docker Engine (DSM 24.x): do not use compose or engine features newer than
  that (for example `gw_priority`) without checking.
- **Every operator script ships in two forms**: PowerShell 7 (`.ps1`) and bash (`.sh`, LF endings,
  `set -euo pipefail`, `--help`), with the same options and safety checks. Terraform `local-exec`
  commands must work under both shells (see `locals` at the top of `deploy/iac/terraform/docker/main.tf`).
- Anything that deletes data must back it up first, refuse while the service is running, and never
  kill processes for the user.
- Run `deploy/synology/SMOKE-TEST.md` (gates first) for any change to compose, Dockerfiles or the
  wizard's deploy steps. Say in the PR what you could not run. Keep all example addressing to
  documentation placeholders.
- Tests must never reach a real Docker daemon. Use `makeTestConfig` (it points `dockerHost` at a
  socket that cannot exist).

## Fleet version control

The fleet repo (`<data>/fleet-repo`) is managed by `server/src/engine/vcs.ts`. Changes go through
Fleet > Changes: commit, a different person approves, then apply. See `docs/STRAT-VERSION-CONTROL.md`.
Keep managed files free of secrets (the secret guard will refuse them).

## Pull requests

- Fork the repository (or, if you have write access, work on a topic branch), then open a pull
  request against `main`. `main` is protected; changes land through PRs.
- Keep commits small, with a message that says *why*.
- Commit only what you changed (`git add <paths>`, not `-A` over a dirty tree) and never commit data,
  logs, backups, keys or `.env` files.
- Add or update tests for every behaviour change and run the full suite green before opening the PR.
- Docs change with the code: update `README.md`, `DESIGN.md` and the STRAT docs when behaviour or
  architecture changes.
- Say in the PR description what you could not test.
