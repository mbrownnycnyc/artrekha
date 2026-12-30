---
name: artrekha-runbook
description: Interview the owner, discover their environment read-only, then write and build a step-by-step PDF runbook for standing up ARTREKHA with its first-run wizard and doing the first deployment (shared stack, first ARTEX cell, verified containment, optionally the first signed scope against the owner's own target). Use when someone wants to set up, stand up, install or first-deploy ARTREKHA or an ARTEX cell, or asks for an ARTREKHA setup/deployment guide or PDF for their host.
---

# ARTREKHA first-deployment runbook

Produces `RUNBOOK_FIRST_DEPLOYMENT.md` / `.pdf` for one host: exact wizard values with screenshots,
the deploy steps and what each must show, gates with pass/fail/tolerance, the hand-off, and (if
chosen) the first scope signed by two people against a target the owner owns. It ends with stop and
roll-back, and names the runbook that takes over (e.g. ANTEX RUNBOOK_INTERNAL Phase 6).

The owner runs the wizard and the consoles. You never deploy, never run a wizard step, never sign a
scope, and never read a secret value (not even into a variable): checks that need a secret become
gates the owner runs.

If the owner has an earlier first-deployment runbook (ask; it is usually in the docs folder of their
infrastructure repo, e.g. `docs/artrekha-first-deployment/`), read it for tone and depth; never copy
its addresses.

## Requirements (any OS)

- Python 3.10+ in a venv: `python -m pip install -r requirements.txt`; if Google Chrome is not
  installed, also `python -m playwright install chromium` (screenshots).
- A Chromium-family browser for PDF printing (Edge, Chrome or Chromium; found on Windows, macOS and
  Linux, or pass `--browser`), Java 11+ and `plantuml.jar` (`PLANTUML_JAR` or `-PlantUml`).
- Wrappers: `scripts/*.ps1` need PowerShell 7 (Windows, Linux, macOS); `scripts/*.sh` are their
  bash twins (`start-shot-console.sh` also needs `jq` for `--host-env`).
- Fonts come from the repo's `node_modules/@fontsource` (`npm install`), else system fonts.

## Workflow

Track the steps in `TASKS.md` (repo convention) so the work survives context compaction.

1. **Interview** (`references/interview.md`): five `AskUserQuestion` rounds (models & fallback,
   first cell, egress routing, first scope), then one values message.
   Run discovery first and skip every question it answers.
2. **Discover** (`references/discovery.md`), read-only: console health and setup status, the
   deployed revision against the repo, the console environment, Vault files, network path, first-scope
   targets from their own configuration.
    - If the deployed release cannot do what the guide needs (old wizard, missing Vault file), stop
      and offer: ship the fix first (branch + MR, the owner merges; host config by its own MR), or
      document what is deployed.
2b. **Analyze architecture capabilities**: run the `analyze-service-architecture` skill (same
   repository) before confirming scope. Its report is chapter 1 of the guide; clear its blockers first:
    - Apply internal-vs-external scope rules (`l3.private_target_cidrs` for RFC1918 targets, skip
      public DNS corroboration on `.lan`, exclude Cloudflare on internal labs).
    - Align telemetry and purple-team correlation with existing Loki/Elastic, ANTEX (blue), and
      GTFO (purple) capabilities, and adopt the analyzer's strongest suggestion.
3. **Scope check and confirm**: one short message with the plan (host, cell, values, first scope, gates).
4. **Write** `<out>/RUNBOOK_FIRST_DEPLOYMENT.md` from `references/template-first-deployment.md`
   with the blocks in `references/building-blocks.md` (every "Always" rule must appear).
    - Default `<out>`: the docs folder of the repo that owns the host's infrastructure, e.g.
      `docs/artrekha-first-deployment/`, or where the owner says.
    - Engagement files for the first scope (`scope.yaml`, `seed-spiderfoot.json`) go to
      `<workspace>/engagements/<name>/`.
    - Diagrams: copy `assets/diagrams/obsidian.iuml` and the `.puml` templates to `<out>/diagrams/`,
      replace every `{{NAME}}`, reshape to the real topology. Colours: ARTREKHA/ARTEX
      `#2a1418;line:DC2626`, ANTEX `#16294a;line:3B82F6`, GTFO `#241438;line:9333EA`,
      model/upstream `#10261a;line:10B981`, firewall/proxy `#2a2110;line:F59E0B`.
5. **Screenshots** (unless declined):
    1. `npm run build` in the repo at the revision that will be deployed.
    2. Write the host environment JSON (discovery 3) and start throwaway consoles:
       `scripts/Start-ShotConsole.ps1 -Mode wizard -HostEnv <json>` and `-Mode cell -Listen
       127.0.0.1:<other port>` (`start-shot-console.sh` on Linux/macOS).
    3. Write the spec (docstring of `scripts/shoot_runbook.py`) with the guide's exact values and run
       `python -I scripts/shoot_runbook.py <spec>` from a venv with `requirements.txt`.
    4. Use only path-free previews (building-blocks "Screenshots"). Re-shoot the cell pass on a fresh
       cell console.
    5. Give the owner the `Stop-Process -Id <pid>` line for every throwaway console (the workspace
       forbids you killing node processes).
6. **Build**: `scripts/Build-Runbook.ps1 -Doc <md> -PlantUml <jar> -Python <venv python>`
   (`build-runbook.sh`). Default theme ARTREKHA red; a heading naming only ANTEX is blue;
   `{.antex}` / `{.artrekha}` force it. Leave a blank line before every numbered step. Open
   `<out>/.qa/<name>/sheet.png` and every page that looks wrong; fix near-empty pages, cut diagrams,
   split tables, then rebuild.
7. **Report**: absolute paths of the `.md`, `.pdf` and engagement files; MRs and their state; gates
   already checkable from source; every value you could not verify; throwaway PIDs to stop; the
   owner's summary format (Blocked on User / Changed / Found / Notes) if they use one.

## Rules

- **Exact or explicit**: every field value, command and expected result is real; unknown means
  `<FILL: ...>` plus a question.
- **Gates** carry **Pass condition**, **Fail condition** and **Failure tolerance** (build-enforced).
- **Doable as written**: each step uses an identity the owner already holds at that point (setup
  token, cell operator/approver token, console admin), and everything a step creates has its
  clean-up or stop path.
- **Rules of engagement** (`../ANTEX/docs/RULES-OF-ENGAGEMENT.md` for deception targets): own
  targets only, no hack-back, never probe decoys from the workstation.
- **ASCII only** in Markdown, code, diagrams and scripts. Shipped helper scripts keep their
  PowerShell/bash twins in sync (`scripts/`).
