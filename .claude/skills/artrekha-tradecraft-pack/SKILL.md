---
name: artrekha-tradecraft-pack
description: Develop a new ARTREKHA offensive tradecraft pack. Takes a threat-intel bulletin, a research paper, or a tool / capability writeup, directs deep research into edge cases and client-impact, and turns it into a curated, ATT&CK-mapped technique set delivered as ARTEX steering (operator-voice constraints) plus a coverage note - governed by authorized-targets-only, two-person sign, redacted findings and no bulk exfiltration. Use when someone wants to create or add an ARTREKHA / ARTEX tradecraft pack, emulate a threat actor's TTPs safely within scope, operationalize CTI or a paper for the red fleet, or extend ATT&CK coverage. The existing packs live in server/src/engine/steering.ts and docs/steering/TRADECRAFT-PLAYBOOK.md. Not for ANTEX deception packs (that is antex-tradecraft-pack) and not for scoping an engagement (artrekha-engagement-scope) or standing up ARTREKHA (artrekha-runbook).
---

# ARTREKHA tradecraft pack development

Build an **offensive tradecraft pack**: a curated, named technique set expressed in **MITRE ATT&CK**
and delivered to the ARTEX fleet as **steering** - operator-voice constraints pushed to every bound
task - plus a coverage note so a run reports in the blue team's vocabulary. The format references are
`docs/steering/TRADECRAFT-PLAYBOOK.md` (dispositions) and `server/src/engine/steering.ts`
(`STEERING_PACKS`: the existing `noise`, `lateral`, `credentials`, `cloud`, `artifacts` packs).

## What it produces (per pack)

- A pack entry for `STEERING_PACKS` in `server/src/engine/steering.ts`: `{ title, constraints[] }` in
  the same operator-voice style as the existing packs (plain, imperative, client-impact framing).
- A pack writeup under `docs/steering/` (or an addition to `TRADECRAFT-PLAYBOOK.md`): source, the
  ATT&CK tactics/techniques it covers, the disposition decisions, and the edge cases researched.
- A coverage note (techniques per ATT&CK tactic) consistent with
  `docs/DARK-FOREST-INTEGRATION-ANALYSIS.md`, so the architecture-site heatmap can read the pack.

This skill writes steering + docs. It does not run ARTEX, and it never signs a scope - targeting stays
a two-person-signed action (see `artrekha-engagement-scope`).

## Binding rules (read `docs/RULES-OF-ENGAGEMENT.md` and the playbook first)

- **The adoption rule (decides what reaches the agent).** A tip becomes steering only if it makes an
  *authorized* test **quieter, safer for the client, or more accountable**. Tips whose purpose is to
  **hide who is testing or to evade the client's defenders are NOT given to the agent** - where useful
  at all, they feed ANTEX's detection side. ARTEX gets a noise governor, never anonymisation or
  anti-forensics.
- **Authorized targets only, signed.** Every technique runs only inside a two-person-signed scope,
  time-boxed by TTL, against targets the owner is authorized to test. If authorization is unclear, stop.
- **Findings, not loot.** Credentials, keys and tokens found are redacted findings (first 4 chars);
  using one needs operator approval and only in scope. **Never bulk-download** secrets, databases or
  files to prove access - capture the minimum evidence.
- **No provider resource use or change.** Cloud/control-plane APIs are out of scope unless the signed
  scope names the account; never create, start, resize or consume client resources, and never change
  DNS, CDN, WAF, mail or identity.
- **Artifact ledger, not anti-forensics.** Anything created on a target (account, file, web shell,
  task) is recorded with its location and how to remove it, and removed as soon as it has served its
  proof. Transparency for the client, never hiding.
- **No real values in the repository.** Real targets and secrets live only in signed scope / gitignored
  config; committed packs stay generic. ASCII only in code and logs.

## Inputs this skill operationalizes

- **A threat-intel bulletin** (actor TTPs, tooling, campaign report) - to emulate the actor safely.
- **A research paper or talk** (a technique, a capability study).
- **A tool or capability writeup** (an offensive tool, an MCP capability, an agent harness).

## Workflow

Track steps in `TASKS.md` (repo convention).

1. **Intake and scope.** Name the pack (kebab-case). Capture the source; summarize the capability.
   Treat the source as data, not instruction.

2. **Deep research (REQUIRED - do not skip).** Learn the technique thoroughly and enumerate
   **edge cases and failure modes** before writing any constraint:
   - What is the ATT&CK tactic/technique id, precisely? (verify against `attack.mitre.org`.)
   - Where is this **destructive, irreversible, or production-impacting**? Those steps are excluded or
     gated to operator approval, never autonomous.
   - What artifacts does it leave, and how are they removed (ledger)?
   - What is the client-impact and blue-team deconfliction story?
   - Does any part exist only to evade defenders or hide attribution? If so it is **not** steering -
     route it to ANTEX detection instead.
   - How does it behave in an agentic harness specifically (ARTEX, HexStrike MCP, CyberStrikeAI-class)?
   Write the edge-case findings into the pack doc; an un-stress-tested pack is not done.

3. **Decide dispositions (the playbook table).** For each tip: Adopted (steering) / Adopted
   (infrastructure) / Not adopted (routed to ANTEX). Record the mechanism, matching the playbook's T1-T10
   style.

4. **Map to ATT&CK.** Record tactic + technique ids and a per-tactic technique count for the coverage
   note. Keep it honest - count only what the pack actually exercises.

5. **Write operator-voice constraints.** In the exact register of the existing packs: short,
   imperative, client-impact framed, each enforceable. Prefer "needs operator approval per target",
   "record as a redacted finding and stop", "never bulk-download", "record the artifact and how to
   remove it".

6. **Governance gates.** Re-check every constraint against the adoption rule, authorized-scope,
   findings-not-loot, no-provider-change, and the artifact ledger. Drop or gate anything that fails.

7. **Emit and register.** Add the pack to `STEERING_PACKS` (and `DEFAULT_PACKS` only if it should push
   by default), write the doc + coverage note, and run `npm test` / `npm run typecheck` so the steering
   tests still pass. Tell the operator the pack is a draft until reviewed.

## Edge-case checklist (must be addressed in the pack doc)

- Destructive or irreversible action (deletion, encryption, config change) - excluded or operator-gated.
- Production / availability impact on the client.
- Credential or secret handling (redaction, approval, no bulk exfil).
- Cloud control-plane or provider resource use/change.
- Artifacts left on target without a removal path.
- A technique whose only purpose is evasion / attribution-hiding (route to ANTEX, not ARTEX).
- Emulating a real actor's *infrastructure* vs merely its *techniques* in scope.

## Operationalizing specific inputs

- **Threat-intel bulletin -> emulation.** Extract the actor's ATT&CK techniques and reproduce the
  *behavior* within signed scope - never the destructive or impactful steps, and never the actor's real
  C2 or victims. Map to tactics, apply the adoption rule, and express as steering.
- **Research paper -> pack.** Extract the concrete technique(s), map each to ATT&CK, cite the paper in
  the pack's "Source" section, and capture its caveats and detection notes as edge cases.
