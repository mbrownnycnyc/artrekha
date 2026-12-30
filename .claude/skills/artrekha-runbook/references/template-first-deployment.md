# Template: RUNBOOK_FIRST_DEPLOYMENT.md

`[[...]]` = instructions, replaced by real content. `<FILL: ...>` = a value you could not settle;
the build refuses to print while one remains.

```markdown
# ARTREKHA first deployment - <host> (<cell id>, <first scope or "no scope yet">)

<div class="meta" markdown="1">
**What this does:** [[one sentence: stand up the fleet with the wizard, verify the cell, sign the
first scope against <target>]]. **Time:** [[wizard ~1 h incl. the first ARTEX build (10-30 min);
scope 20 min]]. **You need:** [[SSH to the host, the operator and approver identities, the merged
MRs if any]]. **Console:** `<url>`.
</div>

[[One paragraph: what ends up running (shared stack + one cell), what stays closed (LOCKDOWN until
signed), and where the next runbook takes over.]]

## At a glance
[[table: Phase | What happens | Who | Gate.]]

## Architecture
[[diagrams/d01-topology.png: workstation, console + socket proxy (+ Vault agent), shared stack,
the cell (gateway, ARTEX, control plane), model upstream, first-scope targets, firewall. Caption.]]

## Values you will type
[[table: Screen | Field | Value | Why. Every wizard field, including the ones left at their default
(say "default"). Then the operation risk plan values.]]

## Phase 0 - Before you start {.newpage}
[[Merged MRs and the deploy that carries them (how to confirm the console runs them). G0 with
commands the user runs (secrets read on the host, never printed).]]

## Phase 1 - Unlock and answer the wizard {.newpage}
[[Setup token command; one numbered step per wizard screen with its screenshot (w1..w5) and exact
values; what Load models does in this environment.]]

## Phase 2 - Deploy, step by step {.newpage}
[[Step list screenshot (w6) and Check access (w7). Table: Step | What it does | Expect | If it
fails. Time for the ARTEX build. G1 and G2 as gate sections.]]

## Phase 3 - Hand off and the first admin
[[Copy tokens to the password manager; Finish; create the first admin; what the hand-off URLs are
for this network.]]

## Phase 4 - First scope: <target> {.newpage}
[[Operator token sign-in (c1); System > Edit scope (YAML) (c2) with the scope file path; Upload
SpiderFoot export (c3) and gates (c4).]]

[[Recon planner guidance: when to use (external targets with unenumerated domains/CIDRs), when to
skip (own-lab with known hosts), step-by-step (Build plan, Approve, Run, review PENDING hosts,
Enrichment tab).]]

[[Operation risks (c5, c6): include the egress/fallback-dependent risks table (Third-party model
data transit, Egress path health, Mixnet exit trust, Rotation coverage) with when each appears.]]

[[Egress paths and rotation: decision on when required (external targets, source-IP correlation,
beacon timing) vs skip (own-lab, isolated VLAN). Path-type table with Use-for and OPSEC notes
(direct, vpn, tor, i2p, lokinet tun/socks, mixnet, socks-proxy). Ordered substeps: Paths, Strategies
(nmap must bind to vpn/lokinet-tun/direct only), Bindings, Policy preview, Sign-off. Differential
sign-off workflow for post-Gate-3 changes.]]

[[Approver signs (c7); G3 with c8.]]

## Phase 5 - Aim ARTEX at <target>
[[ARTEX UI login, first task text with the targets, G4, G5. Hand-over: own-lab (Phase 5b
recommended but not blocking) vs external (G6-G8 required before hand-over).]]

## Phase 5b - Verify OPSEC hardening {.newpage .artrekha}
[[Intro: these are not optional -- without them, ARTEX runs with no anonymity controls, no refusal
recovery, and no tamper-evident audit chain. Own-lab vs external distinction.]]

[[G6 egress health (if egress paths were configured): PowerShell probe of /api/egress/state,
pass/fail/tolerance on healthy status, exit IP, latency per path type, signed revision alignment.
Skip for direct-only own-lab.]]

[[G7 refusal fallback (if enabled in Phase 1): open Enforcement > Steering > Refusal fallback,
Check health, pass/fail on endpoint healthy + no duplicate prompts. Failure tolerance 0 for
external targets with refusal-prone providers. Colab tunnel notes (Google visibility, TOS,
disconnect). Skip for permissive self-hosted models.]]

[[G8 zero trust controls: Step 1 spotlighting + research rail (ARTEX_STEER_EXFIL_TERMS,
RESEARCH_BROKER_ALLOW_DOMAINS). Step 2 gVisor sandbox (Docker runsc + compose overlay, Helm
sandboxRuntimeClass). Step 3 AI-BOM + audit chain + steering metrics (/api/audit/verify,
/api/export/aibom, /api/steering/metrics) with pass/fail/tolerance. Auto-pause (G9): never
auto-resumes, operator reviews PENDING.]]

## Phase 6 - Stop or roll back
[[Lockdown; TTL; what stays running and why (table); full removal is a separate decision.]]

## Troubleshooting
[[Symptom | Cause | Fix, including every gate's failure (G0-G8).]]
```
