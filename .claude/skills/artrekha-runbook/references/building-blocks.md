# Building blocks

## Gates

Every gate is a `### G<n> - <name>` section with exact commands or screens, then three labelled
lines (the build refuses a gate without them):

- **Pass condition:** the observable result that passes (status codes, counts, states, exact text).
- **Fail condition:** the observable result that fails, as concrete. Anything else counts as fail.
- **Failure tolerance:** a number (e.g. "0 of 4") plus what a fail means ("stop: do not use the
  cell"). Never "a few".

Defaults (tighten per host, never loosen without the user's recorded decision):

| Gate | When | Pass condition | Fail condition | Failure tolerance |
|---|---|---|---|---|
| G0 release and model path | always, before the wizard | the wizard shows the expected screens (e.g. Models (LiteLLM) with Provider); Vault files the release reads exist; the upstream answers `200` to its model list with the key | old screens, a missing key file, or any non-200 | 0; do not start the wizard |
| G1 containment | always (wizard Verify containment) | the three "must fail" commands fail and the gateway reports ENFORCING; the step shows ok | any must-fail command succeeds, or the step fails | 0 of 4; stop, do not use the cell, Lockdown |
| G2 noise ceiling and steering | always (wizard Verify noise ceiling and steering) | `nft -c` passes, guardrail mode `enforce` with the cell among its sinks, control plane answers `{"accepted":0}` | any other output, or the step fails | 0; stop before any scope is signed |
| G3 scope signed and loaded | first scope | Lifecycle: Sign = signed, Enforce = `<N> targets open` (N = hosts x ports in scope); Is it enforced?: Policy signed yes, Gateway loaded it yes, Cell isolation mode yes | any "no", a different N, or a gate BLOCKED | 0; do not start ARTEX; fix the scope and re-sign |
| G4 only the scope is reachable | first scope | from the ARTEX container: one in-scope target answers, `https://example.com` still fails | in-scope target unreachable, or example.com reachable | 0 of 2; example.com reachable = Lockdown now |
| G5 model calls work | first ARTEX task | the task shows a plan and tool calls within 5 minutes, no 401/404/429 model errors in its log | a model error, or no progress in 5 minutes | 0; Lockdown is not needed, stop the task and fix LiteLLM |
| G6 egress health | egress paths configured | every bound path `healthy: true`, exit IP differs from cell direct IP (unless type `direct`), latency within range (VPN <100ms, Tor <300ms, I2P <500ms, Lokinet <400ms, Mixnet <600ms), signed revision matches current revision | any bound path unhealthy, exit IP = cell direct through a tunnel, unsigned changes after Gate 3 | 0 of bound paths; unhealthy path leaks the cell's real IP; skip for own-lab direct-only |
| G7 refusal fallback | refusal fallback enabled | `Endpoint healthy` against `PRIVATE_LLM_BASE_URL`, retry table has no duplicate entries | `Endpoint unhealthy` or connection refused, duplicate prompts in retry table | 0 for external targets with refusal-prone providers; skip for permissive self-hosted models |
| G8 zero trust controls | always (verify before first use) | `audit/verify` returns `valid: true`, `export/aibom` returns schema + non-empty `bomSha256`, `steering/metrics` returns `mode: "enforce"` with cell in sinks | `valid: false` on audit verify (hash chain broken), missing BOM hash, steering mode not `enforce` | 0 for audit chain integrity; re-run once for BOM and metrics |

## Always

- The owner runs every wizard step and every console action. The guide gives the exact values,
  screens and expected results; Claude never deploys, never runs a step, never signs.
- Release changes (code, host config) go by MR and the host's normal deploy path; never patch the
  host or containers by hand. If the guide depends on an unmerged MR, Phase 0 says so and G0 checks it.
- Secrets: never printed and never asked for. Commands that need a key read it on the host into a
  variable and send it on stdin or in a header file (`curl -H @-`), never on a command line, and the
  user runs them. Tokens from the hand-off go to the user's password manager.
- Separation of duties: the operator edits scope, a different approver signs. If one person holds
  both, say plainly that this is weaker.
- Stop controls in every phase that raises risk: **Lockdown** (signed infra-only policy, immediate)
  and the TTL (scope expires into LOCKDOWN).
- Own targets only. A client engagement needs the signed rules of engagement; never invent targets.
  Never probe a deception target from the workstation.
- Copy-safe code: lines <= 92 characters, single spaces only (the build refuses runs of spaces),
  long commands split with variables.
- Host commands run from the workstation as one-shot `ssh $h '<command>'` (PowerShell 7; `ssh "$h"
  '<command>'` from bash), never as an interactive login. Set `$h` once in Phase 0. Single quotes
  keep the workstation shell off `$`, so secrets read on the host stay there; build long remote
  commands with `+=` pieces. Test the quoting with a dummy value before shipping (expect `401`).
- A troubleshooting table with each gate's failure symptom, and a "stop or roll back" phase.
- **Egress routing is OPSEC-critical, not optional.** For external targets, say when it is required
  (source-IP correlation, beacon timing, traffic fingerprinting) and when it can be skipped
  (own-lab, isolated VLAN). Include a path-type decision table with OPSEC notes per type. The nmap
  constraint (must bind to vpn, lokinet tun, or direct -- never SOCKS) must be stated explicitly.
- **Refusal fallback:** distinguish "required" (external targets with refusal-prone providers like
  OpenAI/Anthropic) from "not needed" (self-hosted permissive models). Include Colab OPSEC
  warnings when applicable: Google visibility to LLM call content, TOS, tunnel disconnects.
- **Phase 5b is a mandatory verification phase for external targets.** Own-lab targets may skip
  individual gates (noted per gate), but the phase itself is never omitted from the runbook.

## Screenshots

- Shoot only throwaway loopback consoles (`Start-ShotConsole.ps1`): wizard mode with the host's
  environment (`-HostEnv`), cell mode for the cell console. Never shoot the real console.
- Step previews embed the shot console's own paths (Windows paths on a Windows workstation). Use
  only previews without paths (step list, Check access) unless the shot console runs with the host's
  path layout; describe the others in text.
- Re-running the cell pass on the same console is not clean (Save is disabled for an unchanged scope,
  Gate 3 is already signed): start a fresh cell console for the final shots.
- Fields the operator types are outlined in amber; say so once in the guide.

## Network blocks

- **Cells on macvlan**: gateway `<prefix>.<20+n>`, cell console `http://<prefix>.<120+n>:8790`, ARTEX
  UI `http://<prefix>.<20+n>:8787`. The firewall sees the cell gateway address as the source. Leave
  the declared egress IP empty.
- **Cells on bridges**: published ports from `plan.ts` `cellHostPorts`; the Docker host (or declared
  egress IP) is the source.
- ARTREKHA deploys a dedicated LiteLLM instance in the shared stack. The wizard configures which
  upstream model provider this instance calls. The bundled LiteLLM reaches the upstream from the
  Docker host's own address, not the VLAN. This isolation ensures the routing/fallback/retry logic
  does not affect any other LiteLLM instance.
