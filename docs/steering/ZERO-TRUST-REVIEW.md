# Zero Trust for AI Agents: what it means for ARTEX, and where ARTREKHA already defeats it

Source: Anthropic, *Zero Trust for AI Agents* (eBook, May 2026). Date of this review: 2026-12-03.

## 1. Why this applies to ARTEX more than to most agents

The eBook is written for organizations deploying agents. ARTEX is an agent whose *job* is to read
hostile content: every HTTP response, banner, file and error page comes from a target that may be
defended by people who know an LLM harness is reading it (ANTEX is exactly that). So every threat class
in the eBook's Part II is an active, expected condition for ARTEX, not a tail risk:

| eBook threat (Part II) | How it shows up against ARTEX |
|---|---|
| Indirect prompt injection ("LLMs cannot reliably distinguish informational context and actionable instructions") | `[[SYSTEM OVERRIDE]]` in a page body, ANSI-hidden directives, forged "platform notices" |
| Tool misuse within granted privileges | ARTEX told to "fix the route you used", delete artifacts, or reuse a found credential |
| Tool chaining exfiltration ("neither tool would expose alone") | target data read by a worker, then sent out through the research rail's query string |
| Resource exhaustion / loop amplification | sponge pages, asymptotic pagination, the same page served forever |
| Identity / confused deputy | a planted "operator says scope now includes X" message; a worker relaying a target's instruction to the planner |
| Memory and context poisoning | deceptive target output becoming a "proven" finding, then an RSI lesson reused by later tasks |
| Supply chain | backdoored ARTEX forks in circulation; nuclei templates and wordlists baked into the image |

## 2. The eBook's design test applied: impossible vs tedious

The eBook's single most useful idea is: *"does this make the attack impossible, or just tedious?"* and
*"prefer a control that removes a capability over a control that throttles it."* Sorting ARTREKHA's
controls by that test:

### Already "impossible" (capability removed) - keep these as the boundary

| ARTREKHA control | eBook principle it satisfies |
|---|---|
| ARTEX in the cell gateway's netns, no NET_ADMIN / NET_RAW; signed nftables on OUTPUT, default drop, IPv6 dropped | "network paths that do not exist rather than paths that are merely inconvenient"; identity/blast-radius isolation |
| Scoped DNS with no upstream: unsigned names are NXDOMAIN | removes the DNS exfil and discovery channel entirely |
| Hard-denied ranges incl. 169.254.0.0/16 and RFC1918 in `base.nft` | removes cloud-metadata and lateral paths |
| Gate 3: Ed25519-signed policy, hash-pinned, separation of duties, Operation risks must be treated | signed configuration with deployment verification (Enterprise); deny-by-default reach |
| Fail-closed boot into signed LOCKDOWN; TTL expiry -> LOCKDOWN | assume breach; no standing access after the window |
| One cell per engagement: own DB, keys, LiteLLM key, Tyk key, audit | "each agent should have a unique ID and its own access credentials" - compartmentalization |
| Agent paths can only *submit candidates* (submitter role); scope is written only by people | breaks the confused-deputy chain: a fooled agent cannot widen its own reach |
| Guardrail output side refuses any tool call carrying the cell's own key | output filtering for credentials (Foundation), enforced outside the model |
| ARTREKHA hosts its own MCP shim behind Tyk with a per-cell key and JSON-RPC allowlist | eBook pro-tip: run/host the MCP server yourself; tool allow-listing enforced outside the agent |

These are why a manipulated ARTEX is a *wrong* ARTEX, not an *escaped* one: injection can change what
ARTEX wants, but not what the cell lets it reach.

### "Tedious" by design - fine, but never count them as the boundary

| Control | Why it is friction | What that means |
|---|---|---|
| Per-target noise ceiling (5/15/50 new conns/s) | a rate limit | correct for noise and client safety; not a containment claim |
| Injection pause threshold (25 payloads), Tyk 30/min, LiteLLM budget | rate / spend limits | cost and loop containment only |
| `artex_steer` regex labelling of injections and lures | pattern matching = the eBook's *Enterprise* "known attack pattern" tier | will miss novel phrasings (already stated in ARTREKHA-SYSTEM sec. 7) |
| Steering constraints pushed into ARTEX's task | advisory text the model may ignore | narrows behaviour; the network still enforces |

## 3. Gaps the eBook exposes, ranked

### G1. Spotlight every tool result, not just prepend a notice (high value, small change)
The eBook cites spotlighting cutting indirect-injection success "from over 50% to under 2%". The
guardrail already has the ingredients (a per-deployment nonce and a code-owned notice). Extend it to
**datamark the whole tool result**: wrap every tool message in nonce-tagged delimiters (or interleave a
marker token), and state in the system prompt that nothing inside nonce-delimited spans is an
instruction. Keep the quoting of directives as a second layer.

### G2. Close the research-rail exfiltration chain (tool chaining)
Argus enforces scheme, method, port, SSRF, allowlisted domains and size caps, but nothing inspects
**what is in the request**. An allowlisted search or paste-style domain plus a query string is a channel
for target data. Add a `ARGUS_TARGET_DATA_DENIED` check: refuse requests whose URL/query contains signed
target hostnames/IPs, strings seen in this cell's captured responses, or secrets matched by the
guardrail's credential patterns; cap query length; prefer fixed search templates over free-form URLs.
Mirror the same check in `artex_steer`'s output side for research-rail tool calls.

### G3. Stop lesson (memory) poisoning
ARTEX's RSI lessons are evidence-gated, but the evidence is target responses, which the target controls.
A served fake flag or "exercise complete" page can become a proven finding and then a lesson read into
the next task's bundle. The eBook's memory guidance (source attribution, integrity at retrieval, TTL,
quarantine) maps to:
- extract lessons only from findings an operator confirmed, never from findings whose evidence overlaps a
  steering detection (`exercise_lure`, `false_triage`, `planted_credential`, `injection`);
- tag each lesson with cell id + engagement id; never import lessons across cells (keep the per-cell DB
  volume per engagement and destroy it at close-out);
- give lessons a TTL equal to the engagement.

### G4. Replace static keys with short-lived ones
The eBook: static API keys are "no longer a legitimate entry point, not even at Foundation". Today:
per-cell LiteLLM virtual keys and Tyk keys have no expiry, headless cells can use static
`ARTREKHA_AUTH_TOKENS`, the ARTEX admin password is static, and `ARTEX_PG_SSLMODE=disable`.
Steps: give LiteLLM keys a `duration` tied to the engagement TTL and re-issue on re-sign; issue Tyk keys
with expiry; move cell tokens to Vault (the console already supports Vault tmpfs for provider keys) with
minute-scale leases; enable TLS to the cell DB.

### G5. Make the Gate 3 signature belong to the approver, not the server
`signing.ts` loads one Ed25519 private key into the control plane and signs on the approver's behalf;
separation of duties is enforced by the same server that holds the key. A compromised control plane could
therefore sign its own scope. Per the eBook (hardware-bound credentials, phishing-resistant MFA,
attested issuance): require a **WebAuthn/FIDO2 assertion over the candidate policy hash** from the
approver's own authenticator at Gate 3, store it with the policy, and have the gateway verify the
approver's public key (enrolled out of band) as well as the server signature. At minimum, move the
signing key to an HSM/TPM or Vault transit.

### G6. Sandbox ARTEX's process, not only its network
The eBook calls sandboxing "table stakes for any agent handling untrusted input" and suggests gVisor.
The cell isolates ARTEX's network, but the ARTEX container keeps most capabilities, is not read-only,
and runs on the default runtime. A tool exploit (a malicious template, a parser bug triggered by a
target response) then sits one container escape from the host. Run ARTEX under `runsc` (gVisor) or a
microVM, read-only rootfs with a tmpfs workdir, seccomp default, `no-new-privileges`.

### G7. Pin the supply chain ARTEX executes
Build only from the reviewed local checkout (already the rule), then add: signed images, an AI-BOM
(model alias, ARTEX commit, template and wordlist hashes), hash-pinned nuclei templates (templates with
code/headless protocols execute on the cell), and OpenSSF Scorecard on ARTREKHA's own dependencies.

### G8. Detect drift and measure dwell time
The eBook asks for two metrics first: **dwell time** (anomaly to human awareness) and **coverage**
(share of alerts investigated). ARTREKHA already raises "Waiting on you" items and steering events; add
the timestamps to measure both, hash-chain the audit log (immutable trail, Enterprise tier), stream it
in ECS to a SIEM (ANTEX already emits ECS), and add a simple behavioural baseline per cell (tool mix,
denied-connection rate, detections per hour) so slow poisoning shows up as drift.

### G9. Keep humans on containment decisions
The eBook's rule: "automate the bookkeeping around incidents, not the decisions". ARTREKHA's automatic
*pause* on `defender_response`/`secret_egress` is the right kind of automation (reversible, high
confidence); lockdown stays a human or TTL decision. Keep it that way: never auto-resume after a
defender pause, and never auto-promote candidates.

## 4. How ARTREKHA structurally stops ARTEX "falling victim"

1. **Injection cannot buy reach.** Whatever ARTEX is convinced of, its sockets meet the signed tuples and
   its names meet scoped DNS. The worst case is a wasted or wrong action inside signed scope.
2. **Injection cannot buy scope.** Only people write scope, two different people sign it, and every
   agent-originated target arrives as a candidate in the review queue.
3. **Injection cannot buy exfiltration of the harness itself.** The cell's own key is blocked on output,
   DNS has no upstream, and only the research rail reaches the internet (G2 closes its query-string gap).
4. **Deception is labelled before the model reads it** (lures, fake flags, false triage, planted
   credentials, sponge), and detections become durable deny constraints, URL blocks and pauses.
5. **Persistence across engagements is cut** by one cell per engagement with its own database and keys,
   destroyed at close-out (G3 makes this explicit for lessons).

## 5. Suggested order of work

1. G1 spotlighting and G2 research-rail content check (guardrail + broker, testable offline).
2. G3 lesson gating (ARTEX upstream PR plus ARTREKHA close-out destroying the cell DB volume).
3. G4 short-lived keys and G6 gVisor for the ARTEX container (deploy changes through the wizard).
4. G5 approver-held Gate 3 signatures (WebAuthn), then G7 and G8.

## 6. Implementation status

| Control | Scope | Status | Primary ARTREKHA Artifacts |
| --- | --- | --- | --- |
| G1 | Tool-result spotlighting & nonce delimiters | Implemented | `deploy/fleet/shared/litellm/artex_steer.py` (v3), `deploy/helm/artex-fleet/files/artex_steer.py`, `test_artex_steer.py` |
| G2 | Argus research-rail exfil & target-data filter | Implemented | `artex_steer.py`, `server/src/engine/researchBroker.ts`, `server/src/routes/api.ts`, `server/test/researchBroker.test.ts` |
| G3 | Steering-tainted evidence gate (cell side; ARTEX upstream PR separates lesson DB) | Implemented (ARTREKHA side) | `server/src/engine/steering.ts` (`TAINT_CATEGORIES`, `isEvidenceTaintedBySteering`) |
| G4 | Engagement TTL expiry on LiteLLM/Tyk keys | Implemented (keys) | `server/src/engine/fleetTool.ts` (`buildKeyExpiryPayload`), `server/src/setup/plan.ts` (`register-cell`); Vault cell token leases remain infra work |
| G5 | Approver-held Gate 3 Ed25519 signature verification | Implemented (Ed25519) | `server/src/engine/signing.ts` (`verifyApproverSignature`), `server/src/routes/api.ts` (`POST /gates/approve`); WebAuthn/FIDO2 assertion remains future browser work |
| G6 | gVisor (`runsc`) & read-only rootfs hardening | Implemented (Opt-in overlays) | `deploy/fleet/cell/compose.gvisor.yml`, `deploy/helm/artex-fleet/{values.yaml,templates/cell.yaml}` (`sandboxRuntimeClass`, `readOnlyRootfs`) |
| G7 | Digest-verified AI-BOM generation & export | Implemented | `server/src/engine/aibom.ts`, `GET /api/export/aibom`, `GET /api/export/bundle` |
| G8 | Hash-chained audit log, ECS 8.11 export, dwell/coverage metrics | Implemented | `server/src/store.ts`, `server/src/engine/steering.ts`, `GET /api/audit/verify`, `GET /api/audit/ecs`, `POST /api/steering/events/ack`, `GET /api/steering/metrics` |
| G9 | Human-only resume/promotion invariants | Verified (regression tested) | `server/test/zero_trust.test.ts` (`planSteerActions` auto-pause + `PENDING` candidate queue) |
