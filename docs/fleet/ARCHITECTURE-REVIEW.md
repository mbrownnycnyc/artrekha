# ARTEX Fleet: Architecture Review and Reference Design

Date: 2026-11-26. Scope: `../ARTEX` (read-only review) and this repository (`ARTREKHA`, formerly `scope-harness`).

Diagrams (PlantUML sources next to this file, rendered SVGs in `rendered/`):

| File | What it shows |
| --- | --- |
| `c4-1-context.puml` | C4 L1: people, the fleet, external systems |
| `c4-2-container.puml` | C4 L2: containers of one cell plus the shared services |
| `c4-3-deployment.puml` | Docker networks/zones, static IPs, which hop can reach what |
| `reference-architecture.puml` | Enforcement layers L2 to L7 and where each control lives |
| `scope-lifecycle.puml` | State machine of a target: candidate, review, draft, signed, enforced, expired |
| `order-of-operations.puml` | End-to-end sequence for one engagement |
| `decision-matrix.puml` | Decision flow plus the matrix of who decides what, and the fail-closed default |

---

## 1. Verdict

**Your premise was half right.** ARTEX is the manager of jobs, graphs, findings and evidence,
but it is **also the executor**. Its workers are goroutines in the ARTEX process
(`server/engine.go`, `agent/worker.go`), and the tools they run (Bash, `nmap`, `nuclei`,
`httpx`, `ffuf`, `sqlmap`, `bbot`, Playwright) are installed in the ARTEX image (`Dockerfile`)
and run as child processes in the same container. The only separation is a uid drop to
10001 (`server/execpriv.go`). The children share the server's network namespace.

So a separate runner fleet would mean rewriting ARTEX's execution and evidence path, because
the recording MITM proxy on `:8788` and the finding-to-traffic binding assume local execution.
**Decision (2026-11-26): drop runner separation.** Each ARTEX instance is a self-contained
**cell**: one engagement, one compose project, its own database, signing key, control plane
and audit trail. The "fleet" is a fleet of cells.

**The architecture you want works, provided enforcement lives beneath ARTEX rather than
inside it.** That is the single most important finding:

> ARTEX's own scope is advisory. `add_task_scope` describes itself as *"the denominator of
> asset test coverage; nothing blocks a tool call outside it"* (`agent/tools_insert.go:471`).
> Agents can widen it (`source="agent"`), hosts a worker touches are auto-added, and the
> target gate is off by default and opt-in per task (`server/dto.go:66`).

ARTEX's scope therefore cannot be the thing a human approves. The approved scope is a
**signed nftables policy on the cell's network namespace**, which ARTEX cannot modify.

## 2. Reference design (what was built)

```
SpiderFoot (passive) ──► normalizer ──► Gate 1 scope/CDN ──► Gate 2 corroboration ──► Gate 3 HUMAN SIGN (Ed25519, SoD, TTL)
        ▲                                                                                    │
        │ promote (operator)                                                                 ▼
  review queue ◄── candidates (shim via Tyk, enforcer harvest)             signed active.nft + scoped DNS
        ▲                                                                                    │
        │                                                                                    ▼
   ARTEX cell  ── its sockets ──►  cell-gateway netns: nftables OUTPUT (default drop)  ──►  approved targets only
```

| Layer | Control | Where | Authoritative? |
| --- | --- | --- | --- |
| L2 | Per-cell bridges; nothing but the cell gateway is on a cell's networks; gateway INPUT accepts only the control plane and the published-port bridge | `deploy/fleet/cell/compose.cell.yml` | yes |
| L3/L4 | `inet artrekha` OUTPUT hook, `policy drop`; IPv6 dropped and disabled; infra tuples (cell DB, LiteLLM, Tyk) before the RFC1918/metadata deny; signed `(ip . proto . port)` set | `server/src/engine/nftables.ts` `renderCellNftablesRuleset`, `docker/egress-gateway/apply-policy.sh` | **yes** |
| Integrity | Ed25519 signature + SHA-256 verified before `nft -c` and atomic apply; fail-closed to `base-cell.nft` (loopback only); optional public-key pinning (`PINNED_PUBKEY_SHA256`); the gateway mounts the policy volume only, never the private key | `apply-policy.sh`, `deploy/fleet/cell/base-cell.nft` | yes |
| DNS | dnsmasq in the same netns, `127.0.0.1` only, `host-record` pins for signed names, `address=/#/` sink, no upstream | `docker/scoped-dns/start-dns.sh` (`DNS_LISTEN_ADDRESS`) | yes (names) |
| Time | Engagement TTL reverts the policy to signed LOCKDOWN | `server/src/engine/ttl.ts` | yes |
| L7 MCP | Tyk: per-cell key, rate limit and quota, JSON-RPC method + tool-name allowlist (JSON schema), the cell key is stripped and replaced by the shim token | `deploy/fleet/shared/tyk`, `cell/tyk-mcp-api.template.json` | yes, for tool calls |
| L7 ARTEX | Enforcer: pushes signed hosts/IPs into ARTEX task scope, decides ARTEX target requests from the signed set only, reports drift (agent-added scope rows), and harvests refused hosts into the review queue | `server/src/engine/artexEnforcer.ts` | advisory, defense in depth |
| Operation risks | Discover (deconfliction, declared source IP, DNS, model data, OSINT and research disclosure, noise ceiling, retention), then risk treatment development: each risk found needs a treatment in place (LLM-drafted or written) or an accepted risk; per-target connection ceiling in the signed policy; egress SNAT to the declared IP | `server/src/engine/opsec.ts`, `routes/opsec.ts`, `renderCellNftablesRuleset` | yes (signing blocked until complete) |
| Human | Review queue -> scope draft -> Gate 3 by a **different** approver than the last scope modifier; the hash reviewed must equal the hash signed | `server/src/engine/reviewQueue.ts`, `routes/api.ts` `/gates/approve` | yes |

### No direct Internet from ARTEX

| ARTEX needs | Path | Notes |
| --- | --- | --- |
| LLM | `172.31.10.10:4000` LiteLLM with a per-cell **virtual key** (budget, model allowlist) | Provider keys never enter a cell |
| Public research | MCP `research_fetch` / `research_cve` -> Tyk -> shim -> Argus (HTTPS GET only, SSRF-pinned, domain allowlist) | |
| More OSINT | MCP `osint_submit_candidate` / `osint_request_passive_scan` -> review queue | Never scope |
| Targets | Only signed tuples through the cell gateway | |
| Anything else | dropped (`ARTREKHA_DENY`) / NXDOMAIN | ARTEX web search (Brave/Tavily) and update checks are unreachable by design |

### Machine identities and separation of duties

* `submitter` (new role, ranked below `viewer`): the shim. It may POST candidates and read
  the signed scope. It cannot read the draft, modify scope, decide or approve (tested).
* `operator` promotes or rejects candidates. Promotion widens the **draft** and makes the operator
  `lastScopeModifiedBy`.
* `approver` signs Gate 3 and must not be `lastScopeModifiedBy` (token mode, enforced).
* The ARTEX enforcer is a dedicated ARTEX user. Its decisions are recorded in ARTEX
  (`decided_by`) and in this audit log (`category=fleet`).

### ARTEX's target gate: default OFF in cells (decision)

When on, ARTEX's gate applies to **every** tool call and scans the string arguments of
non-core tools (`guard/guard.go:146`, `intercept/target_extract.go:96`). Inside a cell,
out-of-scope names resolve to NXDOMAIN, so the gate would block the shim's own tools
(`osint_submit_candidate("newhost.example")`, `research_fetch(url)`) with `TARGET_RESOLVE_FAILED`.
It would also add a second, rubber-stampable approval stream. Default: **gate off, network
is the gate**. The agent gets an unambiguous signal (NXDOMAIN or a refused connection).
For higher assurance set `target_gate: true` on the task and configure the enforcer: it approves
only signed targets, denies the rest, and turns every refusal into a review-queue candidate.
Research tools are then unavailable in that task.

## 3. Will it work well? Honest limits

1. **Shared IPs and CDNs (biggest gap).** L3/L4 allowlisting admits an IP, not a site. If
   an approved host is on a CDN or shared hosting IP, every tenant on that IP:port is reachable.
   Gate 1 quarantines known CDN ASNs (`cdn_quarantine_asns`), which is the right default.
   For CDN-fronted targets that are in scope, add an SNI/Host-enforcing L7 egress proxy in
   the gateway, or Cilium FQDN policy on Kubernetes (already rendered by
   `k8sNetworkPolicy.ts`). Do not widen L3 to make it work.
2. **DNS pinning uses one IP per name** (`renderScopedDnsConfig` takes the first IPv4).
   Multi-A or rotating records will break mid-engagement. Re-corroborate (Gate 2 DNS check)
   and re-sign when records move. TTL expiry helps force this.
3. **No raw sockets in cells.** `NET_RAW` is dropped, so nmap runs `-sT -Pn` only (no SYN
   scans, no ICMP discovery). This is intentional, because raw packets are how tools route around
   connection-level policy.
4. **Offline toolchain.** nuclei template updates, bbot passive modules, `pip`/`npm`
   installs and ARTEX's web search do not work inside a cell. Bake templates into the image
   and refresh them deliberately.
5. **Agent efficiency.** The model will occasionally try unreachable hosts. The shim's
   `scope_status` tool and the low-and-slow prompt block (`ARTEX_NOISE_PROFILE=quiet`)
   reduce this, and refused hosts become candidates, so the waste is not lost signal.
6. **Target data leaves the cell inside LLM prompts.** Tool output goes to whichever model
   LiteLLM routes to. For client-sensitive engagements, route `artex-*` models to a
   self-hosted OpenAI-compatible endpoint added to `shared/litellm/config.yaml` and keep
   `turn_off_message_logging`.
7. **Unverified against live services (no Docker on this workstation).** Compose files and
   the Tyk API definition are YAML/JSON-linted and interpolation-checked only. Before
   relying on them, verify on a Linux Docker host: Tyk `validate_json` with `oneOf`,
   `strip_auth_data` combined with `global_headers`, LiteLLM `/key/generate` fields, SpiderFoot
   `/startscan` JSON reply, ARTEX capability needs with the reduced cap set, and that
   `network_mode: service:` containers inherit the gateway's resolv.conf.
8. **Learning and reporting are ARTEX's own.** ARTEX re-plans on every graph change, extracts
   evidence-backed lessons when a task closes (`ARTEX_RSI_LESSONS`: off, shadow or inject) and
   renders the deliverable report (`GET /api/report`: findings, evidence, coverage gaps). No
   separate analyst agent is deployed. Lessons live in each cell's own database, so with one
   cell per engagement they do not carry across engagements unless exported deliberately.

## 4. Findings in the existing harness (fixed or flagged)

| # | Finding | Status |
| --- | --- | --- |
| F1 | The legacy `docker-compose.yml` filters the FORWARD hook, but `sandbox-workload` sits on an `internal: true` network with no route via `172.30.1.254`, so approved traffic never reaches the gateway. It is fail-closed only because nothing routes. | Superseded by cell mode (OUTPUT hook, shared netns) |
| F2 | The legacy gateway mounts `keys_vol`, which holds the **private** signing key. | Fleet gateway mounts the policy volume only, plus key pinning |
| F3 | `/gates/approve` re-rendered the policy and could, in principle, sign text other than what was reviewed. | Approve now refuses unless the rendered hash equals the reviewed hash |
| F4 | SpiderFoot pull used `/scanexportlogs` (the scan **log**), but the parser expects event CSV. | Now `/scaneventresultexport?type=ALL&filetype=csv`; passive `startscan` added |
| F5 | The legacy compose defaults to `ARTREKHA_AUTH_MODE=off` with `ARTREKHA_ALLOW_UNAUTH_NONLOOPBACK=true` and binds `0.0.0.0`. | Fleet compose forces token mode |
| F6 | `scoped-dns` runs `dnsmasq --user=dnsmasq` with only `NET_BIND_SERVICE`, so the privilege drop likely fails. | Fleet adds `SETUID`/`SETGID`; legacy untouched |

## 5. Decision matrix (summary; full flow in `decision-matrix.puml`)

| Event | Decided by | Automatic? | Default if nobody acts |
| --- | --- | --- | --- |
| New host seen by SpiderFoot | Gates 1-2 rules, then an operator acknowledges WARNs | partly | Quarantined / not admitted |
| Agent reports a new host (shim) | Operator: promote or reject | no | Stays PENDING, unreachable |
| Agent touches an unsigned host | nftables / DNS | yes | Dropped / NXDOMAIN, harvested as a candidate (gate-on mode) |
| Scope draft changed | Approver (not the modifier) signs Gate 3 | no | Previous signed policy stays; LOCKDOWN if none |
| ARTEX target request (gate on) | Enforcer, from the signed set only | yes | Denied (or escalated to a human in ARTEX) |
| ARTEX task scope drift | Enforcer reports it; optional auto-remove | report yes / remove opt-in | Reported, not removed |
| TTL expires | TTL watchdog | yes | LOCKDOWN (signed) |
| Emergency | Operator: lockdown | n/a | LOCKDOWN |
| Signature, hash or key-pin mismatch | Gateway | yes | Boot baseline (loopback only) |
| MCP call not in allowlist / over quota | Tyk | yes | 422 / 429 |
| Research URL outside the allowlist | Argus | yes | 403 `ARGUS_*` |

## 6. Files

New: `server/src/engine/{artexEnforcer,reviewQueue,osintShim}.ts`, `server/src/osintShimMain.ts`,
`server/test/fleet_scope_lifecycle.test.ts`, `deploy/fleet/**`, `docs/fleet/**`.
Changed: `types.ts` (submitter role, candidates, cell options), `config.ts`, `auth.ts`
(`requireAnyRole`), `nftables.ts` (cell renderer, process-wide render options), `spiderfoot.ts`,
`routes/api.ts` (review, fleet and scan routes, hash guard), `app.ts` (enforcer wiring), `store.ts`,
`docker/egress-gateway/apply-policy.sh` (key pinning), `docker/scoped-dns/start-dns.sh`.
ARTEX itself is unchanged.

Web console (`web/src`): five modules defined in `modules.ts` (Fleet, Scope, Enforcement,
Channels, System). The Fleet home (`views/FleetHomeView.tsx`) shows one Plotly swimlane of
cell state and activity (`fleetActivity.ts`: LIVE derives the local cell from its audit log,
peers show current state only) plus "Waiting on you". Scope > Lifecycle shows the steps and
one next action; Scope > Review queue is the only door into scope. Stitch designs:
`.stitch/designs/`. Screenshots: `docs/fleet/screenshots/`.
