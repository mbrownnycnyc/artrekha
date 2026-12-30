# Fleet diagrams (HTML + SVG)

Built with the design system of [cathrynlavery/diagram-design](https://github.com/cathrynlavery/diagram-design)
(MIT, default style tokens - rebrand by editing the constants at the top of `build_diagrams.py`).
These replace rendering the PlantUML sources: no `plantuml.jar`, Graphviz or PlantUML server is used.

| File | Type | Replaces |
|---|---|---|
| `fleet-architecture.html` | Architecture | `c4-1-context.puml`, `c4-2-container.puml`, `c4-3-deployment.puml` (merged) |
| `scope-lifecycle.html` | State machine | `scope-lifecycle.puml` |
| `engagement-steps.html` | Steps | `order-of-operations.puml` (new drawing, see below) |
| `enforcement-layers.html` | Layer stack | `reference-architecture.puml`, `decision-matrix.puml` (merged) |
| `steering-flow.html` | Data flow | new (ARTEX steering) |

## As-built management layer (added 2026-11-29)

The diagrams above, and the `artrekha-c4-*.html` set, describe **one ARTEX cell and its shared services**
and still hold. They say nothing about what runs around the cells, so these four were added. They are built
by `build_asbuilt.py` on the shared kit `diagramkit.py` (byte-identical with ANTEX's copy in
`../../../../ANTEX/docs/diagrams/`).

| File | Type | Shows |
|---|---|---|
| `artrekha-console-architecture.html` | Architecture | The console and API, the runner (OpenTofu + compose), the docker-socket-proxy, the data root, the read-only ARTEX source, GitLab and the fleet stacks. Start here. |
| `artrekha-setup-deploy.html` | Data flow | The first-run wizard in eight steps, from the setup token to hand-off, with the preflight gate and the container guard. |
| `artrekha-fleet-repo.html` | Data flow | The fleet repo: edit, commit (secret guard), approve (a different person, signed git note), mark applied (tag), optional push to GitLab. |
| `artrekha-hosts.html` | Decision | The preflight gates (engine, nftables, build, ports) that a host must pass, and what runs on a host that fails the nftables gate. |

```powershell
python -I build_asbuilt.py     # writes the four files; prints the geometry check, exits non-zero on an error
```

What these diagrams deliberately do **not** claim (as of 2026-11-29):

- **The fleet repo does not drive deploys yet.** "Mark applied" tags an approved commit; Terraform variables
  are not rendered from the repo, and running containers do not carry the commit they came from
  (`docs/STRAT-DURABLE-DEPLOYMENT.md`, phase D1). GitLab push is manual; there is no merge-request flow.
- **The BuildKit path through the proxy and the NAS builds are unverified** on a real DSM host (see
  `deploy/synology/SMOKE-TEST.md`).

The diagram-design validators were not available when these were built; `diagramkit.py` runs its own geometry
check (labels on nodes, labels or arrow lines; arrows through boxes; diagonal arrows; text that may not fit;
crossings as warnings) and all four pass with no errors or crossings.

Rebuild and validate (Python in a venv; the validators come from the diagram-design checkout):

```powershell
python -I build_diagrams.py
python -I <diagram-design>\skills\diagram-design\scripts\self_check.py fleet-architecture.html
python -I <diagram-design>\skills\diagram-design\scripts\verify_geometry.py fleet-architecture.html
```

2026-11-28: all five pass `self_check.py` and `verify_geometry.py` with 0 findings.

## Fidelity ledger

- **C4 context/container/deployment -> one architecture view (9 nodes).** Kept: operator/approver,
  control plane, ARTEX, cell gateway (nftables + scoped DNS merged), targets, LiteLLM, model providers,
  Tyk MCP rail (+ OSINT shim merged), Argus (+ SpiderFoot merged). Dropped: per-cell Postgres, Tyk
  Redis, LiteLLM Postgres, fleet-tool, fleet console, Docker network names and subnets (they are in
  `deploy/fleet/README.md` and the compose files). The candidate edge from the OSINT shim to the review
  queue is stated in the Argus node instead of drawn (it would cross the policy path).
- **Reference architecture + decision matrix -> enforcement layer stack.** Six layers with their
  failure mode; the per-destination decision rows of the matrix are not drawn (see
  `docs/fleet/ARCHITECTURE-REVIEW.md`).
- **Order of operations.** The diagram-design PlantUML importer stopped with
  `plantuml_extract: malformed statement at line 32` (a `...delay...` line it does not model), so,
  per the importer's rules, the sequence was not converted. `engagement-steps.html` is a new six-stage
  drawing; the `.puml` stays the detailed message-level reference.
- **Scope lifecycle.** Kept every state; Gate 1/2 sub-states are folded into "Candidate" and the
  re-sign loop after widening is shown as the out-of-scope arrow back to Candidate.
