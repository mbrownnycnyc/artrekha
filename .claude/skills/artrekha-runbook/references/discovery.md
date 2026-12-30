# Discovery (read-only)

Nothing is created, changed, applied, deployed or run in the wizard. No wizard step is ever run by
you: the owner runs the wizard (it is the product being proven). Record every fact with its source.

## 1. The console

- `GET <console>/api/health`: `ok`, `targetKind`, `policyStatus`, `authMode`, `engagementId`.
- `GET <console>/api/setup/status`: `status` (UNCONFIGURED / IN_PROGRESS / COMPLETE / SKIPPED),
  `tokenFile` (path inside the container), `container`. Never call guarded setup endpoints.
- Resolve the console name in DNS and note both name and address.

## 2. Which release is deployed

- Find the pin (NixOS: `rev = "<40 hex>"` in the module; Synology: `ARTREKHA_TAG` and the repo copy on
  the NAS). Compare with `git log origin/main` and the local working tree.
- If the screens you will document differ between the deployed revision and the one you would shoot
  (`git diff <rev> -- web/src/setup/`), stop and tell the user (interview round 1, Release). Shoot
  from the revision that will be deployed when the user runs the guide.

## 3. The console environment (for the guide and for the shot console)

Merge, in order: the image `ENV` of the `console` target in `docker/control-plane.Dockerfile`, then
the host's compose `environment:`. Write the non-secret `ARTREKHA_*` / `ENGAGEMENT_TTL*` values to a
JSON file for `Start-ShotConsole.ps1 -HostEnv` (it refuses names ending in _TOKEN, _TOKENS,
_PASSWORD, _KEY, _SECRET). Facts that change the guide:

| Variable | Changes |
|---|---|
| `ARTREKHA_IAC` | IaC tool default (`tofu` in the image; Terraform is not installed there) |
| `ARTREKHA_ARTEX_SRC` | ARTEX source folder default |
| `ARTREKHA_CELL_MACVLAN_NETWORK` / `_PREFIX` | cells on a VLAN: gateway `<prefix>.<20+n>`, cell console `<prefix>.<120+n>:8790`, ARTEX UI `<prefix>.<20+n>:8787`; no published ports |
| `ARTREKHA_VAULT_SECRETS_VOLUME` | key fields disabled in the wizard; LiteLLM reads `/vault/secrets/llm_api_key` and `private_llm_api_key` |
| `DOCKER_HOST` | must be `tcp://docker-socket-proxy:2375` (preflight accepts that name only) |

## 4. Vault mode

When `ARTREKHA_VAULT_SECRETS_VOLUME` is set, list the files the host's Vault agent renders (its
`template { destination = ... }` blocks) and compare with what the release reads
(`deploy/fleet/shared/compose.shared.vault.yml`). A file the release reads but the agent does not
render means LiteLLM calls the upstream without a key: that blocks the guide until the host config
is fixed (by MR, never by hand).

Never read a secret value, not even into a variable without printing it. Checks that need the
key (does the upstream accept it?) become a gate the user runs (`building-blocks.md` G0).

## 5. Network path

- Cell egress source: the macvlan cell gateway address, or the Docker host / declared egress IP.
- Read the firewall IaC for rules from that source to: the model upstream (from the Docker host,
  since the bundled LiteLLM is not on the VLAN), and each first-scope target and port.
- DNS of every target name.

## 6. First-scope targets

- Own-lab targets only. Take ports from the target's own configuration (e.g. the active ANTEX policy:
  `protected_apps[].listen`, `decoy_nodes[].services[].port`, and which container address they run on).
- **Never probe decoys or a deception edge from the workstation**: touching a decoy marks the probing
  machine suspect. Read configuration instead.
- Write `scope.yaml` and `seed-spiderfoot.json` (one `INTERNET_NAME` per host and one `TCP_PORT_OPEN`
  per port, `module: roe-manual`) next to the engagement, e.g. `<workspace>/engagements/<name>/`.
  Private LAN targets need `l3.private_target_cidrs` (Gate 1 quarantines RFC1918 otherwise).

## 7. Egress, fallback, and zero trust environment

Check the console environment for these variables that determine which OPSEC features are active:

| Variable | Feature | Discovery |
|---|---|---|
| `ARTREKHA_EGRESS_CGROUPS` | Egress cgroup-based routing | If set, egress routing is wired; check `deploy/fleet/shared/egress/` for cgroup classid docs |
| `PRIVATE_LLM_BASE_URL` | Refusal fallback endpoint | If set, the private model is configured; check health at `GET /api/fallback/status` |
| `PRIVATE_LLM_MODEL` | Refusal fallback model ID | Usually `openai/artex-private` or a vLLM model name |
| `ARTEX_STEER_MODE` | Steering guardrail mode | Must be `enforce` for production; `monitor` logs but does not block |
| `ARTEX_STEER_SPOTLIGHT` | Prompt spotlighting | `1` = active (default); `0` = disabled |
| `ARTEX_STEER_EXFIL_TERMS` | Research rail blocked terms | Comma-separated target-specific terms (client name, project code) |
| `RESEARCH_BROKER_ALLOW_DOMAINS` | Research rail allowed domains | Comma-separated public advisory hosts (NVD, exploit-db) |
| `ARTREKHA_REQUIRE_APPROVER_SIG` | Ed25519 approver signature | `1` = Gate 3 requires external Ed25519 signature |

The private/fallback model (`artex-private`) is served by any OpenAI-compatible endpoint. On main the
supported paths are a RunPod vLLM instance (see `server/src/engine/runpod.ts`) or any self-hosted
OpenAI-compatible server reachable from the shared stack; set `PRIVATE_LLM_BASE_URL` / `PRIVATE_LLM_MODEL`
accordingly. If the host instead fronts the model with a hosted-notebook tunnel (e.g. Google Colab),
record the tunnel base URL as `PRIVATE_LLM_BASE_URL` and note two things: the OPSEC engine will raise
third-party transit as a finding to treat (`server/src/engine/opsec.ts`, check 18), and such tunnels
disconnect after idle periods so the endpoint is not durable. For a turnkey Colab path, the
`deploy-colab-model` skill (`.claude/skills/deploy-colab-model/`) provides model-agnostic IaC: a
notebook that serves an operator-chosen open-weights model (vLLM + cloudflared) and a script that
registers it in LiteLLM as `artex-private`, so the governed gateway (per-cell key, `artex_steer`,
budgets) still applies.

## 7b. Architecture capability inventory (for `analyze-service-architecture`)

`analyze-service-architecture.sh discover` (or its PowerShell twin) collects these; check that the
manifest has them, so that the report can align ARTREKHA with ANTEX (blue) and GTFO (purple):
- Target scope (`internal`, `external`, or `hybrid`) and whether targets use RFC1918 / `.lan` names.
- Existing telemetry stack (Loki URL vs. Elastic) and Vault availability.
- Upstream proxies (HAProxy / Nginx JA3/JA4 state), IDS sensors (Suricata `eve.json`), and
  containment IaC (pfSense / nftables / Cloudflare + GitLab auto-merge tag support).

## 8. UI facts to re-check against the source before writing

Labels move. Grep `web/src` for every label the guide cites. Last verified (release with the
provider-neutral wizard):

- Wizard stages: Unlock, Where to deploy, Models (LiteLLM), OSINT (SpiderFoot), API proxy (Tyk),
  First engagement, Deploy, Hand off. Button: **Save answers and review steps**; then one
  **Deploy: run all steps** (runs every step in order, stops only on a failure: **Retry and
  continue**; **Cancel deploy** asks to confirm and stops where it is; **Run this step** runs one); after all
  steps **All steps passed: hand off**, then **Finish and close setup**; the first admin account is
  created after Finish.
- Deploy steps (Docker): Check access, Write configuration, tofu init, Review the plan, Apply the
  plan, Register the cell's keys, Set up ARTEX, Confirm fail-closed start, Pin the signing key,
  Review the pinning plan, Apply key pinning, Verify containment, Verify noise ceiling and steering.
  A step waits for the previous one ("Waiting: 'preflight' has not completed").
- In Vault mode **Load models** cannot authenticate (no key is sent): type the model id.
- Cell console (token auth): sign-in page: paste the token ->
  **Sign in**. Scope: **System > Edit scope (YAML)** -> **Save & Re-Evaluate Gates**. OSINT:
  **Scope > OSINT & gates > Upload SpiderFoot Export** (later **Upload**) -> **Ingest & Compress**.
  Recon: **Scope > Recon planner** -> target -> **Build plan** -> **Approve** -> **Run**;
  **Enrichment** tab for follow-up lookups on discovered targets.
  Risks: **Scope > Operation risks** -> **Save plan and discover**; each risk: **Treatment is in
  place** or **Accept risk** with a reason. When non-direct egress paths or third-party models are
  configured, Discover also evaluates: Third-party model data transit, Egress path health, Mixnet
  exit trust, Rotation coverage.
  Egress: **Enforcement > Egress paths** tabs: Paths (**Add Egress Path**, type, health-check),
  Strategies (**Add Strategy**, mode, rotateAfter, paths), Bindings (tool cgroup -> strategy),
  Policy preview (nftRules, compose overlay), Sign-off (approver: **Approve & Sign Egress Policy**).
  Live Flow: drag wires to update strategy pools. `PUT /api/egress/strategies/:id` for inline edits.
  Fallback: **Enforcement > Steering > Refusal fallback** -> **Check health** -> status table.
  Sign: **Scope > Lifecycle > Review and sign** ->
  **Approve Hash & Enforce nftables** (approver token). Stop: **Lockdown** (header).
