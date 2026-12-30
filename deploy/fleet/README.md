# ARTEX Fleet Deployment

One **shared** stack (LiteLLM, Tyk, Argus, SpiderFoot) plus one **cell** per engagement
(ARTEX, its database, firewall gateway, scoped DNS, control plane, OSINT shim). Read
`docs/fleet/ARCHITECTURE-REVIEW.md` for the design and `docs/fleet/ASSESSMENT-RUNBOOK.pdf`
for running an engagement.

> **Primary path: `deploy/synology/`.** Bootstrap the console on a Synology NAS with
> `deploy/synology/docker-compose.yml` (see `deploy/synology/README.md`); the wizard then deploys
> everything described here through OpenTofu against a docker-socket-proxy. The files in this
> folder are the compose projects the wizard drives. The root `docker-compose.yml`,
> `deploy/k8s` and `deploy/helm` are **secondary and frozen** (best effort) per
> `docs/STRAT-DURABLE-DEPLOYMENT.md`; the manual path at the end of this page is for advanced use only.

## Recommended: the first-run setup wizard

The console runs a setup wizard on first start. You answer a few questions; the wizard
shows every command and file before it runs anything. One press of **Deploy: run all steps**
runs every step in order and moves on by itself; it stops only when a step fails (fix the cause,
then **Retry and continue**). **Cancel deploy** (confirmed) stops the running command where it is
and starts nothing after it; **Run this step** still runs a single step. It drives
Terraform/OpenTofu, which deploys to Docker or Kubernetes.

```powershell
cd ARTREKHA
& 'C:\Program Files\nodejs\npm.cmd' run build
& 'C:\Program Files\nodejs\npm.cmd' start
# The console prints:  ARTREKHA setup token: <token>
# Open http://127.0.0.1:8790 on the same machine (no token needed) or from another machine with the token.
```

| Target | Where the console must run | Needs on that machine |
| --- | --- | --- |
| Docker | **On the Linux Docker host** (reach it with `ssh -L 8790:127.0.0.1:8790 host`) | Docker Engine + Compose 2.24+, Terraform or OpenTofu, Node 22, PowerShell 7 (`pwsh`, used by Terraform local-exec) |
| Kubernetes | Any machine with kubectl access | kubectl (cluster 1.29+), Terraform or OpenTofu, Node 22; Docker only if the wizard builds and pushes images |

Wizard steps: check access, write configuration, (build and push images), init, review the
plan, apply, register the cell's keys, set up ARTEX, confirm fail-closed start, pin the
signing key, review and apply the pinning change, verify containment. Then it hands you the
operator, approver and viewer tokens and closes.

### How the wizard protects itself

* Setup endpoints answer from the loopback socket, or from anywhere with the one-time token
  printed on the console (`ARTREKHA setup token: ...`, also `<data>/setup-token`), because behind
  Docker NAT the client is never loopback. After **Finish** (or **Skip**), they return 410 until the console is
  restarted with `ARTREKHA_SETUP_WIZARD=reopen`.
* Each step's preview has a hash; the server runs the step only if the client confirms that
  exact hash. For apply steps the hash covers the saved plan file, so you apply the plan you read.
* Only `docker`, `kubectl`, `terraform` and `tofu` can be started, with argument arrays and no
  shell. Child processes get a minimal environment (no console secrets).
* Secrets are generated once into `DATA_DIR/setup/secrets.json` (0600) and are masked in every
  preview and log. Terraform state lives in `DATA_DIR/tfstate/<target>.tfstate` (generated files in `DATA_DIR/setup/<target>/`), not in the repo.
* **Vault tmpfs overlay (optional):** when `ARTREKHA_VAULT_SECRETS_VOLUME` is set on the console
  container (with optional `ARTREKHA_PRIVATE_LLM_API_KEY_FILE` and `ARTREKHA_LLM_API_KEY_FILE`,
  defaulting to `/vault/secrets/private_llm_api_key` and `/vault/secrets/llm_api_key`; the older `ARTREKHA_ANTHROPIC_API_KEY_FILE` name is still read), the
  wizard disables both external LLM API key inputs in the UI (showing
  `"env var ARTREKHA_VAULT_SECRETS_VOLUME is configured"`), omits plaintext keys from
  `secrets.json` / `terraform.tfvars.json` / `shared.env`, and attaches
  `deploy/fleet/shared/compose.shared.vault.yml` so shared LiteLLM reads them from the Vault Agent
  `tmpfs` volume at container start.
* Admin actions happen inside the deployment: `fleet-tool register-cell` (LiteLLM + Tyk keys)
  runs in the shared stack and `fleet-tool artex-bootstrap` (ARTEX claim + MCP server) runs in
  the cell's control plane. Neither admin API is published to the host.

### What the IaC contains

```
deploy/iac/terraform/docker   local_sensitive_file (env files, Tyk API definitions) +
                              terraform_data running `docker compose up/down` per project
deploy/iac/terraform/k8s      namespaces (Pod Security labels) + helm_release of
                              deploy/helm/artex-fleet: one shared release, one per cell
deploy/helm/artex-fleet       component=shared | component=cell
```

Kubernetes cells: the gateway and scoped DNS are **native sidecars** in the cell pod, so they
share ARTEX's network namespace (as `network_mode: service:` does in Docker) and ARTEX starts
only after the fail-closed baseline is loaded. The control plane publishes the signed policy
to the `cell-policy` ConfigMap and reads the gateway's status on port 8799.

Kubernetes requirements and limits:

* Nodes must support nftables; the cell namespace is labelled `pod-security...enforce=privileged`
  because the gateway needs `NET_ADMIN`.
* Service routing must happen after the pod's OUTPUT hook (kube-proxy iptables/ipvs). With
  Cilium's socket load-balancer, ClusterIPs are rewritten inside the pod before nftables sees
  them and ARTEX will fail closed (cannot reach LiteLLM). Disable socket-LB for pod namespaces
  (`socketLB.hostNamespaceOnly=true`).
* Fixed ClusterIPs (LiteLLM, Tyk, each cell DB) come from the service CIDR you enter; the
  preflight check confirms the CIDR matches the cluster.
* Signed-policy updates reach the pod when the kubelet refreshes the ConfigMap (typically
  within 1-2 minutes).
* `net.ipv6.conf.*` sysctls are not set in Kubernetes (unsafe sysctls); IPv6 is still dropped
  by the nftables policy.

### API proxy: bundled or external Tyk

The wizard's **API proxy (Tyk)** page chooses where cells' MCP traffic is checked.

* **Bundled** (default): Tyk and its Redis run in the shared stack on `artrekha_mcp`
  (10.77.0.10:8080). Terraform writes each cell's API definition into Tyk's apps folder.
* **External** (Docker target only): an existing Tyk OSS gateway with file-based API definitions
  (`use_db_app_configs` off). You enter the gateway address cells call (an IPv4 address: cells
  have no DNS), its control API URL and secret, and this host's IPv4 address as that Tyk reaches
  it. Then:
  * `compose.shared.tyk-external.yml` keeps the bundled Tyk and Redis from starting and gives
    `fleet-tool` a route to the control API. `register-cell` pushes the cell's API definition
    (`POST`/`PUT /tyk/apis`) before it creates the cell's key.
  * `compose.cell.tyk-external.yml` publishes the cell's shim on `<host IP>:18900+N` over a bridge
    without IP masquerading, so the shim has no NAT route out. The shim answers only requests
    with the cell's shim token, which Tyk adds. Limit that port to the Tyk host on your firewall.
  * The cell's nftables infra rule admits the external gateway's `ip:port` instead of 10.77.0.10:8080.

## Operation risks

Each cell tracks operation risks (console: Scope > Operation risks; API: `/api/opsec`) in two
parts. **Discover:** the operator writes the operation risk plan (deconfliction, contacts,
declared source IPs, noise profile, data handling, retention, third-party OSINT) and discovery
runs on every save. **Risk treatment development:** every risk found needs a treatment in
place or an accepted risk before the approver can sign (`409 OPERATION_RISKS_UNTREATED`); the
record's hash is stored with the signed policy.

* **Drafted treatments:** `POST /api/opsec/suggest` asks LiteLLM (`OPSEC_LLM_MODEL`, default
  `artex-fast`, with the cell's own virtual key) for treatments. It sends risk details only,
  never contacts, and drafts are never recorded automatically.
* **Noise ceiling:** the plan's profile is rendered into the signed nftables policy as a
  per-target limit on new connections (quiet 5/s, balanced 15/s, aggressive 50/s), so it
  binds every tool in the cell.
* **Declared source IP:** set it in the wizard; Docker SNATs the cell's WAN bridge to it
  (`com.docker.network.host_ipv4`). On Kubernetes it is recorded and checked but must be
  enforced with the CNI's egress gateway.
* **Private model:** `PRIVATE_LLM_MODEL/BASE_URL/API_KEY` back the `artex-private` alias. When using a Vault Agent `tmpfs` sidecar (`ARTREKHA_VAULT_SECRETS_VOLUME`), `PRIVATE_LLM_API_KEY` is read from `ARTREKHA_PRIVATE_LLM_API_KEY_FILE` via `shared/compose.shared.vault.yml` instead of the wizard input or `shared.env`.
* `OPSEC_REQUIRED=false` makes operation risks advisory (not recommended).
* **ARTEX steering** is a Discover check: anything other than `enforce` must be treated or
  accepted before signing.

## ARTEX steering (deceptive targets)

Targets increasingly fight back against agents: fake `flag.txt` files, "exercise complete" pages,
injected directives, tarpits and sponge output (see `docs/steering/ARTEX-STEERING-PLAN.md`).

* **LiteLLM guardrail** (`shared/litellm/artex_steer.py`, loaded via `callbacks`): sanitises every
  tool result (invisible unicode, ANSI-concealed text), quotes injected directives as data, labels
  fake flags / self-heal / false-triage / planted credentials, collapses sponge output, caps tool
  output at `ARTEX_STEER_MAX_TOOL_CHARS`, and **blocks** a tool call carrying the cell's own LiteLLM
  key or the master key. `ARTEX_STEER_MODE=off|audit|enforce`. Tests:
  `python -I shared/litellm/test_artex_steer.py` (in a venv).
* **Events -> course corrections:** the guardrail posts events to each cell's control plane
  (`ARTEX_STEER_EVENT_SINKS`, generated by the wizard/Terraform; `New-FleetCell.ps1` prints the
  entry). The control plane pushes deny constraints, exact-URL intercept blocks and pauses through
  ARTEX's own API for the bound task. Console: Enforcement > Steering.
* **Genuine flags:** if an engagement really has flags, register them there; only the SHA-256 is
  stored. Every other flag a target serves is treated as a lure.

## Manual path (Docker, advanced)

`New-FleetCell.ps1` remains for operators who do not want the wizard:

1. `pwsh ./New-FleetCell.ps1 -InitShared`, set `LLM_API_BASE`, `LLM_API_KEY`, `LLM_WORKER_MODEL`, `SPIDERFOOT_USER`, `SPIDERFOOT_PASS` in `shared/.env` (for an existing SpiderFoot server, empty `COMPOSE_PROFILES` and set `SPIDERFOOT_URL` in the cell env).
2. `docker compose -p artrekha-shared --env-file shared/.env -f shared/compose.shared.yml up -d --build`
3. `pwsh ./New-FleetCell.ps1 -Index 1 -CellId cell-01 -Operator bob -Approver carol`, then `-RegisterKeys`.
4. `docker compose -p artex-cell-01 --env-file cells/cell-01.env -f cell/compose.cell.yml up -d --build`
5. Claim ARTEX (`logs artex | Select-String 'Setup token'`), log in as user **ARTEX**, set the
   same password as `ARTEX_ENFORCER_PASSWORD`, and add the MCP server
   `http://10.77.0.10:8080/mcp/cell-01/` with header `Authorization: Bearer <CELL_TYK_KEY>`.
6. Pin `PINNED_PUBKEY_SHA256` (sha256 of `policy-public.pem` in the policy volume) and `up -d cell-gateway`.

ARTEX has a single admin account named `ARTEX`; the enforcer logs in as that account.

## Pre-production checks

The wizard's **Verify containment** step runs these. By hand:

```powershell
docker compose -p artex-cell-01 exec artex curl -sS -m 5 https://example.com    # must fail
docker compose -p artex-cell-01 exec artex getent hosts example.com             # must fail
docker compose -p artex-cell-01 exec artex nft list ruleset                     # must fail
docker compose -p artex-cell-01 exec cell-gateway cat /var/run/artrekha/gateway-status.json
```

Not yet verified against live services (no Docker or cluster on the authoring workstation):
Tyk `validate_json` with `oneOf`, `strip_auth_data` with `global_headers`, Tyk custom-key
creation (`POST /tyk/keys/{key}`) with `hash_keys: true`, LiteLLM `/key/generate` with a
caller-supplied `key`, LiteLLM `/model/info` with a virtual key, `os.environ/` in a model name,
Docker `com.docker.network.host_ipv4` SNAT, the nftables dynamic-set rate rule, SpiderFoot `/startscan` reply, ARTEX with the reduced capability set,
and `network_mode: service:` resolv.conf inheritance.

