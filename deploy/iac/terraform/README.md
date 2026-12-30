# ARTREKHA fleet IaC (Terraform / OpenTofu)

Declarative provisioning and teardown of the ARTEX fleet. Two interchangeable modules:

| Module | Target | Providers |
| --- | --- | --- |
| `docker/` | ARTEX fleet on a **local Docker engine** (Synology NAS, Linux host) | `hashicorp/local` + the `docker` CLI via `local-exec` |
| `k8s/` | ARTEX fleet on **Kubernetes** (1.29+) | `hashicorp/kubernetes` + `hashicorp/helm` |

The console's first-run wizard calls these modules for you (state goes to
`<DATA_DIR>/setup/{docker,kubernetes}/terraform.tfstate` via `-backend-config=path=...`). This README
is for driving a module by hand, e.g. in CI or a build, or to verify a cell create/destroy cycle.

> The repo ships OpenTofu (`tofu`) in the console image and sets `ARTREKHA_IAC=tofu`. `terraform` and
> `tofu` are command-compatible here; use whichever is installed.

## What a cell is

One **cell** is one engagement: its own networks, database, signing key, control plane and audit trail.
The modules provision, per cell:

- **egress gateway** (`cell-gateway`) - nftables default-deny; only the signed scope's `(ip . proto .
  port)` tuples and fixed infra (cell DB, LiteLLM, Tyk) pass. ARTEX shares its network namespace.
- **ARTEX** (`artex` + `artex-db`) and the cell **control plane** that drives the scope enforcer.
- **scoped DNS** (`cell-dns`) and the per-cell MCP **shim** (`osint-shim`).
- **HexStrike** (optional, `hexstrike_enabled = true`) - an MCP tool server reached through the same
  gateway namespace (no `NET_ADMIN`, no `NET_RAW`).

The cells attach to the **shared stack** (LiteLLM, Tyk, SpiderFoot, fleet console), which owns the
`artrekha_llm` / `artrekha_mcp` / `artrekha_research` networks the cells join as `external`.

## Provision (create)

```sh
cd docker        # or: cd k8s
cp terraform.tfvars.example terraform.tfvars   # fill in; terraform.tfvars is gitignored
tofu init -backend-config=path=$PWD/terraform.tfstate
tofu apply
```

`apply` brings up the shared stack first, then each cell (`depends_on`), and `--wait`s on every
container/pod health check so a cell that starts and then crashes fails the apply instead of passing.

Outputs: `tofu output cells` prints where each cell's control plane and ARTEX UI listen (loopback
port-forwards on docker; `kubectl port-forward` commands on k8s).

Add or remove a cell by editing the `cells` map and re-applying; changing a cell's subnet, overlay or
egress tears that one cell down and back up (its named volumes are kept) without touching the others.

## Teardown (destroy)

```sh
tofu destroy
```

Destroy order is the reverse of create: **cells first, then the shared stack**, so the cells detach
from the shared networks before those networks are removed. This is clean - no orphaned containers,
pods, generated env files or project networks are left behind.

**Data retention differs by target:**

- **docker/**: `tofu destroy` runs `docker compose ... down` per project, which removes containers and
  the project's own networks but **keeps named volumes** on purpose (engagement database, signing keys,
  audit trail, policy). To wipe a cell's data too, after destroy run:

  ```sh
  docker compose -p artex-<cell-id> --env-file <generated_dir>/cells/<cell-id>.env \
    -f <fleet_dir>/cell/compose.cell.yml down -v
  # or remove the named volumes directly:
  docker volume rm artex-<cell-id>_artex_pgdata artex-<cell-id>_artex_data \
    artex-<cell-id>_artex_keys artex-<cell-id>_cp_data artex-<cell-id>_cp_keys \
    artex-<cell-id>_policy artex-<cell-id>_gateway_status
  ```

- **k8s/**: `tofu destroy` uninstalls the Helm releases and deletes the cell/shared **namespaces**,
  which cascades to the PVCs in them - so the engagement data is removed with the namespace (subject
  to the StorageClass reclaim policy for any retained PVs).

Verify nothing is left:

```sh
# docker
docker ps -a --filter "label=com.docker.compose.project=artex-<cell-id>"   # expect empty
docker network ls | grep -E 'artex-<cell-id>|artrekha_'                    # expect empty after shared down
# k8s
kubectl get ns | grep -E 'artex-|artrekha-shared'                          # expect empty
```

## Notes

- **Local engine only (docker/)**: compose bind mounts and build contexts resolve on the machine that
  runs `local-exec`, so `docker_context` must point at a local Linux engine.
- **State holds secrets.** Keep `terraform.tfstate` out of the repo (the `.gitignore` already ignores
  `*.tfvars` and generated dirs; the wizard keeps state under the console data dir). `*.tfvars.example`
  files are the only tfvars committed, and they carry documentation values only.
- **No real values here.** The example tfvars use `example.lan` and RFC 5737 ranges
  (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`); real target and identity values live only in
  the local, gitignored `terraform.tfvars` the operator fills in.
