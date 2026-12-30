# STRAT: managed, durable deployment of the ARTEX / ARTREKHA / ANTEX estate

Status: adopted 2026-11-29. Target: Docker on a Synology NAS (DSM 7.2, Container Manager).
Companion: `STRAT-VERSION-CONTROL.md` (how every change to this estate is versioned).

## 1. Problem (why the current shape is not operable)

The current ARTREKHA deployment works on a lab host but is not something one person can run
for months on a NAS:

| # | Problem | Consequence |
|---|---------|-------------|
| P1 | Five deployment sources of truth: root `docker-compose.yml`, `deploy/fleet/{shared,cell}`, `deploy/iac/terraform/{docker,k8s}`, `deploy/helm/*`, `deploy/k8s/*`. | They drift. Nobody knows which one is "the" fleet. |
| P2 | `New-FleetCell.ps1` writes cell files imperatively from a workstation. | A cell exists only on the disk it was generated on; no history, no rebuild. |
| P3 | Tyk keys, LiteLLM keys and ARTEX MCP claims are registered by API calls (`fleet-tool`) after deploy. | State lives inside service databases, not in any declaration; a rebuilt service loses it. |
| P4 | Terraform state is local to the wizard workspace. | Lose the container, lose the state; the next apply wants to recreate everything. |
| P5 | No backup/restore story for `state.json`, `litellm-db`, `artex-db`, Tyk redis, ANTEX `data/`. | A disk or a bad upgrade is unrecoverable. |
| P6 | Images are built ad hoc and tagged `latest`. | Upgrades are not reproducible; rollback means rebuilding an old tree. |
| P7 | First-admin setup is loopback-only. | In a container the client is never loopback (Docker bridge), so setup cannot be completed on a NAS. |
| P8 | The egress gateway assumes nftables. | DSM kernels may lack `nf_tables`; containment would silently not exist. |

## 2. Principles

1. **One desired state, in git.** The estate is described by one declarative file set (the
   *fleet repo*, see the companion STRAT). Everything else (compose files, Terraform vars, Tyk
   API definitions, LiteLLM keys) is *rendered* from it. Hand-edited deploy files are not a path.
2. **Every service is IaC.** Each long-running service (shared and per cell, plus ANTEX) is a
   Terraform `docker_container` (kreuzwerker/docker provider) with pinned image digest,
   named volume, healthcheck, restart policy and `com.artrekha.*` labels carrying the fleet-repo
   revision that produced it. API-registered state (P3) becomes Terraform resources or an
   idempotent "converge" job that runs after apply and is re-run on every apply.
3. **Plan, approve, apply, by revision.** An apply always names a fleet-repo commit. The plan of
   that commit is shown, an approver (not the author) approves the commit hash, apply runs
   exactly that plan. Rollback = apply an earlier commit.
4. **State is data, and data is backed up.** All state lives under one root per app on the NAS
   (`/volume1/docker/<app>/`): Terraform state, app data, DB volumes, secrets. Hyper Backup
   snapshots that root; DB containers additionally dump nightly to `backups/`.
5. **Secrets never enter git.** The fleet repo references secrets by name
   (`secret://litellm/master_key`); values live in `<root>/secrets/` (0600) or, later,
   SOPS+age-encrypted files. Rendered files that contain secrets are written outside the repo.
6. **Fail closed, visibly.** Preflight checks the NAS for what containment needs (nf_tables,
   NET_ADMIN, free ports, DSM-reserved ports 5000/5001/80/443 avoided) and refuses to continue
   rather than deploying an uncontained cell.

## 3. Target topology on the NAS

```
/volume1/docker/
  artrekha/                 ARTREKHA_HOME: the ARTEX filesystem layout (sibling folders bound under /app)
    data/                   -> /app/data: state.json, accounts, setup/, fleet-repo/ (git), tfstate/, stage/, backups/
    keys/                   -> /app/keys: policy signing keys, git remote token (0700, out of data/ like ARTEX)
    artex-src/              -> /app/artex-src (read-only): the ARTEX source the cells build from
    docker-compose.yml      bootstrap only: brings up the console; the console then owns the rest
  antex/
    data/                   control store, secrets.json, events
    docker-compose.yml      control + edge + engine + decoys
  fleet/                    rendered by ARTREKHA (do not edit): shared services + one dir per cell
```

Bootstrap is the only manual step: copy the app's `deploy/synology/docker-compose.yml` into a
Container Manager *Project* (or `docker compose up -d` over SSH). The console starts in its
**first-run wizard**. From then on ARTREKHA manages the fleet services through Terraform against
the NAS Docker socket (through `docker-socket-proxy`, write scope limited to containers (still root-equivalent: see the Synology README, "Threat model"),
networks, volumes, images).

Service inventory under management:

| Group | Services | Owner |
|-------|----------|-------|
| ARTREKHA bootstrap | artrekha console/API, docker-socket-proxy | `artrekha/docker-compose.yml` (manual, once) |
| Shared fleet | litellm + litellm-db, tyk-gateway + tyk-redis, research-broker, spiderfoot, fleet-tool | ARTREKHA Terraform (fleet repo `shared/`) |
| Per cell | cell-gateway, cell-dns, artex + artex-db, osint-shim, control-plane, cell-redirector | ARTREKHA Terraform (fleet repo `cells/<id>/`) |
| ANTEX | antex control, edge, engine, decoys | `antex/docker-compose.yml` now; optionally a fleet-repo `targets/antex` entry later so ARTREKHA cells and ANTEX are versioned together |

## 4. Decisions

| Decision | Choice | Reason |
|----------|--------|--------|
| Primary deploy target | Docker on Synology | User target. K8s/Helm kept but frozen ("best effort") until a cluster exists; they are rendered from the same spec later, not hand-maintained. |
| IaC engine | OpenTofu/Terraform, docker provider | Already in the wizard; plan/apply semantics match the approval model. |
| State backend | `local` in `data/tfstate/` (MVP); GitLab managed Terraform state (`http` backend) when GitLab integration is enabled | Survives container rebuild via the data volume; GitLab adds locking + history. |
| Image supply | Build in GitLab CI, push to the GitLab registry, deploy by digest. MVP fallback: `docker compose build` on the NAS, recorded digest pinned into the fleet repo. | Reproducible upgrades and rollbacks (P6). |
| API-registered state (P3) | Idempotent `converge` step after every apply (Tyk keys, LiteLLM keys, ARTEX claim), driven from the fleet repo | Rebuilt services are re-populated automatically. |
| First admin in a container (P7) | One-time setup token printed to the container log and written to `<DATA_DIR>/setup-token` (0600; the wizard Unlock step shows the exact path); setup accepts loopback OR the token; token burns on use | Works through Docker NAT without opening setup to the network. |
| nftables on DSM (P8) | Wizard preflight runs `nft list tables` inside a throwaway privileged-cap container; if it fails, the cell step is blocked with an explanation | Never deploy an uncontained cell. |
| Mock/demo data | Feature flag only (`ARTREKHA_FEATURES=mock`, `ANTEX_FEATURES=mock`), off by default; production images show no MOCK/LIVE toggle | User requirement. |

## 5. Phases

| Phase | Deliverable | Done when |
|-------|-------------|-----------|
| D0 (this round) | `deploy/synology/docker-compose.yml` for ARTREKHA and ANTEX; setup-token first run; preflight for nf_tables; mock behind flag; live data reset | Fresh NAS: compose up, open the console, wizard completes. |
| D1 | Fleet repo (companion STRAT, VCS MVP); wizard writes its config as the first commit; Terraform vars rendered from the repo; container labels carry the revision; drift view | Every running fleet container shows the commit that produced it. |
| D2 | `converge` job replaces manual `fleet-tool` calls; nightly DB dumps + Hyper Backup guidance; restore runbook tested | Delete a shared service, re-apply, it returns with keys intact. |
| D3 | GitLab: remote mirror, CI builds images to the registry, managed Terraform state, MR mode | Change by MR, approve in ARTREKHA, apply by digest. |
| D4 | Retire hand-maintained `deploy/fleet/*`, root compose and Helm in favour of renders | One source of truth (P1 closed). |

## 6. Risks

- DSM Docker is older than upstream and Container Manager rewrites some compose fields;
  compose files here avoid `profiles`-only services, `configs`, and `deploy:` blocks.
- `NET_ADMIN` + host kernel modules are needed for cell gateways; DSM updates can change kernels.
  Preflight is re-run before every apply, not only at setup.
- The console holds Docker write access (via the socket proxy). Treat the ARTREKHA host account
  as an admin credential; it is behind accounts + RBAC and SoD on every apply.
