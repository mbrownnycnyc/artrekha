# ARTREKHA on a Synology NAS (DSM 7.2, Container Manager)

This is the primary deployment path (strategy: `docs/STRAT-DURABLE-DEPLOYMENT.md`). You start two
containers by hand, once. The console then deploys everything else.

| Service | Image | Role |
| --- | --- | --- |
| `docker-socket-proxy` | `tecnativa/docker-socket-proxy:0.3.0` | The only thing that touches `/var/run/docker.sock`. Allows containers, images, networks, volumes, build, info, version, ping, events and POST; `EXEC` is on during the wizard only (`ARTREKHA_PROXY_EXEC`); denies the rest (swarm, secrets, system, plugins, ...). On an internal-only network, read-only root fs, `cap_drop: ALL`. |
| `artrekha` | built from this repo (`target: console`), named `gitlab.example.lan:5050/example/artrekha:<tag>` | Console + API + first-run wizard. Contains git, OpenTofu 1.12.12 (checksum-verified), docker CLI + compose. Runs as a non-root NAS user, no docker.sock mounted, `cap_drop: ALL`. |

Honest limit: the proxy narrows the API, it is not a security boundary. A caller that may create
containers can mount the host. Treat the console host account as an admin credential (accounts + RBAC +
separation of duties protect it). Read section 10, "Threat model: what the console can do to the NAS", before you run this.

## 1. Prepare the NAS

ARTREKHA uses the **ARTEX filesystem layout**: one home folder (`ARTREKHA_HOME`) with sibling folders that
are bind-mounted under `/app` in the container, just as ARTEX binds `./data`, `./keys` and `./skills`:

```
/volume1/docker/artrekha/     ARTREKHA_HOME
  data/        -> /app/data       runtime data: setup state, policy, stage/, tfstate/, fleet-repo/, backups/
  keys/        -> /app/keys       policy signing keys and secrets (chmod 700), kept out of data/ as ARTEX does
  artex-src/   -> /app/artex-src  the ARTEX source the cells are built from (read-only)
```

Over SSH (or File Station) create the folders and note your user's ids:

```sh
sudo mkdir -p /volume1/docker/artrekha/data /volume1/docker/artrekha/keys /volume1/docker/artrekha/artex-src
id <your-user>          # uid and gid, e.g. 1026 and 100
sudo chown -R <uid>:<gid> /volume1/docker/artrekha
sudo chmod 700 /volume1/docker/artrekha/keys
```

Put the ARTEX source tree in `/volume1/docker/artrekha/artex-src` (build context for the ARTEX image).
Copy this repo to the NAS (for example `/volume1/docker/artrekha/repo`), then:

```sh
cd /volume1/docker/artrekha/repo/deploy/synology
cp .env.example .env     # edit ARTREKHA_UID / ARTREKHA_GID, ports and paths if different
```

`.env.example` documents every variable. Defaults: console port **8790** (never 80, 443, 5000, 5001, which
DSM keeps), `ARTREKHA_HOME=/volume1/docker/artrekha`.

## 2. Start it

Option A, Container Manager: **Project > Create**, path = `.../deploy/synology`, use the existing
`docker-compose.yml` (it picks up `.env`), build and start.

Option B, SSH:

```sh
cd /volume1/docker/artrekha/repo/deploy/synology
sudo docker compose up -d --build
sudo docker compose ps          # both services become healthy
```

Inside the console the folders are `/app/data`, `/app/keys` and `/app/artex-src`. The wizard hands compose
files and build contexts to the NAS engine, which resolves them **on the NAS**, so the compose file also
tells the console the host folders (`ARTREKHA_HOST_DATA_ROOT`, `ARTREKHA_HOST_KEYS_DIR`,
`ARTREKHA_HOST_ARTEX_SRC`, all derived from `ARTREKHA_HOME`) and it translates container paths to them. That
is why `ARTREKHA_HOME` must be an absolute path.

Upgrading from a release that kept the signing keys in `data/keys/`: create `keys/`, start the new image, and
the entrypoint copies the keys there (it never moves them). Once the console shows its policy as verified,
delete `data/keys/`.

## 3. Read the setup token

First run is protected by a one-time token because browsers reach the container through Docker NAT
(never loopback). Read it from the log:

```sh
sudo docker compose logs artrekha | grep "ARTREKHA setup token"
```

(Container Manager: Container > artrekha > Log.) It is also in `data/setup-token` (0600). Open
`http://<nas-ip>:8790`, enter the token, create the first admin account. The token is deleted when setup
is finished.

## 3a. HTTPS for the console

HTTPS is **on by default**. On first start the image entrypoint (`ensure-tls.sh`) generates a self-signed
certificate at `data/tls/console.crt` + `console.key` (EC P-256, ~825 days, key `0600`), the console serves
HTTPS (TLS 1.2+) and the session cookie is always `Secure`. Open `https://<nas-ip>:8790`; a browser warns
about the self-signed cert the first time. The healthcheck tries http and then https, so either scheme is fine.

Three environment knobs (set in `.env`, see `.env.example`):

| Env var | Effect |
| --- | --- |
| `ARTREKHA_TLS_DISABLE=1` | Serve plain HTTP (no cert generated). Use this only behind a reverse proxy that terminates TLS. |
| `ARTREKHA_TLS_CN` | CN for the generated cert (default `artrekha-console`), e.g. `artrekha.example.lan`. |
| `ARTREKHA_TLS_SAN` | Extra SANs, comma-separated, added to the base `DNS:localhost,IP:127.0.0.1`, e.g. `DNS:artrekha.example.lan,IP:192.0.2.10`. |

Change `ARTREKHA_TLS_CN`/`SAN` after a cert already exists? Delete `data/tls/console.*` and restart; the
entrypoint regenerates. On NixOS, a sealed-key service may decrypt the key to `data/tls/console.key` before
the console starts; the entrypoint sees both files present and skips generation.

**Bring your own certificate.** Two ways to replace the generated cert:

* **DSM reverse proxy** (Control Panel > Login Portal > Advanced > Reverse Proxy): forward an HTTPS hostname to
  `http://<nas-ip>:8790` with `ARTREKHA_TLS_DISABLE=1` and (if the proxy is on the NAS) `ARTREKHA_BIND=127.0.0.1`.
  The session cookie gets `Secure` when the proxy sends `X-Forwarded-Proto: https`.
* **Operator/CA cert in the console**: set `ARTREKHA_TLS_CERT` and `ARTREKHA_TLS_KEY` (PEM file paths inside the
  container; both or neither, one alone is a startup error). When both are set the entrypoint uses them as-is and
  generates nothing. DSM keeps its certificates under `/usr/syno/etc/certificate/_archive/<id>/` (the active id is
  in `/usr/syno/etc/certificate/_archive/DEFAULT`; export from Control Panel > Security > Certificate > Action >
  Export). Copy `fullchain.pem` and `privkey.pem` to `/volume1/docker/artrekha/certs` (do not mount the DSM
  folder), `chown <uid>:<gid>` + `chmod 600 privkey.pem`, then in `docker-compose.yml` uncomment the `/certs`
  volume and the two `ARTREKHA_TLS_*` lines and restart. Re-copy after renewals and restart the console.

The wizard's handoff URLs for cell consoles and ARTEX are separate services and stay HTTP on loopback.
## 4. Run the wizard

The wizard shows every command and file before it runs, and runs a step only when you confirm it.
Answers: Docker target, `tofu` (the only IaC engine in the image), ARTEX source path (the folder above),
cell id, operator and approver (different people), budget, TTL. If `ARTREKHA_VAULT_SECRETS_VOLUME`
is set in the console environment (for a Vault Agent `tmpfs` sidecar), the wizard displays both LLM
API key fields disabled with `"env var ARTREKHA_VAULT_SECRETS_VOLUME is configured"`, never stores
plaintext LLM keys in `secrets.json` or `shared.env`, and attaches `shared/compose.shared.vault.yml`
so the shared LiteLLM service mounts the external volume read-only and reads
`PRIVATE_LLM_API_KEY_FILE` / `LLM_API_KEY_FILE` at start.

Steps: preflight, write configuration, `tofu init`, review plan, apply, register keys, set up ARTEX,
confirm fail-closed start, pin the signing key, apply pinning, verify containment and steering. It
deploys the shared services (LiteLLM + db, Tyk + redis, research broker, SpiderFoot, fleet tool) and the
cell (gateway, DNS, ARTEX + db, OSINT shim, control plane) as compose projects through
OpenTofu, against `tcp://docker-socket-proxy:2375`. Images build on the NAS through the proxy
with BuildKit (`docker-cli-buildx`; the proxy allows `GRPC` and `SESSION`; set `ARTREKHA_PROXY_BUILDKIT=0` in `.env` for the classic
builder, but the ARTEX image needs BuildKit). The first ARTEX build takes 10-30 minutes.

Where things live (all under `ARTREKHA_HOME`, so one Hyper Backup task covers them):

| Path | Content |
| --- | --- |
| `keys/` | policy signing key pair and the git remote token (0600 files in a 0700 folder) |
| `data/setup/` | wizard state, generated secrets (`secrets.json`, 0600) and rendered env files: the values behind every `secret://name` |
| `data/tfstate/docker.tfstate` | OpenTofu state (contains secrets) |
| `data/fleet-repo/` | the fleet git repo (`fleet.yaml`, `cells/<id>/cell.yaml`, scopes, steering); no secret values |
| `data/policy/` | signed policy output for the cell gateways |
| `data/stage/` | copy of `deploy/` and sources, re-created at every container start (not precious) |
| `data/backups/` | where nightly DB dumps go (section 7) |
| `artex-src/` | the ARTEX source (yours; ARTREKHA only reads it) |

Docker named volumes (Postgres data, Tyk redis) live under `/volume1/@docker/volumes`, **not** in
`ARTREKHA_HOME`, the same way ARTEX keeps its Postgres in a named volume: back them up with the dumps in
section 7.

## 5. Fleet > Changes (version control)

When the wizard writes its configuration it commits `fleet.yaml` and `cells/<cellId>/cell.yaml` to the
fleet repo as "Initial fleet from setup wizard" (author `setup-wizard`). No secrets: every secret is a
`secret://name` reference, and commits that look like secrets are refused. After setup, open **Fleet >
Changes** in the console to see pending edits, history, approvals (a different person must approve a
commit), revert, and the optional GitLab mirror (set the remote URL and a `write_repository` token).
If git is missing the step logs "fleet repo not updated" and setup continues.

## 6. The nf_tables preflight (read this before buying hardware advice)

Before any cell is deployed, preflight starts a throwaway container with `NET_ADMIN` and runs
`nft list tables`. Cell firewalls need this. **Many Synology kernels do not ship `nf_tables`** (they use
iptables only). If the check fails, the wizard blocks cell deployment: it never deploys an uncontained
cell. Options:

1. A DSM version/model whose kernel has `nf_tables` (check `lsmod | grep nf_tables` or `sudo modprobe nf_tables`
   over SSH; an `nft` package installed on the NAS does not help, the kernel module must exist).
2. Run the cells on a separate Linux host that supports nftables and point the console's Docker
   endpoint there; the NAS keeps the console, the fleet repo and backups.
3. Do not proceed on this NAS.

The preflight also fails if the probe container cannot download `nftables` (the NAS needs Internet access to
the Alpine mirror), and if a planned host port collides with 80/443/5000/5001.

### Hosts managed by NixOS

On a NixOS-managed host the module must match this compose file: `DOCKER_BUILDKIT` and `COMPOSE_DOCKER_CLI_BUILD` set to `"1"` (the same switch as `ARTREKHA_PROXY_BUILDKIT`) and the proxy's `GRPC`/`SESSION` set to `1`, before the wizard's ARTEX build step. The ARTEX Dockerfile needs BuildKit and cannot build under the classic builder. When a Vault Agent sidecar renders LiteLLM's upstream key into a RAM `tmpfs` volume, set `ARTREKHA_VAULT_SECRETS_VOLUME` on `artrekha` (without mounting the secret volume into `artrekha` itself) so only the deployed shared `litellm` container mounts it.

## 7. Backups

* **Hyper Backup**: back up `/volume1/docker/artrekha` (`data/`, `keys/`, `artex-src/` and `.env`). Stop nothing; the data
  root is plain files. Include the shared folder `docker` and the container configuration if you want
  Container Manager projects.
* **Nightly DB dumps** (Postgres lives in named volumes, so dump it). Control Panel > Task Scheduler >
  User-defined script, daily, run as root:

```sh
d=/volume1/docker/artrekha/data/backups; mkdir -p "$d"; ts=$(date +%Y%m%d)
docker exec artrekha-shared-litellm-db-1 pg_dump -U litellm litellm | gzip > "$d/litellm-$ts.sql.gz"
docker exec artex-cell-01-artex-db-1 pg_dump -U artex artex | gzip > "$d/artex-cell-01-$ts.sql.gz"
find "$d" -name '*.sql.gz' -mtime +14 -delete
```

Container names come from the compose project names (`artrekha-shared`, `artex-<cellId>`); confirm with
`docker ps --format '{{.Names}}' | grep db`. Add one line per cell. Restore: `gunzip -c file | docker exec -i
<db-container> psql -U <user> <db>`. A restore test is still on the to-do list (`TASKS.md`).

## 8. Upgrades and rollback

Upgrade the console:

```sh
cd /volume1/docker/artrekha/repo && git pull        # or copy the new repo version
cd deploy/synology
sudo docker compose build --pull
sudo docker compose up -d
```

`data/` and `keys/` are untouched; the console re-stages `data/stage/` from the new image at start. Pin an exact
version by building with a tag: `ARTREKHA_TAG=2026-11-29 docker compose build` then `up -d`, and keep the
previous tag. **Rollback**: set `ARTREKHA_TAG` to the previous tag in `.env` and run `docker compose up -d`
(the previous image must still exist locally or in the registry). For the fleet itself, rollback means
applying an earlier approved commit of the fleet repo (Fleet > Changes), never hand-editing containers.
Before any upgrade: take a Hyper Backup snapshot, and run the DB dump script once.

Later, when GitLab CI pushes images to `gitlab.example.lan:5050/example/artrekha`, drop `build:` use and
`docker compose pull` instead; the `image:` name is already that registry path.

## 9. Start over

In the console: Accounts > **Delete all data** (admin, password, type ARTREKHA). The console stores a request
and restarts; at start it backs everything up to `<data>/backups/<time>/` (verified), deletes the data but keeps
`stage/`, `tfstate/` (the Terraform state of the deployed fleet) and the keys volume, prints a new setup token and
runs the wizard again. Backups can be restored from the same panel. Without the console (or in token auth mode):
`tools/reset-artrekha-data.sh --data-dir <host data path>` (or `tools/Reset-ArtrekhaData.ps1`) writes the same
request; restart the container to apply it. `--list`, `--restore <backup>` and `--cancel` do the rest; the scripts
never delete files or stop processes themselves. Running fleet containers are not removed: destroy them from a new
setup (the Terraform state is kept), or remove the `artrekha-shared` and `artex-<cellId>` compose projects.

## 10. Threat model: what the console can do to the NAS

> BuildKit (default) enables the proxy's `GRPC` and `SESSION` endpoints so images can build; this widens the proxy slightly (BuildKit can read the build context files it is given and run build steps in the engine). Set `ARTREKHA_PROXY_BUILDKIT=0` once images are built if you want them closed again.

Plainly: **the ARTREKHA console, and anyone who controls it, is root-equivalent on the NAS.** The compose file
lowers the blast radius, it does not remove this.

What the console can do through `docker-socket-proxy`:

* `POST /containers/create` + `start` are allowed (compose needs them). A container can be created with a bind
  mount of `/`, `--privileged`, or the host PID/network namespace. That is root on DSM: read `/etc/shadow`,
  every shared folder, other apps' data, install a persistence cron job. The proxy cannot filter on the request
  body, so it cannot stop this. **Do not read the proxy as a sandbox.**
* `EXEC` lets it run commands inside any container on the NAS, not just the fleet's. It is needed by these
  wizard steps only: `register-cell`, `artex-bootstrap`, `pin-key`, `verify`, `verify-steering` (they run
  `fleet-tool`, `nft`, `sha256sum`, `python3` and `curl` inside the shared/cell containers, which has no other
  mechanism). It is on by default so the wizard works. **After the wizard is COMPLETE set `ARTREKHA_PROXY_EXEC=0`
  in `.env` and run `docker compose up -d`**; day-2 plan/apply does not exec. Re-enable it to run the wizard again.
* Images and build: it can pull and build arbitrary images, which then run with the privileges above.

What is mitigated (not eliminated):

* The proxy has no published port and sits on an internal-only network shared with the console alone; the LAN
  cannot reach it. Its capabilities are dropped (`cap_drop: ALL`) and it runs with `no-new-privileges`
  (verified working on a Linux Docker host). Its root filesystem is writable on purpose: the image entrypoint generates
  `haproxy.cfg` at startup, so `read_only: true` crash-loops it.
* The console container itself runs non-root with `cap_drop: ALL`, no `docker.sock`, and no host mounts except the
  `/app/data`, `/app/keys` and the ARTEX source (read-only).
* **ARTREKHA refuses to ask for the dangerous specs.** Before any fleet `plan`/`apply`, and for every `docker run`
  or `docker create` it issues, `server/src/setup/containerGuard.ts` rejects host bind mounts outside an allowlist
  (`ARTREKHA_HOME/data`, the staged fleet files, the ARTEX source path), `privileged: true`, and `pid`/`network`/`ipc`
  host. The step fails with `REFUSED:` lines. This guards against a bad or tampered fleet file, a mistaken wizard
  answer, and a compromised repo change. It does **not** protect against someone who already has the console's
  network position and talks to the proxy directly, or who can run code in the console container: they can call
  `POST /containers/create` themselves.

Recommendations:

1. Run the console as a **dedicated DSM user** that is not an administrator, owns only `/volume1/docker/artrekha`,
   and has no access to other shared folders. (Docker itself is still root; this limits what the console's own
   files and credentials expose.)
2. Put the fleet on a **dedicated volume** (or a separate NAS/VM running Docker) so a container that mounts `/volume1`
   cannot see your personal data. Hyper Backup that volume separately.
3. Keep the console off the internet, use HTTPS (section 3a), and treat console accounts (admin, approver) like NAS
   admin credentials. Back up `keys/` and `data/setup/` and rotate what they hold.
4. Prefer a separate Docker host for the cells if the NAS holds anything you cannot lose (section 6 option 2): the
   console then holds a remote-engine credential for that host only.
5. Set `ARTREKHA_PROXY_EXEC=0` once setup is complete.

## Not yet verified on a real NAS

No Docker engine was available while writing this; the compose file is YAML-validated and the console
logic is tested, but these need a first run to confirm: compose/buildx BuildKit path through the proxy
(`BUILD=1`, `GRPC=1`, `SESSION=1`, `DOCKER_BUILDKIT=1`), `docker compose exec` through the proxy (`EXEC=1`), `user:` with your NAS ids, and `sh` as the OpenTofu local-exec shell.

## First-run smoke test

After the first `docker compose up`, walk [SMOKE-TEST.md](SMOKE-TEST.md) on the NAS: it lists the checks that could not run on the development workstation (Docker build/run and the bash scripts).
