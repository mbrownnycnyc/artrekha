# First-run smoke test on the Synology NAS (ARTREKHA)

Run this once on the NAS after the first `docker compose up`. These are the checks that could not
run on the development workstation (no Docker engine there, and bash was never executed there).
Every step says what you should see; stop at the first mismatch and keep the output.

Shell: SSH into DSM as an admin user, then `sudo -i` (bash). PowerShell forms are given where a
Windows client is used.

## Gates: run these first (about 15 minutes). Any failure is a stop, not a workaround

These are the things most likely to make ARTREKHA cells unusable on a NAS. Run them over SSH as an admin
user (`sudo -i`) before deploying anything.

| Gate | Command | Pass | If it fails |
|------|---------|------|-------------|
| G1 engine | `docker version --format '{{.Server.Version}}'` and `docker compose version` | Engine 24+ (Container Manager ships 24.0.2); Compose 2.24+ (install the compose plugin if the NAS has v1 only). | Update Container Manager, or run the fleet on another Docker host. |
| G2 nftables | `docker run --rm --cap-add NET_ADMIN alpine:3 sh -c 'apk add -q nftables && nft list tables && echo NFT_OK'` | Prints `NFT_OK` (an empty table list is fine). | **The cell gateway enforces scope with nftables. If this fails the NAS kernel cannot contain a cell: do not deploy cells there** (ARTREKHA console and ANTEX can still run). Report the exact error and `uname -r`. |
| G3 BuildKit | `docker buildx version && docker build --help \| head -3` | buildx prints a version. | The console image installs buildx itself; this only checks the NAS CLI. If BuildKit through the proxy fails later, set `ARTREKHA_PROXY_BUILDKIT=0` (the ARTEX image then cannot build, see README). |
| G4 ARTEX build | `docker build -t artex-probe /volume1/docker/artrekha/artex-src` | Image builds (10-30 min; needs about 4 GB free RAM and 15 GB free disk for Go + Next.js). | Capture the failing step. On ARM or low-RAM models, build the image elsewhere and `docker load` it. |
| G5 ports | `ss -ltn \| grep -E ':(8790\|8950\|8088\|6379\|2121\|2222\|8931) '` (empty is good) | Empty. | Move the clashing service's port in its `.env`; avoid DSM's 80/443/5000/5001. |

Things to know before you start:
- The ARTEX UI and each cell's control plane are published on `127.0.0.1` of the NAS only. Reach them from your PC with an SSH tunnel: `ssh -L 8787:127.0.0.1:<ARTEX_UI_PORT> <user>@<nas>` (the ports are in the cell env the wizard writes), then browse `http://127.0.0.1:8787`.
- The wizard's steps pull images from Docker Hub and the OpenTofu provider registry: the NAS needs outbound internet during setup.
- Everything lives under `/volume1/docker/artrekha/` (data, fleet repo, tfstate, secrets). Hyper Backup that folder.

## Step-by-step

| # | Do | Expect |
|---|----|--------|
| 1 | `mkdir -p /volume1/docker/artrekha/data /volume1/docker/artrekha/keys /volume1/docker/artrekha/artex-src && chown -R 1026:100 /volume1/docker/artrekha && chmod 700 /volume1/docker/artrekha/keys` | Directories exist; data owned by ARTREKHA_UID:GID (`id <dsm-user>` gives yours). |
| 2 | Copy the ARTEX source to `/volume1/docker/artrekha/artex-src` and the ARTREKHA repo to `/volume1/docker/artrekha/src`; `cd /volume1/docker/artrekha/src/deploy/synology && cp .env.example .env` | Both trees present; `.env` present. |
| 3 | `docker compose config -q && echo CONFIG_OK` | `CONFIG_OK`. |
| 4 | `docker compose build` | Target `console` builds (node 22 alpine + docker CLI + compose plugin + OpenTofu + git). |
| 5 | `docker compose run --rm --entrypoint sh artrekha -c 'docker version --format {{.Server.Version}}; docker compose version; tofu version \| head -1; git --version'` | Engine version via the socket proxy, compose >= 2.24, OpenTofu 1.12.x, git. |
| 6 | `docker compose up -d && docker compose ps` | `docker-socket-proxy` and `artrekha` both `healthy`. If the proxy will not start, read `docker compose logs docker-socket-proxy`. `cap_drop: ALL`, `no-new-privileges` and the `wget` healthcheck are verified on a Linux Docker host; the proxy deliberately has a writable root filesystem (its entrypoint generates `haproxy.cfg`), so do not add `read_only`. |
| 7 | `docker compose logs artrekha \| grep 'ARTREKHA setup token'` | One line `ARTREKHA setup token: <token>`; also in `<DATA_DIR>/setup-token` (the wizard Unlock step shows the exact path). |
| 8 | Browser: `http://<nas-ip>:8790` | The setup wizard (no MOCK toggle). Enter the token. |
| 9 | Wizard: Preflight | All green, including "Containment kernel support (nft list tables with NET_ADMIN)". If that check fails the NAS kernel lacks nf_tables: cell deployment stays blocked by design - stop and report. |
| 10 | Wizard: Write config | Fleet > Changes later shows commit "Initial fleet from setup wizard"; `git -C /volume1/docker/artrekha/data/fleet-repo log --oneline` agrees; `grep -rE 'sk-\|glpat-\|PRIVATE KEY' /volume1/docker/artrekha/data/fleet-repo --exclude-dir=.git` prints nothing. |
| 11 | Wizard: build images, init, plan (read the plan), apply, register cell, ARTEX bootstrap, wait lockdown, pin key, verify, verify steering | Each step's "expect" text matches; `docker ps --format '{{.Names}}'` lists the shared services and the `artex-cell-01` containers. |
| 12 | After COMPLETE: create the first admin on the login card (token field shown off-loopback), then an operator and an approver under System > Accounts | Sign-in works; Fleet home shows cell-01. |
| 13 | Set `ARTREKHA_PROXY_EXEC=0` in `.env`; `docker compose up -d` | Console stays healthy; day-2 plan/apply still work. |
| 14 | `docker compose restart artrekha` | No wizard on reload; accounts, fleet repo and tfstate (`data/tfstate/`) persist. |
| 15 | `bash tools/reset-artrekha-data.sh --help`; `bash deploy/fleet/new-fleet-cell.sh --help` | Help prints (the bash twins were only parsed on the workstation, never executed). |
| 16 | Optional TLS: `cert.pem` + `key.pem` in `/volume1/docker/artrekha/certs`, uncomment the certs mount and `ARTREKHA_TLS_*`, `docker compose up -d` | `https://<nas-ip>:8790` serves the console; healthcheck stays healthy. |

Report back: the output of any failed step plus `docker compose logs --tail 80 artrekha` and the
wizard step log (Setup > step > Logs).
