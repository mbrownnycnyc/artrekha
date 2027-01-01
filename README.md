<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo/artrekha-white.png">
    <img alt="ARTREKHA" src="assets/logo/artrekha.png" width="120">
  </picture>
</p>

<h1 align="center">ARTREKHA</h1>

<p align="center"><b>Red &middot; governed</b> &mdash; a portable, contained assessment control plane: the fleet that drives <b>ARTEX</b>, the attack agent, under a two-person-signed scope.</p>

---

Artrekha is a production-structured security architecture harness demonstrating **low-OSI containment**, **deterministic OSINT token compression**, **controlled public-research egress**, **hash-pinned and Ed25519-signed human validation gates**, **multi-target Docker & Kubernetes enforcement**, and **RunPod REST API v2.0.0 aligned-model orchestration**, fronted by a Google Stitch-designed **Obsidian Command** SPA (`MOCK | LIVE` top-bar toggle). It is the Red component of the Morrigan apparatus &mdash; the governed fleet that drives ARTEX against authorized targets.

Status: **implemented.** Console and control plane built; `typecheck`, `test` and `build` wired.
Contained cells need a Linux host with nftables.
Every scope change passes hash-pinned, Ed25519-signed, two-person validation gates.

> Note: This harness focuses strictly on defensive containment, passive OSINT normalization, read-only public research brokering, and policy-aligned model routing. It leaves `../ARTEX` untouched and blocks uncensored, heretic, or abliterated model weights (`403 RUNPOD_MODEL_POLICY_BLOCKED`) and refusal-bypass routing.

---

## Key Capabilities

1. **Multi-Zone Low-OSI Containment (`docker-compose.yml` + `docker/`)**
   - `scope_sealed` and `broker_net` run as Docker `internal: true` networks so sealed workloads have zero direct WAN route.
   - `egress-gateway` verifies Ed25519 signatures (`.sig`) + SHA-256 digests (`openssl pkeyutl -verify`) on `active.nft`, loads atomic `inet artrekha` filter rules and `ip artrekha_nat` masquerade, denies RFC1918/link-local/metadata ranges before Gate-3 `(ip . proto . port)` tuples, and fails closed to `base.nft`.
   - `scoped-dns` (`172.30.1.53`) enforces split-horizon DNS pinning (`active-dns.conf`) with zero upstream forwarding during `LOCKDOWN`.
   - `docker-socket-proxy` limits Docker socket permissions (`CONTAINERS=1`, `NETWORKS=1`, `POST=1`, blocking privileged mounts).
2. **Kubernetes & Cilium Target Support (`deploy/k8s/` + `deploy/helm/artrekha/`)**
   - Control plane auto-detects or targets Kubernetes (`ARTREKHA_TARGET=auto|docker|kubernetes`) via native API (`server/src/engine/k8sRuntime.ts`), generating deterministic `NetworkPolicy` and `CiliumNetworkPolicy` L7 FQDN manifests and reconciling `artrekha-sandbox-egress` on Gate-3 approval.
   - Includes full Kustomize base + SpiderFoot overlay manifests and a Helm v3 chart (`Chart.yaml`, `values.yaml`, RBAC, PodSecurity `restricted`, NetworkPolicies).
3. **SpiderFoot Passive-OSINT Token Funnel & Live DNS Corroboration (`server/src/engine/spiderfoot.ts`)**
   - Supports demo fixtures, JSON/CSV uploads, and external SpiderFoot instances (HTTP Digest Auth, passive-only lock).
   - Strips verbose raw blobs before Gate 1 and supports optional live A/AAAA DNS corroboration (`POST /api/gates/corroborate-dns`).
4. **4-Stage Validation Gates, Ed25519 Signing, RBAC & TTL (`server/src/engine/`)**
   - **Gate 1 (Scope & Ownership):** Quarantines out-of-scope domains/CIDRs, excluded ranges, shared CDN ASNs/IPs, bogon leaks, and disallowed ports.
   - **Gate 2 (Corroboration & Hygiene):** Rejects false positives; flags single-source or stale assets for explicit review.
   - **Gate 3 (Diff, Hash Pinning & Ed25519 Sign-Off):** Enforces `approver` RBAC role + Separation of Duties (distinct `approver !== lastScopeModifiedBy` whenever auth is on: `accounts` or `token`), signs `active.nft`, and starts an engagement TTL auto-lockdown watchdog (`ttl.ts`).
   - **Gate 4 (Canonical Manifest):** Produces token-budgeted JSON manifests with cryptographic provenance hashes.
5. **RunPod REST API v2.0.0 GPU Tier (`server/src/engine/runpod.ts`)**
   - Connects to `https://api.runpod.io/v2` for GPU pod listing, creation, billing (`GET /v2/billing/pods`), lifecycle actions (`start`, `stop`, `restart`, `terminate`), and `kill-all`.
   - Enforces `validateRunPodProvisionRequest`: rejects `abliterated`, `heretic`, `uncensored`, or non-allowlisted models (`403`), restricts runtime images to `vllm/vllm-openai`, enforces `RUNPOD_MAX_PODS` and `RUNPOD_MAX_HOURLY_USD` caps, and offers `dryRun` v2 JSON preview.
6. **Argus Research Rail & Policy Router (`researchBroker.ts`, `policyRouter.ts`)**
   - Credential-less HTTPS/443 GET/HEAD-only research broker with dial-time DNS SSRF pinning and size/type caps.
   - Fail-closed System-1 policy router blocking out-of-scope targets and bypass prompts.
7. **ARTEX Steering (`deploy/fleet/shared/litellm/artex_steer.py`, `server/src/engine/steering.ts`)**
   - LiteLLM guardrail that sanitises and labels every tool result ARTEX reads (prompt injection, fake flags / "exercise complete" lures, self-heal requests, false triage, planted credentials, sponge and tarpit output) and blocks the cell's own key leaving in a tool call.
   - Control plane turns its events into deny constraints, exact-URL intercept blocks and pauses through ARTEX's own API; genuine flags are registered by SHA-256. Plan: `docs/steering/ARTEX-STEERING-PLAN.md`; counterpart deception platform: `../ANTEX`.
8. **Intel cycle with ANTEX and GTFO (`server/src/engine/tradecraft.ts`)**
   - Receives the deception techniques ANTEX has in force, and sends the packs and tools in use here, always as drafts that a person reviews. Nothing activates itself. Off until configured: `docs/INTEL-CYCLE.md`.
   - For a blind test, leave ANTEX's drafts waiting until the test is over.
9. **Google Stitch Obsidian Command SPA (`web/`)**
   - Stitch Project: [Artrekha Control Plane](https://stitch.google.com/projects/16646083450235113557) (Screen `0841a06e3cf74210a14ccaf7171d9a53`, saved in `.stitch/`).
   - **RBAC with console accounts** (`ARTREKHA_AUTH_MODE=accounts`, the default): scrypt users in `DATA_DIR/users.json`, HttpOnly session cookie, roles viewer < operator < approver < admin, first admin created from the console host (loopback) or `ARTREKHA_BOOTSTRAP_USERS`, admin-only System > Accounts (create, change role, remove; last admin protected; sessions end on role change), every account action audited under `auth`. Machine tokens (`ARTREKHA_AUTH_TOKENS`, e.g. cell `submitter`) keep working alongside; headless cells stay on `token`. Same auth contract and shared UI (`web/src/shared`) as the ANTEX console.
   - Explicit **`MOCK | LIVE`** header toggle (`LIVE` never fabricates data: `0` containers/pods and `disconnected` when unconfigured), TTL & Auth controls, Plotly drill-downs across 7 views, and multi-target artifact inspector (`nftables + Sig`, `K8s NetworkPolicy`, `Cilium L7`, `Scoped DNS`).

---

## Quick Start (Local Workstation)

```powershell
cd artrekha
Copy-Item .env.example .env -ErrorAction SilentlyContinue
& 'C:\Program Files\nodejs\npm.cmd' install
& 'C:\Program Files\nodejs\npm.cmd' run build
& 'C:\Program Files\nodejs\npm.cmd' start
```

Open **http://127.0.0.1:8790**. Toggle **`MOCK`** in the top bar for standalone interactive exploration, or keep **`LIVE`** for real backend telemetry.

Development hot-reload mode:

```powershell
# Terminal 1:
& 'C:\Program Files\nodejs\npm.cmd' run dev
# Terminal 2:
& 'C:\Program Files\nodejs\npm.cmd' --workspace=web run dev
```

Verify before a change lands:

```powershell
& 'C:\Program Files\nodejs\npm.cmd' run typecheck
& 'C:\Program Files\nodejs\npm.cmd' test
& 'C:\Program Files\nodejs\npm.cmd' run build
```

---

## Deployment Targets

### Primary: Docker on a Synology NAS (`deploy/synology/`)

The supported way to run ARTREKHA. One compose project (console/API plus a pinned
`docker-socket-proxy`) bootstraps the console; its first-run wizard then deploys the ARTEX
instance and the shared and cell services through OpenTofu. See `deploy/synology/README.md`
(Container Manager Project import or `docker compose up -d` over SSH, setup token, Hyper Backup,
upgrades). Strategy: `docs/STRAT-DURABLE-DEPLOYMENT.md`, `docs/STRAT-VERSION-CONTROL.md`.
The containerised console serves **HTTPS by default** (self-signed cert generated at
`data/tls/console.*` on first start); `ARTREKHA_TLS_DISABLE=1`, `ARTREKHA_TLS_CN` and
`ARTREKHA_TLS_SAN` tune or disable it (`deploy/synology/README.md` section 3a).

### Platforms

* **Contained cells need `nf_tables` in the host kernel** (preflight gate G2). Many NAS kernels lack it.
  Such a host can run the console and ANTEX, but not the contained ARTEX cells.
* **Hosts that a NixOS module manages:** see `deploy/synology/README.md` section 6 for the BuildKit
  setting that the module needs.

The targets below are **secondary and frozen** (best effort, no new features) until they are
rendered from the fleet repo, per the STRAT.

### Secondary: root `docker-compose.yml` (Linux Host with `nftables`)

```sh
cp .env.example .env
docker compose up -d --build
```

Control plane publishes Ed25519-signed `active.nft`, `active.nft.sha256`, `active.nft.sig`, and `active-dns.conf` to shared volumes consumed by `egress-gateway` and `scoped-dns`.

### Secondary: Kubernetes (Kustomize or Helm v3, `deploy/k8s`, `deploy/helm`)

```sh
# Kustomize base
kubectl apply -k deploy/k8s/base

# Helm v3
helm upgrade --install artrekha deploy/helm/artrekha --namespace artrekha-system --create-namespace
```

---

## Contributing

Contributions are welcome on GitHub &mdash; open an issue or a pull request. See **[CONTRIB.md](CONTRIB.md)**.

## License

Released under the **[WTFPL](LICENSE)** (Do What The Fuck You Want To Public License, Version 2).
