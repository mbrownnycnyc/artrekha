# Artrekha Architecture

## Multi-Zone Network & Control Topology

The SPA presents interactive Plotly drill-down views across all zones using the Google Stitch **Obsidian Command** design system (`DESIGN.md`) and an explicit **`MOCK | LIVE`** header toggle.

```mermaid
flowchart LR
  subgraph Z1["Zone A: Passive OSINT & Split-Horizon DNS"]
    SF["SpiderFoot (Demo / Upload / External Digest API)"]
    DNS["scoped-dns (:53 active-dns.conf)"]
  end

  subgraph CP["Control Plane & Deterministic Pipeline (:8790)"]
    AUTH["RBAC & SoD Middleware (viewer/operator/approver)"]
    ING["Normalizer & Blob Stripper"]
    G1["Gate 1: Scope / CIDR / CDN / L4"]
    G2["Gate 2: Corroboration / Freshness / FP + Live DNS Check"]
    G3["Gate 3: Multi-Target Diff + Hash Pinning + Ed25519 Sign + TTL"]
    G4["Gate 4: Token-Budgeted Manifest"]
    RTR["Policy-Enforcing System-1 Router"]
    AUTH --> ING --> G1 --> G2 --> G3 --> G4
  end

  subgraph Z3["Zone C: Sealed Workload Tier (Docker internal=true / K8s default-deny)"]
    SBX["sandbox-workload (cap_drop=ALL, read_only)"]
  end

  subgraph GW["Low-OSI Enforcement Boundary (Docker & Kubernetes)"]
    NFT["egress-gateway (inet artrekha + ip artrekha_nat, Ed25519 verified)"]
    K8S["K8s NetworkPolicy + CiliumNetworkPolicy L7 FQDN"]
  end

  subgraph Z2["Zone B: Argus Research Rail (broker_net internal=true)"]
    BRK["research-broker (:8791 HTTPS/443 GET/HEAD only, no creds)"]
  end

  subgraph RP["Aligned GPU Inference Tier (RunPod API v2.0.0)"]
    VLLM["vLLM Aligned Presets (Policy Guard 403 + Hourly Burn Cap)"]
  end

  G3 -- "active.nft + .sig + .sha256" --> NFT
  G3 -- "NetworkPolicy reconcile" --> K8S
  G3 -- "active-dns.conf" --> DNS
  G4 -- "Canonical Manifest" --> SBX
  RTR -- "aligned GPU dispatch" --> VLLM
  SBX -- "scope_sealed" --> NFT
  SBX -- "broker_net (:8791)" --> BRK
  BRK -- "egress_wan (pinned IP, HTTPS/443)" --> WWW["Public Web"]
  NFT -- "egress_wan (approved L3+L4)" --> TGT["Approved Lab Targets"]
  K8S -- "egress (approved CIDR+L4/L7)" --> TGT
```

## Security Invariants

1. **Sealed Workloads Have No Direct WAN Path:** `scope_sealed` and `broker_net` are Docker `internal: true` bridges; in Kubernetes, `artrekha-sandbox-egress` enforces default-deny ingress/egress with explicit DNS/broker/approved-target admissions.
2. **Ed25519-Signed Fail-Closed `nftables`:** `egress-gateway` boots with `base.nft` (`forward` chain `policy drop`, zero targets). Reloads verify both `active.nft.sha256` and the detached `active.nft.sig` via `openssl pkeyutl -verify` plus `nft -c -f` before atomic apply; invalid bundles revert immediately to `base.nft`.
3. **Reserved/Metadata Ranges Denied Prior to Allowlists:** `denied_cidrs` (`0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, multicast/reserved) is evaluated ahead of `@approved_l4_endpoints`.
4. **RBAC, Separation of Duties & Engagement TTL:** When `ARTREKHA_AUTH_MODE=token`, routes enforce minimum `viewer`/`operator`/`approver` roles, require the Gate-3 approver to differ from `lastScopeModifiedBy`, and auto-revert `ENFORCING` rules back to `LOCKDOWN` when engagement TTL expires.
5. **Argus Rail Dial-Time DNS Pinning:** Every hop resolves DNS, checks every returned IPv4/IPv6 address against private/reserved/metadata ranges, and connects directly to the pinned public IP with TLS SNI validation.
6. **RunPod Model & Cost Policy Guard:** Only aligned open-weight presets (`Qwen/Qwen2.5-32B-Instruct`, `Qwen/Qwen2.5-14B-Instruct`, `meta-llama/Llama-3.3-70B-Instruct`, `mistralai/Mistral-Small-24B-Instruct-2501` on `vllm/vllm-openai`) are accepted; abliterated, heretic, uncensored, or over-cap requests fail immediately (`403`/`409`).
