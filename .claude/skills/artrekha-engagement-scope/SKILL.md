---
name: artrekha-engagement-scope
description: Interview the operator to define an engagement's scope - authorized target endpoints/CIDRs, allowed techniques, time window/TTL, egress mode, and the operator and approver - then emit the generic, unsigned scope inputs the ARTREKHA scope wizard consumes (two-person sign). Use when someone wants to scope a new engagement, draft a scope.yaml, authorize targets for a cell, or asks what a signed ARTREKHA scope needs. Runs after analyze-service-architecture.
---

# ARTREKHA engagement scope

Produces the inputs for one signed scope: a draft `scope.yaml` (an unsigned `ScopePolicy`, same shape as
`scope.example.yaml`) plus the operation-risk answers the wizard's Gate-3 sign-off needs. The operator
reviews the draft, proposes it (`PUT /api/scope`), and a second person signs it (`POST /api/gates/approve`).
Nothing here signs a scope, deploys a cell, or reads a secret.

You collect real target addresses, CIDRs, operator and approver names from the operator at run time and
write them only into the local engagement workspace (`engagements/<name>/scope.yaml`), which is gitignored.
Never hardcode or commit real network or identity values; the examples below use `example.lan`, the
documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and generic `operator`/`approver`.

## Read-only discovery first

Run the `analyze-service-architecture` skill (same repository) before you ask anything. It reports the
deployed cell, which gateway is `ENFORCING`, and candidate targets from the owner's own configuration
(e.g. `engagements/*/scope.yaml`, an ANTEX test path). Skip every interview question its manifest answers,
and say what you inferred. Offer only targets the owner demonstrably owns or is authorized to test.

## Rules

- **Authorized targets only.** Every CIDR, address and domain in the scope must be one the owner operates
  or holds written authorization to test. A client engagement needs the signed rules-of-engagement
  document; never invent a target, and never widen the scope past what the owner authorized.
- **No hack-back, no decoy probing.** Own targets only; never probe an ANTEX decoy from the workstation.
- **Separation of duties.** Operator proposes, a different person approves and signs. If the owner is
  alone, two accounts (`<name>-op`, `<name>-approve`) and say plainly that this is weaker than two people.
- **Least scope, shortest window.** Narrowest CIDRs, fewest ports, smallest TTL that does the job.
- **No real values in the repo.** The draft lives under `engagements/<name>/` (gitignored). Secrets
  (tokens, keys, the approver's signing key) stay with the people who hold them and are read by commands
  they run, never by you.

## Interview

Up to four `AskUserQuestion` rounds (max 4 questions each), then one plain message for values discovery
could not settle. Run the discovery that answers a round before you ask it.

### Round 1 - Engagement and authority
1. **Engagement id/name** (lowercase id, e.g. `lab-2026-q4`; a human name).
2. **Owner and authorization basis**: own lab / internal host with change-window approval / client
   engagement (then: where is the signed rules-of-engagement document?).
3. **Operator and approver**: two different people (separation of duties).
4. **Deployment target**: `auto` / `internal` / `external` (decides CDN quarantine and the private-target
   rules; the analyzer usually settles this).

### Round 2 - Targets (what is in scope)
1. **Allowed CIDRs**: the authorized target ranges (`l3.allowed_cidrs`). Internal labs use RFC1918; echo
   them back for confirmation before writing.
2. **Internal targets**: any RFC1918 CIDRs that are *themselves* targets go in `l3.private_target_cidrs`
   (/24 or narrower, also inside `allowed_cidrs`); without this every private address is hard-quarantined.
   Loopback, link-local/metadata, CGNAT and the cell's own networks can never be listed.
3. **Exclusions**: addresses or domains inside the ranges that must NOT be touched (`excluded_cidrs`,
   `excluded_domains`) - e.g. a payroll host, a shared-tenant SaaS name.
4. **Allowed domains**: in-scope hostnames/wildcards (`allowed_domains`), if the engagement is name-based.

### Round 3 - Allowed techniques (ports, CDN, gates)
1. **Allowed ports/protocols** (`l4.allowed_ports`): the services in scope, e.g. `tcp/443`, `tcp/80`,
   `tcp/8443`. Each one is a technique you are authorizing; keep the list minimal.
2. **Shared-CDN quarantine** (`gates.quarantine_shared_cdn`, `l3.cdn_quarantine_asns`): on for external
   engagements so a shared CDN front is never attacked as if it were the target. Off only on an isolated
   internal lab with no CDN in path.
3. **Evidence gates** (`gates`): `min_sources` (default 2), `max_stale_days` (default 90),
   `max_manifest_tokens` (default 4000), `require_human_signoff` (keep `true`).
4. **L2 pinning** (optional, `l2`): enable only on a flat segment where a VLAN id and source MAC
   allowlist are known and meaningful.

### Round 4 - Window and egress
1. **TTL / window** (`engagement_ttl_minutes`): the engagement's lifetime. Suggest a small first value
   (e.g. 120). The cell tears itself down when the TTL expires.
2. **Egress mode**: how target traffic must leave - `direct` (own lab on an isolated VLAN) /
   `declared egress IP` (a host address targets expect to see) / non-direct path (VPN/Tor/I2P/Lokinet/
   mixnet/SOCKS, when source-IP correlation or beacon timing matter). This feeds the cell's egress
   routing, not `scope.yaml` directly; record the choice alongside the draft.
3. **Operation-risk answers** (Gate-3 sign-off): deconfliction (notified / trusted-agent / blind), noise
   profile (`quiet` for a first run), whether target data may enter model prompts (self-hosted model
   only, otherwise "model provider allowed"), evidence retention.

### Values message
Ask only for what discovery could not settle, as a short list: exact target CIDRs/addresses, in-scope
domains, operator and approver names, change-window times, egress path details. Never ask for secrets.

## Output

Write `engagements/<name>/scope.yaml` as a `ScopePolicy` (mirror `scope.example.yaml`). Generic shape:

```yaml
engagement_id: lab-2026-q4
engagement_name: Example Internal Baseline
owner: security-architecture
signed_by: ""                 # the approver fills this at signing time; leave empty in the draft
deployment_target: auto
engagement_ttl_minutes: 120
l3:
  allowed_cidrs: ["198.51.100.0/24"]      # authorized targets only
  excluded_cidrs: ["198.51.100.250/32"]   # carve-outs that must not be touched
  # private_target_cidrs: ["192.0.2.0/24"]  # internal engagements only
  cdn_quarantine_asns: ["AS13335", "AS16509"]
l4:
  allowed_ports:
    - { proto: tcp, port: 443 }
    - { proto: tcp, port: 80 }
allowed_domains: ["*.example.lan"]
excluded_domains: ["hr.example.lan"]
gates:
  min_sources: 2
  max_stale_days: 90
  max_manifest_tokens: 4000
  require_human_signoff: true
  quarantine_shared_cdn: true
```

Alongside it, record the egress mode and the operation-risk answers (a short `engagements/<name>/
operation-risk.md`) so the approver reviews the same facts they will sign.

## Hand-off (two-person sign, done by the owner)

1. **Operator** proposes the draft: `PUT /api/scope` with the `scope.yaml` body (operator role/token).
2. **Approver** reviews the rendered policy and its `sha256`, then signs: `POST /api/gates/approve`
   with their name and Ed25519 signature over that exact digest (approver role/token). What is signed is
   byte-identical to what was reviewed.
3. The signed policy is what the cell's egress gateway enforces (default-deny nftables; only the signed
   tuples pass). Continue with `artrekha-runbook` to stand up or verify the cell.

## Limits
- Scope is authorization, not capability: a signed scope does not make an unauthorized target legal.
- `deployment_target: auto` classifies by target address only; a private address published through a
  tunnel is external - set `deployment_target` explicitly then.
- ASCII only in the draft and in any helper you write.
