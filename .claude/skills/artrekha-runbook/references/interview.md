# Interview

Four rounds of `AskUserQuestion` (max 4 questions each), then one plain message asking for the values
that cannot be discovered. Before each round, run the discovery that can answer it
(`discovery.md`) and skip every question it settles; say what you inferred.

## Round 1 - Where it runs

1. **Host kind** (discover first: a NixOS module such as `modules/artrekha.nix`, a Synology
   `deploy/synology/.env`, a root `docker-compose.yml`, or Kubernetes):
    - *Docker host managed by NixOS (module renders the compose file) (Recommended if found)*
    - *Synology NAS, Container Manager or SSH compose*
    - *Other Linux Docker host, compose by hand*
    - *Kubernetes* (frozen target: say so, best effort only)
2. **Is the console already running?** Answer it yourself from `/api/health` and
   `/api/setup/status`. Ask only if nothing answers.
3. **Cell network** (discover `ARTREKHA_CELL_MACVLAN_*` in the console environment):
    - *Cells on a VLAN (macvlan): each cell gets its own LAN address*
    - *Cells on Docker bridges with published ports*
4. **Release**: when the deployed revision is older than the wizard the user wants documented, ask:
    - *Ship the newer wizard first (Recommended when the old one blocks a value the user needs)*
    - *Document what is deployed now*

## Round 2 - Models and fallback

1. **Upstream**: *Anthropic* / *OpenAI* / *OpenAI-compatible (vLLM, Ollama, a LiteLLM proxy)*.
2. **Key source**: *Vault-managed (the console has `ARTREKHA_VAULT_SECRETS_VOLUME`)* (discover it)
   / *typed into the wizard* / *none (server without auth)*.
3. **Private model** (`artex-private`): *not needed (Recommended for own-lab with permissive model)*
   / *yes, self-hosted vLLM* / *yes, Google Colab tunnel* (warn: Google sees call content; Colab
   TOS may be violated; tunnels disconnect after idle periods).
4. **Refusal fallback**: *enable (Recommended for external targets or refusal-prone providers like
   OpenAI/Anthropic)* / *disable (own-lab with permissive model)* / *decide later*. If enabled, ask
   max retries (default 2).
5. **Default ARTEX alias**: *artex-worker (Recommended)* / planner / fast / private.

## Round 3 - First cell and people

1. **Operator and approver**: two different people (separation of duties). If the user is alone,
   two accounts (e.g. `<name>-op`, `<name>-approve`) and say plainly that this is weaker.
2. **SpiderFoot**: *bundled (Recommended)* / *existing server at IP[:port]*.
3. **Budget and TTL**: suggest a small budget (10 USD / 30 days) and 120 minutes for a first cell.
4. **Declared egress IP**: *leave empty (Recommended with macvlan: the cell address is the source)* /
   *an address of the Docker host*.

## Round 4 - Egress routing

1. **Egress paths needed?**: *yes, external target (Recommended when source-IP correlation, beacon
   timing, or traffic fingerprinting are concerns)* / *no, own-lab on isolated VLAN* / *decide later*.
2. **Path types** (if yes): which types are available? *VPN (WireGuard)* / *Tor* / *I2P* /
   *Lokinet (tun or socks)* / *Mixnet (C2 timing decorrelation)* / *SOCKS proxy*. Multiple allowed.
3. **Rotation strategy**: *round-robin* / *timed-rotate* / *failover* / *weighted-random* /
   *single (no rotation)*.
4. **Tool binding preferences**: which tools need non-direct egress? Default: nmap -> VPN/Lokinet
   tun, spiderfoot/bbot -> Tor/I2P, artex -> mixnet (C2), nuclei/httpx/ffuf -> rotation pool,
   curl/* -> direct. The nmap constraint (never SOCKS) is non-negotiable.

## Round 5 - First scope

1. **How far**: *wizard and verified cell only* / *first signed scope against the user's own test
   target (Recommended)* / *a client engagement* (needs the signed rules of engagement document; never
   invent targets).
2. **Target**: discover candidate own-lab targets (e.g. an ANTEX test path, `engagements/*/scope.yaml`).
   Offer them; never offer an address the user does not own.
3. **Operation risk answers**: deconfliction (notified/trusted agent/blind), noise profile (quiet for
   a first run), target data in model prompts (self-hosted only if the model really runs on the
   user's hardware; otherwise "Model provider allowed"), evidence retention.
4. **Next runbook**: whether this hands over to another runbook (e.g. ANTEX RUNBOOK_INTERNAL Phase 6).

## Values message (one message, after round 5)

Ask only for what discovery could not settle, as a short list: host SSH target, console URL if not
resolvable, model id(s), upstream base URL, private model endpoint (if fallback enabled),
operator/approver names, contacts for the operation risk plan, egress path details (VPN provider,
Tor/I2P/Lokinet/mixnet endpoints and health-check targets). Never ask for secrets: keys, tokens and
passwords stay with the user and are read by commands the user runs.
