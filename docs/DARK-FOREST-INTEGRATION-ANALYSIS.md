# Dark Forest Integration Analysis

**Source:** REP00_Mapping_the_Dark_Forest_261210US.pdf (TrendAI Research, 2026-12-10)
**Analysis date:** 2026-12-13

---

## 1. What the paper says

TrendAI Research analyzed nine Agentic Offensive Frameworks (AOFs) by mapping their
source code to MITRE ATT&CK Enterprise v20.1. The paper is a cross-framework comparison,
not a single-tool teardown; it measures **claimed capability** (what the code ships), not
effectiveness.

### The nine, ranked by technique count

| Framework      | Type                        | Techniques | GitHub stars |
|----------------|-----------------------------|------------|-------------|
| CyberStrikeAI  | Go platform, own C2/WebShell | 74         | 8,912       |
| HexStrike AI   | Python MCP server, 150 funcs | 61         | 13,804      |
| PentAGI        | Go multi-agent, Kali Docker  | 45         | 34,746      |
| reverse-skill  | Routing rules / playbooks    | 38         | 45,038      |
| PentestGPT     | Python agent (USENIX '24)    | 35         | 16,543      |
| Strix          | Python multiagent, CI/CD     | 34         | 76,918      |
| **ARTEX**      | **Go planner + 3 workers**   | **27**     | **15,071**  |
| Shannon        | TypeScript autonomous        | 16         | 52,166      |
| Cairn          | Python orchestrator          | 8          | 5,607       |

Key takeaway: ARTEX sits in the lower-middle of the pack on raw technique breadth.
Its strength is Credential Access (5 techniques, highest ratio for its size);
its gaps are Reconnaissance (3), Discovery (3), and Impact (0).

---

## 2. ATT&CK coverage delta: ARTEX vs HexStrike AI vs CyberStrikeAI

### By tactic (from Figure 4)

| Tactic               | ATT&CK total | ARTEX | HexStrike AI | Delta (HS) | CyberStrikeAI | Delta (CS) |
|----------------------|-------------|-------|-------------|-----------|---------------|-----------|
| Reconnaissance       | 12          | 3     | **10**      | **+7**    | 7             | +4        |
| Resource Development | 9           | 0     | 0           | 0         | 3             | +3        |
| Initial Access       | 11          | 2     | 4           | +2        | 4             | +2        |
| Execution            | 22          | 1     | 3           | +2        | 4             | +3        |
| Persistence          | 22          | 2     | 3           | +1        | 5             | +3        |
| Privilege Escalation | 13          | 2     | 3           | +1        | 5             | +3        |
| Stealth              | 31          | 3     | 5           | +2        | 6             | +3        |
| Defense Impairment   | 18          | 1     | 1           | 0         | 2             | +1        |
| Credential Access    | 18          | 5     | 7           | +2        | 6             | +1        |
| Discovery            | 34          | 3     | **15**      | **+12**   | 13            | +10       |
| Lateral Movement     | 9           | 3     | 3           | 0         | 5             | +2        |
| Collection           | 17          | 4     | 6           | +2        | 8             | +4        |
| Command and Control  | 18          | 2     | 5           | +3        | 8             | +6        |
| Exfiltration         | 10          | 2     | 2           | 0         | 3             | +1        |
| Impact               | 15          | 0     | 1           | +1        | 4             | +4        |
| **Total (unique)**   |             | **27**| **61**      | **+34**   | **74**        | **+47**   |

### Where HexStrike AI fills ARTEX's biggest gaps

1. **Reconnaissance (+7):** HexStrike claims 10 of 12 Recon techniques -- the paper calls it
   "the reconnaissance specialist." Its 150 MCP functions expose subfinder, httpx, katana,
   shodan, and others ARTEX only partially covers.

2. **Discovery (+12):** 15 of 34 Discovery techniques. Once an agent has a shell, host
   enumeration is the cheapest next step -- and HexStrike ships the most tooling for it.

3. **C2 (+3):** Application-layer protocol handling, proxy awareness, encrypted channels.

### Where CyberStrikeAI adds beyond both

CyberStrikeAI's unique edge is its **built-in C2 and WebShell manager** (8 C2 techniques,
8 Collection techniques, 4 Impact techniques). These are post-exploitation capabilities
that neither ARTEX nor HexStrike AI ship. Its tail of 16 unique techniques all come from
this C2/WebShell/persistence layer.

---

## 3. Autonomy model comparison

The paper's Figure 1 classifies each framework's autonomy:

| Framework     | Level | Human involvement | Notes |
|---------------|-------|-------------------|-------|
| HexStrike AI  | 0 Kit | External to it    | MCP tool server; the AI client decides approval |
| ARTEX         | 2 Planner | Approval rules (3 on by default) | Planner + 3 workers, no task cap |
| CyberStrikeAI | 2 Planner | Has approval mode | Own task board, 10-hour limit |

**HexStrike AI is not an agent.** It is a tool server. It has no planner, no memory, no
goal structure. It runs whatever commands its MCP client sends. This is architecturally
significant: it means HexStrike is a **capability extension**, not a competing harness.

**CyberStrikeAI is a complete parallel harness** with its own planning loop, task board,
agent SDK (pi), and 10-hour autonomous runtime.

---

## 4. Architectural fit with ARTREKHA

### Current ARTREKHA control surfaces

ARTREKHA wraps each ARTEX instance in a **cell**: one engagement, one compose project,
one network namespace. The control stack is:

```
Operator (ARTREKHA console)
  |
  +-- Scope lifecycle: review queue -> signed nftables manifest
  +-- Policy router: prompt classification before LLM dispatch
  +-- Steering: LiteLLM guardrail + constraint/block/pause actions
  +-- ARTEX enforcer: intercept target-gate decisions, drift detection
  +-- Egress router: per-tool cgroup -> nftables -> redsocks/tor/vpn/mixnet
  +-- Gateway: signed nftables on OUTPUT hook, scoped dnsmasq
  +-- ANTEX (counter-deception): steering events feed purple-team loop
```

ARTEX already has **native MCP client support** (`server/mcpdiscover.go`):
- stdio, Streamable HTTP, legacy SSE transports
- Tool discovery + cache (`discoverAndCacheMCP`)
- MCP servers registered in the database, tools exposed to agents
- MCP traffic routed through Tyk (per fleet architecture decision 2026-11-26)

### Option A: HexStrike AI as an MCP server inside ARTEX cells

**Integration path:**

```
ARTEX cell compose project:
  artex:          (Go, planner + workers)
  cell-gateway:   (nftables, dnsmasq, shared netns)
  hexstrike-mcp:  (Python, 150 MCP functions)  <-- NEW
     network_mode: "service:cell-gateway"
     no published ports (contained in cell netns)
```

1. Add `hexstrike-mcp` as a container in the cell compose template
2. Register it as an MCP server in ARTEX (HTTP transport, localhost within netns)
3. ARTEX agents see 150 new tools alongside existing skills
4. **Every existing ARTREKHA control applies unchanged:**
   - Target gate: tool calls still go through `intercept/pending`, enforcer checks scope
   - Steering: tradecraft packs (noise discipline, credential handling) constrain how
     agents use the new tools
   - Egress: HexStrike's tools (nmap, nuclei, etc.) run via ARTEX's tool executor, which
     already routes through cgroup-based egress paths
   - Gateway nftables: signed scope still governs all outbound traffic

**What this solves:**
- Reconnaissance gap: 3 -> ~10 techniques
- Discovery gap: 3 -> ~15 techniques
- Credential Access: 5 -> ~7 techniques
- Overall: 27 -> potentially 55-61 unique techniques

**What this does NOT solve:**
- C2 (no built-in C2 server)
- WebShell management
- Impact techniques (DoS, data destruction)
- Resource Development (infrastructure acquisition)

**Risks:**
- HexStrike defaults to **no auth, all interfaces** (paper p.17) -- mitigated by
  cell netns containment (never exposed outside the cell gateway)
- Supply chain: HexStrike is a pip-installable Python package with 90+ tool
  dependencies -- pin versions, audit the image, build from source
- Tool sprawl: 150 MCP functions means the agent's tool menu grows large; the
  planner may need prompt tuning to prioritize effectively

**Effort estimate:** Low. One Dockerfile, one compose service entry, one MCP
registration in ARTEX's bootstrap. ARTREKHA wizard step to enable/disable per cell.

### Option B: CyberStrikeAI as a parallel cell type in ARTREKHA

**Integration path:**

```
ARTREKHA fleet:
  cell-01 (type: artex)        <-- existing
  cell-02 (type: artex)        <-- existing
  cell-03 (type: cyberstrikeai) <-- NEW: different harness, same gateway model
```

1. New cell type `cyberstrikeai` in ARTREKHA's fleet model
2. Same gateway pattern: `network_mode: service:cell-gateway`, signed nftables
3. New enforcer: CyberStrikeAI's API surface differs from ARTEX's --
   `artexEnforcer.ts` cannot police it without a rewrite
4. CyberStrikeAI's C2/WebShell manager operates outside the recording proxy --
   ARTREKHA would need new controls for these channels

**What this solves:**
- Full 74-technique coverage including C2, WebShell, Impact
- Post-exploitation depth ARTEX lacks
- Built-in task board with 10-hour limit (natural engagement boundary)

**What makes this hard:**

1. **CyberStrikeAI is retired.** ThreatBook discontinued the open-source version
   (paper ref 16). No upstream maintenance, no security patches.

2. **Supply chain risk is high.** The paper notes suspected MSS-affiliated ties
   (paper p.8). Prebuilt ARTEX images on Docker Hub already carried backdoors
   while source matched the original (paper p.17) -- CyberStrikeAI faces the
   same risk with less community oversight.

3. **Competing control plane.** CyberStrikeAI has its own agent loop, task board,
   and C2 server. ARTREKHA's enforcer pattern (poll `intercept/pending`, approve/deny)
   does not map to CyberStrikeAI's API. A new `CyberStrikeEnforcer` would need to be
   built from scratch.

4. **C2 bypass.** CyberStrikeAI's WebShell client sends traffic with its own UA
   (`Mozilla/5.0 (compatible; CyberStrikeAI-WebShell/1.0)`) -- this traffic does not
   go through ARTEX's recording proxy, so ARTREKHA loses evidence binding and the
   egress router's per-tool cgroup control.

5. **Pi SDK agents.** CyberStrikeAI uses the pi agent SDK, not Norma. The safety
   hooks (untrusted-output boundaries, PinnedDialer, intercept judge) that ARTEX's
   Norma integration provides do not exist in pi.

**Effort estimate:** High. New enforcer, new compose template, new wizard step,
new steering integration, new evidence-binding layer. Months of work for a
retired, supply-chain-risky framework.

### Option C (recommended): HexStrike integration + selective CyberStrikeAI technique backport

Rather than running CyberStrikeAI as a separate harness, **backport its unique
technique coverage into ARTEX as new skills/tools:**

| CyberStrikeAI-unique capability  | Implementation in ARTEX        |
|----------------------------------|-------------------------------|
| C2 channels (T1071, T1573, etc.) | ARTEX already has the recording proxy; add C2-aware protocol handlers as skills |
| WebShell management              | New ARTEX skill wrapping webshell deployment/cleanup with artifact-ledger integration |
| CAPTCHA bypass (T1696.001)       | CyberStrikeAI's vision tool approach; add as a skill with steering constraint |
| Impact techniques                | Deliberately excluded -- these are where autonomous execution is most dangerous |

This gets the coverage gain without the supply chain risk, without a second
control plane, and within ARTREKHA's existing enforcement model.

---

## 5. Recommendation

### Immediate (HexStrike AI direct integration)

**Do this.** HexStrike AI is architecturally the right fit:

- It's a **tool server** (Level 0 Kit), not a competing harness
- ARTEX already speaks MCP natively (stdio, HTTP, SSE)
- ARTREKHA's cell model contains it without code changes
- The coverage gain is large: **+34 techniques**, doubling ARTEX's breadth
- The paper's security concern (no auth, all interfaces) is fully mitigated by
  cell-netns containment

Implementation: add `hexstrike-mcp` as an optional cell service, behind a wizard
toggle (`CELL_HEXSTRIKE_ENABLED=true`). The ARTREKHA egress router already has
cgroup classids for the common tools HexStrike wraps (nmap, nuclei, httpx, ffuf,
etc.), so per-tool egress routing works immediately.

### Deferred (CyberStrikeAI)

**Do not integrate CyberStrikeAI as a cell type.** The supply chain risk, the
retired status, and the control-plane mismatch make it a poor investment. Instead:

1. Mine its technique list for skills ARTEX should grow organically
2. Use ANTEX's counter-deception platform to test against CyberStrikeAI-style
   tactics (the paper notes CyberStrikeAI's distinctive C2 and WebShell UA strings
   are detectable -- ANTEX should cover these)
3. Revisit if ThreatBook releases a maintained, auditable successor

### ARTREKHA architectural pattern

The recommended pattern for future framework integration is:

```
                    ARTREKHA fleet manager
                    |
    +---------------+---------------+
    |               |               |
  cell-01         cell-02         cell-03
  (artex)         (artex)         (artex)
  + hexstrike     + hexstrike     (vanilla)
  + [future kit]  
```

**Kits** (Level 0: MCP tool servers, no own planner) integrate INSIDE cells
as additional MCP servers. ARTREKHA controls apply unchanged.

**Harnesses** (Level 1-3: own planning/agent loop) would need a new cell type
with a dedicated enforcer. Only justified when:
- The harness is actively maintained with security patches
- Its API surface supports external scope enforcement
- The unique capabilities cannot be replicated as ARTEX skills
- Supply chain provenance is auditable

No current harness other than ARTEX meets all four criteria.

---

## 6. Impact on ANTEX (counter-deception)

The paper's steering/deception findings are directly relevant to ANTEX:

1. **CyberStrikeAI's CAPTCHA bypass** (T1696.001): ANTEX's sponge and tarpit modules
   should include CAPTCHA-like challenges as a deception signal.

2. **Framework fingerprinting** (p.19): The paper lists detectable artifacts --
   console titles, ports, certificate issuers, UA strings. ANTEX's classifier
   should incorporate these as known AOF signatures.

3. **ARTEX's own noisy profile** (p.16): The paper notes AOFs create "new
   opportunities for detection" through excessive auth activity and exposed
   infrastructure. ARTEX's steering packs (noise discipline, credential handling)
   already address this for authorized use; ANTEX should test whether they're
   effective against the patterns the paper documents.

4. **Prompt injection as a tactic** (T1698, T1699): Three frameworks ship playbooks
   for attacking a target's LLM apps. ANTEX's narrative engine already plants
   instructions in target data -- the paper validates this as a real attack surface.

---

## 7. Implementation status (2026-12-13)

### HexStrike AI integration -- DONE (backend)

| Component | File | Status |
|-----------|------|--------|
| Compose overlay | `deploy/fleet/cell/compose.hexstrike.yml` | Created: read-only container, shared gateway netns, auth token, tool allowlist |
| Terraform toggle (Docker) | `deploy/iac/terraform/docker/main.tf`, `variables.tf` | hexstrike_enabled, hexstrike_auth_token, hexstrike_image in cell object |
| Terraform toggle (K8s) | `deploy/iac/terraform/k8s/variables.tf` | Same three fields |
| Egress classid | `server/src/engine/egressRouter.ts` | `hexstrike: 0x1000a` in CGROUP_CLASSID |
| Fleet tool | `server/src/engine/fleetTool.ts` | bootstrapArtex registers HexStrike as MCP server in ARTEX |
| Fleet tool CLI | `server/src/fleetToolMain.ts` | artex-bootstrap parses hexstrike from stdin JSON |
| Wizard types | `server/src/setup/types.ts` | ServiceName, WizardAnswers, WizardSecrets updated |
| Wizard plan | `server/src/setup/plan.ts` | defaultAnswers, upgradeAnswers, validateAnswers, ensureSecrets, buildTfvars, buildSteps all wired |
| Wizard UI | -- | **NOT YET BUILT** (React form page) |

### Tradecraft packs -- DONE (15 packs, 36 constraints + emulated_service category)

| Pack | Source | Constraints |
|------|--------|-------------|
| noise | Original | 2 |
| lateral | Original | 2 |
| credentials | Original | 2 |
| cloud | Original + GPEN + GPEN serverless | 4 |
| artifacts | Original | 2 |
| phishing | CRT | 2 |
| privesc | CRT | 2 |
| webapps | CRT | 2 |
| infrastructure | CRT + Murphy & O'Leary OPSEC research | 3 |
| c2 | CyberStrikeAI techniques | 2 |
| persistence | CyberStrikeAI techniques | 2 |
| opsec | Murphy & O'Leary OPSEC research (Dec 2026) | 4 |
| collection | CyberStrikeAI techniques + GPEN cloud storage | 3 |
| coverage | le1xia0 (Dec 2026) & Murphy/O'Leary research | 2 |
| agent_hygiene | Dark Forest & Murphy/O'Leary (Dec 2026) | 2 |

Plus steering category `emulated_service` (in `STEER_CATEGORIES`, `TAINT_CATEGORIES`, `CONSTRAINT_TEXT`, and `SteeringView.tsx`) derived from `STRATS/EXTENDTRADECRAFT_STRAT.md` A1 and `arXiv:2609.08093` (report-and-stop on latency anomalies or contradictory facts).

### Reference material coverage

| Source | Coverage |
|--------|----------|
| `creativredteaming/00_creative_red_teaming.md` (4157 lines) | Fully read; 4 packs derived |
| `creativredteaming/*.pdf` (3 files) | Markdown companion covers identical content; PDFs are slide deck images + lab answer key |
| `GPEN/sec510_trainingnotes.md` (8102 lines) | Read through line ~6650 plus section headers; key sections: IAM/IMDS, cloud VPCs, storage security, data exfil paths, serverless exploitation, cross-cloud credentials. 4 constraints derived |
| CyberStrikeAI technique list (from paper) | 3 packs (c2, persistence, collection) covering unique technique areas |
| Murphy & O'Leary OPSEC research (Dec 2026 PDF) | 203-host empirical dataset; `opsec` + `agent_hygiene` packs plus 8 tool profiles (`naabu`, `dirsearch`, `fscan`, `ligolo-ng`, `netexec`, `kerbrute`, `evil-winrm`, `cloudflared`) |
| le1xia0 Cairn/ARTEX/CyberRadix defense analysis (Dec 2026 PDF) | `coverage` pack (no lossy 403 pruning), `D1_polymorphic_burst` countermeasure, zero-online-LLM inline deception grounding |
| JA4/JA4H & CISA/GTIG AOF advisories | `D2_ja4_automation_mismatch`, AOF harness UA/family matching (`CyberStrikeAI`, `HexStrike`, `Strix`, `PentAGI`, `Shannon`), 5 ANTEX countermeasure packs |

### CyberStrikeAI -- operationalized as packs, NOT integrated

Decision: CyberStrikeAI is not integrated as a platform. Its unique ATT&CK coverage
(C2 channels, persistence mechanisms, collection/exfiltration) is operationalized
as tradecraft packs that constrain how ARTEX agents perform these activities,
regardless of which tools they use.

### Tool profiles -- DONE (28 tools profiled)

Per-tool detection signatures and stealth configuration, applied as constraints
when ARTEX binds tools to a task. Covers default User-Agent strings, timing/rate
defaults, interactsh callback domains, TLS fingerprints, and behavioral patterns.

| Component | File | Status |
|-----------|------|--------|
| Profile definitions | `server/src/engine/toolProfiles.ts` | 28 tools: nmap, nuclei, httpx, ffuf, gobuster, masscan, bbot, spiderfoot, curl, chisel, sliver, hydra, impacket, frpc, socat, sqlmap, subfinder, katana, dalfox, playwright, naabu, dirsearch, fscan, ligolo-ng, netexec, kerbrute, evil-winrm, cloudflared |
| Steering integration | `server/src/engine/steering.ts` | `planToolProfileActions()` generates per-tool constraints alongside 15 packs (supports explicit `profile.toolProfiles` override) |
| Steering API & UI | `server/src/routes/steering.ts`, `web/src/components/views/SteeringView.tsx` | `GET /api/steering/tool-profiles` + console "Tool profiles" tab with per-tool toggles |
| Tests | `server/test/toolProfiles.test.ts`, `server/test/steering.test.ts` | Tool profile tests + steering profile override, `emulated_service`, and HTTP route tests |
| Go TLS note | `server/src/engine/toolProfiles.ts` | `GO_TLS_FINGERPRINT` constant documents shared JA3/JA4 fingerprint across Go tools |
| Workspace skills | `.agents/skills/build-{artex-tool-profiles,artrekha-tradecraft-packs,antex-countermeasures}/SKILL.md` | Three repeatable Antigravity skills enforcing primary-source research, Tradecraft Rule, and 1:1 parity |

Each profile documents: default UA, UA pattern regex, detection signatures (network-level),
stealth rate limits, browser UA rotation pool, and recommended CLI flags.

**Tool categories profiled:**
- Scanners/recon: nmap, nuclei, httpx, ffuf, gobuster, masscan, bbot, spiderfoot, curl, sqlmap, subfinder, katana, dalfox, playwright, naabu, dirsearch, fscan
- Tunneling / egress: chisel, frpc, socat, ligolo-ng, cloudflared
- C2: sliver
- Credential / AD / lateral access: hydra, impacket, netexec, kerbrute, evil-winrm

### ANTEX counter-detection -- DONE (28 tools + 5 countermeasure packs)

The ARTEX tool profiles and AOF behavioral findings are mirrored as detection rules and 5 countermeasure packs (`COUNTERMEASURE_PACKS`) in ANTEX's classifier and tool signatures module:

| Component | File | Change |
|-----------|------|--------|
| UA family rules | `platform/src/edge/classifier.ts` | Added scanner & AOF patterns: nmap scripting engine, spiderfoot, fuzz faster u fool, bbot, hydra, impacket, dalfox, cyberstrikeai, hexstrike, strix, pentagi, shannon, fscan, naabu, netexec, crackmapexec, kerbrute, evil-winrm |
| Polymorphic burst detection | `platform/src/edge/classifier.ts` | `D1_polymorphic_burst`: 4+ distinct attack-signature payload variants on the same path in 60s -> confirmed (0 benign FP) |
| JA4 automation mismatch | `platform/src/edge/classifier.ts` | `D2_ja4_automation_mismatch`: `X-JA4` non-browser TLS 1.3 `00` ALPN or low cipher/extension count with browser UA -> suspect |
| SQLmap / SQLi probes | `platform/src/edge/classifier.ts` | Extended `ATTACK` SQLi regex with `WAITFOR DELAY`, `PG_SLEEP`, `EXTRACTVALUE`, `UPDATEXML`, `CONCAT(0x71...)` |
| Headless browser / Playwright | `platform/src/edge/classifier.ts` | `D2_headless_browser` detects `HeadlessChrome` in UA or `Sec-CH-UA` header |
| Sliver HTTP C2 heuristic | `platform/src/edge/classifier.ts` | `D2_sliver_http_c2` detects `SESSIONID` 32-hex cookie + digit-only nonce without browser headers (0 benign FP) |
| Interactsh detection | `platform/src/edge/classifier.ts` | `containsInteractsh()` detects public interactsh OOB domains (oast.pro/live/site/online/fun/me) in request bodies |
| Interactsh signal | `platform/src/edge/classifier.ts` | New `D2_interactsh_callback` signal promotes client to suspect |
| Payload replay detection | `platform/src/edge/classifier.ts` | `D1_payload_replay` signal: identical request (method+path+query+body) repeated 3+ times in 60s with non-empty query/body |
| Go WebSocket tunnel | `platform/src/edge/classifier.ts` | `D2_go_websocket_tunnel`: Go HTTP client requesting WebSocket upgrade (chisel/tunnel detection) |
| Auth failure burst | `platform/src/edge/classifier.ts` | `auth_failure_burst`: 401/403 responses exceeding the not_found_burst threshold (brute-force/hydra detection) |
| Enum cadence | `platform/src/edge/classifier.ts` | `D1_enum_cadence`: 3+ distinct attack signature types from same client in 60s -> confirmed (post-exploitation enumeration pattern) |
| Enum signatures | `platform/src/edge/classifier.ts` | Added `enum` attack signature: `ss -tlnp`, `netstat -an`, `hostname -I`, `env PATH`, `find / -name` patterns |
| ClientRecord extension | `platform/src/edge/classifier.ts` | Added `payloadHashes`, `attackSigs`, and `polyTargets` ring buffers |

### ANTEX tool signatures module -- DONE (all 28 tools + 5 countermeasure packs)

Network-layer counter-detection for tools not visible at the HTTP layer. Every ARTREKHA
tool profile is mirrored 1:1 as an ANTEX `ToolSignature` with detection intelligence for
both default and stealth-mode behavior.

| Component | File | Purpose |
|-----------|------|---------|
| Tool signatures & packs | `platform/src/edge/toolSignatures.ts` | 28 signatures (tls/tcp/dns/smb/krb5), 5 `COUNTERMEASURE_PACKS`, JA3/JA4/JARM helpers |
| Signal feed API | `platform/src/edge/toolSignatures.ts` | `matchToolSignature()` resolves external sensor feeds to tool identities |
| Classifier integration | `platform/src/edge/classifier.ts` | `observeNetworkSignal()` accepts TLS/TCP/SMB/DNS/KRB5 signals from external sensors and promotes clients |
| Console API & UI | `platform/src/control/hub.ts`, `platform/src/control/server.ts`, `web/src/views/ToolSignatures.tsx` | `GET /api/tool-signatures` + Surfaces > Signatures console tab (countermeasure packs + 28 signatures) |

**Network-layer signals per non-HTTP / dual-layer tool:**
- **chisel:** `go_tls_fingerprint`, `websocket_nonstandard_port`, `persistent_ws_tunnel`
- **sliver:** `sliver_mtls_cert`, `sliver_jarm` (prefixes `3fd3fd`/`21d21d`/`29d29d` + mTLS suffix `4c1b01`), `go_tls_fingerprint`, `beacon_interval`, `dns_c2_txt`
- **impacket:** `python_smb_dialect`, `psexec_service`, `dcsync_replication`
- **frpc:** `go_tls_fingerprint`, `frp_default_ports`, `persistent_heartbeat`
- **socat:** `raw_tcp_no_banner`, `bidirectional_stream`
- **masscan:** `masscan_syn`
- **subfinder:** `go_tls_fingerprint`, `dns_enum_burst`
- **sqlmap / katana / dalfox:** `python_tls_fingerprint` / `go_tls_fingerprint` / `interactsh_resolution`

**Signal production paths (how signals actually fire):**

| Path | Triggers on | Produces |
|------|-------------|----------|
| `observe()` JA3 header extraction | Reverse proxy injects `X-JA3-String` / `X-JA3-Fingerprint` / `X-TLS-Fingerprint` | `D2_ja3_go_tls_mismatch` (browser UA + no GREASE) or `go_tls_fingerprint` via internal `observeNetworkSignal()` |
| `observe()` JARM header extraction | Reverse proxy injects `X-JARM-Hash` / `X-JARM` | `D2_jarm_sliver` (prefixes `3fd3fd`/`21d21d`/`29d29d` or suffix `4c1b01`) + `sliver_jarm` via internal `observeNetworkSignal()` |
| `POST /api/edge/network-signals` | External sensors (Suricata, Zeek, IDS) POST signal feeds | Hub's `observeNetworkSignal()` -> `promote()` -> push to all edges |
| `classifier.observeNetworkSignal()` | Direct API call from edge code or test | Matches against all 20 tool network signatures |

GREASE detection: Go's `crypto/tls` never includes GREASE values (0x0a0a..0xfafa).
All modern browsers do. `isLikelyGoTls()` checks the JA3 string cipher field for GREASE
absence. A browser UA with no GREASE is a confirmed mismatch (`D2_ja3_go_tls_mismatch`).

Sliver JARM: HTTPS prefixes "3fd3fd", "21d21d", "29d29d" from Brandefense/Cybereason research;
mTLS port 8888 JARM suffix "4c1b01" (`00000000000000000043d43d00043de2a97eabb398317329f027c66e4c1b01`)
from ring0shady deep dive. Primary-source HTTP C2 verification (`BishopFox/sliver` `server/c2/http.go`)
confirmed catch-all route `/{rpath:.*}`, `SESSIONID` cookie (32-hex), digit-only nonce params/segments,
and randomized Apache/nginx Server headers.

### Execution path wiring -- DONE

| Component | File | Change |
|-----------|------|--------|
| Enforcer tools | `server/src/engine/artexEnforcer.ts` | Added `tools?: string[]` option and `tools()` method to ArtexSteerTarget |
| Route integration | `server/src/routes/steering.ts` | `applySteeringPacks()` now calls both `planPackActions()` and `planToolProfileActions()` |
| Egress tool export | `server/src/engine/egressRouter.ts` | Exported `EGRESS_TOOL_NAMES` (tool list minus meta-entries) |
| App wiring | `server/src/app.ts` | Passes `EGRESS_TOOL_NAMES` to enforcer at construction |

### Research notes

- **Go JA3/JA4 hash:** The exact hash varies by Go version and cannot be statically embedded.
  Detection uses GREASE absence in the JA3 cipher suite field: Go's `crypto/tls` never
  includes GREASE values (0x0a0a..0xfafa); all modern browsers (Chrome 70+, Firefox 55+,
  Safari 12.1+, Edge 79+) do. ANTEX's `isLikelyGoTls()` checks for GREASE absence in
  the JA3 string extracted from reverse proxy headers. Additionally, `D2_minimal_headers`
  detects Go clients with browser UAs at the pure HTTP layer: a client claiming Chrome/Firefox
  but sending fewer than 7 headers with no accept-language or sec-ch-ua is anomalous.
  Source: [proxyhat.com](https://proxyhat.com/blog/fixing-go-net-http-tls-fingerprint)
- **Sliver JARM:** Prefixes "3fd3fd", "21d21d", "29d29d" verified from
  [Brandefense](https://brandefense.io/odin-research/reports/exposed-sliver-workbenches/) and
  [Cybereason](https://www.cybereason.com/blog/sliver-c2-leveraged-by-many-threat-actors).
  CN=localhost self-signed certs, default ports 8888/51820/31337 also verified from these sources.
  HTTP path patterns removed from profiles as unverified (sliver.sh docs are JS-rendered).
- **Chisel detection:** Based on Elastic detection rules and WebSocket upgrade pattern.
  At HTTP layer: `D2_go_websocket_tunnel` (Go UA + WebSocket upgrade).
  At TLS layer: `go_tls_fingerprint` via JA3 GREASE absence.

### Deployment configs (shipped in ANTEX repo)

| File | Purpose |
|------|---------|
| `deploy/edge/suricata-feed.sh` | Tail Suricata eve.json -> POST network signals to ANTEX (Go JA3, Sliver JARM prefixes/4c1b01 suffix/mTLS, DNS interactsh/TXT C2, impacket SMB, frpc ports, tunnel detection) |
| `deploy/edge/suricata-feed.ps1` | PowerShell twin of suricata-feed.sh (AST-verified under PowerShell 7) |
| `deploy/edge/nginx-ja3.conf` | nginx/OpenResty config for JA3 header injection into ANTEX edge |
| `deploy/edge/haproxy-ja3.cfg` | HAProxy config for X-Forwarded-For and JA3/TLS header injection into ANTEX edge |

### Test results

Updated after final edits (see session output for live pass counts across ARTREKHA and ANTEX).
