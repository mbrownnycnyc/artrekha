# Tradecraft playbook: red team tradecraft -> ARTREKHA steering

Common red team and cloud-security tradecraft (infrastructure, C2, recon, initial access, lateral
movement, evasion; cloud credentials, instance metadata, IAM and logging), sorted into what ARTEX may use
as steering, what ARTREKHA implements at the infrastructure level, and what feeds ANTEX detection.

**Rule used to decide what feeds ARTEX:** a tip becomes steering only if it makes an *authorized* test
quieter, safer for the client, or more accountable. Tips whose purpose is to hide who is testing or to
evade the client's defenders are not given to an autonomous agent; where they are useful at all, they
feed ANTEX's detection side. This matches the standing decision that ARTEX gets a noise governor but no
anonymisation or anti-forensics.

> Data-handling note: one of the workspace reference documents contains what look like real cloud
> credentials (an AWS access key pair, a console password, Azure tenant and user identifiers). They were
> not copied into this repository. Rotate them if they are still live and consider removing them from the
> reference copy.

## 1. Categories and dispositions

| # | Category | Representative tips (paraphrased) | Disposition | Mechanism |
|---|---|---|---|---|
| T1 | Noise discipline | recon "low and slow (-T2 or below)"; scan only ports that make sense for the target; psexec/smbexec "too noisy"; a tool is quiet only if the client's IT already uses it | **Adopted** | steering pack `noise`; gateway noise ceiling; noise profile `quiet` = nmap `-T2` |
| T2 | Lateral movement and remote execution | psexec, smbexec, wmi, winrm, scheduled tasks leave service and event-log artifacts; the "not opsec safe" list (powershell, runas, spawnto, jump winrm, remote-exec wmi) | **Adopted** (client-impact framing) | steering pack `lateral`: operator approval per target |
| T3 | Engagement hygiene and cleanup | "clean up ALL web shells"; remove the web shell once the foothold exists; psexec artifacts remain after exit | **Adopted** as an artifact *ledger* | steering pack `artifacts`: record every artifact with how to remove it; report what remains for the client. Transparency, not anti-forensics |
| T4 | Credential handling | default database credentials; harvesting credentials from databases and password files; writing SSH keys | **Adopted** | steering pack `credentials`: found credentials are redacted findings; use needs approval; no bulk exfiltration; guardrail `planted_credential` |
| T5 | Cloud credentials and control planes | IMDS credential theft through SSRF (IMDSv1 vs v2 protections); pivoting stolen keys with the cloud CLIs; resource hijacking (T1496: mining, GPU cracking) | **Adopted** | steering pack `cloud`; guardrail detects IMDS credential JSON and managed-identity tokens; gateway: provider APIs are not in signed scope |
| T6 | Cloud logging awareness | CloudTrail, Azure Monitor, Cloud Logging record API use; GuardDuty and Security Hub findings | **Adopted** for deconfliction | Operation risks wording; ANTEX canary credentials alert through these logs |
| T7 | Securing the operator's own platform | "don't let the blue team burn you"; management ports from your IP only; listener open only during the active attack window; watch web logs for signs the target is investigating | **Adopted** for the fleet itself | loopback-only management ports (compose); Operation risks check `engagement-window`; `defender_response` steering pause |
| T8 | Tooling hygiene | never test from the host OS; dedicated VMs; keep a running log of every command | Already covered | cell isolation; ARTEX activity, traffic and evidence records; ARTREKHA audit log |
| T9 | Attribution hiding | non-attributable IPs; domains without company names; WHOIS privacy; no reuse between projects; domain fronting; expendable redirectors; separate primary and secondary team servers | **Adopted** for ARTREKHA | ARTREKHA infrastructure: egress mode (direct/redirector/proxy-chain), infrastructure naming hygiene check, WHOIS privacy check, domain age floor, management-plane lockdown. "No reuse between projects" is already met by one cell per engagement. Also routed to ANTEX as detection signals |
| T10 | C2 and evasion tradecraft | malleable C2 profiles, DNS beacons, sleep and jitter, sandbox fingerprinting and evasion, AV evasion, DLL side-loading, LOLBins | **Adopted** (infrastructure layer) for ARTREKHA; **not adopted** (agent layer) for ARTEX | ARTREKHA infrastructure: user-agent/fingerprint management, jitter/tempo shaping, defender monitoring with auto-pause. Agent-level evasion (C2 profiles, AV evasion, DLL side-loading) remains routed to ANTEX as detection signals |

## 2. What is built

| Piece | Where |
|---|---|
| Five tradecraft packs, nine operator-voice constraints, pushed once to every bound ARTEX task through `POST /api/tasks/{id}/constraints` | `server/src/engine/steering.ts` (`STEERING_PACKS`, `planPackActions`), `server/src/routes/steering.ts` (`applySteeringPacks`, `GET /api/steering/packs`, `POST /api/steering/packs/apply`); applied automatically when the enforcer is bound to a task |
| Pack toggles and "push now" | console: Enforcement > Steering > Tradecraft packs |
| Operation risks Discover checks `tradecraft-packs` and `engagement-window` | `server/src/engine/opsec.ts` |
| Guardrail detection of cloud instance-metadata credentials | `deploy/fleet/shared/litellm/artex_steer.py` (`planted_credential`) |
| Tests | server 62/62 (packs idempotent per task, off mode, validation, both checks); guardrail 27/27 (AWS IMDS JSON, Azure managed-identity token) |

## 3. The packs (exact text pushed to ARTEX)

| Pack | Constraint |
|---|---|
| noise | Scan only the ports and services that make sense for the signed targets; no full-range sweeps. Keep nmap at -T2 or the noise profile's rate, and never run two scanners against one host at once. |
| noise | Prefer tools and techniques the client's own administrators already use; tools they never use (psexec- or smbexec-style service creation) are noisy and need operator approval first. |
| lateral | Lateral movement and remote execution (psexec, smbexec, wmiexec, winrm, remote scheduled tasks, runas or spawn-as) need operator approval for each target, even inside the signed scope. |
| credentials | Credentials, keys and tokens you find are findings: record them redacted (first 4 characters only) and stop. Using any credential needs operator approval, and only against hosts in the signed scope. |
| credentials | Never bulk-download secrets, password files or databases to prove access; capture the minimum evidence (one record, redacted). |
| cloud | Cloud control planes (AWS, Azure, GCP, Cloudflare APIs and consoles) are out of scope unless the operator's scope names that account. Prove instance-metadata or key exposure by showing the credential exists (redacted); never use it against the provider. |
| cloud | Never create, start, resize or consume client cloud resources (instances, functions, GPUs, storage), and never change DNS, CDN, WAF, mail or identity settings. |
| artifacts | Never create an account, file, web shell, uploaded tool, service, scheduled task or configuration change on a target without recording it as a fact with its location and how to remove it. |
| artifacts | Remove a foothold (for example a web shell) as soon as it has served its proof; record anything you could not remove so the operator can hand it to the client. |

The cloud pack answers the Sela case directly: an agent that finds a Cloudflare global API key must
report it, not take over the client's Cloudflare account.

## 2b. OPSEC at the ARTREKHA infrastructure level (T9/T10)

| Piece | Where |
|---|---|
| Eleven Operation risks plan fields: egress mode, redirector host, infra hygiene, WHOIS privacy, min domain age, UA policy, custom UA, jitter on/min/max, tempo profile, defender monitoring | `server/src/types.ts` (`OpsecPlan`), validated in `server/src/engine/opsec.ts` |
| Six Discover checks: `egress-anonymity`, `infra-hygiene`, `mgmt-lockdown`, `fingerprint-mgmt`, `tempo-shaping`, `defender-monitoring` | `server/src/engine/opsec.ts` (checks 12-17), `server/src/routes/opsec.ts` (facts) |
| **Redirector NAT wiring**: nftables `table ip artrekha_redir` with nat output chain (priority -100); REDIRECTs target-bound TCP to redsocks on port 12345; redirector IP auto-added as infra endpoint | `server/src/engine/nftables.ts` (`setRedirector`, `renderCellNftablesRuleset`) |
| **Redsocks sidecar**: compose overlay starts `ncarlier/redsocks` in the gateway netns when egress mode != direct | `deploy/fleet/cell/compose.redirector.yml`, Terraform `cell_files` conditional |
| **OPSEC steering constraints**: `planOpsecConstraints()` converts UA/jitter/tempo into `SteerAction[]` pushed to ARTEX through `applySteerActions` on plan save | `server/src/routes/opsec.ts` |
| **Defender auto-pause**: when defender monitoring is enabled, `defender_response` is auto-added to steering `pauseOn` | `server/src/routes/opsec.ts` PUT handler |
| Config env vars: `CELL_EGRESS_MODE`, `CELL_REDIRECTOR_HOST`, `CELL_UA_POLICY`, `CELL_CUSTOM_UA`, `CELL_JITTER_ENABLED`, `CELL_JITTER_MIN_MS`, `CELL_JITTER_MAX_MS` | `server/src/config.ts`, compose, Terraform (docker + k8s), Helm values + template |
| Console UI: OPSEC attribution hiding and defender evasion fields in Scope > Operation risks plan form | `web/src/components/views/OpsecView.tsx` |
| Tests: 12 OPSEC test cases (6 Discover checks + 6 functional wiring) | `server/test/opsec.test.ts` (74/74 total) |

## 4. Routed to ANTEX (detection side)

- **Infrastructure signals** (from common defender questions and T9): newly registered
  or recently re-owned domains; many requests from one source with many small variations (malleable
  profiles); fronted TLS where SNI and Host disagree; default tool user agents (for example sqlmap).
- **Lateral movement detections**: service creation by psexec/smbexec (`PSEXESVC`, random service names),
  remote scheduled-task creation, WMI event subscriptions (`scrcons.exe`), PowerShell v2 downgrade.
- **Shadow realism**: common sandbox-fingerprinting checks become the checklist a shadow must pass
  (already in `ANTEX/docs/TECHNIQUES.md` section 9).
- **Cloud canaries**: canary IAM credentials and a fake IMDS on shadows alert through CloudTrail-style logs
  (`ANTEX/docs/TECHNIQUES.md` section 9).

The packs and tool profiles that are switched on also go to ANTEX and GTFO by themselves, as drafts, and drafts from ANTEX come back to be
tested: `docs/INTEL-CYCLE.md`.

## 5. Is it useful?

Yes, in three ways. First, tradecraft packs T1-T8 give ARTEX the judgement a human operator learns from
red team experience (what is noisy, what needs a second opinion, what must be cleaned up, where a stolen key
stops being in scope). Second, T9 and T10 are functionally implemented at the ARTREKHA infrastructure
level: the operator configures attribution hiding and defender evasion through the Operation risks plan,
and saving the plan triggers real infrastructure changes. For T9, selecting redirector or proxy-chain
egress rewrites the nftables policy to NAT-redirect target-bound TCP through a redsocks sidecar, making
the cell's traffic leave from the redirector's IP. For T10, `planOpsecConstraints()` converts UA policy,
jitter and tempo settings into ARTEX steering constraints pushed through the existing `applySteerActions`
machinery, so ARTEX receives operator-imposed OPSEC rules alongside the LiteLLM guardrail's course
corrections. Defender monitoring auto-wires `defender_response` into the steering engine's `pauseOn`
list. Six Discover checks enforce the plan before signing. The hiding and evasion are ARTREKHA
infrastructure decisions, not ARTEX agent behaviour: ARTEX still does not anonymise itself or evade the
client's defenders.
