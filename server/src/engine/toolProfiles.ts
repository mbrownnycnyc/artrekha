// Tool profiles: per-tool detection signatures and stealth configuration.
// Each profile documents what makes a tool detectable at the network level
// and provides countermeasure configuration the executor should apply.
// ANTEX mirrors these signatures as detection rules (platform/src/edge/classifier.ts).

export interface ToolProfile {
  tool: string;
  defaultUa: string | null;
  uaPattern: RegExp;
  interactshDomains?: string[];
  defaultRate: { rps: number; concurrency: number } | null;
  stealthRate: { rps: number; concurrency: number };
  detectionSignatures: string[];
  stealthUaPool: string[];
  flags: Record<string, string>;
  notes: string;
}

const BROWSER_UAS: string[] = [
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:133.0) Gecko/20100101 Firefox/133.0",
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
];

export const TOOL_PROFILES: Record<string, ToolProfile> = {
  nmap: {
    tool: "nmap",
    defaultUa: "Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)",
    uaPattern: /nmap/i,
    defaultRate: null,
    stealthRate: { rps: 5, concurrency: 1 },
    detectionSignatures: [
      "UA contains 'Nmap Scripting Engine' or 'nmap.org'",
      "SYN scan: TCP window 1024, MSS 1460 on SYN packets (no SACK/timestamps)",
      "Version probes: NULL probe (empty payload), then sequential service probes from nmap-service-probes",
      "Default -T3 timing: 0.5s RTT timeout, parallelism capped at min(OS limit, 256)",
      "Scan pattern: ports tried in nmap's pseudo-random order (not sequential) but deterministic per target",
      "NSE scripts send distinctive payloads (HTTP title grab, SSL cert grab, SMB version)",
    ],
    stealthUaPool: BROWSER_UAS,
    flags: {
      "--script-args": "http.useragent='<rotated>'",
      "-T": "2",
      "--scan-delay": "500ms",
      "--max-retries": "1",
      "--data-length": "24",
    },
    notes: "nmap's TCP SYN scan fingerprint (window 1024, no TCP options beyond MSS) is detectable by IDS/IPS regardless of timing. Use --data-length to pad packets. For HTTP scripts, rotate the UA via --script-args http.useragent.",
  },
  nuclei: {
    tool: "nuclei",
    defaultUa: "Nuclei - Open-source project (github.com/projectdiscovery/nuclei)",
    uaPattern: /nuclei/i,
    interactshDomains: ["oast.pro", "oast.live", "oast.site", "oast.online", "oast.fun", "oast.me"],
    defaultRate: { rps: 150, concurrency: 25 },
    stealthRate: { rps: 10, concurrency: 3 },
    detectionSignatures: [
      "UA contains 'Nuclei' and 'projectdiscovery'",
      "Interactsh callback domains: oast.pro, oast.live, oast.site, oast.online, oast.fun, oast.me",
      "Callback URL pattern: random-subdomain.oast.{tld} in request bodies and headers",
      "Template-driven: same probe payload repeated across hosts with identical structure",
      "Default rate 150 req/s creates obvious traffic burst",
      "Go net/http TLS fingerprint (JA3/JA4): distinctive cipher suite ordering",
    ],
    stealthUaPool: BROWSER_UAS,
    flags: {
      "-header": "'User-Agent: <rotated>'",
      "-rl": "10",
      "-c": "3",
      "-ni": "",
      "-iserver": "<self-hosted-interactsh>",
    },
    notes: "nuclei's biggest fingerprint is the interactsh callback domain. Self-host interactsh (-iserver) or disable OOB testing (-ni). The Go TLS fingerprint is shared with httpx, ffuf, and gobuster; use -tls-impersonate if available.",
  },
  httpx: {
    tool: "httpx",
    defaultUa: null,
    uaPattern: /httpx/i,
    defaultRate: { rps: 150, concurrency: 50 },
    stealthRate: { rps: 15, concurrency: 5 },
    detectionSignatures: [
      "Random UA enabled by default, but older versions used 'httpx - Open-source project (github.com/projectdiscovery/httpx)'",
      "Go net/http TLS fingerprint (JA3/JA4): cipher suite order differs from browsers",
      "Probes both HTTP and HTTPS for every host (fallback pattern)",
      "HEAD then GET pattern for status-code probing",
      "Sends requests with minimal headers (no Accept-Language, no Accept-Encoding in some modes)",
    ],
    stealthUaPool: BROWSER_UAS,
    flags: {
      "-random-agent": "",
      "-rl": "15",
      "-threads": "5",
      "-tls-impersonate": "",
    },
    notes: "httpx randomizes UA by default since v1.3+. Main fingerprint is the Go TLS stack. Use -tls-impersonate for JA3 randomization.",
  },
  ffuf: {
    tool: "ffuf",
    defaultUa: "Fuzz Faster U Fool v2.1.0",
    uaPattern: /fuzz\s*faster|ffuf/i,
    defaultRate: { rps: 0, concurrency: 40 },
    stealthRate: { rps: 20, concurrency: 5 },
    detectionSignatures: [
      "UA contains 'Fuzz Faster U Fool' with version string",
      "40 concurrent threads by default: massive parallel connection spike",
      "Sequential wordlist-driven paths: /admin, /api, /backup, etc. in dictionary order",
      "Go net/http TLS fingerprint",
      "Uniform response-time distribution (no human think-time variance)",
      "Many 404/403 responses in rapid succession",
    ],
    stealthUaPool: BROWSER_UAS,
    flags: {
      "-H": "'User-Agent: <rotated>'",
      "-t": "5",
      "-p": "0.5-2.0",
      "-rate": "20",
    },
    notes: "ffuf's default 40-thread burst is the loudest signal. Use -p for random delay between requests and -rate to cap throughput. The UA is a dead giveaway if not overridden.",
  },
  gobuster: {
    tool: "gobuster",
    defaultUa: "gobuster/3.6",
    uaPattern: /gobuster/i,
    defaultRate: { rps: 0, concurrency: 10 },
    stealthRate: { rps: 10, concurrency: 3 },
    detectionSignatures: [
      "UA contains 'gobuster/' with version",
      "10 concurrent threads by default",
      "Sequential directory/file enumeration from wordlist",
      "Go net/http TLS fingerprint",
      "High 404 rate from directory brute-forcing",
    ],
    stealthUaPool: BROWSER_UAS,
    flags: {
      "-a": "'<rotated>'",
      "-t": "3",
      "--delay": "500ms",
    },
    notes: "gobuster is quieter than ffuf by default (10 threads vs 40) but the UA and 404 burst are still obvious.",
  },
  masscan: {
    tool: "masscan",
    defaultUa: null,
    uaPattern: /masscan/i,
    defaultRate: { rps: 100, concurrency: 1 },
    stealthRate: { rps: 50, concurrency: 1 },
    detectionSignatures: [
      "SYN packets: TCP window 1024, distinctive TCP options (MSS 1460 only, no SACK/WS/TS)",
      "Source port randomization pattern differs from OS TCP stack",
      "Default rate: 100 packets/second (configurable, often set much higher)",
      "Scans targets in randomized order across the entire range simultaneously",
      "No TCP handshake completion: SYN-only by default",
      "Banner grabs use custom TCP stack, not OS stack",
    ],
    stealthUaPool: [],
    flags: {
      "--rate": "50",
      "--retries": "0",
      "--source-port": "61000",
    },
    notes: "masscan's custom TCP stack has a distinctive fingerprint (window 1024, minimal TCP options) that IDS can match regardless of rate. For stealthy port scanning, nmap with --data-length is less fingerprintable at low rates.",
  },
  bbot: {
    tool: "bbot",
    defaultUa: null,
    uaPattern: /bbot/i,
    defaultRate: { rps: 0, concurrency: 25 },
    stealthRate: { rps: 10, concurrency: 5 },
    detectionSignatures: [
      "Python httpx/aiohttp underneath: Python TLS fingerprint",
      "DNS enumeration: burst of subdomain resolution queries",
      "Module-driven: each module has its own request pattern",
      "Interactsh integration for OOB testing (same domains as nuclei)",
    ],
    stealthUaPool: BROWSER_UAS,
    flags: {
      "-c": "modules.httpx.threads=5",
    },
    notes: "bbot's Python TLS fingerprint differs from both Go tools and browsers. Its modular design means detection varies by which modules are active.",
  },
  spiderfoot: {
    tool: "spiderfoot",
    defaultUa: "SpiderFoot",
    uaPattern: /spiderfoot/i,
    defaultRate: { rps: 0, concurrency: 10 },
    stealthRate: { rps: 5, concurrency: 3 },
    detectionSignatures: [
      "UA contains 'SpiderFoot'",
      "OSINT API queries to multiple services (Shodan, VirusTotal, etc.) from same source IP",
      "DNS enumeration pattern: systematic subdomain queries",
      "Python requests library TLS fingerprint",
    ],
    stealthUaPool: BROWSER_UAS,
    flags: {},
    notes: "SpiderFoot is primarily an OSINT tool. Its biggest fingerprint is the UA and the pattern of API queries to multiple OSINT services from the same IP.",
  },
  curl: {
    tool: "curl",
    defaultUa: "curl/8.11.1",
    uaPattern: /^curl\//,
    defaultRate: null,
    stealthRate: { rps: 5, concurrency: 1 },
    detectionSignatures: [
      "UA contains 'curl/' with version",
      "Minimal HTTP headers: no Accept-Language, no Cookie, no Referer by default",
      "TLS fingerprint: libcurl/OpenSSL cipher suite order differs from browsers",
      "Single request pattern (no parallelism unless scripted)",
    ],
    stealthUaPool: BROWSER_UAS,
    flags: {
      "-A": "'<rotated>'",
      "-H": "'Accept-Language: en-US,en;q=0.9'",
    },
    notes: "curl is ubiquitous and its UA is well-known. Override with -A. The TLS fingerprint is harder to mask (requires --ciphers override or curl-impersonate).",
  },
  chisel: {
    tool: "chisel",
    defaultUa: null,
    uaPattern: /chisel/i,
    defaultRate: null,
    stealthRate: { rps: 1, concurrency: 1 },
    detectionSignatures: [
      "WebSocket upgrade on non-standard ports (default: 8080)",
      "Go TLS fingerprint: no GREASE values, fixed cipher ordering (varies by Go version)",
      "Persistent single TCP connection with chunked transfer or WebSocket frames",
      "Identifiable keep-alive timing pattern on WebSocket sessions",
      "Process command-line arguments consistent with chisel client/server (Elastic detection rule)",
    ],
    stealthUaPool: [],
    flags: {},
    notes: "Chisel tunnels are detectable by the WebSocket upgrade pattern on non-standard ports and the Go TLS fingerprint. Use HTTPS with a valid certificate and standard ports (443) to blend with legitimate WebSocket traffic. EDRs (Elastic, etc.) have process-level detection rules.",
  },
  sliver: {
    tool: "sliver",
    defaultUa: null,
    uaPattern: /sliver/i,
    defaultRate: null,
    stealthRate: { rps: 1, concurrency: 1 },
    detectionSignatures: [
      "mTLS: self-signed certificate with CN=localhost and US-city-name subject fields",
      "JARM fingerprint: mTLS listener (port 8888) ends in 4c1b01; HTTPS prefixes 3fd3fd/21d21d/29d29d",
      "HTTP C2: catch-all route /{rpath:.*}, SESSIONID cookie (32-hex), digit-only nonce params/segments, uniform beacon interval",
      "DNS C2: TXT record queries with base64-encoded subdomains to operator-controlled domain",
      "Default non-standard ports: TCP 8888 (mTLS/HTTP C2), UDP 51820 (WireGuard), TCP 31337",
      "Go TLS fingerprint: no GREASE values, fixed cipher ordering (varies by Go version)",
    ],
    stealthUaPool: BROWSER_UAS,
    flags: {},
    notes: "Verified from BishopFox/sliver server/c2/http.go: HTTP C2 uses catch-all routing with SESSIONID cookie (32-hex) and digit-only nonces, and randomized Apache/nginx Server headers when configured. Biggest network fingerprints are CN=localhost mTLS certs and JARM hashes (4c1b01 suffix on port 8888, 3fd3fd/21d21d/29d29d HTTPS prefixes).",
  },
  hydra: {
    tool: "hydra",
    defaultUa: null,
    uaPattern: /hydra/i,
    defaultRate: { rps: 16, concurrency: 16 },
    stealthRate: { rps: 2, concurrency: 2 },
    detectionSignatures: [
      "Rapid sequential authentication attempts from single source IP",
      "Default 16 parallel tasks: 16 concurrent TCP connections to same port",
      "Credential pairs tried in predictable dictionary order",
      "No delay between attempts: machine-speed login cadence",
      "Protocol-specific: SSH banner grabbing before brute-force, HTTP form POST flood",
    ],
    stealthUaPool: [],
    flags: {
      "-t": "2",
      "-W": "3",
      "-c": "5",
    },
    notes: "Hydra's default 16-task parallelism and zero delay between attempts is trivially detected by any rate-limiting or account-lockout mechanism. Use -t 2 -W 3 (wait 3s between attempts) and -c 5 (wait per connection). Most account lockout policies trigger at 3-5 failures.",
  },
  impacket: {
    tool: "impacket",
    defaultUa: null,
    uaPattern: /impacket/i,
    defaultRate: null,
    stealthRate: { rps: 2, concurrency: 1 },
    detectionSignatures: [
      "SMB: Python SMB implementation has distinctive dialect negotiation (impacket's own SMB stack, not OS)",
      "NTLM: authentication exchange timing differs from Windows SSPI",
      "DCE/RPC: impacket's RPC bind/alter context patterns differ from Windows",
      "psexec: creates service 'RemComSvc' or random 8-char service name, writes to ADMIN$ share",
      "smbexec: creates temporary service, echoes command output to C$ share file",
      "wmiexec: WMI process create via DCOM, output redirected to ADMIN$ share",
      "secretsdump: sequential DRSUAPI DsGetNCChanges requests for NTDS replication",
    ],
    stealthUaPool: [],
    flags: {},
    notes: "Impacket's Python SMB/NTLM implementation produces network artifacts that differ from native Windows authentication. EDR products signature-match impacket's service creation patterns (psexec, smbexec). secretsdump's DC replication traffic is a confirmed-malicious signal in most environments.",
  },
  frpc: {
    tool: "frpc",
    defaultUa: null,
    uaPattern: /frp/i,
    defaultRate: null,
    stealthRate: { rps: 1, concurrency: 1 },
    detectionSignatures: [
      "Default control port: 7000 (server), 7500 (dashboard)",
      "Persistent TCP/KCP/QUIC connection to frps relay server",
      "Go net/http TLS fingerprint when using TLS transport",
      "Dashboard exposed on default port 7500 with basic auth",
      "Traffic pattern: long-lived connection with periodic heartbeat, then burst when tunnel is used",
    ],
    stealthUaPool: [],
    flags: {},
    notes: "FRP's default ports (7000/7500) are well-known scanner targets. Use TLS with custom ports. The Go TLS fingerprint applies to the control channel.",
  },
  socat: {
    tool: "socat",
    defaultUa: null,
    uaPattern: /socat/i,
    defaultRate: null,
    stealthRate: { rps: 1, concurrency: 1 },
    detectionSignatures: [
      "Raw TCP relay: no protocol framing, bidirectional byte stream",
      "Common patterns: STDIO to TCP, TCP-LISTEN to TCP (port forward), PTY to TCP (reverse shell)",
      "Reverse shell: PTY allocation followed by shell process (/bin/sh, /bin/bash) visible in process tree",
      "Listening on non-standard ports with no service banner",
    ],
    stealthUaPool: [],
    flags: {},
    notes: "Socat is a general-purpose relay. Its biggest detection signal is the process tree (socat spawning a shell) and listening on non-standard ports with no service banner.",
  },
  sqlmap: {
    tool: "sqlmap",
    defaultUa: "sqlmap/1.9.9#stable (https://sqlmap.org)",
    uaPattern: /sqlmap/i,
    defaultRate: { rps: 0, concurrency: 1 },
    stealthRate: { rps: 2, concurrency: 1 },
    detectionSignatures: [
      "UA contains 'sqlmap/' with version and sqlmap.org URL",
      "Characteristic SQLi probes: WAITFOR DELAY, PG_SLEEP, CONCAT(0x71...), EXTRACTVALUE, UPDATEXML",
      "Python urllib/http.client TLS fingerprint (no GREASE values)",
      "Sequential parameter fuzzing cadence and elevated HTTP 500 error rate",
    ],
    stealthUaPool: BROWSER_UAS,
    flags: {
      "--random-agent": "",
      "--delay": "1",
      "--threads": "1",
      "--level": "1",
      "--risk": "1",
      "--batch": "",
    },
    notes: "For authorized SQLi verification, keep --level 1 --risk 1 with --delay 1 and --threads 1 to limit target disruption and log noise, and enable --random-agent.",
  },
  subfinder: {
    tool: "subfinder",
    defaultUa: null,
    uaPattern: /subfinder/i,
    defaultRate: { rps: 0, concurrency: 10 },
    stealthRate: { rps: 5, concurrency: 3 },
    detectionSignatures: [
      "Go crypto/tls fingerprint (no GREASE values, fixed cipher ordering)",
      "Passive OSINT API query burst from a single source IP",
      "DNS resolution burst when -active mode is enabled",
      "Automatic update check traffic unless -duc is set",
    ],
    stealthUaPool: [],
    flags: {
      "-rl": "5",
      "-t": "3",
      "-duc": "",
    },
    notes: "Passive subdomain discovery by default; disable update check (-duc) and rate-limit API/DNS calls (-rl 5 -t 3).",
  },
  katana: {
    tool: "katana",
    defaultUa: null,
    uaPattern: /katana/i,
    defaultRate: { rps: 150, concurrency: 10 },
    stealthRate: { rps: 10, concurrency: 3 },
    detectionSignatures: [
      "Go crypto/tls fingerprint (no GREASE) in standard HTTP mode",
      "Minimal HTTP headers without browser Accept-Language or Sec-CH-UA",
      "HeadlessChrome UA when -hl headless mode is enabled",
      "Systematic breadth/depth crawl cadence (robots.txt/sitemap.xml followed by rapid link extraction)",
    ],
    stealthUaPool: BROWSER_UAS,
    flags: {
      "-rl": "10",
      "-c": "3",
      "-d": "3",
      "-H": "'User-Agent: <rotated>'",
      "-duc": "",
    },
    notes: "Cap crawl depth (-d 3) and concurrency (-c 3, -rl 10); set a realistic User-Agent and disable update checks (-duc).",
  },
  dalfox: {
    tool: "dalfox",
    defaultUa: "Mozilla/5.0 (compatible; Dalfox)",
    uaPattern: /dalfox/i,
    interactshDomains: ["oast.pro", "oast.live", "oast.site", "oast.online", "oast.fun", "oast.me"],
    defaultRate: { rps: 0, concurrency: 100 },
    stealthRate: { rps: 5, concurrency: 3 },
    detectionSignatures: [
      "UA contains 'Dalfox'",
      "Default 100-worker concurrency spike creates high request burst",
      "Characteristic XSS canary/reflection probes (dalfox, alert(1), <svg/onload=)",
      "Go crypto/tls fingerprint (no GREASE values)",
      "Blind XSS OOB callback URLs (interactsh/oast domains)",
    ],
    stealthUaPool: BROWSER_UAS,
    flags: {
      "-w": "3",
      "--delay": "500",
      "--user-agent": "'<rotated>'",
      "--silence": "",
    },
    notes: "Default 100 workers is extremely noisy; cap workers to 3 (-w 3) with 500ms delay (--delay 500) and rotate User-Agent.",
  },
  playwright: {
    tool: "playwright",
    defaultUa: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/131.0.0.0 Safari/537.36",
    uaPattern: /headlesschrome|playwright/i,
    defaultRate: null,
    stealthRate: { rps: 3, concurrency: 1 },
    detectionSignatures: [
      "HeadlessChrome in User-Agent or Sec-CH-UA client hint header",
      "navigator.webdriver=true automation flag exposed in browser context",
      "Missing or mismatched Accept-Language header in headless defaults",
      "Uniform machine-speed DOM interaction and navigation cadence",
    ],
    stealthUaPool: BROWSER_UAS,
    flags: {
      "--browser": "chromium",
    },
    notes: "Override default HeadlessChrome User-Agent and viewport, and pace browser navigations to avoid automated burst patterns.",
  },
  naabu: {
    tool: "naabu",
    defaultUa: null,
    uaPattern: /naabu/i,
    defaultRate: { rps: 1000, concurrency: 25 },
    stealthRate: { rps: 50, concurrency: 5 },
    detectionSignatures: [
      "SYN packet burst at default 1000 packets/sec rate",
      "Go crypto/tls fingerprint during service/HTTP probe phase (no GREASE)",
      "Automatic update check requests unless -duc is set",
    ],
    stealthUaPool: [],
    flags: {
      "-rate": "50",
      "-c": "5",
      "-duc": "",
    },
    notes: "Cap packet rate (-rate 50 -c 5) and disable update checks (-duc) to prevent gateway saturation during port discovery.",
  },
  dirsearch: {
    tool: "dirsearch",
    defaultUa: "dirsearch",
    uaPattern: /dirsearch/i,
    defaultRate: { rps: 0, concurrency: 25 },
    stealthRate: { rps: 10, concurrency: 3 },
    detectionSignatures: [
      "Default User-Agent or header signature from dirsearch Python client",
      "Python urllib/requests TLS fingerprint (no GREASE values)",
      "High 404/403 rate from rapid sequential dictionary wordlist probing",
    ],
    stealthUaPool: BROWSER_UAS,
    flags: {
      "-t": "3",
      "--max-rate": "10",
      "--random-agent": "",
    },
    notes: "Default 25 threads generate steep 404 bursts; throttle to 3 threads and 10 req/s max rate for authorized path discovery.",
  },
  fscan: {
    tool: "fscan",
    defaultUa: null,
    uaPattern: /fscan/i,
    defaultRate: { rps: 0, concurrency: 600 },
    stealthRate: { rps: 10, concurrency: 5 },
    detectionSignatures: [
      "Extreme default 600-goroutine concurrency spike across ports and SMB/HTTP",
      "Go crypto/tls fingerprint (no GREASE values, fixed cipher ordering)",
      "Simultaneous multi-protocol probe burst (ICMP/TCP/SMB/Web) from single source",
    ],
    stealthUaPool: [],
    flags: {
      "-t": "5",
      "-np": "",
    },
    notes: "fscan's default 600 threads can disrupt internal networks; constrain concurrency (-t 5) and disable ping sweep (-np) when scope-restricted.",
  },
  "ligolo-ng": {
    tool: "ligolo-ng",
    defaultUa: null,
    uaPattern: /ligolo/i,
    defaultRate: null,
    stealthRate: { rps: 1, concurrency: 1 },
    detectionSignatures: [
      "Reverse TLS tunnel connection to default proxy port 11601",
      "Go crypto/tls JA3/JA4 fingerprint without GREASE values",
      "Long-lived asymmetric bidirectional TLS stream carrying TUN frames",
    ],
    stealthUaPool: [],
    flags: {},
    notes: "TUN-based pivoting tunnel; requires explicit operator authorization, scoped routes, and session teardown upon proof completion.",
  },
  netexec: {
    tool: "netexec",
    defaultUa: null,
    uaPattern: /netexec|crackmapexec/i,
    defaultRate: { rps: 0, concurrency: 100 },
    stealthRate: { rps: 2, concurrency: 1 },
    detectionSignatures: [
      "Python Impacket SMB/NTLM dialect negotiation differing from native Windows SSPI",
      "Rapid sequential SMB session setup and share enumeration bursts",
      "Anomalous WinRM (ports 5985/5986) or LDAP query bursts at default 100 threads",
    ],
    stealthUaPool: [],
    flags: {
      "-t": "1",
      "--jitter": "3",
    },
    notes: "Cap threads (-t 1) with jitter (--jitter 3) to avoid account lockouts and noisy domain-controller bursts; require operator approval per target.",
  },
  kerbrute: {
    tool: "kerbrute",
    defaultUa: null,
    uaPattern: /kerbrute/i,
    defaultRate: { rps: 0, concurrency: 10 },
    stealthRate: { rps: 1, concurrency: 1 },
    detectionSignatures: [
      "High-frequency UDP/TCP port 88 KRB5-AS-REQ bursts from non-DC host",
      "Elevated KDC_ERR_C_PRINCIPAL_UNKNOWN (code 6) and KDC_ERR_PREAUTH_FAILED (code 24) telemetry",
      "Sequential dictionary cadence without normal domain workstation traffic",
    ],
    stealthUaPool: [],
    flags: {
      "-t": "1",
      "--delay": "2000",
    },
    notes: "Kerberos spraying risks AD account lockouts; use -t 1 and --delay 2000 with explicit operator lockout-threshold verification.",
  },
  "evil-winrm": {
    tool: "evil-winrm",
    defaultUa: null,
    uaPattern: /evil-winrm|ruby/i,
    defaultRate: null,
    stealthRate: { rps: 2, concurrency: 1 },
    detectionSignatures: [
      "Ruby Net::HTTP header ordering against WinRM ports 5985/5986",
      "Ruby OpenSSL TLS client fingerprint differing from native Windows WinRM/PowerShell",
      "Post-access WinRM SOAP execution cadence and PowerShell artifact creation",
    ],
    stealthUaPool: [],
    flags: {},
    notes: "Remote WinRM shell session; subject to lateral-movement approval and mandatory artifact-ledger tracking for any uploaded scripts.",
  },
  cloudflared: {
    tool: "cloudflared",
    defaultUa: null,
    uaPattern: /cloudflared/i,
    defaultRate: null,
    stealthRate: { rps: 1, concurrency: 1 },
    detectionSignatures: [
      "Go crypto/tls / QUIC outbound connections to *.cloudflareaccess.com or *.argotunnel.com",
      "Persistent outbound tunnel spawned from non-edge internal workload",
      "High-volume asymmetric egress bypassing standard HTTP proxy paths",
    ],
    stealthUaPool: [],
    flags: {},
    notes: "Cloudflare Tunnel client; never deploy persistent tunnels on target hosts without explicit operator authorization and artifact-ledger teardown.",
  },
};

export const DEFAULT_TOOL_PROFILES = Object.keys(TOOL_PROFILES);

export const GO_TLS_FINGERPRINT = "Go tools (nuclei, httpx, ffuf, gobuster, subfinder, katana, dalfox, naabu, fscan, ligolo-ng, cloudflared, chisel, frpc, sliver) built with the standard crypto/tls package produce a distinctive JA3/JA4 fingerprint: no GREASE values, fixed cipher ordering, and omission of browser-specific extensions. The exact hash varies by Go version. Compute against tls.peet.ws or a local capture rather than relying on a static hash.";

export type ToolName = keyof typeof TOOL_PROFILES;

export interface SerializedToolProfile {
  tool: string;
  defaultUa: string | null;
  uaPattern: string;
  interactshDomains?: string[];
  defaultRate: { rps: number; concurrency: number } | null;
  stealthRate: { rps: number; concurrency: number };
  detectionSignatures: string[];
  flags: Record<string, string>;
  notes: string;
  constraintText: string | null;
}

export function serializeProfile(p: ToolProfile): SerializedToolProfile {
  return {
    tool: p.tool,
    defaultUa: p.defaultUa,
    uaPattern: p.uaPattern.source,
    ...(p.interactshDomains ? { interactshDomains: [...p.interactshDomains] } : {}),
    defaultRate: p.defaultRate ? { ...p.defaultRate } : null,
    stealthRate: { ...p.stealthRate },
    detectionSignatures: [...p.detectionSignatures],
    flags: { ...p.flags },
    notes: p.notes,
    constraintText: profileConstraints(p.tool),
  };
}

export function getProfile(tool: string): ToolProfile | undefined {
  return TOOL_PROFILES[tool];
}

export function allProfiles(): ToolProfile[] {
  return Object.values(TOOL_PROFILES);
}

export function rotateUa(tool: string): string {
  const profile = TOOL_PROFILES[tool];
  const pool = profile?.stealthUaPool ?? BROWSER_UAS;
  if (pool.length === 0) return "";
  return pool[Math.floor(Math.random() * pool.length)];
}

export function isDefaultUa(ua: string): { match: boolean; tool?: string } {
  for (const profile of Object.values(TOOL_PROFILES)) {
    if (profile.uaPattern.test(ua)) return { match: true, tool: profile.tool };
    if (profile.defaultUa && ua.includes(profile.defaultUa)) return { match: true, tool: profile.tool };
  }
  return { match: false };
}

export function isInteractshDomain(hostname: string): boolean {
  const domains = TOOL_PROFILES.nuclei.interactshDomains ?? [];
  return domains.some(d => hostname === d || hostname.endsWith(`.${d}`));
}

export function profileConstraints(tool: string): string | null {
  const p = TOOL_PROFILES[tool];
  if (!p) return null;
  const lines: string[] = [];
  if (p.defaultUa) lines.push(`Do not use the default User-Agent ('${p.defaultUa}'); rotate from the stealth UA pool.`);
  if (p.stealthRate.rps > 0) lines.push(`Cap request rate at ${p.stealthRate.rps} req/s with concurrency ${p.stealthRate.concurrency}.`);
  if (p.interactshDomains) lines.push(`Do not use public interactsh domains (${p.interactshDomains.join(", ")}); self-host or disable OOB testing.`);
  for (const [flag, val] of Object.entries(p.flags)) {
    if (val) lines.push(`Use ${flag} ${val}`);
    else lines.push(`Use ${flag}`);
  }
  return lines.length > 0 ? lines.join(" ") : null;
}
