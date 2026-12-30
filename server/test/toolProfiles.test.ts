import test from "node:test";
import assert from "node:assert/strict";
import {
  TOOL_PROFILES,
  DEFAULT_TOOL_PROFILES,
  GO_TLS_FINGERPRINT,
  getProfile,
  allProfiles,
  serializeProfile,
  rotateUa,
  isDefaultUa,
  isInteractshDomain,
  profileConstraints,
} from "../src/engine/toolProfiles.js";

test("every egress-routed tool has a profile", () => {
  const egressTools = ["nmap", "nuclei", "bbot", "spiderfoot", "curl", "httpx", "ffuf", "gobuster"];
  for (const tool of egressTools) {
    assert.ok(getProfile(tool), `missing profile for ${tool}`);
  }
});

test("profiles have required fields", () => {
  for (const p of allProfiles()) {
    assert.ok(p.tool, "tool name");
    assert.ok(p.uaPattern instanceof RegExp, `${p.tool} uaPattern`);
    assert.ok(p.detectionSignatures.length > 0, `${p.tool} has detection signatures`);
    assert.ok(p.stealthRate.rps > 0, `${p.tool} stealth rps > 0`);
    assert.ok(p.stealthRate.concurrency > 0, `${p.tool} stealth concurrency > 0`);
  }
});

test("isDefaultUa detects known tool UAs", () => {
  assert.deepStrictEqual(isDefaultUa("Nuclei - Open-source project (github.com/projectdiscovery/nuclei)"), { match: true, tool: "nuclei" });
  assert.deepStrictEqual(isDefaultUa("gobuster/3.6"), { match: true, tool: "gobuster" });
  assert.deepStrictEqual(isDefaultUa("curl/8.11.1"), { match: true, tool: "curl" });
  assert.deepStrictEqual(isDefaultUa("Fuzz Faster U Fool v2.1.0"), { match: true, tool: "ffuf" });
  assert.deepStrictEqual(isDefaultUa("Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)"), { match: true, tool: "nmap" });
  assert.deepStrictEqual(isDefaultUa("SpiderFoot"), { match: true, tool: "spiderfoot" });
  assert.deepStrictEqual(isDefaultUa("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0"), { match: false });
});

test("rotateUa returns a browser UA for tools with stealth pools", () => {
  const ua = rotateUa("nmap");
  assert.ok(ua.startsWith("Mozilla/5.0"), `expected browser UA, got: ${ua}`);
  assert.ok(!isDefaultUa(ua).match, "rotated UA should not match any tool default");
});

test("rotateUa returns empty string for tools without stealth pool", () => {
  assert.strictEqual(rotateUa("masscan"), "");
});

test("isInteractshDomain matches public interactsh domains", () => {
  assert.ok(isInteractshDomain("oast.pro"));
  assert.ok(isInteractshDomain("random-subdomain.oast.live"));
  assert.ok(isInteractshDomain("deep.nested.oast.fun"));
  assert.ok(!isInteractshDomain("example.com"));
  assert.ok(!isInteractshDomain("oast.example.com"));
});

test("profileConstraints returns non-empty string for tools with defaults to override", () => {
  const nmapC = profileConstraints("nmap");
  assert.ok(nmapC && nmapC.includes("User-Agent"), "nmap constraints mention UA");
  const nucleiC = profileConstraints("nuclei");
  assert.ok(nucleiC && nucleiC.includes("interactsh"), "nuclei constraints mention interactsh");
  assert.strictEqual(profileConstraints("nonexistent"), null);
});

test("nuclei profile lists all six public interactsh domains", () => {
  const p = getProfile("nuclei")!;
  assert.strictEqual(p.interactshDomains!.length, 6);
  assert.ok(p.interactshDomains!.includes("oast.pro"));
  assert.ok(p.interactshDomains!.includes("oast.me"));
});

test("all profiles have at least two detection signatures", () => {
  for (const p of allProfiles()) {
    assert.ok(p.detectionSignatures.length >= 2, `${p.tool} needs >= 2 detection signatures, has ${p.detectionSignatures.length}`);
  }
});

test("C2/tunneling/post-exploitation tools have profiles", () => {
  const tools = ["chisel", "sliver", "hydra", "impacket", "frpc", "socat"];
  for (const tool of tools) {
    const p = getProfile(tool);
    assert.ok(p, `missing profile for ${tool}`);
    assert.ok(p!.uaPattern instanceof RegExp, `${tool} uaPattern`);
    assert.ok(p!.detectionSignatures.length >= 2, `${tool} has >= 2 detection signatures`);
    assert.ok(p!.stealthRate.rps > 0, `${tool} stealth rps > 0`);
  }
});

test("sliver profile documents JARM and self-signed cert indicators", () => {
  const p = getProfile("sliver")!;
  assert.ok(p.detectionSignatures.some(s => s.includes("JARM")), "sliver mentions JARM fingerprint");
  assert.ok(p.detectionSignatures.some(s => s.includes("CN=localhost")), "sliver mentions CN=localhost cert");
  assert.ok(p.defaultUa === null, "sliver has no well-known default UA");
});

test("chisel profile documents WebSocket and Go TLS indicators", () => {
  const p = getProfile("chisel")!;
  assert.ok(p.detectionSignatures.some(s => s.includes("WebSocket")), "chisel mentions WebSocket upgrade");
  assert.ok(p.detectionSignatures.some(s => s.includes("Go TLS")), "chisel mentions Go TLS fingerprint");
});

test("hydra profile documents brute-force cadence", () => {
  const p = getProfile("hydra")!;
  assert.ok(p.defaultRate!.concurrency === 16, "hydra default 16 parallel tasks");
  assert.ok(p.stealthRate.concurrency <= 2, "hydra stealth concurrency <= 2");
  assert.ok(p.detectionSignatures.some(s => s.includes("machine-speed")), "hydra mentions machine-speed cadence");
});

test("impacket profile documents SMB/NTLM detection signatures", () => {
  const p = getProfile("impacket")!;
  assert.ok(p.detectionSignatures.some(s => s.includes("SMB")), "impacket mentions SMB");
  assert.ok(p.detectionSignatures.some(s => s.includes("psexec")), "impacket mentions psexec");
  assert.ok(p.detectionSignatures.some(s => s.includes("secretsdump")), "impacket mentions secretsdump");
});

test("GO_TLS_FINGERPRINT documents variability and verification method", () => {
  assert.ok(GO_TLS_FINGERPRINT.includes("varies by Go version"), "mentions version variability");
  assert.ok(GO_TLS_FINGERPRINT.includes("tls.peet.ws"), "mentions verification method");
  assert.ok(!GO_TLS_FINGERPRINT.match(/[0-9a-f]{32}/), "does not contain a static hash (unverifiable)");
});

test("rotateUa returns browser UA for sliver (has stealth pool)", () => {
  const ua = rotateUa("sliver");
  assert.ok(ua.startsWith("Mozilla/5.0"), `expected browser UA, got: ${ua}`);
});

test("rotateUa returns empty for tunneling tools without pool", () => {
  assert.strictEqual(rotateUa("chisel"), "");
  assert.strictEqual(rotateUa("socat"), "");
  assert.strictEqual(rotateUa("frpc"), "");
  assert.strictEqual(rotateUa("subfinder"), "");
});

test("all 28 ARTEX and auxiliary tools have complete profiles", () => {
  const expected = [
    "nmap", "nuclei", "httpx", "ffuf", "gobuster", "masscan", "bbot", "spiderfoot", "curl",
    "chisel", "sliver", "hydra", "impacket", "frpc", "socat",
    "sqlmap", "subfinder", "katana", "dalfox", "playwright",
    "naabu", "dirsearch", "fscan", "ligolo-ng", "netexec", "kerbrute", "evil-winrm", "cloudflared",
  ];
  assert.strictEqual(allProfiles().length, expected.length);
  assert.strictEqual(DEFAULT_TOOL_PROFILES.length, expected.length);
  for (const tool of expected) {
    assert.ok(getProfile(tool), `missing profile for ${tool}`);
  }
});

test("newly researched AOF tools (naabu, dirsearch, fscan, ligolo-ng, netexec, kerbrute, evil-winrm, cloudflared)", () => {
  assert.deepStrictEqual(isDefaultUa("dirsearch"), { match: true, tool: "dirsearch" });
  assert.strictEqual(getProfile("fscan")!.defaultRate!.concurrency, 600);
  assert.ok(getProfile("fscan")!.stealthRate.concurrency <= 5);
  assert.ok(getProfile("ligolo-ng")!.detectionSignatures.some(s => s.includes("11601")));
  assert.ok(getProfile("kerbrute")!.detectionSignatures.some(s => s.includes("KRB5-AS-REQ")));
  assert.ok(getProfile("cloudflared")!.detectionSignatures.some(s => s.includes("cloudflareaccess.com")));
  assert.strictEqual(rotateUa("dirsearch").startsWith("Mozilla/5.0"), true);
});

test("isDefaultUa detects sqlmap, dalfox, and headless playwright UAs", () => {
  assert.deepStrictEqual(isDefaultUa("sqlmap/1.9.9#stable (https://sqlmap.org)"), { match: true, tool: "sqlmap" });
  assert.deepStrictEqual(isDefaultUa("Mozilla/5.0 (compatible; Dalfox)"), { match: true, tool: "dalfox" });
  assert.deepStrictEqual(
    isDefaultUa("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/131.0.0.0 Safari/537.36"),
    { match: true, tool: "playwright" }
  );
});

test("sliver profile includes primary-source HTTP C2 and mTLS JARM details", () => {
  const p = getProfile("sliver")!;
  assert.ok(p.detectionSignatures.some(s => s.includes("SESSIONID")));
  assert.ok(p.detectionSignatures.some(s => s.includes("4c1b01")));
});

test("serializeProfile produces JSON-safe DTO with constraintText", () => {
  const dto = serializeProfile(TOOL_PROFILES.sqlmap);
  assert.strictEqual(dto.tool, "sqlmap");
  assert.strictEqual(typeof dto.uaPattern, "string");
  assert.ok(dto.constraintText && dto.constraintText.includes("--random-agent"));
});
