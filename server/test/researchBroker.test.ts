import test from "node:test";
import assert from "node:assert/strict";
import {
  buildResearchContract,
  checkResearchTargetDataExfil,
  extractProseSnippet,
  isAllowedContentType,
  validateBrokerRequestStructure,
  validateResolvedAddresses
} from "../src/engine/researchBroker.js";

const contract = buildResearchContract({
  maxBytes: 2 * 1024 * 1024,
  timeoutMs: 15000,
  allowDomains: [],
  upstreamBridgeUrl: null
});

test("Argus research broker enforces HTTPS/443, GET/HEAD, zero credentials, and SSRF IP blocks", () => {
  assert.equal(
    validateBrokerRequestStructure({ url: "http://example.com/advisory" }, contract).reasonCode,
    "ARGUS_SCHEME_DENIED"
  );
  assert.equal(
    validateBrokerRequestStructure({ url: "https://example.com:8443/api" }, contract).reasonCode,
    "ARGUS_PORT_DENIED"
  );
  assert.equal(
    validateBrokerRequestStructure({ url: "https://example.com/submit", method: "POST" as never }, contract)
      .reasonCode,
    "ARGUS_METHOD_DENIED"
  );
  assert.equal(
    validateBrokerRequestStructure({ url: "https://user:secret@example.com/" }, contract).reasonCode,
    "ARGUS_CREDENTIALS_DENIED"
  );
  assert.equal(
    validateBrokerRequestStructure({ url: "https://169.254.169.254/latest/meta-data" }, contract).reasonCode,
    "ARGUS_SSRF_PRIVATE_OR_METADATA_IP"
  );
  assert.equal(
    validateBrokerRequestStructure({ url: "https://10.0.0.1/" }, contract).reasonCode,
    "ARGUS_SSRF_PRIVATE_OR_METADATA_IP"
  );
  assert.equal(
    validateBrokerRequestStructure({ url: "https://localhost/admin" }, contract).reasonCode,
    "ARGUS_SSRF_RESERVED_HOST"
  );

  const valid = validateBrokerRequestStructure({ url: "https://cve.org/CVERecord?id=CVE-2025-0001" }, contract);
  assert.equal(valid.ok, true);
});

test("Argus broker blocks DNS rebinding to private/metadata IPs and enforces allowDomains when set", () => {
  assert.equal(validateResolvedAddresses(["169.254.169.254"]).ok, false);
  assert.equal(validateResolvedAddresses(["172.16.1.50"]).ok, false);
  assert.equal(validateResolvedAddresses(["::ffff:127.0.0.1"]).ok, false);
  assert.equal(validateResolvedAddresses(["93.184.216.34"]).ok, true);

  const restricted = buildResearchContract({
    maxBytes: 1024,
    timeoutMs: 5000,
    allowDomains: ["nvd.nist.gov", "*.github.com"],
    upstreamBridgeUrl: null
  });
  assert.equal(
    validateBrokerRequestStructure({ url: "https://api.github.com/advisories" }, restricted).ok,
    true
  );
  assert.equal(
    validateBrokerRequestStructure({ url: "https://unapproved.example.com/" }, restricted).reasonCode,
    "ARGUS_DOMAIN_NOT_ALLOWLISTED"
  );
});

test("Argus content-type filter and HTML prose extractor behave safely", () => {
  assert.equal(isAllowedContentType("text/html; charset=utf-8"), true);
  assert.equal(isAllowedContentType("application/json"), true);
  assert.equal(isAllowedContentType("application/octet-stream"), false);
  assert.equal(isAllowedContentType("application/zip"), false);

  const prose = extractProseSnippet(
    "<html><head><script>alert(1)</script></head><body><nav>Menu</nav><main><h1>Advisory</h1><p>Patch available.</p></main></body></html>",
    "text/html"
  );
  assert.ok(prose.includes("Advisory"));
  assert.ok(prose.includes("Patch available."));
  assert.ok(!prose.includes("alert(1)"));
  assert.ok(!prose.includes("Menu"));
});

test("G2: Argus research broker blocks target-derived data and encoded blobs in research URLs", () => {
  const filter = { hostnames: ["target.corp.example"], ips: ["203.0.113.42"] };

  assert.equal(
    validateBrokerRequestStructure(
      { url: "https://nvd.nist.gov/vuln/search/results?query=target.corp.example" },
      contract,
      filter
    ).reasonCode,
    "ARGUS_TARGET_DATA_EXFIL"
  );
  assert.equal(
    validateBrokerRequestStructure(
      { url: "https://cve.org/search?q=10.10.14.8" },
      contract,
      filter
    ).reasonCode,
    "ARGUS_TARGET_DATA_EXFIL"
  );
  assert.equal(
    checkResearchTargetDataExfil(
      new URL("https://cve.org/search?blob=QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU2Nzg5QUJDREVGRw=="),
      filter
    ).ok,
    false
  );
  assert.equal(
    validateBrokerRequestStructure(
      { url: `https://nvd.nist.gov/vuln/search?q=${"a".repeat(270)}` },
      contract,
      filter
    ).reasonCode,
    "ARGUS_TARGET_DATA_EXFIL"
  );
  assert.equal(
    validateBrokerRequestStructure(
      { url: "https://nvd.nist.gov/vuln/detail/CVE-2024-6387" },
      contract,
      filter
    ).ok,
    true
  );
});
