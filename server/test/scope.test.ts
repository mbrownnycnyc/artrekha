import test from "node:test";
import assert from "node:assert/strict";
import {
  domainMatchesRule,
  ipInCidrV4,
  isPrivateOrReservedIp,
  isSharedCdnAsset,
  parseCidrV4,
  parseScopeYaml,
  validateScopePolicy
} from "../src/engine/scope.js";

test("CIDR parser and matcher validates IPv4 boundaries accurately", () => {
  const parsed = parseCidrV4("198.51.100.0/24");
  assert.ok(parsed);
  assert.equal(parsed.prefix, 24);
  assert.equal(ipInCidrV4("198.51.100.1", "198.51.100.0/24"), true);
  assert.equal(ipInCidrV4("198.51.100.254", "198.51.100.0/24"), true);
  assert.equal(ipInCidrV4("198.51.101.1", "198.51.100.0/24"), false);
  assert.equal(ipInCidrV4("203.0.113.127", "203.0.113.0/25"), true);
  assert.equal(ipInCidrV4("203.0.113.128", "203.0.113.0/25"), false);
  assert.equal(parseCidrV4("999.1.1.1/24"), null);
  assert.equal(parseCidrV4("198.51.100.0/33"), null);
});

test("private, loopback, CGNAT, link-local, metadata, and IPv6 ULA are rejected", () => {
  for (const ip of [
    "127.0.0.1",
    "10.0.0.5",
    "172.16.0.1",
    "172.31.255.254",
    "10.10.0.1",
    "100.64.10.10",
    "169.254.169.254",
    "::1",
    "::ffff:169.254.169.254",
    "fc00::1",
    "fd12:3456::1",
    "fe80::1"
  ]) {
    assert.equal(isPrivateOrReservedIp(ip), true, `Expected reserved/private for ${ip}`);
  }

  for (const ip of ["198.51.100.10", "203.0.113.15", "8.8.8.8", "2001:4860:4860::8888"]) {
    assert.equal(isPrivateOrReservedIp(ip), false, `Expected public/routable for ${ip}`);
  }
});

test("domain wildcard matching and CDN detection work reliably", () => {
  assert.equal(domainMatchesRule("api.acme-lab.example", "*.acme-lab.example"), true);
  assert.equal(domainMatchesRule("acme-lab.example", "*.acme-lab.example"), true);
  assert.equal(domainMatchesRule("evilacme-lab.example", "*.acme-lab.example"), false);
  assert.equal(domainMatchesRule("hr-payroll.acme-lab.example", "hr-payroll.acme-lab.example"), true);

  const scope = validateScopePolicy({
    l3: {
      allowed_cidrs: ["198.51.100.0/24"],
      excluded_cidrs: [],
      cdn_quarantine_asns: ["AS13335"]
    },
    l4: { allowed_ports: [{ proto: "tcp", port: 443 }] }
  });
  assert.equal(isSharedCdnAsset(["104.16.132.229"], "AS13335", "Cloudflare, Inc.", scope), true);
  assert.equal(isSharedCdnAsset(["198.51.100.10"], "AS64512", "ACME Lab", scope), false);
});

test("parseScopeYaml rejects invalid MAC or CIDR values", () => {
  assert.throws(() =>
    parseScopeYaml(`
engagement_id: bad
l3:
  allowed_cidrs: ["not-a-cidr"]
l4:
  allowed_ports: []
`)
  );
  assert.throws(() =>
    parseScopeYaml(`
engagement_id: bad-mac
l2:
  enforce_l2: true
  vlan_id: 100
  allowed_src_macs: ["zzzz"]
l3:
  allowed_cidrs: ["198.51.100.0/24"]
l4:
  allowed_ports: []
`)
  );
});
