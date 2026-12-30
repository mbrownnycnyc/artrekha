import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { Request } from "express";
import { PolicySigner, writeSignedPolicyBundle } from "../src/engine/signing.js";
import { checkSeparationOfDuties, resolveRequestIdentity } from "../src/engine/auth.js";
import { computeExpiryIso, isPolicyExpired } from "../src/engine/ttl.js";
import { assertBindAuthSafe, parseAuthTokensEnv, type AppConfig } from "../src/config.js";

test("Ed25519 PolicySigner signs, verifies, detects tampering, and persists keypair", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "artrekha-sign-"));
  try {
    const signer1 = new PolicySigner(tmpDir);
    const rules = "table inet artrekha { chain forward { policy drop; } }";
    const sig = signer1.signText(rules);

    assert.equal(signer1.verifyText(rules, sig), true);
    assert.equal(signer1.verifyText(`${rules} # tamper`, sig), false);

    // Reloading from disk recovers identical public key fingerprint
    const signer2 = new PolicySigner(tmpDir);
    assert.equal(signer2.getFingerprint(), signer1.getFingerprint());
    assert.equal(signer2.verifyText(rules, sig), true);

    const policyDir = path.join(tmpDir, "policy");
    writeSignedPolicyBundle(policyDir, {
      nftablesConf: rules,
      nftablesSha256: "abc123",
      nftablesSigB64: sig,
      publicKeyPem: signer1.getPublicKeyPem(),
      scopedDnsConf: "no-resolv\n",
      k8sNetworkPolicyYaml: "kind: NetworkPolicy\n",
      ciliumNetworkPolicyYaml: "kind: CiliumNetworkPolicy\n"
    });
    assert.equal(fs.existsSync(path.join(policyDir, "active.nft.sig")), true);
    assert.equal(fs.existsSync(path.join(policyDir, "active-netpol.yaml")), true);
    assert.equal(fs.existsSync(path.join(policyDir, "active-dns.conf")), true);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("RBAC token auth, non-loopback bind safety, and Separation of Duties enforce boundaries", () => {
  const tokens = parseAuthTokensEnv("tok-v:viewer:alice,tok-o:operator:bob,tok-a:approver:carol");
  assert.equal(tokens.length, 3);

  const mockConfig = {
    bindAddr: "0.0.0.0",
    auth: {
      mode: "off" as const,
      allowUnauthNonLoopback: false,
      trustProxyHeaders: false,
      tokens
    }
  } as unknown as AppConfig;

  assert.throws(() => assertBindAuthSafe(mockConfig), /REFUSING UNPROTECTED BIND/);

  const tokenConfig = {
    bindAddr: "0.0.0.0",
    auth: {
      mode: "token" as const,
      allowUnauthNonLoopback: false,
      trustProxyHeaders: false,
      tokens
    }
  } as unknown as AppConfig;
  assert.doesNotThrow(() => assertBindAuthSafe(tokenConfig));

  const badReq = { headers: { authorization: "Bearer wrong-token" } } as unknown as Request;
  assert.equal(resolveRequestIdentity(badReq, tokenConfig), null);

  const goodReq = { headers: { authorization: "Bearer tok-a" } } as unknown as Request;
  const ident = resolveRequestIdentity(goodReq, tokenConfig);
  assert.equal(ident?.username, "carol");
  assert.equal(ident?.role, "approver");

  // Separation of duties blocks self-approval in token mode
  const sodFail = checkSeparationOfDuties({
    authMode: "token",
    approver: "carol",
    lastScopeModifiedBy: "carol"
  });
  assert.equal(sodFail.ok, false);
  assert.match(sodFail.error || "", /SOD_VIOLATION/);

  const sodPass = checkSeparationOfDuties({
    authMode: "token",
    approver: "carol",
    lastScopeModifiedBy: "bob"
  });
  assert.equal(sodPass.ok, true);
});

test("TTL calculation and expiry checks trigger accurately", () => {
  const future = computeExpiryIso(60, 1_000_000);
  assert.ok(future);
  assert.equal(isPolicyExpired(future, 1_000_000 + 30 * 60_000), false);
  assert.equal(isPolicyExpired(future, 1_000_000 + 61 * 60_000), true);
  assert.equal(computeExpiryIso(0), undefined);
});
