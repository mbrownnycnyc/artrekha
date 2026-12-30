import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export class PolicySigner {
  private readonly privateKey: crypto.KeyObject;
  private readonly publicKey: crypto.KeyObject;
  private readonly publicKeyPem: string;
  private readonly fingerprint: string;
  // X2: when set and it returns false, signing fails closed (clock untrustworthy -> TTLs/expiry cannot be trusted).
  public clockGuard?: () => boolean;
  // X3: when set and it returns false, signing fails closed (this signing key is revoked or expired).
  public keyGuard?: () => boolean;

  constructor(keysDir: string, signingPrivateKeyInput?: string | null) {
    fs.mkdirSync(keysDir, { recursive: true });
    const privPath = path.join(keysDir, "policy-signing.pem");
    const pubPath = path.join(keysDir, "policy-public.pem");

    let privPem: string | null = null;
    if (signingPrivateKeyInput && signingPrivateKeyInput.trim().length > 0) {
      const trimmed = signingPrivateKeyInput.trim();
      privPem = trimmed.includes("BEGIN")
        ? trimmed
        : Buffer.from(trimmed, "base64").toString("utf8");
    } else if (fs.existsSync(privPath)) {
      privPem = fs.readFileSync(privPath, "utf8");
    }

    if (privPem) {
      this.privateKey = crypto.createPrivateKey(privPem);
      this.publicKey = crypto.createPublicKey(this.privateKey);
      this.publicKeyPem = this.publicKey.export({ type: "spki", format: "pem" }).toString();
      if (!fs.existsSync(pubPath)) {
        fs.writeFileSync(pubPath, this.publicKeyPem, { encoding: "utf8", mode: 0o644 });
      }
    } else {
      const pair = crypto.generateKeyPairSync("ed25519");
      this.privateKey = pair.privateKey;
      this.publicKey = pair.publicKey;
      const exportedPriv = this.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
      this.publicKeyPem = this.publicKey.export({ type: "spki", format: "pem" }).toString();
      fs.writeFileSync(privPath, exportedPriv, { encoding: "utf8", mode: 0o600 });
      fs.writeFileSync(pubPath, this.publicKeyPem, { encoding: "utf8", mode: 0o644 });
    }

    this.fingerprint = crypto
      .createHash("sha256")
      .update(this.publicKeyPem, "utf8")
      .digest("hex")
      .slice(0, 16);
  }

  public getPublicKeyPem(): string {
    return this.publicKeyPem;
  }

  public getFingerprint(): string {
    return this.fingerprint;
  }

  public signText(content: string): string {
    if (this.clockGuard && !this.clockGuard()) throw new Error("refusing to sign: clock is unhealthy (X2 fail-closed)");
    if (this.keyGuard && !this.keyGuard()) throw new Error("refusing to sign: signing key is revoked or expired (X3 fail-closed)");
    const sig = crypto.sign(null, Buffer.from(content, "utf8"), this.privateKey);
    return sig.toString("base64");
  }

  public verifyText(content: string, sigB64: string, publicKeyPem?: string): boolean {
    try {
      const pub = publicKeyPem ? crypto.createPublicKey(publicKeyPem) : this.publicKey;
      return crypto.verify(
        null,
        Buffer.from(content, "utf8"),
        pub,
        Buffer.from(sigB64.trim(), "base64")
      );
    } catch {
      return false;
    }
  }
}

/**
 * Verify an approver-held Ed25519 signature over the reviewed candidate policy hash (Zero Trust G5).
 */
export function verifyApproverSignature(
  policyHash: string,
  signatureB64: string,
  approverPublicKeyPem: string
): { ok: boolean; fingerprint?: string; error?: string } {
  const hash = (policyHash || "").trim();
  const sig = (signatureB64 || "").trim();
  const pem = (approverPublicKeyPem || "").trim();
  if (!hash || !sig || !pem) {
    return { ok: false, error: "policyHash, approverSignatureB64, and approverPublicKeyPem are required" };
  }
  try {
    const pub = crypto.createPublicKey(pem);
    const spkiPem = pub.export({ type: "spki", format: "pem" }).toString();
    const fingerprint = crypto.createHash("sha256").update(spkiPem, "utf8").digest("hex").slice(0, 16);
    const valid = crypto.verify(null, Buffer.from(hash, "utf8"), pub, Buffer.from(sig, "base64"));
    if (!valid) {
      return { ok: false, fingerprint, error: "Approver signature verification failed against policy hash" };
    }
    return { ok: true, fingerprint };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : "Invalid approver public key or signature format"
    };
  }
}

function atomicWrite(filePath: string, content: string): void {
  const tmp = `${filePath}.tmp`;
  fs.writeFileSync(tmp, content, "utf8");
  fs.renameSync(tmp, filePath);
}

export function writeSignedPolicyBundle(
  policyDir: string,
  bundle: {
    nftablesConf: string;
    nftablesSha256: string;
    nftablesSigB64: string;
    publicKeyPem: string;
    scopedDnsConf: string;
    k8sNetworkPolicyYaml: string;
    ciliumNetworkPolicyYaml: string;
  }
): void {
  fs.mkdirSync(policyDir, { recursive: true });
  atomicWrite(path.join(policyDir, "active.nft"), bundle.nftablesConf);
  atomicWrite(path.join(policyDir, "active.nft.sha256"), `${bundle.nftablesSha256}  active.nft\n`);
  atomicWrite(path.join(policyDir, "active.nft.sig"), `${bundle.nftablesSigB64}\n`);
  atomicWrite(path.join(policyDir, "policy-public.pem"), bundle.publicKeyPem);
  atomicWrite(path.join(policyDir, "active-dns.conf"), bundle.scopedDnsConf);
  atomicWrite(path.join(policyDir, "active-netpol.yaml"), bundle.k8sNetworkPolicyYaml);
  atomicWrite(path.join(policyDir, "active-cilium-netpol.yaml"), bundle.ciliumNetworkPolicyYaml);
}
