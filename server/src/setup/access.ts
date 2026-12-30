import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type { Request } from "express";

const LOOPBACK = new Set(["127.0.0.1", "::1", "::ffff:127.0.0.1"]);

export function isLoopbackRequest(req: Request): boolean {
  // The socket address, never X-Forwarded-For: a proxy in front must not unlock setup.
  return LOOPBACK.has(req.socket.remoteAddress ?? "");
}

// One-time setup token. Behind Docker NAT (Synology Container Manager) the client is never
// loopback, so first-run setup is allowed from loopback OR with this token. The token is made at
// first start (only while setup is still open), printed once on stdout, kept in
// <data>/setup-token (0600 where the OS supports it), compared in constant time and deleted when
// setup completes. A restart before completion re-uses the file, so the logged value stays valid.
export class SetupAccess {
  public readonly file: string;
  private value: string | null = null;

  constructor(dataDir: string, private readonly opts: { token?: string } = {}) {
    this.file = path.join(dataDir, "setup-token");
  }

  // Call at startup with "is setup still open?". Returns true when a fresh token was generated.
  public init(open: boolean): { token: string | null; fresh: boolean } {
    if (!open) {
      this.release();
      return { token: null, fresh: false };
    }
    try {
      const existing = fs.existsSync(this.file) ? fs.readFileSync(this.file, "utf8").trim() : "";
      if (/^[A-Za-z0-9_-]{24,}$/.test(existing)) {
        this.value = existing;
        return { token: existing, fresh: false };
      }
    } catch {
      /* unreadable: replace it */
    }
    this.value = this.opts.token ?? crypto.randomBytes(24).toString("base64url");
    fs.mkdirSync(path.dirname(this.file), { recursive: true });
    fs.writeFileSync(this.file, `${this.value}\n`, { encoding: "utf8", mode: 0o600 });
    try {
      fs.chmodSync(this.file, 0o600);
    } catch {
      /* Windows ignores POSIX modes; the data dir ACL applies */
    }
    return { token: this.value, fresh: true };
  }

  public get token(): string | null {
    return this.value;
  }

  public get active(): boolean {
    return this.value !== null;
  }

  public check(candidate: unknown): boolean {
    if (!this.value || typeof candidate !== "string" || candidate.length === 0) return false;
    const a = crypto.createHash("sha256").update(candidate).digest();
    const b = crypto.createHash("sha256").update(this.value).digest();
    return crypto.timingSafeEqual(a, b);
  }

  // Allowed from this machine, or with the token.
  public authorizes(req: Request, candidate: unknown): boolean {
    return isLoopbackRequest(req) || this.check(candidate);
  }

  public release(): void {
    this.value = null;
    try {
      fs.rmSync(this.file, { force: true });
    } catch {
      /* best effort */
    }
  }
}

export function tokenFromRequest(req: Request, bodyField?: unknown): string {
  const header = req.headers["x-setup-token"];
  const h = Array.isArray(header) ? header[0] : header;
  return String(h ?? bodyField ?? "");
}
