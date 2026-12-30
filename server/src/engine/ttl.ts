import crypto from "node:crypto";

export class EngagementTtlMonitor {
  private timer: NodeJS.Timeout | null = null;
  private readonly checkFn: () => Promise<void> | void;

  constructor(checkFn: () => Promise<void> | void) {
    this.checkFn = checkFn;
  }

  public start(intervalMs = 15_000): void {
    if (this.timer) {
      return;
    }
    this.timer = setInterval(() => {
      void Promise.resolve(this.checkFn()).catch(() => {});
    }, intervalMs);
    this.timer.unref();
  }

  public stop(): void {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }
}

// X8 (full-knowledge adversary): deterministic per-deployment jitter so an attacker who knows the
// default TTL cannot time actions around the exact auto-lockdown moment. The jitter is seeded by a
// per-deployment secret, so it is stable for one deployment but unknowable from the defaults alone.
// Bounded fraction in [1 - pct/100, 1 + pct/100]. No seed -> factor 1 (unchanged, back-compatible).
export function ttlJitterFactor(seed: string | undefined, jitterPct: number): number {
  if (!seed || !Number.isFinite(jitterPct) || jitterPct <= 0) return 1;
  const h = crypto.createHash("sha256").update(`ttl|${seed}`, "utf8").digest();
  const unit = h.readUInt32BE(0) / 0xffffffff; // [0,1]
  const span = Math.min(Math.max(jitterPct, 0), 90) / 100;
  return 1 + (unit * 2 - 1) * span; // [1-span, 1+span]
}

export function computeExpiryIso(
  ttlMinutes: number,
  nowMs = Date.now(),
  opts?: { seed?: string; jitterPct?: number }
): string | undefined {
  if (!Number.isFinite(ttlMinutes) || ttlMinutes <= 0) {
    return undefined;
  }
  const factor = ttlJitterFactor(opts?.seed, opts?.jitterPct ?? 0);
  return new Date(nowMs + ttlMinutes * 60_000 * factor).toISOString();
}

export function isPolicyExpired(expiresAt: string | undefined, nowMs = Date.now()): boolean {
  if (!expiresAt) {
    return false;
  }
  const parsed = Date.parse(expiresAt);
  if (!Number.isFinite(parsed)) {
    return false;
  }
  return nowMs >= parsed;
}
