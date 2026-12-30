import fs from "node:fs";

export interface GatewayStatus {
  state: string;
  sha256: string;
  detail: string;
  updatedAt: string;
}

// Docker cells share a volume with the gateway and read its status file. Kubernetes cells
// cannot share a volume across pods, so the gateway serves the same JSON over HTTP
// (STATUS_HTTP_PORT) and this source polls it. Either way the result is advisory: the
// gateway itself decides what is loaded.
export class GatewayStatusSource {
  private cached: GatewayStatus | null = null;
  private timer: NodeJS.Timeout | null = null;

  constructor(
    private readonly opts: { file: string; url: string; fetchImpl?: typeof fetch }
  ) {}

  public read(): GatewayStatus | null {
    if (this.opts.url) return this.cached;
    try {
      return fs.existsSync(this.opts.file) ? (JSON.parse(fs.readFileSync(this.opts.file, "utf8")) as GatewayStatus) : null;
    } catch {
      return null;
    }
  }

  public async pollOnce(): Promise<void> {
    if (!this.opts.url) return;
    const fetchImpl = this.opts.fetchImpl ?? fetch;
    try {
      const res = await fetchImpl(this.opts.url, { signal: AbortSignal.timeout(3000) });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const body = (await res.json()) as Partial<GatewayStatus>;
      this.cached = {
        state: String(body.state ?? "UNKNOWN"),
        sha256: String(body.sha256 ?? ""),
        detail: String(body.detail ?? ""),
        updatedAt: String(body.updatedAt ?? "")
      };
    } catch (err) {
      this.cached = {
        state: "UNREACHABLE",
        sha256: "",
        detail: `gateway status endpoint unreachable: ${err instanceof Error ? err.message : "error"}`,
        updatedAt: new Date().toISOString()
      };
    }
  }

  public start(intervalMs = 5000): void {
    if (!this.opts.url || this.timer) return;
    void this.pollOnce();
    this.timer = setInterval(() => void this.pollOnce(), intervalMs);
    this.timer.unref();
  }

  public stop(): void {
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
  }
}
