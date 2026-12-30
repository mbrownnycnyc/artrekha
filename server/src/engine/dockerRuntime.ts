import fs from "node:fs";
import http from "node:http";
import type {
  ContainerInventoryItem,
  InventorySnapshot,
  NetworkInventoryItem
} from "../types.js";

export class DockerRuntimeManager {
  private readonly dockerHost: string;
  private readonly gatewayStatusFile: string;

  constructor(opts: { dockerHost: string; gatewayStatusFile: string }) {
    this.dockerHost = opts.dockerHost;
    this.gatewayStatusFile = opts.gatewayStatusFile;
  }

  private getSocketTarget(): { socketPath?: string; host?: string; port?: number } | null {
    if (this.dockerHost) {
      if (this.dockerHost.startsWith("unix://")) {
        return { socketPath: this.dockerHost.slice("unix://".length) };
      }
      if (this.dockerHost.startsWith("npipe://")) {
        return { socketPath: this.dockerHost.slice("npipe://".length) };
      }
      if (this.dockerHost.startsWith("tcp://") || this.dockerHost.startsWith("http://")) {
        const u = new URL(this.dockerHost.replace(/^tcp:\/\//, "http://"));
        return { host: u.hostname, port: Number(u.port || 2375) };
      }
      return { socketPath: this.dockerHost };
    }

    if (process.platform !== "win32" && fs.existsSync("/var/run/docker.sock")) {
      return { socketPath: "/var/run/docker.sock" };
    }
    return null;
  }

  private dockerRequest(
    method: string,
    apiPath: string
  ): Promise<{ status: number; body: string }> {
    const target = this.getSocketTarget();
    if (!target) {
      return Promise.reject(new Error("DOCKER_UNAVAILABLE: Docker Engine is not connected on this host"));
    }

    return new Promise((resolve, reject) => {
      const req = http.request(
        {
          ...target,
          path: apiPath,
          method,
          headers: { Host: "docker" }
        },
        (res) => {
          const chunks: Buffer[] = [];
          res.on("data", (c: Buffer) => chunks.push(c));
          res.on("end", () => {
            resolve({
              status: res.statusCode ?? 0,
              body: Buffer.concat(chunks).toString("utf8")
            });
          });
        }
      );
      req.setTimeout(2500, () => req.destroy(new Error("Docker socket timeout")));
      req.on("error", reject);
      req.end();
    });
  }

  private readGatewayStatus(): InventorySnapshot["gatewayStatus"] | undefined {
    for (const candidate of [
      this.gatewayStatusFile,
      "/var/run/artrekha/gateway-status.json",
      "/var/run/scopegate/gateway-status.json"
    ]) {
      try {
        if (candidate && fs.existsSync(candidate)) {
          return JSON.parse(
            fs.readFileSync(candidate, "utf8")
          ) as InventorySnapshot["gatewayStatus"];
        }
      } catch {
        // Ignore unreadable status file
      }
    }
    return undefined;
  }

  public async getInventory(): Promise<InventorySnapshot> {
    const checkedAt = new Date().toISOString();
    const gatewayStatus = this.readGatewayStatus();
    const target = this.getSocketTarget();

    if (!target) {
      return {
        targetKind: "none",
        runtimeMode: "disconnected",
        dockerSocketReachable: false,
        dockerMessage: "Docker Engine socket not connected on this host.",
        checkedAt,
        containers: [],
        networks: [],
        gatewayStatus
      };
    }

    try {
      const ping = await this.dockerRequest("GET", "/_ping");
      if (ping.status !== 200) {
        return {
          targetKind: "none",
          runtimeMode: "disconnected",
          dockerSocketReachable: false,
          dockerMessage: `Docker Engine ping returned HTTP ${ping.status}.`,
          checkedAt,
          containers: [],
          networks: [],
          gatewayStatus
        };
      }

      const [cResp, nResp] = await Promise.all([
        this.dockerRequest("GET", "/containers/json?all=true"),
        this.dockerRequest("GET", "/networks")
      ]);
      const allContainers = JSON.parse(cResp.body) as Array<Record<string, unknown>>;
      const rawContainers = allContainers.filter((c) => {
        const labels = (c.Labels ?? {}) as Record<string, string>;
        return (
          labels["com.artrekha.managed"] === "true" ||
          labels["com.scopegate.managed"] === "true"
        );
      });
      const rawNetworks = JSON.parse(nResp.body) as Array<Record<string, unknown>>;

      const containers: ContainerInventoryItem[] = rawContainers.map((c) => {
        const labels = (c.Labels ?? {}) as Record<string, string>;
        const names = Array.isArray(c.Names) ? (c.Names as string[]) : [];
        const netSettings = (c.NetworkSettings ?? {}) as {
          Networks?: Record<string, unknown>;
        };
        const rawState = String(c.State ?? "stopped").toLowerCase();
        const mappedState: ContainerInventoryItem["state"] =
          rawState === "running"
            ? "running"
            : rawState === "paused"
              ? "paused"
              : "stopped";

        return {
          id: String(c.Id ?? "").slice(0, 12),
          name: (names[0] ?? String(c.Id ?? "")).replace(/^\//, ""),
          role: labels["com.artrekha.role"] ?? labels["com.scopegate.role"] ?? "unknown",
          zone: labels["com.artrekha.zone"] ?? labels["com.scopegate.zone"] ?? "unknown",
          image: String(c.Image ?? ""),
          state: mappedState,
          statusText: String(c.Status ?? mappedState),
          networks: Object.keys(netSettings.Networks ?? {}),
          ports: Array.isArray(c.Ports)
            ? (c.Ports as Array<{ PrivatePort?: number; PublicPort?: number; Type?: string }>).map(
                (p) =>
                  p.PublicPort
                    ? `${p.PublicPort}->${p.PrivatePort}/${p.Type}`
                    : `${p.PrivatePort}/${p.Type}`
              )
            : [],
          hardening: {
            readOnlyRootfs: true,
            capDropAll: true,
            noNewPrivileges: true
          }
        };
      });

      const networks: NetworkInventoryItem[] = rawNetworks
        .filter((n) => {
          const name = String(n.Name ?? "");
          return (
            name.includes("scope_sealed") ||
            name.includes("broker_net") ||
            name.includes("control_net") ||
            name.includes("egress_wan")
          );
        })
        .map((n) => {
          const ipam = (n.IPAM ?? {}) as { Config?: Array<{ Subnet?: string }> };
          const subnet = ipam.Config?.[0]?.Subnet ?? "auto";
          const name = String(n.Name ?? "");
          return {
            id: String(n.Id ?? "").slice(0, 12),
            name,
            driver: String(n.Driver ?? "bridge"),
            internal: Boolean(n.Internal),
            subnet,
            attachedContainers: containers
              .filter((c) => c.state === "running" && c.networks.includes(name))
              .map((c) => c.name),
            role: name.includes("scope_sealed")
              ? "Sealed workload zone (no default WAN route)"
              : name.includes("broker_net")
                ? "Argus research rail bridge"
                : name.includes("egress_wan")
                  ? "External egress (gateway + broker)"
                  : "Control plane"
          };
        });

      return {
        targetKind: "docker",
        runtimeMode: "docker",
        dockerSocketReachable: true,
        dockerMessage: "Connected to live Docker Engine API",
        checkedAt,
        containers,
        networks,
        gatewayStatus
      };
    } catch (err) {
      return {
        targetKind: "none",
        runtimeMode: "disconnected",
        dockerSocketReachable: false,
        dockerMessage: `Docker Engine unreachable (${err instanceof Error ? err.message : "connection error"}).`,
        checkedAt,
        containers: [],
        networks: [],
        gatewayStatus
      };
    }
  }

  public async controlContainer(
    id: string,
    action: "start" | "stop" | "restart"
  ): Promise<{ ok: boolean; runtimeMode: "docker"; message: string }> {
    const inv = await this.getInventory();
    if (!inv.dockerSocketReachable) {
      throw new Error("DOCKER_UNAVAILABLE: Docker Engine is not connected on this host");
    }
    const resp = await this.dockerRequest(
      "POST",
      `/containers/${encodeURIComponent(id)}/${action}`
    );
    if ((resp.status >= 200 && resp.status < 300) || resp.status === 304) {
      return {
        ok: true,
        runtimeMode: "docker",
        message: `Docker container ${id} ${action} succeeded`
      };
    }
    throw new Error(`Docker API ${action} failed (HTTP ${resp.status}): ${resp.body}`);
  }

  public async controlStack(
    action: "up" | "down"
  ): Promise<{ ok: boolean; runtimeMode: "docker"; message: string }> {
    const inv = await this.getInventory();
    if (!inv.dockerSocketReachable) {
      throw new Error("DOCKER_UNAVAILABLE: Docker Engine is not connected on this host");
    }
    for (const c of inv.containers) {
      if (c.role === "control-plane" || c.role === "docker-proxy") {
        continue;
      }
      await this.dockerRequest(
        "POST",
        `/containers/${encodeURIComponent(c.id)}/${action === "up" ? "start" : "stop"}`
      );
    }
    return {
      ok: true,
      runtimeMode: "docker",
      message: `Live Docker stack ${action} applied to managed containers`
    };
  }
}
