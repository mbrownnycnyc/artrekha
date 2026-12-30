import fs from "node:fs";
import https from "node:https";
import http from "node:http";
import type {
  ContainerInventoryItem,
  InventorySnapshot,
  NetworkInventoryItem
} from "../types.js";
import type { K8sNetworkPolicyManifest } from "./k8sNetworkPolicy.js";

const SA_TOKEN_PATH = "/var/run/secrets/kubernetes.io/serviceaccount/token";
const SA_CA_PATH = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt";

export class K8sRuntimeManager {
  private readonly namespace: string;
  private readonly apiServer: string;
  private readonly bearerToken: string;
  private readonly allowInsecureTls: boolean;

  constructor(opts: {
    namespace: string;
    apiServer: string;
    bearerToken: string;
    allowInsecureTls: boolean;
  }) {
    this.namespace = opts.namespace || "artrekha-system";
    this.apiServer = opts.apiServer.trim().replace(/\/$/, "");
    this.bearerToken = opts.bearerToken.trim();
    this.allowInsecureTls = opts.allowInsecureTls;
  }

  private resolveConnection(): {
    baseUrl: string;
    token: string;
    ca?: string;
  } | null {
    if (this.apiServer && this.bearerToken) {
      return { baseUrl: this.apiServer, token: this.bearerToken };
    }
    if (fs.existsSync(SA_TOKEN_PATH) && process.env.KUBERNETES_SERVICE_HOST) {
      const host = process.env.KUBERNETES_SERVICE_HOST;
      const port = process.env.KUBERNETES_SERVICE_PORT || "443";
      const token = fs.readFileSync(SA_TOKEN_PATH, "utf8").trim();
      const ca = fs.existsSync(SA_CA_PATH) ? fs.readFileSync(SA_CA_PATH, "utf8") : undefined;
      return { baseUrl: `https://${host}:${port}`, token, ca };
    }
    return null;
  }

  public isConfigured(): boolean {
    return this.resolveConnection() !== null;
  }

  private k8sRequest(
    method: string,
    pathAndQuery: string,
    body?: unknown,
    contentType = "application/json"
  ): Promise<{ status: number; body: string }> {
    const conn = this.resolveConnection();
    if (!conn) {
      return Promise.reject(new Error("K8S_UNAVAILABLE: Kubernetes API is not configured or reachable"));
    }

    const url = new URL(pathAndQuery, conn.baseUrl);
    const payload = body !== undefined ? JSON.stringify(body) : undefined;
    const isHttps = url.protocol === "https:";
    const mod = isHttps ? https : http;

    return new Promise((resolve, reject) => {
      const req = mod.request(
        {
          protocol: url.protocol,
          hostname: url.hostname,
          port: url.port ? Number(url.port) : isHttps ? 443 : 80,
          path: `${url.pathname}${url.search}`,
          method,
          ca: conn.ca,
          rejectUnauthorized: !this.allowInsecureTls,
          headers: {
            Authorization: `Bearer ${conn.token}`,
            Accept: "application/json",
            ...(payload ? { "Content-Type": contentType, "Content-Length": Buffer.byteLength(payload) } : {})
          }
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
      req.setTimeout(3500, () => req.destroy(new Error("Kubernetes API timeout")));
      req.on("error", reject);
      if (payload) {
        req.write(payload);
      }
      req.end();
    });
  }

  public async getInventory(): Promise<InventorySnapshot> {
    const checkedAt = new Date().toISOString();
    const conn = this.resolveConnection();
    if (!conn) {
      return {
        targetKind: "none",
        runtimeMode: "disconnected",
        dockerSocketReachable: false,
        k8sReachable: false,
        k8sNamespace: this.namespace,
        dockerMessage: "Kubernetes API not configured on this host.",
        checkedAt,
        containers: [],
        networks: []
      };
    }

    try {
      const selector = encodeURIComponent("app.kubernetes.io/part-of=artrekha");
      const [podsResp, netpolResp] = await Promise.all([
        this.k8sRequest("GET", `/api/v1/namespaces/${encodeURIComponent(this.namespace)}/pods?labelSelector=${selector}`),
        this.k8sRequest("GET", `/apis/networking.k8s.io/v1/namespaces/${encodeURIComponent(this.namespace)}/networkpolicies`)
      ]);

      if (podsResp.status < 200 || podsResp.status >= 300) {
        return {
          targetKind: "none",
          runtimeMode: "disconnected",
          dockerSocketReachable: false,
          k8sReachable: false,
          k8sNamespace: this.namespace,
          dockerMessage: `Kubernetes API returned HTTP ${podsResp.status}`,
          checkedAt,
          containers: [],
          networks: []
        };
      }

      const podList = JSON.parse(podsResp.body) as { items?: Array<Record<string, unknown>> };
      const pods = podList.items ?? [];

      const containers: ContainerInventoryItem[] = pods.map((p) => {
        const meta = (p.metadata ?? {}) as { name?: string; uid?: string; labels?: Record<string, string> };
        const spec = (p.spec ?? {}) as { containers?: Array<{ image?: string; securityContext?: Record<string, unknown> }> };
        const status = (p.status ?? {}) as { phase?: string; podIP?: string };
        const labels = meta.labels ?? {};
        const firstCtr = spec.containers?.[0] ?? {};
        const secCtx = (firstCtr.securityContext ?? {}) as {
          readOnlyRootFilesystem?: boolean;
          allowPrivilegeEscalation?: boolean;
          capabilities?: { drop?: string[] };
        };
        const phase = String(status.phase ?? "Unknown");
        const state: ContainerInventoryItem["state"] =
          phase === "Running" ? "running" : phase === "Pending" ? "paused" : "stopped";

        return {
          id: String(meta.name || meta.uid || "pod"),
          name: String(meta.name || "pod"),
          role: labels["app.kubernetes.io/component"] || "workload",
          zone: `k8s:${this.namespace}`,
          image: String(firstCtr.image || ""),
          state,
          statusText: `${phase}${status.podIP ? ` (${status.podIP})` : ""}`,
          networks: [this.namespace],
          ports: [],
          hardening: {
            readOnlyRootfs: Boolean(secCtx.readOnlyRootFilesystem),
            capDropAll: Boolean(secCtx.capabilities?.drop?.includes("ALL")),
            noNewPrivileges: secCtx.allowPrivilegeEscalation === false
          }
        };
      });

      const npList =
        netpolResp.status >= 200 && netpolResp.status < 300
          ? ((JSON.parse(netpolResp.body) as { items?: Array<Record<string, unknown>> }).items ?? [])
          : [];

      const networks: NetworkInventoryItem[] = npList.map((np) => {
        const meta = (np.metadata ?? {}) as { name?: string; uid?: string };
        return {
          id: String(meta.uid || meta.name || "netpol").slice(0, 12),
          name: String(meta.name || "NetworkPolicy"),
          driver: "k8s-networkpolicy",
          internal: true,
          subnet: `ns/${this.namespace}`,
          attachedContainers: containers.filter((c) => c.state === "running").map((c) => c.name),
          role: "Kubernetes NetworkPolicy egress guard"
        };
      });

      return {
        targetKind: "kubernetes",
        runtimeMode: "kubernetes",
        dockerSocketReachable: false,
        k8sReachable: true,
        k8sNamespace: this.namespace,
        dockerMessage: `Connected to Kubernetes namespace '${this.namespace}'`,
        checkedAt,
        containers,
        networks
      };
    } catch (err) {
      return {
        targetKind: "none",
        runtimeMode: "disconnected",
        dockerSocketReachable: false,
        k8sReachable: false,
        k8sNamespace: this.namespace,
        dockerMessage: `Kubernetes API unreachable (${err instanceof Error ? err.message : "error"})`,
        checkedAt,
        containers: [],
        networks: []
      };
    }
  }

  public async controlPod(
    podName: string,
    action: "start" | "stop" | "restart"
  ): Promise<{ ok: boolean; runtimeMode: "kubernetes"; message: string }> {
    if (!this.isConfigured()) {
      throw new Error("K8S_UNAVAILABLE: Kubernetes API is not configured");
    }
    const ns = encodeURIComponent(this.namespace);
    if (action === "restart") {
      const resp = await this.k8sRequest("DELETE", `/api/v1/namespaces/${ns}/pods/${encodeURIComponent(podName)}`);
      if (resp.status >= 200 && resp.status < 300) {
        return { ok: true, runtimeMode: "kubernetes", message: `Deleted pod ${podName} for Deployment rollout` };
      }
      throw new Error(`Kubernetes pod delete failed (HTTP ${resp.status}): ${resp.body}`);
    }
    // Map start/stop to deployment scale for matching component prefix
    const deploymentName = podName.replace(/-[a-z0-9]{8,10}-[a-z0-9]{5}$/, "");
    const replicas = action === "start" ? 1 : 0;
    const patchResp = await this.k8sRequest(
      "PATCH",
      `/apis/apps/v1/namespaces/${ns}/deployments/${encodeURIComponent(deploymentName)}/scale`,
      { spec: { replicas } },
      "application/merge-patch+json"
    );
    if (patchResp.status >= 200 && patchResp.status < 300) {
      return {
        ok: true,
        runtimeMode: "kubernetes",
        message: `Scaled Deployment ${deploymentName} to ${replicas} replica(s)`
      };
    }
    throw new Error(`Kubernetes scale failed (HTTP ${patchResp.status}): ${patchResp.body}`);
  }

  public async controlStack(
    action: "up" | "down"
  ): Promise<{ ok: boolean; runtimeMode: "kubernetes"; message: string }> {
    if (!this.isConfigured()) {
      throw new Error("K8S_UNAVAILABLE: Kubernetes API is not configured");
    }
    const ns = encodeURIComponent(this.namespace);
    const replicas = action === "up" ? 1 : 0;
    for (const dep of ["artrekha-sandbox-workload", "artrekha-research-broker"]) {
      await this.k8sRequest(
        "PATCH",
        `/apis/apps/v1/namespaces/${ns}/deployments/${dep}/scale`,
        { spec: { replicas } },
        "application/merge-patch+json"
      );
    }
    return {
      ok: true,
      runtimeMode: "kubernetes",
      message: `Scaled Kubernetes workloads (${action})`
    };
  }

  // Fleet cell mode on Kubernetes: the signed policy bundle is published as a ConfigMap
  // that the cell pod mounts read-only. The gateway still verifies signature, sha256 and
  // the pinned key, so whoever can write the ConfigMap cannot load an unsigned policy.
  public async upsertConfigMap(name: string, data: Record<string, string>): Promise<void> {
    if (!this.isConfigured()) {
      throw new Error("K8S_UNAVAILABLE: Kubernetes API is not configured");
    }
    const ns = encodeURIComponent(this.namespace);
    const body = {
      apiVersion: "v1",
      kind: "ConfigMap",
      metadata: { name, namespace: this.namespace, labels: { "app.kubernetes.io/part-of": "artrekha" } },
      data
    };
    const putResp = await this.k8sRequest("PUT", `/api/v1/namespaces/${ns}/configmaps/${encodeURIComponent(name)}`, body);
    if (putResp.status >= 200 && putResp.status < 300) return;
    if (putResp.status === 404) {
      const postResp = await this.k8sRequest("POST", `/api/v1/namespaces/${ns}/configmaps`, body);
      if (postResp.status >= 200 && postResp.status < 300) return;
      throw new Error(`ConfigMap create failed (HTTP ${postResp.status}): ${postResp.body.slice(0, 300)}`);
    }
    throw new Error(`ConfigMap update failed (HTTP ${putResp.status}): ${putResp.body.slice(0, 300)}`);
  }

  public async reconcileNetworkPolicy(manifest: K8sNetworkPolicyManifest): Promise<boolean> {
    if (!this.isConfigured()) {
      return false;
    }
    const ns = encodeURIComponent(this.namespace);
    const name = encodeURIComponent(manifest.metadata.name);
    const putResp = await this.k8sRequest(
      "PUT",
      `/apis/networking.k8s.io/v1/namespaces/${ns}/networkpolicies/${name}`,
      manifest
    );
    if (putResp.status >= 200 && putResp.status < 300) {
      return true;
    }
    if (putResp.status === 404) {
      const postResp = await this.k8sRequest(
        "POST",
        `/apis/networking.k8s.io/v1/namespaces/${ns}/networkpolicies`,
        manifest
      );
      return postResp.status >= 200 && postResp.status < 300;
    }
    throw new Error(`Failed to reconcile NetworkPolicy (HTTP ${putResp.status}): ${putResp.body}`);
  }
}
