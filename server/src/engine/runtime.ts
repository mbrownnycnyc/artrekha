import type { DeploymentTarget, InventorySnapshot } from "../types.js";
import { DockerRuntimeManager } from "./dockerRuntime.js";
import { K8sRuntimeManager } from "./k8sRuntime.js";
import type { K8sNetworkPolicyManifest } from "./k8sNetworkPolicy.js";

export class DeploymentRuntimeFacade {
  private readonly defaultTarget: DeploymentTarget;
  private readonly docker: DockerRuntimeManager;
  private readonly k8s: K8sRuntimeManager;

  constructor(opts: {
    deploymentTarget: DeploymentTarget;
    docker: DockerRuntimeManager;
    k8s: K8sRuntimeManager;
  }) {
    this.defaultTarget = opts.deploymentTarget;
    this.docker = opts.docker;
    this.k8s = opts.k8s;
  }

  public async getInventory(preferredTarget?: DeploymentTarget): Promise<InventorySnapshot> {
    const target = preferredTarget && preferredTarget !== "auto" ? preferredTarget : this.defaultTarget;

    if (target === "kubernetes") {
      return this.k8s.getInventory();
    }
    if (target === "docker") {
      return this.docker.getInventory();
    }

    // auto: prefer live Docker if reachable, else live Kubernetes if reachable
    const dockerInv = await this.docker.getInventory();
    if (dockerInv.dockerSocketReachable) {
      return dockerInv;
    }
    if (this.k8s.isConfigured()) {
      const k8sInv = await this.k8s.getInventory();
      if (k8sInv.k8sReachable) {
        return k8sInv;
      }
      return k8sInv;
    }
    return dockerInv;
  }

  public async controlContainerOrPod(
    id: string,
    action: "start" | "stop" | "restart",
    preferredTarget?: DeploymentTarget
  ): Promise<{ ok: boolean; runtimeMode: "docker" | "kubernetes"; message: string }> {
    const inv = await this.getInventory(preferredTarget);
    if (inv.runtimeMode === "kubernetes") {
      return this.k8s.controlPod(id, action);
    }
    if (inv.runtimeMode === "docker") {
      return this.docker.controlContainer(id, action);
    }
    throw new Error("RUNTIME_UNAVAILABLE: Neither Docker Engine nor Kubernetes API is connected on this host");
  }

  public async controlStack(
    action: "up" | "down",
    preferredTarget?: DeploymentTarget
  ): Promise<{ ok: boolean; runtimeMode: "docker" | "kubernetes"; message: string }> {
    const inv = await this.getInventory(preferredTarget);
    if (inv.runtimeMode === "kubernetes") {
      return this.k8s.controlStack(action);
    }
    if (inv.runtimeMode === "docker") {
      return this.docker.controlStack(action);
    }
    throw new Error("RUNTIME_UNAVAILABLE: Neither Docker Engine nor Kubernetes API is connected on this host");
  }

  public async reconcileK8sPolicyIfConnected(manifest: K8sNetworkPolicyManifest): Promise<boolean> {
    if (!this.k8s.isConfigured()) {
      return false;
    }
    return this.k8s.reconcileNetworkPolicy(manifest);
  }
}
