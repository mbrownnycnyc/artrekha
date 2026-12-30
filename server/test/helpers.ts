// Shared test configuration for control-plane apps (tmp dirs, everything external disabled).
import fs from "node:fs";
import path from "node:path";
import type { AppConfig } from "../src/config.js";

// A Docker endpoint that cannot exist: tests see an honest "disconnected" runtime everywhere.
export const NO_DOCKER = "unix:///nonexistent/artrekha-test/docker.sock";

export function makeTestConfig(tmpDir: string, auth: Partial<AppConfig["auth"]> = {}): AppConfig {
  const scopeExample = fs.existsSync(path.resolve(process.cwd(), "..", "scope.example.yaml"))
    ? path.resolve(process.cwd(), "..", "scope.example.yaml")
    : path.resolve(process.cwd(), "scope.example.yaml");
  return {
    port: 0,
    bindAddr: "127.0.0.1",
    deploymentTarget: "auto",
    // Never the host's real Docker: an empty value falls back to /var/run/docker.sock, which CI
    // runners mount into jobs (some do), and tests would then act on that daemon.
    dockerHost: NO_DOCKER,
    k8s: {
      namespace: "artrekha-system",
      apiServer: "",
      bearerToken: "",
      allowInsecureTls: false
    },
    auth: {
      mode: "off",
      allowUnauthNonLoopback: false,
      trustProxyHeaders: false,
      tokens: [],
      ...auth
    },
    keysDir: path.join(tmpDir, "keys"),
    signingPrivateKeyB64: null,
    policyOutputDir: path.join(tmpDir, "policy"),
    dataDir: path.join(tmpDir, "data"),
    scopePolicyFile: scopeExample,
    webDistDir: path.join(tmpDir, "missing-web"),
    gatewayStatusFile: path.join(tmpDir, "gateway-status.json"),
    gatewayStatusUrl: "",
    policyConfigMap: "",
    setupWizard: { mode: "off", repoRoot: tmpDir },
    features: { mock: false },
    engagementTtlMinutes: 240,
    runpod: {
      apiBase: "https://api.runpod.io/v2",
      apiKey: "",
      maxHourlyUsd: 3.5,
      maxPods: 2,
      autoStopOnLockdown: true
    },
    spiderfoot: { mode: "external", url: "", user: "", pass: "", allowActive: false },
    researchBroker: {
      port: 0,
      maxBytes: 2 * 1024 * 1024,
      timeoutMs: 5000,
      allowDomains: [],
      upstreamBridgeUrl: null
    },
    classifierEndpointUrl: null,
    policyRender: { hookMode: "forward", infraEndpoints: [], mgmtCidr: "172.31.0.0/24", mgmtPorts: [8787] },
    cellId: "cell-test",
    fleetPeers: [],
    artexEnforcer: {
      url: "",
      username: "",
      password: "",
      taskId: "",
      intervalMs: 5000,
      unknownTargetAction: "deny",
      removeDriftRows: false
    },
    opsec: { required: false, llmUrl: "", llmKey: "", llmModel: "artex-fast", cellModelAlias: "artex-worker", brokerUrl: "", egressIp: "" },
    osintShim: { port: 0, controlPlaneUrl: "", submitterToken: "", brokerUrl: "" }
  };
}