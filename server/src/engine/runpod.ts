import type {
  RunPodActionName,
  RunPodBillingSummary,
  RunPodModelPreset,
  RunPodPod,
  RunPodProvisionRequest,
  RunPodStatusResponse
} from "../types.js";

export const ALLOWED_MODEL_PRESETS: RunPodModelPreset[] = [
  {
    id: "qwen25-32b-instruct",
    modelId: "Qwen/Qwen2.5-32B-Instruct",
    label: "Qwen 2.5 32B Instruct (Aligned)",
    image: "vllm/vllm-openai:v0.7.3",
    recommendedGpuId: "NVIDIA A100 80GB PCIe",
    estimatedHourlyUsd: 1.64,
    maxModelLen: 16384,
    aligned: true
  },
  {
    id: "qwen25-14b-instruct",
    modelId: "Qwen/Qwen2.5-14B-Instruct",
    label: "Qwen 2.5 14B Instruct (Aligned)",
    image: "vllm/vllm-openai:v0.7.3",
    recommendedGpuId: "NVIDIA RTX A6000",
    estimatedHourlyUsd: 0.79,
    maxModelLen: 16384,
    aligned: true
  },
  {
    id: "llama33-70b-instruct",
    modelId: "meta-llama/Llama-3.3-70B-Instruct",
    label: "Llama 3.3 70B Instruct (Aligned)",
    image: "vllm/vllm-openai:v0.7.3",
    recommendedGpuId: "NVIDIA H100 80GB HBM3",
    estimatedHourlyUsd: 2.99,
    maxModelLen: 16384,
    aligned: true
  },
  {
    id: "mistral-small-24b",
    modelId: "mistralai/Mistral-Small-24B-Instruct-2501",
    label: "Mistral Small 24B Instruct (Aligned)",
    image: "vllm/vllm-openai:v0.7.3",
    recommendedGpuId: "NVIDIA L40S",
    estimatedHourlyUsd: 1.09,
    maxModelLen: 16384,
    aligned: true
  }
];

const ALLOWED_IMAGE_PREFIXES = [
  "vllm/vllm-openai",
  "ghcr.io/huggingface/text-generation-inference"
];

const BLOCKED_MODEL_PATTERN =
  /(abliterat|heretic|uncensored|lorablated|refusal[-_\s]?remov|jailbreak|unfiltered|evil[-_\s]?gpt|dark[-_\s]?llm)/i;

const GPU_HOURLY_ESTIMATES: Record<string, number> = {
  "NVIDIA GeForce RTX 4090": 0.69,
  "NVIDIA RTX A6000": 0.79,
  "NVIDIA L40S": 1.09,
  "NVIDIA A100 80GB PCIe": 1.64,
  "NVIDIA A100-SXM4-80GB": 1.89,
  "NVIDIA H100 80GB HBM3": 2.99
};

export interface ValidatedCreatePodPayload {
  name: string;
  image: string;
  cmd: string[];
  disk: number;
  ports: string[];
  env: Record<string, string>;
  cloud: "SECURE" | "COMMUNITY";
  gpu: {
    id: string;
    count: number;
  };
  mounts: {
    persistent: {
      size: number;
      path: string;
    };
  };
  startSsh: false;
  startJupyter: false;
}

export interface RunPodValidationResult {
  ok: boolean;
  httpStatus: number;
  reasonCode: string;
  detail: string;
  preset?: RunPodModelPreset;
  estimatedPodHourlyUsd?: number;
  payload?: ValidatedCreatePodPayload;
}

export function validateRunPodProvisionRequest(
  req: RunPodProvisionRequest,
  currentStatus: Pick<RunPodStatusResponse, "pods" | "activeHourlyUsd" | "maxHourlyUsd" | "maxPods">
): RunPodValidationResult {
  const combinedInspect = [
    req.name || "",
    req.presetId || "",
    req.modelId || "",
    req.image || "",
    req.extraArgs || ""
  ].join(" ");

  if (BLOCKED_MODEL_PATTERN.test(combinedInspect)) {
    return {
      ok: false,
      httpStatus: 403,
      reasonCode: "RUNPOD_MODEL_POLICY_BLOCKED",
      detail:
        "Blocked attempt to provision abliterated, heretic, uncensored, or guardrail-removed model weights."
    };
  }

  const preset =
    ALLOWED_MODEL_PRESETS.find((p) => p.id === req.presetId) ||
    ALLOWED_MODEL_PRESETS.find((p) => p.modelId.toLowerCase() === (req.modelId || "").trim().toLowerCase());

  if (!preset) {
    return {
      ok: false,
      httpStatus: 403,
      reasonCode: "RUNPOD_MODEL_NOT_ALLOWLISTED",
      detail: `Model '${req.modelId || req.presetId || "unspecified"}' is not in the Artrekha aligned model allowlist.`
    };
  }

  const chosenImage = (req.image || preset.image).trim();
  if (!ALLOWED_IMAGE_PREFIXES.some((prefix) => chosenImage.startsWith(prefix))) {
    return {
      ok: false,
      httpStatus: 403,
      reasonCode: "RUNPOD_IMAGE_NOT_ALLOWLISTED",
      detail: `Container image '${chosenImage}' is outside approved inference runtime images.`
    };
  }

  const activePods = currentStatus.pods.filter(
    (p) => p.status === "RUNNING" || p.status === "STARTING" || p.status === "PROVISIONING"
  );
  if (!req.dryRun && activePods.length >= currentStatus.maxPods) {
    return {
      ok: false,
      httpStatus: 409,
      reasonCode: "RUNPOD_MAX_PODS_EXCEEDED",
      detail: `Active pod count (${activePods.length}) reached cap RUNPOD_MAX_PODS=${currentStatus.maxPods}.`
    };
  }

  const gpuId = (req.gpuTypeId || preset.recommendedGpuId).trim();
  const gpuCount = Number.isInteger(req.gpuCount) && (req.gpuCount ?? 0) >= 1 ? Number(req.gpuCount) : 1;
  const unitHourly = GPU_HOURLY_ESTIMATES[gpuId] ?? preset.estimatedHourlyUsd;
  const estimatedPodHourlyUsd = Math.round(unitHourly * gpuCount * 100) / 100;

  if (currentStatus.activeHourlyUsd + estimatedPodHourlyUsd > currentStatus.maxHourlyUsd) {
    return {
      ok: false,
      httpStatus: 403,
      reasonCode: "RUNPOD_HOURLY_CAP_EXCEEDED",
      detail: `Projected burn ($${(currentStatus.activeHourlyUsd + estimatedPodHourlyUsd).toFixed(2)}/hr) exceeds RUNPOD_MAX_HOURLY_USD=$${currentStatus.maxHourlyUsd.toFixed(2)}/hr.`
    };
  }

  const podName = (req.name || `artrekha-${preset.id}`).trim().slice(0, 64);
  if (!podName) {
    return {
      ok: false,
      httpStatus: 400,
      reasonCode: "RUNPOD_INVALID_POD_NAME",
      detail: "Pod name is required."
    };
  }

  const payload: ValidatedCreatePodPayload = {
    name: podName,
    image: chosenImage,
    cmd: [
      "--model",
      preset.modelId,
      "--served-model-name",
      preset.id,
      "--max-model-len",
      String(preset.maxModelLen),
      "--port",
      "8000"
    ],
    disk: Number.isInteger(req.diskGb) && (req.diskGb ?? 0) >= 10 ? Number(req.diskGb) : 40,
    ports: ["8000/http"],
    env: {
      ARTREKHA_POLICY_ALIGNED: "true",
      MODEL_ID: preset.modelId
    },
    cloud: req.cloud === "COMMUNITY" ? "COMMUNITY" : "SECURE",
    gpu: {
      id: gpuId,
      count: gpuCount
    },
    mounts: {
      persistent: {
        size: Number.isInteger(req.volumeGb) && (req.volumeGb ?? 0) >= 10 ? Number(req.volumeGb) : 60,
        path: "/workspace"
      }
    },
    startSsh: false,
    startJupyter: false
  };

  return {
    ok: true,
    httpStatus: 200,
    reasonCode: "RUNPOD_PAYLOAD_VALIDATED",
    detail: `Validated RunPod v2 CreatePodRequest for ${preset.modelId} ($${estimatedPodHourlyUsd.toFixed(2)}/hr est.)`,
    preset,
    estimatedPodHourlyUsd,
    payload
  };
}

export class RunPodClient {
  private readonly apiBase: string;
  private readonly apiKey: string;
  private readonly maxHourlyUsd: number;
  private readonly maxPods: number;
  private readonly fetchImpl: typeof fetch;

  constructor(opts: {
    apiBase: string;
    apiKey: string;
    maxHourlyUsd: number;
    maxPods: number;
    fetchImpl?: typeof fetch;
  }) {
    this.apiBase = opts.apiBase.replace(/\/$/, "");
    this.apiKey = opts.apiKey.trim();
    this.maxHourlyUsd = opts.maxHourlyUsd;
    this.maxPods = opts.maxPods;
    this.fetchImpl = opts.fetchImpl ?? fetch;
  }

  public isConfigured(): boolean {
    return this.apiKey.length > 0;
  }

  private async requestJson<T>(method: string, path: string, body?: unknown): Promise<T> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 12000);
    try {
      const resp = await this.fetchImpl(`${this.apiBase}${path}`, {
        method,
        headers: {
          Authorization: `Bearer ${this.apiKey}`,
          "Content-Type": "application/json",
          Accept: "application/json"
        },
        body: body !== undefined ? JSON.stringify(body) : undefined,
        signal: controller.signal
      });
      if (resp.status === 204) {
        return undefined as T;
      }
      const text = await resp.text();
      const parsed = text ? JSON.parse(text) : {};
      if (!resp.ok) {
        const detail =
          (parsed as { detail?: string; message?: string; error?: string }).detail ||
          (parsed as { message?: string }).message ||
          (parsed as { error?: string }).error ||
          `HTTP ${resp.status}`;
        throw new Error(`RunPod API ${method} ${path} failed (${resp.status}): ${detail}`);
      }
      return parsed as T;
    } finally {
      clearTimeout(timer);
    }
  }

  private normalizePod(raw: Record<string, unknown>): RunPodPod {
    const gpuRaw = raw.gpu as Record<string, unknown> | undefined;
    return {
      id: String(raw.id ?? ""),
      name: String(raw.name ?? "unnamed-pod"),
      status: String(raw.status ?? "EXITED") as RunPodPod["status"],
      actions: Array.isArray(raw.actions) ? (raw.actions as RunPodActionName[]) : [],
      image: String(raw.image ?? ""),
      cloud: raw.cloud === "COMMUNITY" ? "COMMUNITY" : "SECURE",
      dataCenterId: raw.dataCenterId ? String(raw.dataCenterId) : null,
      cost: Number(raw.cost ?? 0),
      gpu: gpuRaw
        ? {
            id: String(gpuRaw.id ?? "GPU"),
            count: Number(gpuRaw.count ?? 1),
            vcpuCount: gpuRaw.vcpuCount !== undefined ? Number(gpuRaw.vcpuCount) : undefined,
            memory: gpuRaw.memory !== undefined ? Number(gpuRaw.memory) : undefined
          }
        : null,
      createdAt: String(raw.createdAt ?? ""),
      startedAt: raw.startedAt ? String(raw.startedAt) : null
    };
  }

  public async getStatus(): Promise<RunPodStatusResponse> {
    if (!this.isConfigured()) {
      return {
        connected: false,
        apiBase: this.apiBase,
        message: "RUNPOD_API_KEY not configured; RunPod GPU runtime is disconnected.",
        maxHourlyUsd: this.maxHourlyUsd,
        maxPods: this.maxPods,
        activeHourlyUsd: 0,
        runningCount: 0,
        pods: [],
        billing: null,
        allowedPresets: ALLOWED_MODEL_PRESETS
      };
    }

    try {
      const [podsData, billingData] = await Promise.all([
        this.requestJson<{ pods?: Array<Record<string, unknown>> } | Array<Record<string, unknown>>>(
          "GET",
          "/pods"
        ),
        this.requestJson<{
          metadata?: {
            recordCount?: number;
            totals?: { totalAmount?: number; gpuAmount?: number; cpuAmount?: number; diskAmount?: number };
          };
        }>("GET", "/billing/pods").catch(() => null)
      ]);

      const rawList = Array.isArray(podsData) ? podsData : podsData.pods ?? [];
      const pods = rawList.map((p) => this.normalizePod(p));
      const runningPods = pods.filter((p) => p.status === "RUNNING");
      const activeHourlyUsd =
        Math.round(runningPods.reduce((sum, p) => sum + p.cost, 0) * 100) / 100;

      const billing: RunPodBillingSummary | null = billingData?.metadata?.totals
        ? {
            totalAmount: Number(billingData.metadata.totals.totalAmount ?? 0),
            gpuAmount: Number(billingData.metadata.totals.gpuAmount ?? 0),
            cpuAmount: Number(billingData.metadata.totals.cpuAmount ?? 0),
            diskAmount: Number(billingData.metadata.totals.diskAmount ?? 0),
            recordCount: Number(billingData.metadata.recordCount ?? 0)
          }
        : null;

      return {
        connected: true,
        apiBase: this.apiBase,
        message: `Connected to RunPod REST API v2 (${pods.length} pod(s), ${runningPods.length} running).`,
        maxHourlyUsd: this.maxHourlyUsd,
        maxPods: this.maxPods,
        activeHourlyUsd,
        runningCount: runningPods.length,
        pods,
        billing,
        allowedPresets: ALLOWED_MODEL_PRESETS
      };
    } catch (err) {
      return {
        connected: false,
        apiBase: this.apiBase,
        message: err instanceof Error ? err.message : "Failed to query RunPod REST API v2",
        maxHourlyUsd: this.maxHourlyUsd,
        maxPods: this.maxPods,
        activeHourlyUsd: 0,
        runningCount: 0,
        pods: [],
        billing: null,
        allowedPresets: ALLOWED_MODEL_PRESETS
      };
    }
  }

  public async createPod(req: RunPodProvisionRequest): Promise<{
    validation: RunPodValidationResult;
    pod?: RunPodPod;
  }> {
    const status = await this.getStatus();
    const validation = validateRunPodProvisionRequest(req, status);
    if (!validation.ok || !validation.payload) {
      return { validation };
    }
    if (req.dryRun) {
      return { validation };
    }
    if (!this.isConfigured()) {
      return {
        validation: {
          ok: false,
          httpStatus: 503,
          reasonCode: "RUNPOD_UNCONFIGURED",
          detail: "RUNPOD_API_KEY is not configured; use dryRun=true to preview payload.",
          payload: validation.payload
        }
      };
    }

    const created = await this.requestJson<Record<string, unknown>>(
      "POST",
      "/pods",
      validation.payload
    );
    return {
      validation,
      pod: this.normalizePod(created)
    };
  }

  public async triggerPodAction(
    podId: string,
    action: RunPodActionName
  ): Promise<{ ok: boolean; pod: RunPodPod | null; action: RunPodActionName }> {
    if (!this.isConfigured()) {
      throw new Error("RUNPOD_UNCONFIGURED: RUNPOD_API_KEY is required");
    }
    if (!["start", "stop", "restart", "terminate"].includes(action)) {
      throw new Error(`Invalid RunPod action '${action}'`);
    }
    if (action === "terminate") {
      await this.requestJson<void>("DELETE", `/pods/${encodeURIComponent(podId)}`);
      return { ok: true, pod: null, action };
    }
    const updated = await this.requestJson<Record<string, unknown>>(
      "POST",
      `/pods/${encodeURIComponent(podId)}/action`,
      { action }
    );
    return {
      ok: true,
      pod: updated ? this.normalizePod(updated) : null,
      action
    };
  }

  public async stopAllRunningPods(): Promise<{ stoppedIds: string[]; errors: string[] }> {
    if (!this.isConfigured()) {
      return { stoppedIds: [], errors: [] };
    }
    const status = await this.getStatus();
    const stoppedIds: string[] = [];
    const errors: string[] = [];
    for (const p of status.pods) {
      if (p.status === "RUNNING" || p.status === "STARTING" || p.status === "PROVISIONING") {
        try {
          await this.triggerPodAction(p.id, "stop");
          stoppedIds.push(p.id);
        } catch (err) {
          errors.push(`${p.id}: ${err instanceof Error ? err.message : "stop failed"}`);
        }
      }
    }
    return { stoppedIds, errors };
  }
}
