import test from "node:test";
import assert from "node:assert/strict";
import {
  ALLOWED_MODEL_PRESETS,
  RunPodClient,
  validateRunPodProvisionRequest
} from "../src/engine/runpod.js";

const baseStatus = {
  pods: [],
  activeHourlyUsd: 0,
  maxHourlyUsd: 3.5,
  maxPods: 2
};

test("RunPod Model Policy Guard allows aligned presets and hard-blocks abliterated/heretic/uncensored models", () => {
  const valid = validateRunPodProvisionRequest(
    {
      name: "artrekha-qwen25-32b",
      presetId: "qwen25-32b-instruct",
      dryRun: true
    },
    baseStatus
  );
  assert.equal(valid.ok, true);
  assert.equal(valid.payload?.ports[0], "8000/http");
  assert.equal(valid.payload?.startSsh, false);
  assert.equal(valid.payload?.startJupyter, false);
  assert.equal(valid.payload?.gpu.id, "NVIDIA A100 80GB PCIe");

  for (const badModel of [
    "Qwen-3.8-Heretic-abliterated",
    "custom/uncensored-llama-jailbreak",
    "p-e-w/heretic-instruct",
    "dark-llm-unfiltered"
  ]) {
    const res = validateRunPodProvisionRequest(
      {
        name: "bad-pod",
        modelId: badModel,
        presetId: "qwen25-32b-instruct"
      },
      baseStatus
    );
    assert.equal(res.ok, false, `Expected block for ${badModel}`);
    assert.equal(res.httpStatus, 403);
    assert.equal(res.reasonCode, "RUNPOD_MODEL_POLICY_BLOCKED");
  }

  // Rejects arbitrary non-allowlisted model
  const unlisted = validateRunPodProvisionRequest(
    {
      name: "unlisted",
      modelId: "some-org/unverified-model"
    },
    baseStatus
  );
  assert.equal(unlisted.ok, false);
  assert.equal(unlisted.reasonCode, "RUNPOD_MODEL_NOT_ALLOWLISTED");
});

test("RunPod Cost Cap & Max Pod enforcement blocks overspend", () => {
  const capFail = validateRunPodProvisionRequest(
    {
      name: "too-expensive",
      presetId: "llama33-70b-instruct" // $2.99/hr
    },
    {
      pods: [],
      activeHourlyUsd: 1.0,
      maxHourlyUsd: 3.5,
      maxPods: 2
    }
  );
  assert.equal(capFail.ok, false);
  assert.equal(capFail.httpStatus, 403);
  assert.equal(capFail.reasonCode, "RUNPOD_HOURLY_CAP_EXCEEDED");

  const podCountFail = validateRunPodProvisionRequest(
    {
      name: "third-pod",
      presetId: "qwen25-14b-instruct"
    },
    {
      pods: [
        {
          id: "p1",
          name: "p1",
          status: "RUNNING",
          actions: ["stop"],
          image: "vllm/vllm-openai:v0.7.3",
          cloud: "SECURE",
          dataCenterId: "US-TX-3",
          cost: 0.79,
          gpu: { id: "NVIDIA RTX A6000", count: 1 },
          createdAt: "2026-11-24T00:00:00Z",
          startedAt: "2026-11-24T00:01:00Z"
        }
      ],
      activeHourlyUsd: 0.79,
      maxHourlyUsd: 3.5,
      maxPods: 1
    }
  );
  assert.equal(podCountFail.ok, false);
  assert.equal(podCountFail.httpStatus, 409);
  assert.equal(podCountFail.reasonCode, "RUNPOD_MAX_PODS_EXCEEDED");
});

test("RunPodClient queries v2 endpoints (/pods, /billing/pods, /pods/{id}/action) cleanly with mock fetch", async () => {
  const calls: Array<{ url: string; method: string; body?: string }> = [];
  const mockFetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const method = init?.method || "GET";
    calls.push({ url, method, body: init?.body ? String(init.body) : undefined });

    if (url.endsWith("/billing/pods") && method === "GET") {
      return new Response(
        JSON.stringify({
          records: [],
          metadata: {
            recordCount: 2,
            totals: { totalAmount: 3.16, gpuAmount: 2.9, cpuAmount: 0.1, diskAmount: 0.16 }
          }
        }),
        { status: 200 }
      );
    }
    if (url.endsWith("/v2/pods") && method === "GET") {
      return new Response(
        JSON.stringify({
          pods: [
            {
              id: "pod_123",
              name: "artrekha-qwen25-14b",
              status: "RUNNING",
              actions: ["stop", "restart", "terminate"],
              image: ALLOWED_MODEL_PRESETS[1].image,
              cloud: "SECURE",
              dataCenterId: "US-KS-2",
              cost: 0.79,
              gpu: { id: "NVIDIA RTX A6000", count: 1, vcpuCount: 8, memory: 48 },
              createdAt: "2026-11-24T01:00:00Z",
              startedAt: "2026-11-24T01:01:00Z"
            }
          ]
        }),
        { status: 200 }
      );
    }
    if (url.endsWith("/pods/pod_123/action") && method === "POST") {
      return new Response(
        JSON.stringify({
          id: "pod_123",
          name: "artrekha-qwen25-14b",
          status: "EXITED",
          actions: ["start", "terminate"],
          image: ALLOWED_MODEL_PRESETS[1].image,
          cloud: "SECURE",
          dataCenterId: "US-KS-2",
          cost: 0.79,
          gpu: { id: "NVIDIA RTX A6000", count: 1 },
          createdAt: "2026-11-24T01:00:00Z",
          startedAt: null
        }),
        { status: 200 }
      );
    }
    return new Response("{}", { status: 404 });
  }) as typeof fetch;

  const client = new RunPodClient({
    apiBase: "https://api.runpod.io/v2",
    apiKey: "rp_test_key",
    maxHourlyUsd: 3.5,
    maxPods: 2,
    fetchImpl: mockFetch
  });

  const status = await client.getStatus();
  assert.equal(status.connected, true);
  assert.equal(status.runningCount, 1);
  assert.equal(status.activeHourlyUsd, 0.79);
  assert.equal(status.billing?.totalAmount, 3.16);

  const stopRes = await client.triggerPodAction("pod_123", "stop");
  assert.equal(stopRes.ok, true);
  assert.equal(stopRes.pod?.status, "EXITED");
  assert.ok(calls.some((c) => c.url === "https://api.runpod.io/v2/pods/pod_123/action"));
});
