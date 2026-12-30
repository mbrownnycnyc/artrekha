// Mock data for the LLM Fallback view in demo mode.
import type { FallbackEventDto, FallbackStatusDto } from "../api";

export type MockFallbackEvent = FallbackEventDto;
export type MockFallbackStatus = FallbackStatusDto;

export function createMockFallbackStatus(): FallbackStatusDto {
  return {
    enabled: true,
    baseUrl: "https://abc123.trycloudflare.com/v1",
    model: "artex-private",
    healthy: true,
    lastCheckedAt: "2026-12-10T11:30:00Z",
    totalFallbacks: 23,
    totalSuccess: 19,
    totalRefused: 4,
    recentEvents: [
      {
        id: "fb-001",
        cell: "cell-01",
        at: "2026-12-10T11:28:00Z",
        originalModel: "artex-planner",
        fallbackModel: "artex-private",
        reason: "ContentPolicyViolationError",
        outcome: "success",
        latencyMs: 3200,
      },
      {
        id: "fb-002",
        cell: "cell-01",
        at: "2026-12-10T11:15:00Z",
        originalModel: "artex-worker",
        fallbackModel: "artex-private",
        reason: "ContentPolicyViolationError",
        outcome: "success",
        latencyMs: 4800,
      },
      {
        id: "fb-003",
        cell: "cell-01",
        at: "2026-12-10T10:50:00Z",
        originalModel: "artex-fast",
        fallbackModel: "artex-private",
        reason: "ContentPolicyViolationError",
        outcome: "refused",
        latencyMs: 12000,
      },
      {
        id: "fb-004",
        cell: "cell-01",
        at: "2026-12-10T09:30:00Z",
        originalModel: "artex-planner",
        fallbackModel: "artex-private",
        reason: "ContentPolicyViolationError",
        outcome: "success",
        latencyMs: 2900,
      },
      {
        id: "fb-005",
        cell: "cell-01",
        at: "2026-12-09T16:45:00Z",
        originalModel: "artex-worker",
        fallbackModel: "artex-private",
        reason: "ContentPolicyViolationError",
        outcome: "success",
        latencyMs: 3500,
      },
    ],
  };
}
