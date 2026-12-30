// Everything MOCK mode needs, behind one dynamic import: `import("./mock")`. The console loads this
// chunk only when the server reports features.mock = true; production builds never fetch it.
import { createInitialMockState as createBaseMockState } from "./mockData";
import { createMockAuditHistory } from "./chartsMock";
import type { MockBundleState } from "./mockData";

export {
  buildMockDeploymentArtifacts,
  mockApplyRunPodAction,
  mockClassifyPrompt,
  mockCorroborateDns,
  mockRunArgusTest,
  mockValidateAndProvisionRunPod,
  rebuildMockGates
} from "./mockData";
export type { MockBundleState } from "./mockData";
export { createMockCandidates, createMockFleet } from "./fleetMock";
export { buildMockActivity } from "./activityMock";
export { createMockDecisions, createMockSpend } from "./chartsMock";
export { mockReview } from "./opsecMock";
export { MOCK_PACKS, MOCK_TOOL_PROFILES, MOCK_GO_TLS_NOTE, mockSnapshot } from "./steeringMock";

export function createInitialMockState(): MockBundleState {
  const base = createBaseMockState();
  return { ...base, auditEvents: [...base.auditEvents, ...createMockAuditHistory()].sort((a, b) => b.timestamp.localeCompare(a.timestamp)) };
}
export { mockVcs } from "./vcsMock";
export { createMockEgressState, createMockEgressPreview, createMockEgressDiff } from "./egressMock";
export { createMockScanPlans, createMockEnrichmentRequests, createMockModuleCatalogue } from "./reconMock";
export { createMockFallbackStatus } from "./fallbackMock";
