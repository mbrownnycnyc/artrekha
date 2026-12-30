// Feature-flagged demo data. The ./mock chunk is fetched only when the server reports
// features.mock (ARTREKHA_FEATURES=mock); production consoles never load it and show no toggle.
export type MockModule = typeof import("./mock");

let pending: Promise<MockModule> | null = null;
export function loadMock(): Promise<MockModule> {
  pending ??= import("./mock");
  return pending;
}

// Without the bundle every mock function throws: callers are all inside dataMode === "mock" branches,
// which cannot be entered when the bundle is absent.
const disabled = new Proxy({} as MockModule, {
  get: (_t, name) => {
    if (name === "mockVcs") return null;
    return () => {
      throw new Error(`MOCK is disabled (ARTREKHA_FEATURES does not include mock): ${String(name)}`);
    };
  }
});

export function requireMock(mod: MockModule | null): MockModule {
  return mod ?? disabled;
}
