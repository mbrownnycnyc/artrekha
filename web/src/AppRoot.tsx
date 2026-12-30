import { useEffect, useState } from "react";
import { App, type AppProps } from "./App";
import { loadMock, type MockModule } from "./mockGate";

// Loads the demo bundle only when mockEnabled (server features.mock), then renders the console.
export function AppRoot(props: Omit<AppProps, "mock"> & { mockEnabled: boolean }) {
  const { mockEnabled, ...rest } = props;
  const [mock, setMock] = useState<MockModule | null>(null);
  const [failed, setFailed] = useState<string | null>(null);
  useEffect(() => {
    if (!mockEnabled) return;
    loadMock().then(setMock, (e: Error) => setFailed(e.message));
  }, [mockEnabled]);
  if (mockEnabled && !mock && !failed) return null;
  return <App key={mock ? "with-mock" : "live-only"} {...rest} mock={mock} />;
}
