import { useEffect, useRef, useState } from "react";

// LIVE read-only feed for a chart view: fetch while enabled, refresh on an interval, never invent data.
export function useFeed<T>(enabled: boolean, load: () => Promise<T>, refreshMs = 30_000): { data: T | null; error: string | null } {
  const [state, setState] = useState<{ data: T | null; error: string | null }>({ data: null, error: null });
  const loadRef = useRef(load);
  loadRef.current = load;
  useEffect(() => {
    setState({ data: null, error: null });
    if (!enabled) return;
    let off = false;
    const run = () =>
      loadRef.current().then(
        (data) => { if (!off) setState({ data, error: null }); },
        (err: unknown) => { if (!off) setState((prev) => ({ data: prev.data, error: err instanceof Error ? err.message : String(err) })); }
      );
    void run();
    const t = window.setInterval(run, refreshMs);
    return () => { off = true; window.clearInterval(t); };
  }, [enabled, refreshMs]);
  return state;
}
