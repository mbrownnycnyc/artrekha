import { useCallback, useEffect, useState } from "react";

// Hash routes: #view or #view?key=value&key2=value2. Every drill-down is a link (an <a href="#...">
// works without any JS), pushes a history entry so Back returns to the previous view, and survives a reload.
export interface Route<V extends string = string> {
  view: V;
  params: Record<string, string>;
}

export function parseHash<V extends string>(hash: string, valid: readonly V[], fallback: V): Route<V> {
  const raw = hash.replace(/^#/, "");
  const q = raw.indexOf("?");
  const name = q < 0 ? raw : raw.slice(0, q);
  const params: Record<string, string> = {};
  if (q >= 0) {
    for (const [k, v] of new URLSearchParams(raw.slice(q + 1))) if (v !== "") params[k] = v;
  }
  return { view: (valid as readonly string[]).includes(name) ? (name as V) : fallback, params };
}

export function buildHash(view: string, params: Record<string, string | undefined> = {}): string {
  const qs = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== "") qs.set(k, v);
  const s = qs.toString();
  return `#${view}${s ? `?${s}` : ""}`;
}

// App routes. One grammar for the whole console: #view?key=value. The legacy path form
// #/fleet/changes[/<sha>] stays valid (Fleet > Changes deep links); it parses to view "changes" + params.sha.
const SHA_RE = /^[0-9a-f]{7,40}$/;

export function parseAppHash<V extends string>(hash: string, valid: readonly V[], fallback: V): Route<V> {
  const raw = hash.replace(/^#/, "");
  if (!raw.startsWith("/")) return parseHash(hash, valid, fallback);
  const q = raw.indexOf("?");
  const segs = (q < 0 ? raw : raw.slice(0, q)).split("/").filter(Boolean);
  if (segs[0] === "fleet" && segs.length > 1) segs.shift();
  const base = parseHash(`#${segs[0] ?? ""}${q < 0 ? "" : raw.slice(q)}`, valid, fallback);
  if (segs[0] === "changes" && segs[1] && SHA_RE.test(segs[1])) base.params.sha = segs[1];
  return base;
}

export function buildAppHash(view: string, params: Record<string, string | undefined> = {}): string {
  if (view !== "changes") return buildHash(view, params);
  const { sha, ...rest } = params;
  const tail = buildHash("", rest).slice(1);
  return `#/fleet/changes${sha ? `/${sha}` : ""}${tail}`;
}

export type RouteParams = Record<string, string | undefined>;
// Pushes a history entry (Back returns to the previous view / filter).
export type AppNavigate = (view: string, params?: RouteParams) => void;

// Entity links. Every mention of a cell, policy hash, user or commit is an <a href> to one of these.
export const links = {
  cell: (cellId: string) => buildAppHash("cells", { cell: cellId }),
  policy: (hash: string) => buildAppHash("cells", { policy: hash.slice(0, 12) }),
  user: (name: string) => buildAppHash("admin", { actor: name }),
  commit: (sha: string) => buildAppHash("changes", { sha }),
  host: (host: string) => buildAppHash("gates", { host }),
  model: (model: string) => buildAppHash("runpod", { model }),
  to: (view: string, params: Record<string, string | undefined> = {}) => buildAppHash(view, params)
};

// Current params with some keys replaced (undefined drops a key). Used for filter links and removable chips.
export function hrefWith(view: string, params: RouteParams, patch: RouteParams): string {
  return buildAppHash(view, { ...params, ...patch });
}

export function useHashRoute<V extends string>(valid: readonly V[], fallback: V) {
  const read = useCallback(() => parseHash(window.location.hash, valid, fallback), [valid, fallback]);
  const [route, setRoute] = useState<Route<V>>(read);

  useEffect(() => {
    const onChange = () => setRoute(read());
    window.addEventListener("hashchange", onChange);
    window.addEventListener("popstate", onChange);
    return () => {
      window.removeEventListener("hashchange", onChange);
      window.removeEventListener("popstate", onChange);
    };
  }, [read]);

  const navigate = useCallback(
    (view: V, params: Record<string, string | undefined> = {}, opts: { replace?: boolean } = {}) => {
      const next = buildHash(view, params);
      if (window.location.hash !== next) {
        if (opts.replace) window.history.replaceState(null, "", next);
        else window.history.pushState(null, "", next);
      }
      setRoute(parseHash(next, valid, fallback));
    },
    [valid, fallback]
  );

  return { view: route.view, params: route.params, navigate };
}
