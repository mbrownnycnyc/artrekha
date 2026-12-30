import path from "node:path";

// Host-path translation for bind mounts.
//
// ARTREKHA runs in a container with the ARTEX filesystem layout: /app/data, /app/keys and /app/artex-src
// (host: sibling folders data/, keys/ and artex-src/ under ARTREKHA_HOME). It drives the HOST Docker
// daemon (through the socket proxy), and the daemon resolves every compose bind-mount source on the host,
// not inside this container. So wherever a path becomes a bind-mount source, translate the container
// path to the host path of the same directory. The roots are told to us by env vars:
//
//   ARTREKHA_HOST_DATA_ROOT   host directory mounted at DATA_DIR            (/app/data)
//   ARTREKHA_HOST_KEYS_DIR    host directory mounted at ARTREKHA_KEYS_DIR   (/app/keys)
//   ARTREKHA_HOST_ARTEX_SRC   host directory mounted at ARTREKHA_ARTEX_SRC  (/app/artex-src)
//
// When a root is unset the path maps to itself, which keeps same-path deployments working.

export interface HostRoots {
  dataDir: string;
  hostDataRoot?: string;
  keysDir?: string;
  hostKeysDir?: string;
  artexSrc?: string;
  hostArtexSrc?: string;
}

export function hostRootsFromEnv(dataDir: string, env: NodeJS.ProcessEnv = process.env): HostRoots {
  const clean = (v: string | undefined) => (v && v.trim() ? v.trim() : undefined);
  return {
    dataDir,
    hostDataRoot: clean(env.ARTREKHA_HOST_DATA_ROOT),
    keysDir: clean(env.ARTREKHA_KEYS_DIR),
    hostKeysDir: clean(env.ARTREKHA_HOST_KEYS_DIR),
    artexSrc: clean(env.ARTREKHA_ARTEX_SRC),
    hostArtexSrc: clean(env.ARTREKHA_HOST_ARTEX_SRC)
  };
}

const POSIX = path.posix;

function under(root: string, p: string): string | null {
  const r = POSIX.resolve(root);
  const q = POSIX.resolve(p);
  if (q === r) return "";
  return q.startsWith(r.endsWith("/") ? r : `${r}/`) ? q.slice(r.length).replace(/^\//, "") : null;
}

// Container path -> host path. Paths outside both roots are returned unchanged.
export function toHostPath(roots: HostRoots, p: string): string {
  const pairs: Array<[string | undefined, string | undefined]> = [
    [roots.dataDir, roots.hostDataRoot],
    [roots.keysDir, roots.hostKeysDir],
    [roots.artexSrc, roots.hostArtexSrc]
  ];
  for (const [container, host] of pairs) {
    if (!container || !host) continue;
    const rel = under(container, p);
    if (rel !== null) return rel ? POSIX.join(host, rel) : host;
  }
  return p;
}

// Env that the fleet compose files read for their bind-mount sources (docker target only).
//   ARTREKHA_HOST_FLEET_DIR  host path of deploy/fleet (litellm, tyk and nft files)
//   TYK_APPS_DIR             host path of the generated Tyk API definitions
//   ARTEX_SRC_HOST           host path of the ARTEX source (its skills directory)
// Only set when a translation actually applies, so same-path deployments render exactly as before.
export function hostBindEnv(roots: HostRoots, fleetDir: string, tykAppsDir: string, artexSrc: string): Record<string, string> {
  const out: Record<string, string> = {};
  const set = (k: string, container: string) => {
    const host = toHostPath(roots, container);
    if (host !== container) out[k] = host;
  };
  set("ARTREKHA_HOST_FLEET_DIR", fleetDir);
  set("TYK_APPS_DIR", tykAppsDir);
  set("ARTEX_SRC_HOST", artexSrc);
  return out;
}
