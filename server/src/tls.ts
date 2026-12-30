// Optional native TLS for the console: ARTREKHA_TLS_CERT + ARTREKHA_TLS_KEY (PEM file paths).
// Both unset -> plain HTTP (the DSM reverse proxy is the documented alternative). Exactly one set -> error (fail closed).
import fs from "node:fs";

export interface TlsPaths {
  certPath: string;
  keyPath: string;
}

export function tlsPathsFromEnv(env: NodeJS.ProcessEnv): TlsPaths | null {
  const certPath = (env.ARTREKHA_TLS_CERT || "").trim();
  const keyPath = (env.ARTREKHA_TLS_KEY || "").trim();
  if (!certPath && !keyPath) return null;
  if (!certPath || !keyPath) throw new Error("ARTREKHA_TLS_CERT and ARTREKHA_TLS_KEY must both be set (got only one)");
  return { certPath, keyPath };
}

export function readTls(t: TlsPaths): { cert: Buffer; key: Buffer } {
  try {
    return { cert: fs.readFileSync(t.certPath), key: fs.readFileSync(t.keyPath) };
  } catch (e) {
    throw new Error(`cannot read TLS files (${t.certPath}, ${t.keyPath}): ${e instanceof Error ? e.message : String(e)}`);
  }
}
