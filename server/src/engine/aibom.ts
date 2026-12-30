import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type { AppConfig } from "../config.js";
import type { PersistedState } from "../store.js";
import type { PolicySigner } from "./signing.js";

export interface AiBomComponent {
  name: string;
  role: string;
  path?: string;
  sha256: string | null;
}

export interface AiBomDocument {
  schema: "artrekha.aibom.v1";
  generatedAt: string;
  engagementId: string;
  cellId: string;
  models: {
    privateFallbackEnabled: boolean;
    privateModel: string | null;
    privateBaseUrl: string | null;
  };
  policy: {
    status: string;
    sha256: string;
    signingKeyFingerprint: string;
    approverKeyFingerprint: string | null;
    opsecHash: string | null;
  };
  steering: {
    mode: string;
    packs: string[];
    eventCounts: Record<string, number>;
  };
  egress: {
    revision: number;
    pathTypes: string[];
    strategyModes: string[];
  };
  components: AiBomComponent[];
  bomSha256: string;
}

function fileSha256(absPath: string): string | null {
  try {
    if (!fs.existsSync(absPath)) return null;
    return crypto.createHash("sha256").update(fs.readFileSync(absPath)).digest("hex");
  } catch {
    return null;
  }
}

/**
 * Generate a deterministic, digest-verified AI-BOM for the running cell (Zero Trust G7).
 */
export function buildAiBom(deps: {
  config: AppConfig;
  state: PersistedState;
  signer: PolicySigner;
  repoRoot?: string;
}): AiBomDocument {
  const { config, state, signer } = deps;
  const repoRoot = deps.repoRoot ?? path.resolve(process.cwd(), "..");
  const steerPy = path.join(repoRoot, "deploy", "fleet", "shared", "litellm", "artex_steer.py");
  const rotatorMjs = path.join(repoRoot, "deploy", "fleet", "cell", "egress-rotator", "rotator.mjs");
  const baseNft = path.join(repoRoot, "deploy", "fleet", "cell", "nftables", "base-cell.nft");

  const components: AiBomComponent[] = [
    {
      name: "litellm-guardrail",
      role: "prompt-spotlight-and-exfil-filter",
      path: "deploy/fleet/shared/litellm/artex_steer.py",
      sha256: fileSha256(steerPy),
    },
    {
      name: "egress-rotator",
      role: "cgroup-nft-rotator",
      path: "deploy/fleet/cell/egress-rotator/rotator.mjs",
      sha256: fileSha256(rotatorMjs),
    },
    {
      name: "cell-firewall-baseline",
      role: "fail-closed-nftables",
      path: "deploy/fleet/cell/nftables/base-cell.nft",
      sha256: fileSha256(baseNft),
    },
  ];

  const payload = {
    schema: "artrekha.aibom.v1" as const,
    generatedAt: new Date().toISOString(),
    engagementId: state.scope.engagement_id,
    cellId: config.cellId,
    models: {
      privateFallbackEnabled: state.fallback?.enabled ?? false,
      privateModel: state.fallback?.model ?? (config.privateLlmModel || null),
      privateBaseUrl: state.fallback?.baseUrl ?? (config.privateLlmBaseUrl || null),
    },
    policy: {
      status: state.activePolicy.status,
      sha256: state.activePolicy.sha256,
      signingKeyFingerprint: signer.getFingerprint(),
      approverKeyFingerprint: state.activePolicy.approverKeyFingerprint ?? null,
      opsecHash: state.activePolicy.opsecHash ?? null,
    },
    steering: {
      mode: state.steering?.profile.mode ?? "enforce",
      packs: state.steering?.profile.packs ?? [],
      eventCounts: state.steering?.counts ?? {},
    },
    egress: {
      revision: state.egressRouter?.revision ?? 0,
      pathTypes: [...new Set((state.egressRouter?.paths ?? []).map((p) => p.type))],
      strategyModes: [...new Set((state.egressRouter?.strategies ?? []).map((s) => s.mode))],
    },
    components,
  };

  const bomSha256 = crypto
    .createHash("sha256")
    .update(JSON.stringify({ ...payload, generatedAt: "" }), "utf8")
    .digest("hex");

  return {
    ...payload,
    bomSha256,
  };
}
