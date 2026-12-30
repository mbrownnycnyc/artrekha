import fs from "node:fs";
import path from "node:path";
import { maskText, secretValues, setupPaths } from "../setup/plan.js";
import { childEnv, runCommands, spawnExec, type ExecFn } from "../setup/runner.js";
import type { IacBinary, PlannedCommand, SetupState, SetupTarget, WizardAnswers, WizardSecrets } from "../setup/types.js";

export const CELL_ID_RE = /^[a-z0-9][a-z0-9-]{1,30}$/;
const VOLUME_NAME_RE = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$/;

export interface ManagedCellInfo {
  cellId: string;
  target: SetupTarget;
  deployed: boolean;
  operator: string | null;
  approver: string | null;
  index: number | null;
}

export interface ManagedCellsStatus {
  available: boolean;
  target: SetupTarget | null;
  iac: IacBinary | null;
  cells: ManagedCellInfo[];
}

export interface DestroyCellResult {
  ok: boolean;
  cellId: string;
  target: SetupTarget;
  removedVolumes: string[];
  log: string;
  error?: string;
}

type TfvarsCellEntry = {
  index?: number;
  operator?: string;
  approver?: string;
};

type TfStateResource = {
  mode?: string;
  type?: string;
  name?: string;
  instances?: Array<{ index_key?: unknown }>;
};

function readJson<T>(file: string): T | null {
  try {
    return fs.existsSync(file) ? (JSON.parse(fs.readFileSync(file, "utf8")) as T) : null;
  } catch {
    return null;
  }
}

function readSetupConfig(dataDir: string): { answers: WizardAnswers | null; target: SetupTarget; iac: IacBinary } {
  const setupState = readJson<SetupState>(path.join(dataDir, "setup", "state.json"));
  const answers = setupState?.answers ?? null;
  const target: SetupTarget = answers?.target === "kubernetes" ? "kubernetes" : "docker";
  const iac: IacBinary = answers?.iac === "terraform" ? "terraform" : "tofu";
  return { answers, target, iac };
}

function deployedCellIdsFromState(tfstatePath: string, target: SetupTarget): Set<string> {
  const state = readJson<{ resources?: TfStateResource[] }>(tfstatePath);
  const deployed = new Set<string>();
  for (const r of state?.resources ?? []) {
    if (r.mode !== undefined && r.mode !== "managed") continue;
    const isDockerCell = target === "docker" && r.type === "terraform_data" && (r.name === "cell_up" || r.name === "cell_project");
    const isK8sCell =
      target === "kubernetes" &&
      ((r.type === "helm_release" && r.name === "cell") || (r.type === "kubernetes_namespace_v1" && r.name === "cell"));
    if (!isDockerCell && !isK8sCell) continue;
    for (const inst of r.instances ?? []) {
      if (typeof inst.index_key === "string" && CELL_ID_RE.test(inst.index_key)) {
        deployed.add(inst.index_key);
      }
    }
  }
  return deployed;
}

/**
 * Inspect the fleet console's IaC state to list managed cells and whether they are currently deployed.
 */
export function listManagedCells(opts: { dataDir: string; repoRoot: string }): ManagedCellsStatus {
  const { target, iac } = readSetupConfig(opts.dataDir);
  const paths = setupPaths(opts.repoRoot, opts.dataDir, target);
  if (!fs.existsSync(paths.tfModuleDir) || !fs.existsSync(paths.tfvarsPath) || !fs.existsSync(paths.tfstatePath)) {
    return { available: false, target: null, iac: null, cells: [] };
  }

  const tfvars = readJson<{ cells?: Record<string, TfvarsCellEntry> }>(paths.tfvarsPath);
  const tfvarsCells = tfvars?.cells ?? {};
  const deployedIds = deployedCellIdsFromState(paths.tfstatePath, target);
  const allIds = new Set<string>([...Object.keys(tfvarsCells), ...deployedIds]);

  const cells: ManagedCellInfo[] = [...allIds]
    .filter((id) => CELL_ID_RE.test(id))
    .map((cellId) => {
      const entry = tfvarsCells[cellId];
      return {
        cellId,
        target,
        deployed: deployedIds.has(cellId),
        operator: typeof entry?.operator === "string" ? entry.operator : null,
        approver: typeof entry?.approver === "string" ? entry.approver : null,
        index: typeof entry?.index === "number" ? entry.index : null
      };
    })
    .sort((a, b) => {
      if (a.index !== null && b.index !== null && a.index !== b.index) return a.index - b.index;
      if (a.index !== null && b.index === null) return -1;
      if (a.index === null && b.index !== null) return 1;
      return a.cellId.localeCompare(b.cellId);
    });

  return { available: true, target, iac, cells };
}

/**
 * Tear down a single managed cell via OpenTofu/Terraform destroy, and optionally remove its Docker volumes.
 */
export async function destroyManagedCell(opts: {
  dataDir: string;
  repoRoot: string;
  cellId: string;
  removeVolumes?: boolean;
  exec?: ExecFn;
}): Promise<DestroyCellResult> {
  const { cellId } = opts;
  const { answers, target, iac } = readSetupConfig(opts.dataDir);
  if (!CELL_ID_RE.test(cellId)) {
    return { ok: false, cellId, target, removedVolumes: [], log: "", error: `Invalid cellId '${cellId}'` };
  }

  const paths = setupPaths(opts.repoRoot, opts.dataDir, target);
  const secrets = readJson<WizardSecrets>(path.join(opts.dataDir, "setup", "secrets.json"));
  const masks = secretValues(secrets);
  const exec = opts.exec ?? spawnExec;

  const env: Record<string, string> =
    target === "docker"
      ? { DOCKER_CONTEXT: answers?.docker?.context || "default" }
      : answers?.kubernetes?.kubeconfigPath
        ? { KUBECONFIG: answers.kubernetes.kubeconfigPath }
        : {};

  const targets =
    target === "docker"
      ? [`-target=terraform_data.cell_up["${cellId}"]`, `-target=terraform_data.cell_project["${cellId}"]`]
      : [`-target=helm_release.cell["${cellId}"]`, `-target=kubernetes_namespace_v1.cell["${cellId}"]`];

  const commands: PlannedCommand[] = [
    {
      argv: [iac, `-chdir=${paths.tfModuleDir}`, "init", "-input=false", "-no-color", `-backend-config=path=${paths.tfstatePath}`],
      timeoutMs: 10 * 60_000,
      label: `Initialize ${iac} backend for ${target}`
    },
    {
      argv: [iac, `-chdir=${paths.tfModuleDir}`, "destroy", "-input=false", "-no-color", `-var-file=${paths.tfvarsPath}`, ...targets, "-auto-approve"],
      timeoutMs: 15 * 60_000,
      label: `Destroy cell ${cellId} (${target})`
    }
  ];

  const lines: string[] = [];
  const outcome = await runCommands(commands, env, (line) => lines.push(line), exec);
  if (!outcome.ok) {
    return {
      ok: false,
      cellId,
      target,
      removedVolumes: [],
      log: maskText(lines.join("\n"), masks),
      error: `${iac} destroy failed for ${cellId}`
    };
  }

  const removedVolumes: string[] = [];
  if (opts.removeVolumes === true && target === "docker") {
    const projectPrefix = `artex-${cellId}_`;
    const lsArgv = ["docker", "volume", "ls", "-q", "--filter", `label=com.docker.compose.project=artex-${cellId}`];
    lines.push(`$ ${lsArgv.join(" ")}`);
    const lsRes = await exec(lsArgv, { env: childEnv(env), timeoutMs: 60_000 });
    if (lsRes.stdout.trim()) lines.push(lsRes.stdout.trimEnd());
    if (lsRes.stderr.trim()) lines.push(lsRes.stderr.trimEnd());
    if (lsRes.code !== 0 || lsRes.error) {
      if (lsRes.error) lines.push(`! ${lsRes.error}`);
      return {
        ok: false,
        cellId,
        target,
        removedVolumes,
        log: maskText(lines.join("\n"), masks),
        error: lsRes.error || `Failed to list Docker volumes for ${cellId}`
      };
    }

    const vols = lsRes.stdout
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter((v) => v.length > 0 && VOLUME_NAME_RE.test(v) && v.startsWith(projectPrefix));

    if (vols.length > 0) {
      const rmArgv = ["docker", "volume", "rm", ...vols];
      lines.push(`$ ${rmArgv.join(" ")}`);
      const rmRes = await exec(rmArgv, { env: childEnv(env), timeoutMs: 60_000 });
      if (rmRes.stdout.trim()) lines.push(rmRes.stdout.trimEnd());
      if (rmRes.stderr.trim()) lines.push(rmRes.stderr.trimEnd());
      if (rmRes.code !== 0 || rmRes.error) {
        if (rmRes.error) lines.push(`! ${rmRes.error}`);
        return {
          ok: false,
          cellId,
          target,
          removedVolumes,
          log: maskText(lines.join("\n"), masks),
          error: rmRes.error || `Failed to remove Docker volumes for ${cellId}`
        };
      }
      removedVolumes.push(...vols);
    } else {
      lines.push(`# no ${projectPrefix}* volumes found`);
    }
  }

  return {
    ok: true,
    cellId,
    target,
    removedVolumes,
    log: maskText(lines.join("\n"), masks)
  };
}
