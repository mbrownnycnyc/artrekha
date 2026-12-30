import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type http from "node:http";
import { createApp } from "../src/app.js";
import type { ExecFn } from "../src/setup/runner.js";
import { makeTestConfig } from "./helpers.js";

function seedDockerFleetIac(dataDir: string, repoRoot: string, deployed = true) {
  fs.mkdirSync(path.join(repoRoot, "deploy", "iac", "terraform", "docker"), { recursive: true });
  fs.mkdirSync(path.join(dataDir, "setup", "docker"), { recursive: true });
  fs.mkdirSync(path.join(dataDir, "tfstate"), { recursive: true });

  fs.writeFileSync(
    path.join(dataDir, "setup", "state.json"),
    JSON.stringify({
      status: "COMPLETE",
      answers: {
        target: "docker",
        iac: "tofu",
        docker: { context: "default", cellSubnetBase: "10.78.0.0/24" }
      },
      steps: {},
      observedPubkeySha256: "",
      updatedAt: new Date().toISOString()
    })
  );

  fs.writeFileSync(
    path.join(dataDir, "setup", "secrets.json"),
    JSON.stringify({
      modelApiKey: "super-secret-model-key-123456",
      spiderfootPassword: "sf-secret-password-987654",
      privateLlmApiKey: "",
      litellmMasterKey: "sk-litellm-master-key-abcdef",
      litellmDbPassword: "db-secret-password-112233",
      tykGwSecret: "tyk-gw-secret-445566",
      tykRedisPassword: "tyk-redis-secret-778899",
      tykExternalSecret: "",
      fleetConsoleToken: "fleet-token-00112233",
      pinnedPubkeySha256: "",
      cell: {
        operatorToken: "cell-op-secret-999999"
      }
    })
  );

  fs.writeFileSync(
    path.join(dataDir, "setup", "docker", "terraform.tfvars.json"),
    JSON.stringify({
      cells: {
        "cell-01": {
          index: 1,
          operator: "operator",
          approver: "approver"
        }
      }
    })
  );

  const resources = deployed
    ? [
        {
          mode: "managed",
          type: "terraform_data",
          name: "cell_project",
          instances: [{ index_key: "cell-01", attributes: { id: "proj-1" } }]
        },
        {
          mode: "managed",
          type: "terraform_data",
          name: "cell_up",
          instances: [{ index_key: "cell-01", attributes: { id: "up-1" } }]
        }
      ]
    : [];

  fs.writeFileSync(
    path.join(dataDir, "tfstate", "docker.tfstate"),
    JSON.stringify({ version: 4, resources })
  );
}

test("Console without IaC state reports managed cells unavailable and refuses destroy with 409", async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "artrekha-no-iac-"));
  const config = makeTestConfig(tmpDir, {
    mode: "token",
    tokens: [{ token: "op-tok-123456789", role: "operator", username: "operator" }]
  });
  const { app, ttlMonitor } = createApp(config);
  const server: http.Server = await new Promise((resolve) => {
    const s = app.listen(0, "127.0.0.1", () => resolve(s));
  });
  t.after(async () => {
    ttlMonitor.stop();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  const base = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
  const hdr = { Authorization: "Bearer op-tok-123456789", "Content-Type": "application/json" };

  const listRes = await fetch(`${base}/api/fleet/managed-cells`, { headers: hdr });
  assert.equal(listRes.status, 200);
  assert.deepEqual(await listRes.json(), {
    available: false,
    target: null,
    iac: null,
    cells: [],
    destroying: []
  });

  const destroyRes = await fetch(`${base}/api/fleet/cells/cell-01/destroy`, {
    method: "POST",
    headers: hdr,
    body: JSON.stringify({ confirmCellId: "cell-01" })
  });
  assert.equal(destroyRes.status, 409);
});

test("Managed cell destruction: RBAC, validation, tofu destroy args, secret masking, optional volume cleanup, and audit", async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "artrekha-cell-destroy-"));
  const repoRoot = path.join(tmpDir, "stage");
  const config = makeTestConfig(tmpDir, {
    mode: "token",
    tokens: [
      { token: "sub-tok-123456789", role: "submitter", username: "osint-shim" },
      { token: "view-tok-123456789", role: "viewer", username: "fleet-viewer" },
      { token: "op-tok-123456789", role: "operator", username: "operator" }
    ]
  });
  config.setupWizard.repoRoot = repoRoot;
  seedDockerFleetIac(config.dataDir, repoRoot, true);

  const calls: string[][] = [];
  let failDestroy = false;
  const mockExec: ExecFn = async (argv) => {
    calls.push(argv);
    if (argv[0] === "tofu" && argv.includes("init")) {
      return { code: 0, stdout: "OpenTofu has been successfully initialized!\n", stderr: "", timedOut: false };
    }
    if (argv[0] === "tofu" && argv.includes("destroy")) {
      if (failDestroy) {
        return {
          code: 1,
          stdout: "Destroy leaked super-secret-model-key-123456 in debug output\n",
          stderr: "docker compose down failed\n",
          timedOut: false
        };
      }
      // Simulate OpenTofu removing cell-01 from tfstate on success.
      fs.writeFileSync(
        path.join(config.dataDir, "tfstate", "docker.tfstate"),
        JSON.stringify({ version: 4, resources: [] })
      );
      return {
        code: 0,
        stdout: "Destroy complete! Resources: 2 destroyed. cell-op-secret-999999\n",
        stderr: "",
        timedOut: false
      };
    }
    if (argv[0] === "docker" && argv[1] === "volume" && argv[2] === "ls") {
      return {
        code: 0,
        stdout: "artex-cell-01_cp_data\nartex-cell-01_artex_db\nunrelated_shared_volume\n",
        stderr: "",
        timedOut: false
      };
    }
    if (argv[0] === "docker" && argv[1] === "volume" && argv[2] === "rm") {
      return { code: 0, stdout: argv.slice(3).join("\n"), stderr: "", timedOut: false };
    }
    return { code: 1, stdout: "", stderr: `unexpected command: ${argv.join(" ")}`, timedOut: false };
  };

  const { app, ttlMonitor } = createApp(config, { cellExec: mockExec });
  const server: http.Server = await new Promise((resolve) => {
    const s = app.listen(0, "127.0.0.1", () => resolve(s));
  });
  t.after(async () => {
    ttlMonitor.stop();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  const base = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
  const post = (p: string, body: unknown, token?: string) =>
    fetch(base + p, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...(token ? { Authorization: `Bearer ${token}` } : {})
      },
      body: JSON.stringify(body)
    });

  // 1. Viewer can list managed cells, cannot destroy.
  const listRes = await fetch(`${base}/api/fleet/managed-cells`, {
    headers: { Authorization: "Bearer view-tok-123456789" }
  });
  assert.equal(listRes.status, 200);
  assert.deepEqual(await listRes.json(), {
    available: true,
    target: "docker",
    iac: "tofu",
    destroying: [],
    cells: [
      {
        cellId: "cell-01",
        target: "docker",
        deployed: true,
        operator: "operator",
        approver: "approver",
        index: 1
      }
    ]
  });

  // 2. RBAC checks: unauth -> 401, viewer -> 403, submitter -> 403.
  assert.equal((await post("/api/fleet/cells/cell-01/destroy", { confirmCellId: "cell-01" })).status, 401);
  assert.equal((await post("/api/fleet/cells/cell-01/destroy", { confirmCellId: "cell-01" }, "view-tok-123456789")).status, 403);
  assert.equal((await post("/api/fleet/cells/cell-01/destroy", { confirmCellId: "cell-01" }, "sub-tok-123456789")).status, 403);

  // 3. Input validation: bad cellId -> 400, mismatched confirm -> 400, unknown cellId -> 404.
  assert.equal((await post("/api/fleet/cells/BAD_CELL/destroy", { confirmCellId: "BAD_CELL" }, "op-tok-123456789")).status, 400);
  assert.equal((await post("/api/fleet/cells/cell-01/destroy", { confirmCellId: "wrong" }, "op-tok-123456789")).status, 400);
  assert.equal((await post("/api/fleet/cells/cell-99/destroy", { confirmCellId: "cell-99" }, "op-tok-123456789")).status, 404);

  // 4. Operator destroys cell-01 without removing volumes.
  const okDestroy = await post(
    "/api/fleet/cells/cell-01/destroy",
    { confirmCellId: "cell-01", removeVolumes: false },
    "op-tok-123456789"
  );
  assert.equal(okDestroy.status, 200);
  const okJson = (await okDestroy.json()) as {
    ok: boolean;
    cellId: string;
    target: string;
    removedVolumes: string[];
    log: string;
  };
  assert.equal(okJson.ok, true);
  assert.equal(okJson.cellId, "cell-01");
  assert.equal(okJson.target, "docker");
  assert.deepEqual(okJson.removedVolumes, []);
  assert.ok(!okJson.log.includes("cell-op-secret-999999"), "secrets must be masked in destroy log");
  assert.match(okJson.log, /<secret:cel\.\.\.>/);

  assert.equal(calls.length, 2);
  assert.equal(calls[0][0], "tofu");
  assert.ok(calls[0].includes("init"));
  assert.equal(calls[1][0], "tofu");
  assert.ok(calls[1].includes("destroy"));
  assert.ok(calls[1].includes('-target=terraform_data.cell_up["cell-01"]'));
  assert.ok(calls[1].includes('-target=terraform_data.cell_project["cell-01"]'));
  assert.ok(calls[1].includes("-auto-approve"));

  // 5. After destroy, managed-cells reflects deployed: false and repeat destroy returns 409.
  const afterList = (await fetch(`${base}/api/fleet/managed-cells`, {
    headers: { Authorization: "Bearer view-tok-123456789" }
  }).then((r) => r.json())) as { cells: Array<{ cellId: string; deployed: boolean }> };
  assert.equal(afterList.cells[0].deployed, false);
  assert.equal((await post("/api/fleet/cells/cell-01/destroy", { confirmCellId: "cell-01" }, "op-tok-123456789")).status, 409);

  // 6. Reset state and test removeVolumes: true filters strictly to artex-cell-01_*.
  calls.length = 0;
  seedDockerFleetIac(config.dataDir, repoRoot, true);
  const volDestroy = await post(
    "/api/fleet/cells/cell-01/destroy",
    { confirmCellId: "cell-01", removeVolumes: true },
    "op-tok-123456789"
  );
  assert.equal(volDestroy.status, 200);
  const volJson = (await volDestroy.json()) as { ok: boolean; removedVolumes: string[] };
  assert.equal(volJson.ok, true);
  assert.deepEqual(volJson.removedVolumes, ["artex-cell-01_cp_data", "artex-cell-01_artex_db"]);
  assert.deepEqual(calls[2], ["docker", "volume", "ls", "-q", "--filter", "label=com.docker.compose.project=artex-cell-01"]);
  assert.deepEqual(calls[3], ["docker", "volume", "rm", "artex-cell-01_cp_data", "artex-cell-01_artex_db"]);

  // 7. Reset state and test failure path masks secrets and returns 500 + BLOCKED audit.
  calls.length = 0;
  seedDockerFleetIac(config.dataDir, repoRoot, true);
  failDestroy = true;
  const failRes = await post(
    "/api/fleet/cells/cell-01/destroy",
    { confirmCellId: "cell-01", removeVolumes: false },
    "op-tok-123456789"
  );
  assert.equal(failRes.status, 500);
  const failJson = (await failRes.json()) as { ok: boolean; log: string; error?: string };
  assert.equal(failJson.ok, false);
  assert.ok(!failJson.log.includes("super-secret-model-key-123456"), "secrets must be masked on failure");
  assert.match(failJson.log, /<secret:sup\.\.\.>/);

  // 8. Verify audit trail records start, OK, and BLOCKED outcomes under operator actor.
  const auditRes = await fetch(`${base}/api/audit?limit=100`, {
    headers: { Authorization: "Bearer view-tok-123456789" }
  });
  assert.equal(auditRes.status, 200);
  const events = ((await auditRes.json()) as { events: Array<{ category: string; action: string; actor: string; outcome: string }> }).events;
  const destroyEvents = events.filter((e) => e.category === "fleet" && e.action.startsWith("cell_destroy"));
  assert.ok(destroyEvents.some((e) => e.action === "cell_destroy_started" && e.actor === "operator"));
  assert.ok(destroyEvents.some((e) => e.action === "cell_destroy" && e.actor === "operator" && e.outcome === "OK"));
  assert.ok(destroyEvents.some((e) => e.action === "cell_destroy" && e.actor === "operator" && e.outcome === "BLOCKED"));
});
