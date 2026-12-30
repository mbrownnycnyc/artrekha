// Container spec guard: host binds outside the allowlist, privileged, host pid/network are refused.
import test from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { fileURLToPath } from "node:url";
import yaml from "js-yaml";
import { checkComposeDoc, checkDockerArgv, checkFleetCompose, COMPOSE_YAML_SCHEMA, interpolate, isUnderAllowed } from "../src/setup/containerGuard.js";
import { runCommands, type ExecFn } from "../src/setup/runner.js";

const policy = { allowedRoots: ["/volume1/docker/artrekha/data", "/volume1/docker/artrekha/artex-src"] };
const env = { ARTEX_SRC: "/volume1/docker/artrekha/artex-src" };

test("isUnderAllowed: prefix tricks and traversal are not inside", () => {
  assert.equal(isUnderAllowed("/volume1/docker/artrekha/data", policy.allowedRoots), true);
  assert.equal(isUnderAllowed("/volume1/docker/artrekha/data/stage/x.yml", policy.allowedRoots), true);
  assert.equal(isUnderAllowed("/volume1/docker/artrekha/data-evil", policy.allowedRoots), false);
  assert.equal(isUnderAllowed("/volume1/docker/artrekha/data/../../../etc", policy.allowedRoots), false);
  assert.equal(isUnderAllowed("/", policy.allowedRoots), false);
  assert.equal(isUnderAllowed("relative/path", policy.allowedRoots), false);
  assert.equal(isUnderAllowed("/anything", ["/"]), false, "'/' is never a valid root");
  assert.equal(isUnderAllowed("C:\\Data\\x", ["c:\\data"]), true, "drive paths compare case-insensitively");
});

test("interpolate: defaults, unset and escapes", () => {
  assert.equal(interpolate("${A:-d}/x", {}), "d/x");
  assert.equal(interpolate("${A:-d}/x", { A: "/v" }), "/v/x");
  assert.equal(interpolate("${A}", {}), "");
  assert.equal(interpolate("$$HOME", {}), "$HOME");
});

test("compose: named volumes and binds under the roots pass", () => {
  const doc = { services: { a: { volumes: ["pgdata:/var/lib/postgresql/data", "./base.nft:/etc/base.nft:ro", "${ARTEX_SRC:-../x}/skills:/app/skills:ro"], network_mode: "service:gw", cap_add: ["NET_ADMIN"] } } };
  assert.deepEqual(checkComposeDoc(doc, "/volume1/docker/artrekha/data/stage/deploy/fleet/cell", env, policy), []);
});

test("compose: refuses outside binds, docker.sock, privileged, pid/network host", () => {
  const doc = {
    services: {
      root: { volumes: ["/:/host"] },
      sock: { volumes: ["/var/run/docker.sock:/var/run/docker.sock"] },
      dots: { volumes: ["../../../../../../../etc:/e"] },
      unsetvar: { volumes: ["${NOPE}/x:/x"] },
      long: { volumes: [{ type: "bind", source: "/etc", target: "/e" }] },
      priv: { privileged: true },
      pid: { pid: "host" },
      net: { network_mode: "host" }
    }
  };
  const v = checkComposeDoc(doc, "/volume1/docker/artrekha/data/stage/deploy/fleet/cell", env, policy);
  for (const name of ["root", "sock", "dots", "unsetvar", "long", "priv", "pid", "net"]) {
    assert.ok(v.some((x) => x.includes(`'${name}'`)), `service ${name} must be refused: ${v.join(" | ")}`);
  }
  assert.equal(v.length, 8);
});

test("docker argv: run/create flags", () => {
  const ok = checkDockerArgv(["docker", "run", "--rm", "--cap-add", "NET_ADMIN", "-v", "vol:/data", "-v", "/volume1/docker/artrekha/data/x:/x:ro", "alpine", "sh", "-c", "true"], policy);
  assert.deepEqual(ok, []);
  assert.equal(checkDockerArgv(["docker", "run", "--privileged", "alpine"], policy).length, 1);
  assert.equal(checkDockerArgv(["docker", "run", "--pid=host", "alpine"], policy).length, 1);
  assert.equal(checkDockerArgv(["docker", "run", "--network", "host", "alpine"], policy).length, 1);
  assert.equal(checkDockerArgv(["docker", "run", "-v", "/:/h", "alpine"], policy).length, 1);
  assert.equal(checkDockerArgv(["docker", "container", "create", "--volume=/etc:/e", "alpine"], policy).length, 1);
  assert.equal(checkDockerArgv(["docker", "run", "--mount", "type=bind,source=/etc,target=/e", "alpine"], policy).length, 1);
  assert.equal(checkDockerArgv(["docker", "run", "--mount", "type=volume,source=v,target=/e", "alpine"], policy).length, 0);
  assert.equal(checkDockerArgv(["docker", "ps"], policy).length, 0);
  assert.equal(checkDockerArgv(["tofu", "apply"], policy).length, 0);
});

test("runner: a guarded command is refused and never executed", async () => {
  let ran = 0;
  const exec: ExecFn = async () => { ran++; return { code: 0, stdout: "", stderr: "", timedOut: false }; };
  const log: string[] = [];
  const res = await runCommands([{ argv: ["docker", "run", "--privileged", "alpine"], timeoutMs: 1, label: "x" }], {}, (l) => log.push(l), exec, async () => undefined, (argv) => checkDockerArgv(argv, policy));
  assert.equal(res.ok, false);
  assert.equal(ran, 0);
  assert.ok(log.some((l) => l.startsWith("REFUSED")));
});

test("the shipped fleet compose files pass the guard (data root, fleet dir, ARTEX source)", () => {
  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
  const fleetDir = path.join(repoRoot, "deploy", "fleet");
  const roots = { allowedRoots: [path.join(repoRoot, "data"), fleetDir, path.join(repoRoot, "..", "ARTEX")] };
  assert.deepEqual(checkFleetCompose(fleetDir, { ARTEX_SRC: path.join(repoRoot, "..", "ARTEX"), TYK_APPS_DIR: path.join(repoRoot, "data", "tyk-apps") }, roots), []);
  assert.ok(checkFleetCompose(fleetDir, {}, { allowedRoots: ["/nowhere"] }).length > 0, "with a wrong allowlist the same files are refused");
});

test("compose schema: accepts Compose v2 !reset and !override tags while still refusing unsafe binds", () => {
  const raw = `
services:
  gw:
    ports: !reset []
    networks: !override
      cell_macvlan:
        ipv4_address: 203.0.113.21
  bad:
    volumes: !override ["/:/host"]
`;
  const doc = yaml.load(raw, { schema: COMPOSE_YAML_SCHEMA });
  const violations = checkComposeDoc(doc, "/volume1/docker/artrekha/data/stage/deploy/fleet/cell", env, policy);
  assert.equal(violations.length, 1);
  assert.match(violations[0], /'bad'.*host bind mount/);
});
