import test from "node:test";
import assert from "node:assert/strict";
import { hostBindEnv, toHostPath, type HostRoots } from "../src/setup/hostPaths.js";
import { interpolate } from "../src/setup/containerGuard.js";

const roots: HostRoots = {
  dataDir: "/app/data",
  hostDataRoot: "/var/lib/artrekha/data",
  keysDir: "/app/keys",
  hostKeysDir: "/var/lib/artrekha/keys",
  artexSrc: "/app/artex-src",
  hostArtexSrc: "/var/lib/artrekha/artex-src"
};

test("toHostPath maps the data dir and the ARTEX source to their host directories", () => {
  assert.equal(toHostPath(roots, "/app/data"), "/var/lib/artrekha/data");
  assert.equal(toHostPath(roots, "/app/data/stage/deploy/fleet"), "/var/lib/artrekha/data/stage/deploy/fleet");
  assert.equal(toHostPath(roots, "/app/artex-src/skills"), "/var/lib/artrekha/artex-src/skills");
});

test("toHostPath leaves other paths and prefix look-alikes alone", () => {
  assert.equal(toHostPath(roots, "/tmp/x"), "/tmp/x");
  assert.equal(toHostPath(roots, "/app/data-old/x"), "/app/data-old/x");
  assert.equal(toHostPath(roots, "/app/keys/policy-public.pem"), "/var/lib/artrekha/keys/policy-public.pem");
  assert.equal(toHostPath({ dataDir: "/data" }, "/data/stage"), "/data/stage");
});

test("hostBindEnv sets host paths only when a translation applies", () => {
  const env = hostBindEnv(roots, "/app/data/stage/deploy/fleet", "/app/data/setup/docker/generated/tyk-apps", "/app/artex-src");
  assert.deepEqual(env, {
    ARTREKHA_HOST_FLEET_DIR: "/var/lib/artrekha/data/stage/deploy/fleet",
    TYK_APPS_DIR: "/var/lib/artrekha/data/setup/docker/generated/tyk-apps",
    ARTEX_SRC_HOST: "/var/lib/artrekha/artex-src"
  });
  assert.deepEqual(hostBindEnv({ dataDir: "/data" }, "/data/stage/deploy/fleet", "/data/x", "/artex-src"), {});
});

test("interpolate resolves nested defaults used by the fleet compose files", () => {
  const src = "${ARTEX_SRC_HOST:-${ARTEX_SRC:-../../../../ARTEX}}/skills";
  assert.equal(interpolate(src, {}), "../../../../ARTEX/skills");
  assert.equal(interpolate(src, { ARTEX_SRC: "/app/artex-src" }), "/app/artex-src/skills");
  assert.equal(interpolate(src, { ARTEX_SRC: "/app/artex-src", ARTEX_SRC_HOST: "/host/src" }), "/host/src/skills");
  assert.equal(interpolate("${ARTREKHA_HOST_FLEET_DIR:-..}/shared/a", {}), "../shared/a");
  assert.equal(interpolate("a$$b", {}), "a$b");
});
