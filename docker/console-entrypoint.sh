#!/bin/sh
# Console entrypoint (ARTEX filesystem layout: /app/data, /app/keys, /app/artex-src).
#  1. Check that the data and keys folders are writable by this UID.
#  2. Upgrade: earlier releases kept the signing keys in <data>/keys. When /app/keys is empty they are
#     COPIED there (never moved: if /app/keys is not bind-mounted it is an anonymous volume, and moving
#     would lose the key when the container is recreated). Delete <data>/keys yourself once keys/ is
#     bind-mounted and the console verifies its policy.
#  3. Stage the deploy tree onto the data bind mount. The wizard hands compose files and build contexts
#     to the HOST Docker engine; the console translates their container paths to host paths
#     (ARTREKHA_HOST_DATA_ROOT, server/src/setup/hostPaths.ts).
set -eu

SRC=/opt/artrekha-src
DATA="${DATA_DIR:-/app/data}"
KEYS="${ARTREKHA_KEYS_DIR:-/app/keys}"

for d in "$DATA" "$KEYS"; do
  if ! mkdir -p "$d" 2>/dev/null || [ ! -w "$d" ]; then
    echo "[artrekha] ERROR: $d is not writable by uid $(id -u). Create data/ and keys/ under ARTREKHA_HOME owned by ARTREKHA_UID:ARTREKHA_GID (see deploy/synology/README.md)." >&2
    exit 1
  fi
done
chmod 0700 "$KEYS" 2>/dev/null || true

if [ "$KEYS" != "$DATA/keys" ] && [ -d "$DATA/keys" ] && [ -z "$(ls -A "$KEYS" 2>/dev/null)" ] && [ -n "$(ls -A "$DATA/keys" 2>/dev/null)" ]; then
  cp -Rp "$DATA/keys"/. "$KEYS"/
  echo "[artrekha] copied the signing keys from $DATA/keys to $KEYS (ARTEX layout). Once keys/ is bind-mounted and the console verifies its policy, delete $DATA/keys."
fi

if [ -n "${ARTREKHA_STAGE_DIR:-}" ]; then
  if ! mkdir -p "$ARTREKHA_STAGE_DIR" 2>/dev/null || [ ! -w "$ARTREKHA_STAGE_DIR" ]; then
    echo "[artrekha] ERROR: $ARTREKHA_STAGE_DIR is not writable by uid $(id -u). Set ARTREKHA_UID/ARTREKHA_GID in .env to the owner of the data folder." >&2
    exit 1
  fi
  for entry in $(ls -A "$SRC"); do
    rm -rf "${ARTREKHA_STAGE_DIR:?}/$entry"
  done
  cp -R "$SRC"/. "$ARTREKHA_STAGE_DIR"/
  echo "[artrekha] staged deploy tree into $ARTREKHA_STAGE_DIR"
fi

exec "$@"
