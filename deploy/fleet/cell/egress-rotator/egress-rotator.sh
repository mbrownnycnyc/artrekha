#!/usr/bin/env sh
# ARTREKHA egress-rotator sidecar launcher (POSIX)
set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
exec node "${SCRIPT_DIR}/rotator.mjs" "$@"
