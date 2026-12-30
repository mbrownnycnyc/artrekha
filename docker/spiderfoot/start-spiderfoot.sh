#!/bin/sh
# Fail-closed SpiderFoot entrypoint: never serve the UI/API without authentication.
# First start: if the passwd file is missing and SPIDERFOOT_ADMIN_USER/PASSWORD are set (the
# setup wizard sets them), write it once. An existing passwd file is never overwritten.
set -eu
PASSWD_FILE="/var/lib/spiderfoot/passwd"

if [ ! -s "$PASSWD_FILE" ] && [ -n "${SPIDERFOOT_ADMIN_USER:-}" ] && [ -n "${SPIDERFOOT_ADMIN_PASSWORD:-}" ]; then
  umask 077
  printf '%s:%s\n' "$SPIDERFOOT_ADMIN_USER" "$SPIDERFOOT_ADMIN_PASSWORD" > "$PASSWD_FILE"
  echo "Created $PASSWD_FILE for user $SPIDERFOOT_ADMIN_USER"
fi
unset SPIDERFOOT_ADMIN_PASSWORD

if [ ! -s "$PASSWD_FILE" ]; then
  echo "Refusing to start SpiderFoot without $PASSWD_FILE (set SPIDERFOOT_ADMIN_USER/PASSWORD for first start)" >&2
  exit 1
fi
if ! grep -Eq '^[A-Za-z0-9_.-]+:[^:[:space:]]{12,}$' "$PASSWD_FILE"; then
  echo "Malformed $PASSWD_FILE (expected user:password with at least 12 chars)" >&2
  exit 1
fi
exec python3 /opt/spiderfoot/sf.py -l 0.0.0.0:5001
