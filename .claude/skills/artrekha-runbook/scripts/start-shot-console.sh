#!/usr/bin/env bash
# PowerShell twin: Start-ShotConsole.ps1 (same directory).
# Start a THROWAWAY ARTREKHA console on loopback for runbook screenshots. Never use a production data dir.
#   --mode wizard  fresh data dir, accounts auth, first-run wizard pending; --host-env FILE.json copies the
#                  deploy host's ARTREKHA_* / ENGAGEMENT_TTL* variables (never names ending in _TOKEN,
#                  _TOKENS, _PASSWORD, _KEY or _SECRET) so the wizard shows what that host will show.
#   --mode cell    a cell console as the wizard deploys it (token auth, wizard off) with throwaway tokens.
# Nothing talks to Docker. Prints PID, base URL, data dir and (cell) tokens. Stop it with: kill <pid>
# (or ask the operator to, if the workspace forbids killing node processes).
# Usage: start-shot-console.sh [--mode wizard|cell] [--listen 127.0.0.1:18790] [--host-env FILE]
#                              [--cell-id cell-01] [--node node] [--data-dir DIR]
set -euo pipefail
HERE=$(cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(cd -- "$HERE/../../../.." && pwd)
MODE=wizard LISTEN=127.0.0.1:18790 HOST_ENV="" CELL_ID=cell-01 NODE=node DATA_DIR=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --mode) MODE=$2; shift 2 ;;
    --listen) LISTEN=$2; shift 2 ;;
    --host-env) HOST_ENV=$2; shift 2 ;;
    --cell-id) CELL_ID=$2; shift 2 ;;
    --node) NODE=$2; shift 2 ;;
    --data-dir) DATA_DIR=$2; shift 2 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
case "$MODE" in wizard|cell) ;; *) echo "--mode must be wizard or cell" >&2; exit 2 ;; esac
[ -f "$REPO_ROOT/server/dist/index.js" ] || { echo "Server not built: run npm run build first" >&2; exit 1; }
[ -f "$REPO_ROOT/web/dist/index.html" ] || { echo "Console not built: run npm run build first" >&2; exit 1; }
[[ "$LISTEN" =~ ^127\.0\.0\.1:([0-9]+)$ ]] || { echo "--listen must be a loopback address" >&2; exit 2; }
PORT=${BASH_REMATCH[1]}
[ -n "$DATA_DIR" ] || DATA_DIR=$(mktemp -d "${TMPDIR:-/tmp}/artrekha-shots-XXXXXXXX")
mkdir -p "$DATA_DIR"

export CONTROL_PLANE_BIND=127.0.0.1 CONTROL_PLANE_PORT=$PORT DATA_DIR="$DATA_DIR"
export ARTREKHA_KEYS_DIR="$DATA_DIR/keys" POLICY_OUTPUT_DIR="$DATA_DIR/policy" ARTREKHA_STAGE_DIR="$REPO_ROOT"
export WEB_DIST_DIR="$REPO_ROOT/web/dist" SCOPE_POLICY_FILE="$REPO_ROOT/scope.example.yaml"
export GATEWAY_STATUS_FILE="$DATA_DIR/gateway-status.json" DEPLOYMENT_TARGET=docker
unset ARTREKHA_BOOTSTRAP_USERS ARTREKHA_FEATURES || true
OP="" AP="" VW=""
if [ "$MODE" = wizard ]; then
  export ARTREKHA_AUTH_MODE=accounts
  if [ -n "$HOST_ENV" ]; then
    command -v jq >/dev/null || { echo "--host-env needs jq" >&2; exit 1; }
    while IFS=$'\t' read -r name value; do
      if [[ "$name" =~ ^(ARTREKHA_|ENGAGEMENT_TTL) ]] && ! [[ "$name" =~ (_TOKEN|_TOKENS|_PASSWORD|_KEY|_SECRET)$ ]]; then
        export "$name=$value"
      fi
    done < <(jq -r 'to_entries[] | [.key, (.value|tostring)] | @tsv' "$HOST_ENV")
  fi
else
  OP=$(od -An -tx1 -N16 /dev/urandom | tr -d ' \n'); AP=$(od -An -tx1 -N16 /dev/urandom | tr -d ' \n')
  VW=$(od -An -tx1 -N16 /dev/urandom | tr -d ' \n')
  export ARTREKHA_AUTH_MODE=token ARTREKHA_SETUP_WIZARD=off CELL_ID="$CELL_ID" POLICY_HOOK_MODE=cell
  export ARTREKHA_AUTH_TOKENS="[{\"token\":\"$OP\",\"role\":\"operator\",\"username\":\"operator\"},{\"token\":\"$AP\",\"role\":\"approver\",\"username\":\"approver\"},{\"token\":\"$VW\",\"role\":\"viewer\",\"username\":\"viewer\"}]"
fi

cd "$REPO_ROOT"
"$NODE" server/dist/index.js >"$DATA_DIR/console.log" 2>"$DATA_DIR/console.err" &
PID=$!
ok=""
for _ in $(seq 1 80); do
  sleep 0.5
  if curl -fsS -m 2 "http://$LISTEN/api/health" >/dev/null 2>&1; then ok=1; break; fi
  kill -0 "$PID" 2>/dev/null || break
done
[ -n "$ok" ] || { echo "console did not come up; see $DATA_DIR/console.log and console.err" >&2; exit 1; }
echo "pid=$PID mode=$MODE base_url=http://$LISTEN data_dir=$DATA_DIR"
[ "$MODE" = cell ] && echo "operator_token=$OP approver_token=$AP viewer_token=$VW"
exit 0
