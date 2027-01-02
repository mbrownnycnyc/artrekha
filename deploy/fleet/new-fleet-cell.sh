#!/usr/bin/env bash
# Bash twin of New-FleetCell.ps1 (same options, same generated files).
# Works on Linux incl. Synology DSM 7.2. Needs: openssl or base64+/dev/urandom; curl for --register-keys.
set -euo pipefail

usage() {
  cat <<'EOF'
Usage:
  new-fleet-cell.sh --init-shared
  new-fleet-cell.sh --index N --cell-id ID [--operator NAME] [--approver NAME]
                    [--llm-budget-usd N] [--force]
  new-fleet-cell.sh --index N --cell-id ID --register-keys [--llm-budget-usd N]

Provision configuration for one ARTEX cell (one engagement) in the Artrekha fleet.

Writes (mode 0600):
  cells/<ID>.env                     compose env for cell/compose.cell.yml
  shared/tyk/apps/mcp-<ID>.json      Tyk API definition (/mcp/<ID>/ -> the cell's shim)
With --init-shared, writes shared/.env with fresh secrets (only if absent).
With --register-keys, creates the cell's Tyk key and LiteLLM virtual key via their
loopback admin APIs (curl) and stores them in the cell env. Run only after the shared
stack is up, and confirm the payloads against your Tyk/LiteLLM versions first.

Options:
  --init-shared        Create shared/.env (mutually exclusive with the cell options)
  --index N            Cell index 1-99 (required for a cell)
  --cell-id ID         Cell id, ^[a-z0-9][a-z0-9-]{1,30}$ (required for a cell)
  --operator NAME      Operator account name (default operator)
  --approver NAME      Approver account name (default approver)
  --register-keys      Register Tyk + LiteLLM keys for an existing cell env
  --llm-budget-usd N   LiteLLM budget in USD (default 50)
  --force              Regenerate an existing cell env (rotates every cell secret)
  --help, -h           Show this help

Examples:
  ./new-fleet-cell.sh --init-shared
  ./new-fleet-cell.sh --index 1 --cell-id cell-01 --operator bob --approver carol
  ./new-fleet-cell.sh --index 1 --cell-id cell-01 --register-keys
EOF
}

die() {
  printf 'ERROR: %s\n' "$*" >&2
  exit 1
}

fleet_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)

init_shared=0
index=""
cell_id=""
operator_name="operator"
approver_name="approver"
register_keys=0
llm_budget="50"
cell_subnet_base="10.78.0.0/24"
force=0
cell_opts=0

need_value() { [ "$2" -ge 2 ] || die "$1 needs a value"; }

while [ "$#" -gt 0 ]; do
  case "$1" in
    --init-shared) init_shared=1; shift ;;
    --index) need_value "$1" "$#"; index="$2"; cell_opts=1; shift 2 ;;
    --index=*) index="${1#*=}"; cell_opts=1; shift ;;
    --cell-id) need_value "$1" "$#"; cell_id="$2"; cell_opts=1; shift 2 ;;
    --cell-id=*) cell_id="${1#*=}"; cell_opts=1; shift ;;
    --operator) need_value "$1" "$#"; operator_name="$2"; cell_opts=1; shift 2 ;;
    --operator=*) operator_name="${1#*=}"; cell_opts=1; shift ;;
    --approver) need_value "$1" "$#"; approver_name="$2"; cell_opts=1; shift 2 ;;
    --approver=*) approver_name="${1#*=}"; cell_opts=1; shift ;;
    --register-keys) register_keys=1; cell_opts=1; shift ;;
    --llm-budget-usd) need_value "$1" "$#"; llm_budget="$2"; cell_opts=1; shift 2 ;;
    --llm-budget-usd=*) llm_budget="${1#*=}"; cell_opts=1; shift ;;
    --cell-subnet-base) need_value "$1" "$#"; cell_subnet_base="$2"; cell_opts=1; shift 2 ;;
    --cell-subnet-base=*) cell_subnet_base="${1#*=}"; cell_opts=1; shift ;;
    --force) force=1; cell_opts=1; shift ;;
    --help|-h) usage; exit 0 ;;
    *) usage >&2; die "unknown option: $1" ;;
  esac
done

if [ "$init_shared" = 1 ]; then
  [ "$cell_opts" = 0 ] || die "--init-shared cannot be combined with cell options"
else
  [ -n "$index" ] && [ -n "$cell_id" ] || { usage >&2; die "--index and --cell-id are required (or use --init-shared)"; }
  case "$index" in
    ''|*[!0-9]*) die "--index must be an integer 1-99" ;;
  esac
  index=$((10#$index))
  { [ "$index" -ge 1 ] && [ "$index" -le 99 ]; } || die "--index must be an integer 1-99"
  printf '%s' "$cell_id" | grep -Eq '^[a-z0-9][a-z0-9-]{1,30}$' || die "--cell-id must match ^[a-z0-9][a-z0-9-]{1,30}\$"
  printf '%s' "$llm_budget" | grep -Eq '^[0-9]+(\.[0-9]+)?$' || die "--llm-budget-usd must be a non-negative decimal number"
  for account_name in "$operator_name" "$approver_name"; do
    case "$account_name" in
      ''|*[,:]*|*$'\n'*) die "operator/approver names must be non-empty and contain no comma, colon or newline" ;;
    esac
  done
  printf '%s' "$cell_subnet_base" | grep -Eq '^[0-9]{1,3}\.[0-9]{1,3}\.0\.0/24$' || die "--cell-subnet-base must be CIDR notation, e.g. 10.78.0.0/24"
  csb_stripped="${cell_subnet_base%.0.0/24}"
  csb_a="${csb_stripped%%.*}"
  csb_b="${csb_stripped##*.}"
fi

# --- helpers -----------------------------------------------------------------

# 32 random bytes, base64url without padding (A-Za-z0-9-_).
new_secret() {
  local raw
  if command -v openssl >/dev/null 2>&1; then
    raw=$(openssl rand -base64 32)
  else
    raw=$(head -c 32 /dev/urandom | base64)
  fi
  printf '%s' "$raw" | tr -d '\n=' | tr '+/' '-_'
}

# 32 random bytes, standard base64 with padding (ARTEX_SECRET_KEY).
new_secret_std() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -base64 32 | tr -d '\n'
  else
    head -c 32 /dev/urandom | base64 | tr -d '\n'
  fi
}

# Ordered env map: parallel arrays.
env_keys=()
env_vals=()

env_reset() { env_keys=(); env_vals=(); }

env_find() {  # sets env_idx, returns 0 if found
  local want="$1" k=0
  env_idx=-1
  while [ "$k" -lt "${#env_keys[@]}" ]; do
    if [ "${env_keys[$k]}" = "$want" ]; then env_idx=$k; return 0; fi
    k=$((k + 1))
  done
  return 1
}

env_set() {
  if env_find "$1"; then
    env_vals[env_idx]="$2"
  else
    env_keys+=("$1")
    env_vals+=("$2")
  fi
}

env_get() {  # env_get KEY DEFAULT
  if env_find "$1" && [ -n "${env_vals[$env_idx]}" ]; then
    printf '%s' "${env_vals[$env_idx]}"
  else
    printf '%s' "$2"
  fi
}

env_read() {  # env_read FILE -> fills the (reset) map; missing file = empty map
  local file="$1" line
  local re='^[[:space:]]*([A-Z0-9_]+)=(.*)$'
  env_reset
  [ -f "$file" ] || return 0
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line%$'\r'}"
    if [[ $line =~ $re ]]; then
      env_set "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}"
    fi
  done < "$file"
}

now_iso() {
  local tz
  tz=$(date +%z)
  printf '%s%s:%s' "$(date +%Y-%m-%dT%H:%M:%S)" "${tz:0:3}" "${tz:3:2}"
}

env_write() {  # env_write FILE HEADER
  local file="$1" header="$2" k=0
  mkdir -p -- "$(dirname -- "$file")"
  (
    umask 077
    {
      printf '# %s\n' "$header"
      printf '# Generated %s. Contains secrets: keep out of git.\n' "$(now_iso)"
      while [ "$k" -lt "${#env_keys[@]}" ]; do
        printf '%s=%s\n' "${env_keys[$k]}" "${env_vals[$k]}"
        k=$((k + 1))
      done
    } > "$file"
  )
  chmod 600 -- "$file"
}

# JSON field "key" from stdin: jq, python3, or sed as a last resort.
json_key() {
  if command -v jq >/dev/null 2>&1; then
    jq -r '.key // empty'
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c 'import json,sys; print(json.load(sys.stdin).get("key",""))'
  else
    sed -n 's/.*"key"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1
  fi
}

json_valid() {  # json_valid FILE; returns 0 valid, 1 invalid, 2 no validator
  if command -v jq >/dev/null 2>&1; then
    jq -e . "$1" >/dev/null 2>&1
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c 'import json,sys; json.load(open(sys.argv[1]))' "$1" >/dev/null 2>&1
  else
    return 2
  fi
}

# curl with secrets kept off the process list: header via a config on stdin.
curl_secret() {  # curl_secret HEADER_NAME HEADER_VALUE curl-args...
  local hname="$1" hvalue="$2"
  shift 2
  printf 'header = "%s: %s"\n' "$hname" "$hvalue" | curl -fsS --config - "$@"
}

# --- --init-shared -----------------------------------------------------------

if [ "$init_shared" = 1 ]; then
  shared_env_path="$fleet_root/shared/.env"
  [ ! -e "$shared_env_path" ] || die "shared/.env already exists; refusing to overwrite secrets."
  env_read "$fleet_root/shared/.env.example"
  env_set LITELLM_MASTER_KEY "sk-$(new_secret)"
  env_set LITELLM_DB_PASSWORD "$(new_secret)"
  env_set TYK_GW_SECRET "$(new_secret)"
  env_set TYK_REDIS_PASSWORD "$(new_secret)"
  env_set FLEET_CONSOLE_TOKENS "$(new_secret):viewer:fleet-viewer"
  env_set FLEET_CONSOLE_ADMIN "fleet-admin:admin:$(new_secret)"
  env_write "$shared_env_path" 'Artrekha fleet shared services'
  mkdir -p -- "$fleet_root/shared/tyk/apps"
  echo "Wrote $shared_env_path. Set LLM_API_BASE, LLM_API_KEY and LLM_WORKER_MODEL (and optional RunPod vLLM) before 'up'."
  echo "Fleet console sign-in: user fleet-admin, password in FLEET_CONSOLE_ADMIN in that file."
  exit 0
fi

cell_env_path="$fleet_root/cells/$cell_id.env"
tyk_app_path="$fleet_root/shared/tyk/apps/mcp-$cell_id.json"

# --- --register-keys ---------------------------------------------------------

if [ "$register_keys" = 1 ]; then
  [ -f "$cell_env_path" ] || die "Run without --register-keys first to create $cell_env_path."
  env_read "$cell_env_path"
  [ "${#env_keys[@]}" -gt 0 ] || die "Run without --register-keys first to create $cell_env_path."
  cell_keys=("${env_keys[@]}")
  cell_vals=("${env_vals[@]}")
  [ -f "$fleet_root/shared/.env" ] || die "shared/.env not found; run --init-shared first."
  env_read "$fleet_root/shared/.env"
  tyk_port=$(env_get TYK_CONTROL_PORT 9696)
  litellm_port=$(env_get LITELLM_ADMIN_PORT 4000)
  tyk_secret=$(env_get TYK_GW_SECRET '')
  llm_master=$(env_get LITELLM_MASTER_KEY '')
  [ -n "$tyk_secret" ] || die "TYK_GW_SECRET is empty in shared/.env"
  [ -n "$llm_master" ] || die "LITELLM_MASTER_KEY is empty in shared/.env"
  command -v curl >/dev/null 2>&1 || die "curl is required for --register-keys"

  # Tyk: hot-reload API definitions, then create a key limited to this cell's API.
  curl_secret x-tyk-authorization "$tyk_secret" -X GET "http://127.0.0.1:$tyk_port/tyk/reload/group" >/dev/null \
    || die "Tyk reload failed (is the shared stack up on 127.0.0.1:$tyk_port?)"
  api_ref="mcp-$cell_id"
  tyk_body=$(cat <<EOF
{"alias":"$cell_id","org_id":"artrekha","rate":30,"per":60,"quota_max":5000,"quota_renewal_rate":86400,"expires":0,"access_rights":{"$api_ref":{"api_id":"$api_ref","api_name":"$api_ref","versions":["Default"]}}}
EOF
)
  tyk_resp=$(curl_secret x-tyk-authorization "$tyk_secret" -X POST -H 'Content-Type: application/json' \
    --data-binary "$tyk_body" "http://127.0.0.1:$tyk_port/tyk/keys/create") || die "Tyk key creation failed"
  tyk_key=$(printf '%s' "$tyk_resp" | json_key)
  [ -n "$tyk_key" ] || die "Tyk response had no key"

  # LiteLLM: per-cell virtual key with budget and model allowlist.
  llm_body=$(cat <<EOF
{"key_alias":"$cell_id","models":["artex-planner","artex-worker","artex-fast"],"max_budget":$llm_budget,"budget_duration":"30d","rpm_limit":60,"metadata":{"cell":"$cell_id"}}
EOF
)
  llm_resp=$(curl_secret Authorization "Bearer $llm_master" -X POST -H 'Content-Type: application/json' \
    --data-binary "$llm_body" "http://127.0.0.1:$litellm_port/key/generate") || die "LiteLLM key generation failed"
  llm_key=$(printf '%s' "$llm_resp" | json_key)
  [ -n "$llm_key" ] || die "LiteLLM response had no key"

  env_reset
  k=0
  while [ "$k" -lt "${#cell_keys[@]}" ]; do
    env_set "${cell_keys[$k]}" "${cell_vals[$k]}"
    k=$((k + 1))
  done
  env_set CELL_TYK_KEY "$tyk_key"
  env_set CELL_LITELLM_KEY "$llm_key"
  env_write "$cell_env_path" "ARTEX cell $cell_id"
  echo "Registered Tyk key and LiteLLM virtual key for $cell_id in $cell_env_path."
  echo "In ARTEX (System > MCP) add server: type http, URL http://10.77.0.10:8080/mcp/$cell_id/, header 'Authorization: Bearer <CELL_TYK_KEY>'."
  exit 0
fi

# --- generate a cell ---------------------------------------------------------

if [ -e "$cell_env_path" ] && [ "$force" != 1 ]; then
  die "$cell_env_path exists. Use --force to regenerate (rotates every cell secret)."
fi

submitter_token=$(new_secret)
shim_cell_token=$(new_secret)
shim_mcp_ip="10.77.2.$index"
cp_research_ip="172.31.20.$((100 + index))"

env_reset
env_set CELL_ID "$cell_id"
env_set ARTEX_SRC '../../../../ARTEX'
env_set ARTEX_VERSION 'v0.7.3.1'
env_set ARTEX_UI_PORT "$((18700 + index))"
env_set CONTROL_PLANE_UI_PORT "$((18800 + index))"
env_set CELL_WAN_SUBNET "$csb_a.$((csb_b + 2)).$index.0/24"
env_set CELL_WAN_GW "$csb_a.$((csb_b + 2)).$index.1"
env_set CELL_SVC_SUBNET "$csb_a.$((csb_b + 1)).$index.0/24"
env_set CELL_GW_SVC_IP "$csb_a.$((csb_b + 1)).$index.2"
env_set CELL_CP_SVC_IP "$csb_a.$((csb_b + 1)).$index.20"
env_set CELL_DB_SUBNET "$csb_a.$csb_b.$index.0/24"
env_set CELL_GW_DB_IP "$csb_a.$csb_b.$index.2"
env_set CELL_DB_IP "$csb_a.$csb_b.$index.10"
env_set CELL_GW_LLM_IP "172.31.10.$((100 + index))"
env_set CELL_GW_MCP_IP "10.77.1.$index"
env_set CELL_SHIM_MCP_IP "$shim_mcp_ip"
env_set CELL_CP_RESEARCH_IP "$cp_research_ip"
env_set ARTEX_DB_PASSWORD "$(new_secret)"
env_set ARTEX_SECRET_KEY "$(new_secret_std)"
env_set ARTEX_LLM_MODEL 'artex-worker'
env_set ARTEX_NOISE_PROFILE 'quiet'
env_set CELL_LITELLM_KEY ''
env_set CELL_TYK_KEY ''
env_set SHIM_CELL_TOKEN "$shim_cell_token"
env_set SUBMITTER_TOKEN "$submitter_token"
env_set CELL_AUTH_TOKENS "$submitter_token:submitter:osint-shim,$(new_secret):operator:$operator_name,$(new_secret):approver:$approver_name,$(new_secret):viewer:fleet-viewer"
env_set ENGAGEMENT_TTL_MINUTES 240
env_set PINNED_PUBKEY_SHA256 ''
env_set ARTEX_ENFORCER_URL "http://$csb_a.$((csb_b + 1)).$index.2:8787"
env_set ARTEX_ENFORCER_USER 'ARTEX'
env_set ARTEX_ENFORCER_PASSWORD ''
env_set ARTEX_ENFORCER_TASK_ID ''
env_set ARTEX_ENFORCER_UNKNOWN_TARGET 'deny'
env_set ARTEX_ENFORCER_REMOVE_DRIFT 'false'
env_set SPIDERFOOT_USER ''
env_set SPIDERFOOT_PASS ''
env_write "$cell_env_path" "ARTEX cell $cell_id"

template_path="$fleet_root/cell/tyk-mcp-api.template.json"
[ -f "$template_path" ] || die "template not found: $template_path"
tyk_template=$(cat -- "$template_path"; printf x)
tyk_template="${tyk_template%x}"
tyk_app="${tyk_template//__CELL_ID__/$cell_id}"
tyk_app="${tyk_app//__SHIM_URL__/http://$shim_mcp_ip:8792}"
tyk_app="${tyk_app//__SHIM_TOKEN__/$shim_cell_token}"
mkdir -p -- "$(dirname -- "$tyk_app_path")"
(
  umask 077
  printf '%s\n' "$tyk_app" > "$tyk_app_path"
)
chmod 600 -- "$tyk_app_path"
rc=0
json_valid "$tyk_app_path" || rc=$?
if [ "$rc" = 1 ]; then
  die "generated $tyk_app_path is not valid JSON (broken template?)"
elif [ "$rc" = 2 ]; then
  echo "WARNING: no jq or python3 found; JSON validity of $tyk_app_path not checked." >&2
fi

echo "Wrote $cell_env_path and $tyk_app_path."
echo "Steering: append to ARTEX_STEER_EVENT_SINKS in shared/.env (comma-separated): $cell_id=http://$cp_research_ip:8790|$submitter_token"
echo "Next (shared stack must be up): ./new-fleet-cell.sh --index $index --cell-id $cell_id --register-keys"
echo "Then: docker compose -p artex-$cell_id --env-file cells/$cell_id.env -f cell/compose.cell.yml up -d --build"
