#!/usr/bin/env bash
# Bash twin of Reset-ArtrekhaData.ps1 (same behaviour, options and safety guarantees).
# Works on Linux incl. Synology DSM 7.2 and NixOS (bash + coreutils + awk).
set -euo pipefail

PRODUCT="ARTREKHA"
KEEP_NOTE="stage/ (re-staged at every start), tfstate/ (Terraform state of the deployed fleet; fleet containers keep running), keys and TLS files under the data dir, backups/ and ARTREKHA_WIPE_KEEP entries"
BACKUPS_ENV="ARTREKHA_WIPE_BACKUPS"
RESTART_HINT="docker restart artrekha (or the unit that runs it)"

usage() {
  cat <<EOF
Usage: $(basename "$0") --data-dir DIR [--restore NAME | --list | --cancel] [--by NAME] [--control-port N] [--what-if] [--yes]

Delete all $PRODUCT data safely (or restore a backup), the same way as the console's
Delete all data action.

This script never deletes files and never stops processes. It writes a request
file (DIR/wipe-request.json); $PRODUCT applies it the next time it starts, before it
reads anything:
  1. copies all data into DIR/backups/<action>-<time>/ and verifies the copy
     (files and bytes); if that fails nothing is deleted (see DIR/wipe-failed.json);
  2. deletes the data, keeping $KEEP_NOTE;
  3. for --restore, copies the chosen backup back in;
  4. keeps the newest \$$BACKUPS_ENV backups (default 3).
If $PRODUCT is running, restart it to apply the request, e.g. $RESTART_HINT.

Options:
  --data-dir DIR     The data directory as seen on this host (required).
  --restore NAME     Restore backup NAME (see --list) instead of deleting.
  --list             Show backups and any pending or failed request; change nothing.
  --cancel           Remove a pending request.
  --by NAME          Who asked (recorded in the backup). Default: \$USER.
  --control-port N   Port checked to tell you whether $PRODUCT is running (info only).
  --what-if          Show what would happen, change nothing.
  --yes, -y          Do not ask for the typed confirmation.
  --help, -h         Show this help.

Exit codes: 0 ok / nothing to do / what-if, 1 error, 2 not confirmed.
EOF
}

die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

data_dir="" restore="" mode="wipe" by="${USER:-operator}" control_port="" what_if=0 yes=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --data-dir) [ "$#" -ge 2 ] || die "--data-dir needs a value"; data_dir="$2"; shift 2 ;;
    --data-dir=*) data_dir="${1#--data-dir=}"; shift ;;
    --restore) [ "$#" -ge 2 ] || die "--restore needs a value"; restore="$2"; mode="restore"; shift 2 ;;
    --restore=*) restore="${1#--restore=}"; mode="restore"; shift ;;
    --list) mode="list"; shift ;;
    --cancel) mode="cancel"; shift ;;
    --by) [ "$#" -ge 2 ] || die "--by needs a value"; by="$2"; shift 2 ;;
    --control-port) [ "$#" -ge 2 ] || die "--control-port needs a value"; control_port="$2"; shift 2 ;;
    --what-if) what_if=1; shift ;;
    --yes|-y) yes=1; shift ;;
    --help|-h) usage; exit 0 ;;
    *) usage >&2; die "unknown option: $1" ;;
  esac
done
[ -n "$data_dir" ] || { usage >&2; die "--data-dir is required"; }
case "$by" in *[!A-Za-z0-9._@-]*|'') die "--by: letters, digits, . _ @ - only" ;; esac
if [ "$mode" = "restore" ]; then
  printf '%s' "$restore" | grep -Eq '^(wipe|restore)-[0-9]{8}T[0-9]{6}Z$' || die "--restore: expected a backup name like wipe-20261202T081500Z (see --list)"
fi

if [ ! -d "$data_dir" ]; then echo "Nothing to do: $data_dir does not exist."; exit 0; fi
data_full=$(cd -- "$data_dir" && pwd -P)
data_full="${data_full%/}"
home_trim="${HOME:-}"; home_trim="${home_trim%/}"
if [ "${#data_full}" -lt 8 ] || { [ -n "$home_trim" ] && [ "$data_full" = "$home_trim" ]; }; then die "Refusing a root-like data dir: $data_full"; fi
case "$data_full" in /volume[0-9]|/volume[0-9][0-9]) die "Refusing a bare Synology volume: $data_full" ;; esac
request="$data_full/wipe-request.json"
failed="$data_full/wipe-failed.json"
backups="$data_full/backups"

json_field() { # json_field FILE KEY -> value of a flat "key":"value" or "key":number (no jq needed)
  tr -d '\n' < "$1" | sed -n "s/.*\"$2\"[[:space:]]*:[[:space:]]*\"\{0,1\}\([^\",}]*\)\"\{0,1\}.*/\1/p"
}

if [ "$mode" = "list" ]; then
  if [ -f "$request" ]; then
    echo "Pending  : $(json_field "$request" action) by $(json_field "$request" by) at $(json_field "$request" at) (applied at the next start)"
  fi
  if [ -f "$failed" ]; then
    echo "Failed   : $(json_field "$failed" action) at $(json_field "$failed" failed_at): $(json_field "$failed" error)"
  fi
  found=0
  if [ -d "$backups" ]; then
    for dir in $(ls -1 "$backups" 2>/dev/null | grep -E '^(wipe|restore)-[0-9]{8}T[0-9]{6}Z$' | awk -F- '{ print $2 " " $0 }' | sort -r | awk '{ print $2 }'); do
      info="$backups/$dir/BACKUP.json"
      [ -f "$info" ] || continue
      found=1
      printf '%-24s %-8s by %-12s %s files %s bytes %s\n' "$dir" "$(json_field "$info" action)" "$(json_field "$info" by)" "$(json_field "$info" files)" "$(json_field "$info" bytes)" "$(json_field "$info" applied_at)"
    done
  fi
  [ "$found" = 1 ] || echo "Backups  : none"
  exit 0
fi

if [ "$mode" = "cancel" ]; then
  if [ ! -f "$request" ]; then echo "No pending request."; exit 0; fi
  if [ "$what_if" = 1 ]; then echo "What if: would remove $request"; exit 0; fi
  rm -f -- "$request"
  echo "Pending request removed; nothing will be deleted."
  exit 0
fi

[ ! -f "$request" ] || die "A request is already pending ($request). Use --cancel first, or restart $PRODUCT to apply it."
if [ "$mode" = "restore" ] && [ ! -f "$backups/$restore/BACKUP.json" ]; then die "No such backup: $restore (see --list)"; fi
if [ "$mode" = "restore" ]; then
  what="replace all $PRODUCT data with backup $restore (current data is backed up first)"
else
  what="delete all $PRODUCT data (verified backup first; $KEEP_NOTE are kept)"
fi
if [ "$what_if" = 1 ]; then echo "What if: would $what in $data_full"; exit 0; fi
if [ "$yes" != 1 ]; then
  [ -t 0 ] || { echo "Not confirmed: run in a terminal, or pass --yes." >&2; exit 2; }
  printf 'This will %s.\nType %s to confirm: ' "$what" "$PRODUCT"
  read -r typed
  [ "$typed" = "$PRODUCT" ] || { echo "Not confirmed; nothing changed." >&2; exit 2; }
fi

at=$(date -u +%Y-%m-%dT%H:%M:%S.000Z)
if [ "$mode" = "restore" ]; then
  body="{\"action\":\"restore\",\"by\":\"$by\",\"at\":\"$at\",\"from\":\"$restore\"}"
else
  body="{\"action\":\"wipe\",\"by\":\"$by\",\"at\":\"$at\"}"
fi
umask 077
printf '%s\n' "$body" > "$request.tmp"
mv -f -- "$request.tmp" "$request"
echo "Request stored: $request ($mode by $by)."

port_open() { # informational: is anything listening on the port?
  local p="$1"
  if command -v ss >/dev/null 2>&1; then ss -ltn 2>/dev/null | awk -v p="$p" 'NR > 1 { n = split($4, a, ":"); if (a[n] == p) f = 1 } END { exit !f }'; return; fi
  if command -v netstat >/dev/null 2>&1; then netstat -ltn 2>/dev/null | awk -v p="$p" '$1 ~ /^tcp/ { n = split($4, a, ":"); if (a[n] == p) f = 1 } END { exit !f }'; return; fi
  return 1
}
if [ -n "$control_port" ] && port_open "$control_port"; then
  echo "$PRODUCT is running on port $control_port. Restart it to apply the request (this script never stops processes), e.g. $RESTART_HINT."
else
  echo "$PRODUCT applies it the next time it starts (restart it if it is running); then the setup wizard runs."
fi
