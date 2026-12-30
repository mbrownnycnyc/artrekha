#!/bin/sh
# ensure-tls.sh - make HTTPS the DEFAULT for the ARTREKHA console.
#
# Startup wrapper (image ENTRYPOINT). Resolution order:
#   1. ARTREKHA_TLS_DISABLE=1          -> do nothing; the app serves plain HTTP
#                                         (documented path for a reverse proxy that terminates TLS).
#   2. ARTREKHA_TLS_CERT + ARTREKHA_TLS_KEY both set -> use them as-is (operator/CA provided).
#      (Exactly one set is left alone too: server/src/tls.ts fails closed with a clear error.)
#   3. Otherwise -> ensure <DATA_DIR>/tls/console.crt + console.key exist (generate a self-signed
#      cert if missing), export ARTREKHA_TLS_CERT/KEY at those paths, then exec the app.
#
# Generation reuses deploy/tls/gen-self-signed.sh (plain mode, NO --seal) when it can be run, and
# falls back to inline openssl (EC P-256 preferred, else RSA-2048; ~825 days; key mode 0600).
#
# NixOS sealed-key path is preserved: if a systemd service has already decrypted the sealed key to
# <DATA_DIR>/tls/console.key (with console.crt next to it), step 3 sees the files exist and skips
# generation. Nothing here ever writes or removes a sealed (*.key.encrypted) blob.
#
# Knobs:
#   ARTREKHA_TLS_DISABLE   1 -> plain HTTP, no generation.
#   ARTREKHA_TLS_CN        certificate CN (default: artrekha-console).
#   ARTREKHA_TLS_SAN       extra SANs, comma-separated, appended to DNS:localhost,IP:127.0.0.1
#                          (e.g. "DNS:artrekha.example.lan,IP:192.0.2.10").
#   ARTREKHA_TLS_GEN_SCRIPT  override path to gen-self-signed.sh.
#
# This wrapper execs its arguments at the end, so it chains in front of any inner entrypoint/command:
#   ENTRYPOINT ["ensure-tls.sh", "artrekha-entrypoint.sh"]  CMD ["node","server/dist/index.js"]
set -eu

log() { echo "[artrekha/tls] $*" >&2; }

DATA="${DATA_DIR:-/app/data}"
TLS_DIR="${DATA}/tls"
CRT="${TLS_DIR}/console.crt"
KEY="${TLS_DIR}/console.key"
CN="${ARTREKHA_TLS_CN:-artrekha-console}"

# 1. Explicit opt-out: plain HTTP.
if [ "${ARTREKHA_TLS_DISABLE:-}" = "1" ]; then
  log "ARTREKHA_TLS_DISABLE=1 -> serving plain HTTP (no cert generated)."
  exec "$@"
fi

# 2. Operator/CA-provided cert (both set). One alone is left for the app to reject (fail closed).
if [ -n "${ARTREKHA_TLS_CERT:-}" ] || [ -n "${ARTREKHA_TLS_KEY:-}" ]; then
  if [ -n "${ARTREKHA_TLS_CERT:-}" ] && [ -n "${ARTREKHA_TLS_KEY:-}" ]; then
    log "using operator-provided ARTREKHA_TLS_CERT/ARTREKHA_TLS_KEY."
  else
    log "only one of ARTREKHA_TLS_CERT/ARTREKHA_TLS_KEY is set; leaving it for the app to reject."
  fi
  exec "$@"
fi

# 3. Default: self-signed cert under the data dir. Generate only if missing (covers the NixOS
#    sealed-key path: a decrypted console.key + console.crt already present are reused as-is).
SAN="DNS:localhost,IP:127.0.0.1"
if [ -n "${ARTREKHA_TLS_SAN:-}" ]; then
  SAN="${SAN},${ARTREKHA_TLS_SAN}"
fi

if [ -f "$CRT" ] && [ -f "$KEY" ]; then
  log "reusing existing cert at ${CRT} (generation skipped)."
else
  if ! command -v openssl >/dev/null 2>&1; then
    log "WARNING: openssl not found and no cert present; starting in plain HTTP. Set ARTREKHA_TLS_DISABLE=1 to silence, or provide ARTREKHA_TLS_CERT/KEY."
    exec "$@"
  fi

  if ! mkdir -p "$TLS_DIR" 2>/dev/null || [ ! -w "$TLS_DIR" ]; then
    log "WARNING: ${TLS_DIR} is not writable by uid $(id -u); starting in plain HTTP. Mount a writable data dir, provide ARTREKHA_TLS_CERT/KEY, or set ARTREKHA_TLS_DISABLE=1."
    exec "$@"
  fi

  generated=0

  # Preferred: reuse the repo's generator (plain/no-seal). It is a bash script; run it with bash if
  # present, else with sh (busybox ash runs it). Any failure falls through to inline openssl.
  GEN=""
  for cand in "${ARTREKHA_TLS_GEN_SCRIPT:-}" \
              /opt/artrekha-src/deploy/tls/gen-self-signed.sh \
              deploy/tls/gen-self-signed.sh; do
    [ -n "$cand" ] && [ -f "$cand" ] || continue
    GEN="$cand"
    break
  done
  if [ -n "$GEN" ]; then
    RUNNER=sh
    command -v bash >/dev/null 2>&1 && RUNNER=bash
    log "generating self-signed cert via ${GEN} (${RUNNER}, plain mode, CN=${CN})."
    if "$RUNNER" "$GEN" --cn "$CN" --san "$SAN" --out-dir "$TLS_DIR" --days 825 --bits 2048 >&2 \
       && [ -f "$CRT" ] && [ -f "$KEY" ]; then
      generated=1
    else
      log "gen-self-signed.sh did not produce ${CRT}/${KEY}; falling back to inline openssl."
      rm -f "$KEY" 2>/dev/null || true
    fi
  fi

  # Fallback: inline openssl, EC P-256 preferred then RSA-2048.
  if [ "$generated" -ne 1 ]; then
    log "generating self-signed cert with inline openssl (CN=${CN}, SAN=${SAN})."
    key_tmp="${TLS_DIR}/.console.key.$$"
    ( umask 077
      if openssl ecparam -name prime256v1 -genkey -noout -out "$key_tmp" 2>/dev/null; then
        :
      else
        log "EC P-256 unavailable; using RSA-2048."
        openssl genrsa -out "$key_tmp" 2048 2>/dev/null
      fi
    )
    openssl req -new -x509 -key "$key_tmp" -out "$CRT" -days 825 \
      -subj "/CN=${CN}" -addext "subjectAltName=${SAN}" 2>/dev/null
    mv "$key_tmp" "$KEY"
    chmod 0600 "$KEY" 2>/dev/null || true
    chmod 0644 "$CRT" 2>/dev/null || true
    generated=1
  fi

  log "self-signed cert ready: ${CRT}"
fi

export ARTREKHA_TLS_CERT="$CRT"
export ARTREKHA_TLS_KEY="$KEY"
log "HTTPS enabled (ARTREKHA_TLS_CERT=${CRT})."

exec "$@"
