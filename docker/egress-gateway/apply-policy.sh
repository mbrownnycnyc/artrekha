#!/bin/sh
set -eu

POLICY_DIR="${POLICY_DIR:-/etc/artrekha/policy}"
KEYS_DIR="${KEYS_DIR:-/etc/artrekha/keys}"
BASE_NFT="${BASE_NFT:-/etc/artrekha/base.nft}"
STATUS_DIR="${STATUS_DIR:-/var/run/artrekha}"

ACTIVE_NFT="${POLICY_DIR}/active.nft"
ACTIVE_SHA="${POLICY_DIR}/active.nft.sha256"
ACTIVE_SIG="${POLICY_DIR}/active.nft.sig"
PUB_KEY="${KEYS_DIR}/policy-public.pem"
FALLBACK_PUB_KEY="${POLICY_DIR}/policy-public.pem"
STATUS_FILE="${STATUS_DIR}/gateway-status.json"
POLL_INTERVAL="${POLL_INTERVAL:-3}"

mkdir -p "${POLICY_DIR}" "${KEYS_DIR}" "${STATUS_DIR}"

write_status() {
  state="$1"
  sha="$2"
  detail="$3"
  ts="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  jq -n \
    --arg state "$state" \
    --arg sha256 "$sha" \
    --arg detail "$detail" \
    --arg updatedAt "$ts" \
    '{state: $state, sha256: $sha256, detail: $detail, updatedAt: $updatedAt}' > "${STATUS_FILE}.tmp"
  mv "${STATUS_FILE}.tmp" "${STATUS_FILE}"
}

apply_baseline() {
  reason="$1"
  echo "[egress-gateway] Applying fail-closed baseline policy (${reason})"
  if nft -c -f "${BASE_NFT}" && nft -f "${BASE_NFT}"; then
    base_sha="$(sha256sum "${BASE_NFT}" | awk '{print $1}')"
    write_status "LOCKDOWN_BASELINE" "${base_sha}" "${reason}"
  else
    echo "[egress-gateway] CRITICAL: baseline nft validation failed" >&2
    write_status "ERROR" "" "baseline nft load failed"
    exit 1
  fi
}

verify_ed25519_signature() {
  key_path=""
  if [ -s "${PUB_KEY}" ]; then
    key_path="${PUB_KEY}"
  elif [ -s "${FALLBACK_PUB_KEY}" ]; then
    key_path="${FALLBACK_PUB_KEY}"
  else
    return 1
  fi

  if [ ! -s "${ACTIVE_SIG}" ]; then
    return 1
  fi

  # Optional key pinning: whoever can write the policy volume must not be able to
  # swap the verification key too. Set PINNED_PUBKEY_SHA256 to sha256sum of policy-public.pem.
  if [ -n "${PINNED_PUBKEY_SHA256:-}" ]; then
    key_sha="$(sha256sum "${key_path}" | awk '{print $1}')"
    if [ "${key_sha}" != "${PINNED_PUBKEY_SHA256}" ]; then
      echo "[egress-gateway] public key sha256=${key_sha} does not match PINNED_PUBKEY_SHA256" >&2
      return 1
    fi
  fi

  tr -d '[:space:]' < "${ACTIVE_SIG}" | openssl base64 -d -A > /tmp/active.sig.bin 2>/dev/null || return 1
  openssl pkeyutl -verify -pubin -inkey "${key_path}" -rawin -sigfile /tmp/active.sig.bin -in "${ACTIVE_NFT}" >/dev/null 2>&1
}

last_applied_sha=""
apply_baseline "startup"

# Optional read-only status endpoint (Kubernetes cells: the control plane runs in another
# pod and cannot share this status file). Serves only STATUS_DIR (gateway-status.json).
# The signed policy must admit STATUS_HTTP_PORT on INPUT (CELL_MGMT_PORTS) to reach it.
if [ -n "${STATUS_HTTP_PORT:-}" ]; then
  busybox-extras httpd -p "${STATUS_HTTP_PORT}" -h "${STATUS_DIR}"
  echo "[egress-gateway] Status endpoint on :${STATUS_HTTP_PORT}/gateway-status.json"
fi

while true; do
  if [ -f "${ACTIVE_NFT}" ] && [ -f "${ACTIVE_SHA}" ]; then
    expected_sha="$(awk '{print $1}' "${ACTIVE_SHA}" | tr -d '[:space:]')"
    actual_sha="$(sha256sum "${ACTIVE_NFT}" | awk '{print $1}')"

    if [ -n "${expected_sha}" ] && [ "${expected_sha}" = "${actual_sha}" ]; then
      if [ "${actual_sha}" != "${last_applied_sha}" ]; then
        if ! verify_ed25519_signature; then
          apply_baseline "ed25519_signature_invalid"
          last_applied_sha="${actual_sha}"
          sleep "${POLL_INTERVAL}"
          continue
        fi

        echo "[egress-gateway] Verified Ed25519 signature + sha256=${actual_sha}"
        if nft -c -f "${ACTIVE_NFT}" 2>/tmp/nft-check.err; then
          if nft -f "${ACTIVE_NFT}" 2>/tmp/nft-apply.err; then
            last_applied_sha="${actual_sha}"
            write_status "ENFORCING" "${actual_sha}" "active.nft Ed25519 verified and loaded"
            echo "[egress-gateway] Policy loaded sha256=${actual_sha}"
          else
            err_msg="$(cat /tmp/nft-apply.err | tr '\n' ' ')"
            apply_baseline "apply_failed: ${err_msg}"
            last_applied_sha=""
          fi
        else
          err_msg="$(cat /tmp/nft-check.err | tr '\n' ' ')"
          apply_baseline "syntax_check_failed: ${err_msg}"
          last_applied_sha=""
        fi
      fi
    else
      if [ "${last_applied_sha}" != "sha_mismatch" ]; then
        apply_baseline "sha256_mismatch"
        last_applied_sha="sha_mismatch"
      fi
    fi
  else
    if [ -n "${last_applied_sha}" ]; then
      apply_baseline "active_policy_removed"
      last_applied_sha=""
    fi
  fi

  sleep "${POLL_INTERVAL}"
done
