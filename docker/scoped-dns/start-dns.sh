#!/bin/sh
set -eu

POLICY_DIR="${POLICY_DIR:-/etc/artrekha/policy}"
DNS_CONF="${POLICY_DIR}/active-dns.conf"
ACTIVE_CONF="/tmp/dnsmasq-active.conf"
POLL_INTERVAL="${POLL_INTERVAL:-3}"

write_default_sink() {
  cat <<'EOF' > "${ACTIVE_CONF}"
no-resolv
no-hosts
domain-needed
bogus-priv
address=/#/
EOF
}

last_sha=""
pid=""

start_dnsmasq() {
  if [ -n "${pid}" ] && kill -0 "${pid}" 2>/dev/null; then
    kill "${pid}" || true
    wait "${pid}" 2>/dev/null || true
  fi
  # DNS_LISTEN_ADDRESS=127.0.0.1 is used in an ARTEX cell, where dnsmasq shares the
  # gateway network namespace and must not answer on the cell's other interfaces.
  if [ -n "${DNS_LISTEN_ADDRESS:-}" ]; then
    dnsmasq --no-daemon --keep-in-foreground --port=53 --listen-address="${DNS_LISTEN_ADDRESS}" --bind-interfaces --conf-file="${ACTIVE_CONF}" --user=dnsmasq &
  else
    dnsmasq --no-daemon --keep-in-foreground --port=53 --conf-file="${ACTIVE_CONF}" --user=dnsmasq &
  fi
  pid="$!"
}

write_default_sink
start_dnsmasq

while true; do
  if [ -s "${DNS_CONF}" ]; then
    cur_sha="$(sha256sum "${DNS_CONF}" | awk '{print $1}')"
    if [ "${cur_sha}" != "${last_sha}" ]; then
      cp "${DNS_CONF}" "${ACTIVE_CONF}"
      if dnsmasq --test --conf-file="${ACTIVE_CONF}" >/dev/null 2>&1; then
        last_sha="${cur_sha}"
        start_dnsmasq
        echo "[scoped-dns] Reloaded split-horizon config sha256=${cur_sha}"
      else
        echo "[scoped-dns] Invalid active-dns.conf; reverting to NXDOMAIN sink" >&2
        write_default_sink
        last_sha="invalid"
        start_dnsmasq
      fi
    fi
  fi
  sleep "${POLL_INTERVAL}"
done
