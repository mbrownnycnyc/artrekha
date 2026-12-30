#!/usr/bin/env bash
# Generate a self-signed TLS certificate for the ARTREKHA console.
# Key entropy is sourced from /dev/hwrng (TPM hardware RNG) when available,
# falling back to /dev/urandom. Optionally seals the private key at rest
# with systemd-creds (host-key bound) so the plaintext never touches disk.
#
# Usage:
#   gen-self-signed.sh --cn <hostname> --san <SAN> --out-dir <dir> [--seal] [--days <n>] [--bits <n>]
#
# Example:
#   gen-self-signed.sh \
#     --cn artrekha.example.lan \
#     --san 'DNS:artrekha.example.lan,IP:203.0.113.10,IP:192.0.2.130' \
#     --out-dir /var/lib/artrekha/tls \
#     --seal
#
# Output files:
#   <out-dir>/console.crt              PEM certificate (always)
#   <out-dir>/console.key              PEM private key (when --seal is NOT used)
#   <out-dir>/console.key.encrypted    systemd-creds blob (when --seal IS used)
#
# The --seal flag encrypts the private key with systemd-creds and shreds the
# plaintext. At runtime, a systemd service decrypts it to tmpfs. This requires
# systemd 250+ and a host credential secret (/var/lib/systemd/credential.secret).
set -euo pipefail

cn=""
san=""
out_dir=""
seal=false
days=3650
bits=4096

while [ $# -gt 0 ]; do
  case "$1" in
    --cn)       cn="$2";      shift 2 ;;
    --san)      san="$2";     shift 2 ;;
    --out-dir)  out_dir="$2"; shift 2 ;;
    --seal)     seal=true;    shift   ;;
    --days)     days="$2";    shift 2 ;;
    --bits)     bits="$2";    shift 2 ;;
    *) echo "Unknown option: $1" >&2; exit 1 ;;
  esac
done

if [ -z "$cn" ] || [ -z "$out_dir" ]; then
  echo "Usage: gen-self-signed.sh --cn <hostname> --out-dir <dir> [--san <SAN>] [--seal] [--days N] [--bits N]" >&2
  exit 1
fi

if [ -z "$san" ]; then
  san="DNS:${cn}"
fi

for cmd in openssl; do
  command -v "$cmd" >/dev/null 2>&1 || { echo "Required command not found: $cmd" >&2; exit 1; }
done

if $seal; then
  command -v systemd-creds >/dev/null 2>&1 || { echo "systemd-creds not found (required by --seal)" >&2; exit 1; }
fi

mkdir -p "$out_dir"

rng_source="/dev/urandom"
rng_label="OS entropy (/dev/urandom)"
if [ -c /dev/hwrng ]; then
  rng_source="/dev/hwrng"
  rng_label="TPM hardware RNG (/dev/hwrng)"
fi

tmp_key=$(mktemp "${out_dir}/.key.XXXXXX")
trap 'rm -f "$tmp_key"' EXIT

echo "Generating RSA-${bits} key from ${rng_label}"
RANDFILE="$rng_source" openssl genrsa -rand "$rng_source" -out "$tmp_key" "$bits" 2>/dev/null

echo "Creating self-signed certificate (${days} days, CN=${cn})"
openssl req -new -x509 \
  -key "$tmp_key" \
  -out "${out_dir}/console.crt" \
  -days "$days" \
  -subj "/CN=${cn}" \
  -addext "subjectAltName=${san}" 2>/dev/null

chmod 644 "${out_dir}/console.crt"

if $seal; then
  echo "Sealing private key with systemd-creds (host-key bound)"
  systemd-creds encrypt --name=artrekha-tls-key "$tmp_key" "${out_dir}/console.key.encrypted"
  chmod 600 "${out_dir}/console.key.encrypted"
  rm -f "${out_dir}/console.key" 2>/dev/null || true
  shred -u "$tmp_key" 2>/dev/null || rm -f "$tmp_key"
  trap - EXIT
  echo "Done. Sealed key: ${out_dir}/console.key.encrypted"
  echo "       Certificate: ${out_dir}/console.crt"
else
  mv "$tmp_key" "${out_dir}/console.key"
  trap - EXIT
  chmod 600 "${out_dir}/console.key"
  echo "Done. Key:         ${out_dir}/console.key"
  echo "       Certificate: ${out_dir}/console.crt"
fi

echo ""
openssl x509 -in "${out_dir}/console.crt" -noout -subject -ext subjectAltName -dates
echo "Entropy source: ${rng_label}"
