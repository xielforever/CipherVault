#!/usr/bin/env bash
# gen-tls.sh — generate a self-signed cert for mini-vault HTTPS (dev/staging).
# NOT for production: use a real CA / internal PKI there.
#
# Usage: bash scripts/gen-tls.sh [output-prefix]   (default: tls)
set -euo pipefail
OUT="${1:-tls}"

openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "$OUT.key" -out "$OUT.crt" -days 825 \
  -subj "/CN=mini-vault" \
  -addext "subjectAltName=IP:127.0.0.1,DNS:localhost,DNS:mini-vault"
chmod 600 "$OUT.key"

cat <<EOF
Wrote $OUT.crt and $OUT.key.

Run mini-vault with TLS:
  MINI_VAULT_TLS=true \\
  MINI_VAULT_TLS_CERT=$PWD/$OUT.crt \\
  MINI_VAULT_TLS_KEY=$PWD/$OUT.key \\
  ./mini-vault

Point Drift at it:
  DRIFT_VAULT_ADDR=https://127.0.0.1:8200

Verify (self-signed, skip verify):
  INSECURE=1 VAULT_ADDR=https://127.0.0.1:8200 bash scripts/verify.sh
EOF
