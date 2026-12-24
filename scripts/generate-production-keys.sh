#!/usr/bin/env bash
set -euo pipefail

# Generates an external 2048-bit RS256 keypair for ZeroGate production JWT signing.
# Keys are written to ./secrets/ (gitignored) with restrictive permissions.

OUT_DIR="${1:-./secrets}"
mkdir -p "$OUT_DIR"
chmod 700 "$OUT_DIR"

PRIVATE_KEY="${OUT_DIR}/jwt_private_key.pem"
PUBLIC_KEY="${OUT_DIR}/jwt_public_key.pem"

if [[ -f "$PRIVATE_KEY" || -f "$PUBLIC_KEY" ]]; then
  echo "ERROR: Key files already exist in ${OUT_DIR}. Refusing to overwrite." >&2
  exit 1
fi

openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$PRIVATE_KEY"
openssl rsa -in "$PRIVATE_KEY" -pubout -out "$PUBLIC_KEY"

chmod 600 "$PRIVATE_KEY"
chmod 644 "$PUBLIC_KEY"

echo "Generated RS256 keypair in ${OUT_DIR}:"
echo "  - ${PRIVATE_KEY} (mode 600 — keep secret; on Linux grant read access to container UID 100 / GID 101, e.g. chown 100:101 or chmod 640 with group 101)"
echo "  - ${PUBLIC_KEY} (mode 644)"
echo "Also create ${OUT_DIR}/metrics_scrape_token matching METRICS_SCRAPE_TOKEN (readable by Prometheus UID 65534, e.g. mode 640 group 65534)."
