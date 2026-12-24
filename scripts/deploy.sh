#!/usr/bin/env bash
set -euo pipefail

# Safe ZeroGate production deployment helper (validates prerequisites before starting).
COMPOSE_FILE="${COMPOSE_FILE:-docker-compose.prod.yml}"

echo "Validating ${COMPOSE_FILE} configuration..."
docker compose -f "$COMPOSE_FILE" config -q

for f in ./secrets/jwt_private_key.pem ./secrets/jwt_public_key.pem \
         ./secrets/metrics_scrape_token \
         ./infrastructure/nginx/certs/fullchain.pem ./infrastructure/nginx/certs/privkey.pem; do
  if [[ ! -f "$f" ]]; then
    echo "ERROR: Missing required production file: $f" >&2
    exit 1
  fi
done

echo "Building and launching ZeroGate production stack..."
docker compose -f "$COMPOSE_FILE" up --build -d
docker compose -f "$COMPOSE_FILE" ps
echo "Deployment initiated. Run ./scripts/health-check.sh to verify readiness."
