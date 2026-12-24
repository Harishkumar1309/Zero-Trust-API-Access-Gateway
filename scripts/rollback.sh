#!/usr/bin/env bash
set -euo pipefail

# Safe rollback procedure using a previously tagged release image version.
if [[ $# -lt 1 ]]; then
  echo "Usage: $0 <previous-image-tag>" >&2
  echo "Note: Flyway migrations are forward-only; restore PostgreSQL backup if schema rollback is required." >&2
  exit 1
fi

TAG="$1"
echo "Rollback target tag: ${TAG}"
echo "To execute rollback manually:"
echo "  1. IMAGE_TAG=${TAG} docker compose -f docker-compose.prod.yml up -d --no-build"
echo "  2. Verify health: ./scripts/health-check.sh"
echo "  3. If database rollback is required: ./scripts/restore-db.sh <backup.dump>"
