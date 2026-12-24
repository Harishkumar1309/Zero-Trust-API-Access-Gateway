#!/usr/bin/env bash
set -euo pipefail

# Verifies backup SHA-256 integrity and restores PostgreSQL dump.
if [[ $# -lt 1 ]]; then
  echo "Usage: $0 <path-to-backup.dump> [target-db-name]" >&2
  exit 1
fi

DUMP_FILE="$1"
HASH_FILE="${DUMP_FILE}.sha256"
TARGET_DB="${2:-${POSTGRES_DB:-zerogate}}"
CONTAINER="${POSTGRES_CONTAINER:-zerogate-postgres}"
DB_USER="${POSTGRES_USER:-zerogate_app}"

if [[ ! -f "$DUMP_FILE" ]]; then
  echo "ERROR: Backup file not found: ${DUMP_FILE}" >&2
  exit 1
fi

if [[ -f "$HASH_FILE" ]]; then
  echo "Verifying SHA-256 checksum..."
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -c "$HASH_FILE"
  else
    shasum -a 256 -c "$HASH_FILE"
  fi
else
  echo "WARNING: No .sha256 checksum file found alongside ${DUMP_FILE}." >&2
fi

echo "Restoring ${DUMP_FILE} into database '${TARGET_DB}' on container '${CONTAINER}'..."
docker exec -i "$CONTAINER" pg_restore -U "$DB_USER" -d "$TARGET_DB" --clean --if-exists --no-owner --no-privileges < "$DUMP_FILE"
echo "Restore complete. Trigger POST /api/v1/system/sync-snapshot to refresh Redis gateway state."
