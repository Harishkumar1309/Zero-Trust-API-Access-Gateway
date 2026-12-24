#!/usr/bin/env bash
set -euo pipefail

# Automated PostgreSQL backup with SHA-256 integrity checksum and retention pruning.
BACKUP_DIR="${BACKUP_DIR:-./backups}"
CONTAINER="${POSTGRES_CONTAINER:-zerogate-postgres}"
DB_NAME="${POSTGRES_DB:-zerogate}"
DB_USER="${POSTGRES_USER:-zerogate_app}"
RETENTION_DAYS="${RETENTION_DAYS:-14}"

mkdir -p "$BACKUP_DIR"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
DUMP_FILE="${BACKUP_DIR}/zerogate-${STAMP}.dump"
HASH_FILE="${DUMP_FILE}.sha256"

echo "Creating PostgreSQL backup from container '${CONTAINER}'..."
docker exec "$CONTAINER" pg_dump -U "$DB_USER" -d "$DB_NAME" -Fc --no-owner --no-privileges > "$DUMP_FILE"

if [[ ! -s "$DUMP_FILE" ]]; then
  echo "ERROR: Backup dump is empty!" >&2
  rm -f "$DUMP_FILE"
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  sha256sum "$DUMP_FILE" > "$HASH_FILE"
else
  shasum -a 256 "$DUMP_FILE" > "$HASH_FILE"
fi

# Retention cleanup
find "$BACKUP_DIR" -name "zerogate-*.dump*" -type f -mtime +"$RETENTION_DAYS" -delete || true

echo "Backup completed: ${DUMP_FILE}"
echo "Checksum written: ${HASH_FILE}"
