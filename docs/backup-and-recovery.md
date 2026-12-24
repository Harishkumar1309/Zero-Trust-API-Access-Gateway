# Backup and Recovery

## Automated Backup
Run [backup-db.sh](../scripts/backup-db.sh) (recommended daily via cron/systemd timer, `RETENTION_DAYS=14`):
```bash
BACKUP_DIR=/var/backups/zerogate ./scripts/backup-db.sh
```
The script produces:
- PostgreSQL custom-format dump (`zerogate-<UTC-timestamp>.dump`)
- SHA-256 checksum file (`zerogate-<UTC-timestamp>.dump.sha256`)
- Automatic retention pruning of files older than `RETENTION_DAYS`.

## Verified Restore Procedure
Run [restore-db.sh](../scripts/restore-db.sh):
```bash
./scripts/restore-db.sh /var/backups/zerogate/zerogate-YYYYMMDDTHHMMSSZ.dump zerogate
```
The script verifies the `.sha256` checksum before invoking `pg_restore --clean --if-exists`. After restoring, trigger `POST /api/v1/system/sync-snapshot` (or click **Force Gateway Sync** in Settings) so Redis reflects the restored policies, routes, API keys, and blocked IPs.

## Recovery Recommendations
- **RPO target**: 24 hours (daily dump) or 15 minutes (enable PostgreSQL WAL archiving in cloud RDS/managed Postgres).
- **RTO target**: < 15 minutes on Docker host using latest verified dump.
- Store encrypted offsite copies (S3/GCS/Azure Blob with versioning) and test restores monthly against a staging database.
