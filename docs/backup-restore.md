# Backup and Restore

## PostgreSQL Backup
```bash
docker exec zerogate-postgres pg_dump -U zerogate_app -d zerogate -Fc > backup-$(date +%Y%m%d).dump
```

## PostgreSQL Restore
```bash
docker exec -i zerogate-postgres pg_restore -U zerogate_app -d zerogate --clean --if-exists < backup-YYYYMMDD.dump
```

After restoring PostgreSQL, trigger a gateway snapshot sync from **Settings → Force Gateway Sync** (or `POST /api/v1/system/sync-snapshot`) so Redis reflects the restored policies, routes, API keys, and blocked IPs.
