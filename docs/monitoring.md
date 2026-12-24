# Monitoring & Operations

## Metrics Exposed
- `zerogate_gateway_decisions_total{decision,outcome}` — every gateway access decision (`ALLOW`, `DENY`, `RATE_LIMITED`, `BLOCKED`).
- `http_server_requests_seconds_*` — request latency & HTTP status distribution per service.
- `jvm_memory_used_bytes`, `jvm_memory_max_bytes`, `process_cpu_usage` — JVM health & utilization.
- `hikaricp_connections_*` — PostgreSQL connection pool health (`zerogate-management`).
- `/actuator/health` (liveness/readiness probes for PostgreSQL, Redis, and disk).

## Security of Operational Endpoints
- Both `zerogate-management` (`MetricsScrapeFilter`) and `zerogate-gateway` (`ReactiveMetricsScrapeWebFilter`) enforce bearer `METRICS_SCRAPE_TOKEN` on `/actuator/prometheus` whenever configured.
- Production Nginx ([nginx.prod.conf](../infrastructure/nginx/nginx.prod.conf)) denies all external access to `/actuator/*` and `/internal/*` (`403`).

## Alerting Rules
Configured in [alerts.yml](../infrastructure/prometheus/alerts.yml):
- `ZeroGateServiceDown` (critical): scrape target unreachable > 1m.
- `ZeroGateRateLimiterUnavailable` (critical): Redis outage triggering fail-closed `503`.
- `ZeroGateHighDenySpike` (warning): elevated `DENY` rate (> 10 req/s over 5m).
- `ZeroGateHighRateLimitRejections` (warning): > 5 req/s `429` responses over 5m.
- `ZeroGateHighJvmHeapUsage` (warning): heap usage > 85% for 5m.

## Grafana Authentication & Role Model
- Auto-provisioned in local dev at `http://localhost:3001` (compose default; override via `GRAFANA_PORT`, e.g., `3003` if `3001` is busy) via [zerogate-overview.json](../infrastructure/grafana/dashboards/zerogate-overview.json). Production (`docker-compose.prod.yml`) keeps Grafana internal-only with no published host port.
- Production defaults (`docker-compose.prod.yml`):
  - `GF_AUTH_ANONYMOUS_ENABLED=false`, `GF_USERS_ALLOW_SIGN_UP=false`, `GF_USERS_ALLOW_ORG_CREATE=false`
  - `GF_USERS_AUTO_ASSIGN_ORG_ROLE=Viewer` (least-privilege default role for newly created users)
  - `GF_AUTH_DISABLE_LOGIN_FORM=false` (preserves authenticated operator login)
  - `GF_SECURITY_COOKIE_SECURE=true`, `GF_SECURITY_COOKIE_SAMESITE=strict` (over HTTPS edge; not enabled in HTTP dev compose)
- Role & provisioning boundaries:
  - **Read-only dashboard users (`Viewer`):** Can view dashboards and run read-only views; cannot edit dashboards, folders, alerts, or data sources. Note: assigning `Viewer` does **not** make the entire Grafana deployment globally read-only.
  - **Grafana administrators (`Admin`):** Authenticated operators using `GF_SECURITY_ADMIN_USER` / `GF_SECURITY_ADMIN_PASSWORD` (managed externally via secrets) can manage users, organizations, settings, and non-provisioned dashboards.
  - **Provisioned dashboards & data sources:** Both `dashboards.yml` (`editable: false`, `disableDeletion: true`) and `datasources/prometheus.yml` (`editable: false`) are mounted read-only (`:ro`) from version control, preventing accidental UI modification or deletion even by admins.

## Redis Memory Protection & Monitoring
- Production `redis` container memory limit is `512m`; Redis enforces `--maxmemory 384mb` (`75%`, leaving `128 MiB` / `25%` headroom for process base memory, jemalloc fragmentation, Pub/Sub/client buffers, and AOF rewrite Copy-on-Write overhead) with `--maxmemory-policy noeviction` and `--appendonly yes`.
- Audit stream Micrometer metrics exposed by `zerogate-management` (`AuditStreamConsumer`):
  - `zerogate_audit_stream_length` — current entry count in `zerogate:audit:stream`
  - `zerogate_audit_stream_pending` — unacknowledged pending entries in `zerogate-management-consumers`
  - `zerogate_audit_stream_oldest_pending_age_seconds` — age in seconds of the oldest pending entry
  - `zerogate_audit_stream_consumer_lag` — consumer group lag from `XINFO GROUPS` (`-1` if unavailable)
  - `zerogate_audit_stream_persisted_total`, `zerogate_audit_stream_duplicates_total`, `zerogate_audit_stream_persistence_failures_total`, `zerogate_audit_stream_malformed_total`, `zerogate_audit_stream_trimmed_total`
- Recommended configurable alert thresholds (tune per traffic baseline — these are starting recommendations, not guarantees):
  - `zerogate_audit_stream_pending > 100` for `5m` (warning) / `> 1000` for `10m` (critical)
  - `zerogate_audit_stream_oldest_pending_age_seconds > 300` for `5m` (warning — DB or consumer stalled)
  - `zerogate_audit_stream_consumer_lag > 500` for `5m` (warning)
  - `increase(zerogate_audit_stream_persistence_failures_total[5m]) > 0` (critical — PG write failures)
  - `increase(zerogate_audit_stream_malformed_total[5m]) > 0` (warning — inspect `zerogate:audit:dlq`)
- Recommended Redis metrics to export (via `redis_exporter` in production infrastructure, not bundled in Compose yet):
  - `redis_memory_used_bytes / redis_memory_max_bytes` (recommended: warn at `>75%`, critical at `>90%`)
  - `redis_evicted_keys_total` (must remain `0` with `noeviction`)
  - `redis_up` and `zerogate_gateway_decisions_total{outcome="rate_limiter_unavailable"}`
- Investigation commands when memory pressure or audit backlog occurs (run inside the private network without exposing credentials):
  ```bash
  redis-cli INFO memory
  redis-cli MEMORY STATS
  redis-cli XLEN zerogate:audit:stream
  redis-cli XLEN zerogate:audit:dlq
  redis-cli XPENDING zerogate:audit:stream zerogate-management-consumers
  redis-cli XINFO GROUPS zerogate:audit:stream
  redis-cli --scan --pattern 'zerogate:*' | head -n 50
  ```
