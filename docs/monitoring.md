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

## Grafana Dashboard
Auto-provisioned at `http://localhost:3003` (local dev `.env`) via [zerogate-overview.json](../infrastructure/grafana/dashboards/zerogate-overview.json).
