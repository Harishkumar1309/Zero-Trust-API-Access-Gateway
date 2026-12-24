# Docker Deployment

- **Dev Compose**: `docker-compose.yml` exposes gateway (`8082`), frontend (`5175`), postgres (`5433`), redis (`6380`), prometheus (`9091`), and grafana (`3001` / `$GRAFANA_PORT`).
- **Multi-stage Builds**: `backend/Dockerfile` accepts `--build-arg MODULE=zerogate-management|zerogate-gateway` and runs under non-root user `zerogate`.
- **Health Checks**: Every service defines readiness health checks; `gateway` waits for `redis`, `management`, `demo-users`, and `demo-orders`.
- **Persistence**: Named volumes `zerogate_pgdata`, `zerogate_redisdata`, `zerogate_promdata`, and `zerogate_grafanadata` survive restarts.
