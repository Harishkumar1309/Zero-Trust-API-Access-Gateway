# Production Deployment

1. Provision a secret manager or protected files containing:
   - `POSTGRES_PASSWORD`, `REDIS_PASSWORD`, `INTERNAL_SERVICE_TOKEN`, `METRICS_SCRAPE_TOKEN`, `GRAFANA_ADMIN_PASSWORD`
   - `ZEROGATE_BOOTSTRAP_ADMIN_EMAIL`, `ZEROGATE_BOOTSTRAP_ADMIN_PASSWORD`, `FRONTEND_ORIGIN`, `JWT_ISSUER`, `JWT_AUDIENCE`
   - RS256 key pair mounted at `./secrets/jwt_private_key.pem` and `./secrets/jwt_public_key.pem` (mandatory in `prod`; startup fails fast if absent)
   - TLS certificates at `./infrastructure/nginx/certs/fullchain.pem` and `privkey.pem`
   - All required variables use `${VAR:?...}` in `docker-compose.prod.yml` so missing secrets abort startup immediately.
2. Set `ALLOW_LOOPBACK_UPSTREAMS=false`, `ZEROGATE_SEED_DEMO_DATA=false`, and exact `ALLOWED_UPSTREAM_HOSTS`.
3. **Trusted Proxy CIDRs**: `docker-compose.prod.yml` assigns explicit subnets to `zerogate-edge` (`172.28.10.0/24`) and `zerogate-backend` (`172.28.20.0/24`) and sets `TRUSTED_PROXY_CIDRS` on `gateway` (`172.28.10.0/24`) and `management` (`172.28.20.0/24`). If you change those Compose subnets, update `GATEWAY_TRUSTED_PROXY_CIDRS` and `MGMT_TRUSTED_PROXY_CIDRS` accordingly.
4. **Secret Permissions & Rotation**: Mount RS256 PEM keys readable by non-root UID `100` (`zerogate`, e.g., `chown 100:101` or `chmod 640` with group `101`), and mount `./secrets/metrics_scrape_token` readable by Prometheus UID `65534`. Prometheus reloads the token file automatically per scrape; rotating `METRICS_SCRAPE_TOKEN` requires a rolling restart of `gateway` and `management`.
5. Start with:
   ```bash
   docker compose -f docker-compose.prod.yml up --build -d
   ```
6. Network isolation ensures PostgreSQL, Redis, Management API, Prometheus, Grafana, and demo backends are **never** publicly exposed. Only `reverse-proxy` (`nginx:1.30-alpine`, non-root UID `101`) listens on `80`/`443`, and edge Nginx blocks `/actuator/` and `/internal/`.
7. **Rollback & Operational Notes**: Re-tag and re-deploy the previous verified image SHA; Flyway migrations are forward-only and immutable. Note: `scripts/rollback.sh` references `${IMAGE_TAG}` (add `image:` tags if you adopt registry-based rollbacks), `scripts/health-check.sh` defaults to local dev ports (`8082`/`5175`/`9091`), and `grafana` does not enforce `read_only: true`.
