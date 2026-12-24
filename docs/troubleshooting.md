# Troubleshooting

- **Port 3001 / 3002 already in use**: Set `GRAFANA_PORT=3003` in `.env` before running `docker compose up`.
- **Testcontainers skipped on macOS Docker Desktop**: Run with `DOCKER_HOST=unix://$HOME/.docker/run/docker.sock` or on Linux CI runners with standard `/var/run/docker.sock`.
- **Production startup fails with `External RS256 JWT keys are mandatory`**: Mount `jwt_private_key.pem` and `jwt_public_key.pem` and verify `JWT_PRIVATE_KEY_PATH` / `JWT_PUBLIC_KEY_PATH`.
- **Gateway returns 503 `RATE_LIMITER_UNAVAILABLE`**: Redis is unreachable and `RATE_LIMIT_FAIL_CLOSED=true` is intentionally blocking unprotected requests. Verify `zerogate-redis` health.
- **Gateway returns 401 `JWT signing key not yet loaded`**: Ensure `zerogate-management` has started and published the snapshot to Redis. Click **Force Gateway Sync** or wait for the 30s scheduled sync.
- **Route creation rejected by SSRF validator**: Confirm the target hostname appears in `ALLOWED_UPSTREAM_HOSTS`, uses `http`/`https`, and does not point to metadata/link-local addresses.
- **View logs**: `docker compose logs -f gateway management`
