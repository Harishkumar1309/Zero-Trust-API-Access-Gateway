# ZeroGate Release Checklist (`v1.0.0`)

## Recommended Release Tag
`v1.0.0` (after initializing Git and confirming the first remote GitHub Actions run passes)

## Release Notes Summary
ZeroGate is an enterprise-grade Zero-Trust API Access Gateway separating a reactive **Spring Cloud Gateway 5.1.1 (WebFlux)** data plane from a **Spring MVC + JPA + Flyway 12 + PostgreSQL 16** control plane on **Spring Boot 4.2.1 / Spring Cloud 2026.0.1 / Jackson 3.1.10**, backed by **Redis 7**, **supported `nginx:1.30-alpine` (Alpine 3.24.4)**, and a **React 19 + TypeScript** console.

## Pre-Release Checklist (Local — All Verified `2026-12-24`)
- [x] `mvn -f backend/pom.xml -B -Dapi.version=1.44 clean package` — **`44/44` passed, 0 failures, 0 skipped** (incl. Testcontainers PostgreSQL 16, `TenantRoleAuthorizationTest`: 4, `LoginRateLimitFilterTest`: 5 incl. 413 oversized/chunked/falsified, `MetricsScrapeFilterTest`: 1, `ReactiveThreatDetectorTest`: 2, `ZeroTrustGatewayFilterTest`: 6 incl. 503 Redis outage vs 403 block, `ClientIpResolverTest`: 4, `SsrfSafeAddressResolverTest`: 4)
- [x] `demo-users` and `demo-orders` clean package with Jackson `3.1.10`
- [x] `npm --prefix frontend run lint && test && build` — `tsc --noEmit` clean, **`6/6` Vitest passed**, build passed
- [x] `npm --prefix frontend audit --audit-level=high` — **`0` vulnerabilities**
- [x] `zricethezav/gitleaks:v8.21.2 --no-git --redact` — **`0` leaks**
- [x] Per-tenant `requireTenantRole()` authorization + `PLATFORM_ADMIN` guard on global threat alerts
- [x] Trusted-proxy `ClientIpResolver` + SHA-256 hashed per-account login throttling + edge Nginx `X-Forwarded-For` overwrite
- [x] Atomic Redis Lua `ReactiveThreatDetector` + fail-closed temp-block lookup
- [x] `jackson-core` / `jackson-databind` **`3.1.10`** verified in all 4 runtime JARs (zero `3.1.9`)
- [x] `nginx:1.30-alpine` (Alpine `3.24.4`, no EOSL) running non-root (`frontend` UID `100`, `reverse-proxy` UID `101`)
- [x] Isolated `docker-compose.prod.yml` smoke test — **10/10 healthy**, **Prometheus `zerogate-gateway` & `zerogate-management` both `UP` via Bearer `credentials_file`**, `PROM_TOKEN_IN_LOGS=0`, `PROM_TOKEN_IN_CMD=0`, `HTTPS_UI=200`, `HTTP_REDIRECT=301`, `EDGE_ACTUATOR_BLOCKED=403`, `EDGE_INTERNAL_BLOCKED=403`, `PROD_RS256_LOGIN=OK`
- [x] `aquasec/trivy:0.77.0` full scan (`vuln,misconfig`, `C/H/M/L`, no `--ignore-unfixed`) — **`0` findings and zero EOSL warnings across all 5 images**
- [x] `python3 scripts/verify-e2e.py` — **`26/26` passed**
- [x] CI upgraded to Trivy `0.77.0`, CycloneDX SBOM upload, Dependabot covering `backend` + `services/demo-*`, SHA-pinned actions
- [x] Live PostgreSQL backup + SHA-256 verify + restore verified (`69 == 69`)

## Pending Before Public Tag / Real Production Users
- [ ] Initialize Git repository (`git init`), confirm `.env` and `secrets/` are absent from `git status`, commit, push to GitHub, and verify remote GitHub Actions CI passes.
- [ ] Provision production Linux host: domain, CA-issued TLS certs, secret-managed env vars, external RS256 PEM keys (readable by UID `100`), `./secrets/metrics_scrape_token` (readable by UID `65534`), offsite backups, Alertmanager routing, and independent penetration test.
