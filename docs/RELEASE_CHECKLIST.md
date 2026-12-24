# ZeroGate Portfolio Release Checklist

**Repository:** https://github.com/Harishkumar1309/Zero-Trust-API-Access-Gateway  
**Last Verified:** `2026-12-24` (Phase 9)  
**Status Legend:** `PASS` (verified with direct evidence) · `FAIL` · `NOT VERIFIED` · `NOT APPLICABLE`

---

## 1. Backend Verification
| Check | Status | Evidence |
|---|---|---|
| `mvn -f backend/pom.xml clean verify` | `PASS` | `81/81` passed, `0` failures, `0` errors, `0` skipped (incl. PG16 Testcontainers & Flyway `V1`/`V2`) |
| Shared `TenantRoleClaimParser` & gateway `tenant_roles` enforcement | `PASS` | `TenantRoleClaimParserTest` (2), `GatewayTenantRoleAuthorizationTest` (5), `TenantRoleAuthorizationTest` (9) |
| Global blocked-IP & `sync-snapshot` `PLATFORM_ADMIN` guards | `PASS` | `TenantRoleAuthorizationTest` (9/9) |
| Dashboard SQL aggregation (`GROUP BY`, `date_trunc(..., 'UTC')`, `EXPLAIN ANALYZE`) | `PASS` | `DashboardSqlAggregationIntegrationTest` (2/2, uses `idx_security_events_tenant_created`) |
| Audit stream durability (persist-before-ACK, `V2` idempotency, `XCLAIM`, DLQ, exact `MINID`) | `PASS` | `AuditStreamConsumerTest` (6/6), `ZeroGateIntegrationTest` (2/2) |
| Redis OOM / fail-closed rate limiting & bounded login fallback concurrency | `PASS` | `ReactiveRateLimiterAndResilienceTest` (4/4), `LoginRateLimitFilterTest` (9/9) |
| `demo-users` / `demo-orders` standalone unit tests | `NOT APPLICABLE` | Sample protected services; packaging verified in CI workflow |

## 2. Frontend Verification
| Check | Status | Evidence |
|---|---|---|
| `npm --prefix frontend test` (Vitest) | `PASS` | `4/4` files, `28/28` tests passed (`api.test.ts`: 4, `ui.test.tsx`: 8, `ThreatsPage.test.tsx`: 8, `SettingsPage.test.tsx`: 8) |
| `npm --prefix frontend run lint` (`tsc --noEmit`) | `PASS` | `0` TypeScript errors |
| `npm --prefix frontend run build` (`tsc -b && vite build`) | `PASS` | Initial chunk `363.95 kB` (`117.34 kB` gzip), zero chunk-size warnings, route-level lazy loading + 404 page |
| Accessible `Modal` (`role="dialog"`, `aria-modal`, `Escape`, focus restore) | `PASS` | `ui.test.tsx` |
| Role-aware `ThreatsPage` & `SettingsPage` + Axios `15s` timeout | `PASS` | `ThreatsPage.test.tsx` (8), `SettingsPage.test.tsx` (8), `api.test.ts` (4) |
| `frontend/Dockerfile` uses reproducible `npm ci` | `PASS` | Updated from `npm install` (`package-lock.json` present) |
| Playwright automated browser E2E suite in CI | `NOT VERIFIED` | Not run in Phase 9 |

## 3. Security Verification
| Check | Status | Evidence |
|---|---|---|
| RS256-only JWT, issuer/audience/exp/nbf, HS256 rejection | `PASS` | `ReactiveJwtVerifierTest`, `JwtAndSecurityTest` |
| DNS-rebinding pinned SSRF resolver & socket connect guard | `PASS` | `SsrfSafeAddressResolverTest` (4/4) |
| Correlation ID validation, header/context propagation & secret redaction | `PASS` | `CorrelationIdUtilsTest` (3/3), `CorrelationIdAndExceptionHandlerTest` (3/3), `ZeroTrustGatewayFilterTest` (8/8) |
| Prior `aquasec/trivy:0.77.0` 5-image scan + `npm audit` + Gitleaks `--no-git` | `PASS` | `0` findings (prior run; re-run in CI on push) |
| Full Git commit-history Gitleaks scan | `NOT VERIFIED` | Git commands restricted during local audit; verify in GitHub Actions |
| `localStorage` → `HttpOnly` refresh cookies migration | `NOT APPLICABLE` | Explicitly deferred as separate future security project |

## 4. Docker, Runtime & Observability Verification
| Check | Status | Evidence |
|---|---|---|
| `docker compose -f docker-compose.yml config --quiet` | `PASS` | `DEV_COMPOSE_VALID` |
| `docker compose -f docker-compose.prod.yml config --quiet` (placeholders) | `PASS` | `PROD_COMPOSE_VALID` |
| Local dev stack health probes (`8082`, `5175`, `9091`, Grafana `3003` via local `GRAFANA_PORT` override) | `PASS` | All 4 returned healthy/ready; `docker-compose.yml` defaults Grafana to `3001` (`${GRAFANA_PORT:-3001}:3000`), and `docker-compose.prod.yml` keeps Grafana internal-only (no published host port) |
| Prometheus `alerts.yml` validation (`promtool check rules`) | `PASS` | `SUCCESS: 5 rules found` |
| Isolated Grafana `11.5.2` `read_only: true` + `tmpfs` (`uid=472,gid=0`) startup | `PASS` | Returned `{"database":"ok","version":"11.5.2"}` |
| Gateway `prod` ECS JSON stdout output (no duplicate `service` key) | `PASS` | Fixed in Phase 9 (`logging.structured.ecs.service.*`); verified live: `9` valid JSON lines, `@timestamp`, `ecs`, `log`, `message`, `process`, `service={name:zerogate-gateway,version:1.0.0,environment:prod}`, `0` errors, `0` secret leaks |
| Management `prod` ECS JSON stdout live boot | `NOT VERIFIED` | Same config fix applied; requires live PG/Redis prod boot |
| Remote GitHub Actions CI run on `main` | `NOT VERIFIED` | Check https://github.com/Harishkumar1309/Zero-Trust-API-Access-Gateway/actions |

## 5. README, Presentation & Manual Release Steps
| Check | Status | Evidence |
|---|---|---|
| Recruiter-friendly `README.md` with architecture diagram, Quick Start, screenshots | `PASS` | Updated in Phase 9; relative links verified |
| 12 genuine screenshots present under `docs/screenshots/` | `PASS` | Verified directory contents |
| Manual push & verify remote CI run + new release tag | `NOT VERIFIED` | User action required in Git/GitHub. Note: `v1.0.0` already exists on an earlier commit (`b218c3b`) — do not move or reuse it; tag Phase 1–9 changes with a new version (e.g., `v1.0.1` or `v1.1.0`) after CI passes |
