# ZeroGate — Zero-Trust API Access Gateway

<p align="center">
  <strong>A multi-module Zero-Trust API Access Gateway separating a reactive WebFlux data plane from a Spring MVC/JPA control plane.</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Java-21-orange?logo=openjdk" alt="Java 21" />
  <img src="https://img.shields.io/badge/Spring_Boot-4.2.1-brightgreen?logo=springboot" alt="Spring Boot 4.2.1" />
  <img src="https://img.shields.io/badge/Spring_Cloud-2026.0.1-6DB33F?logo=spring" alt="Spring Cloud 2026.0.1" />
  <img src="https://img.shields.io/badge/React_19-TypeScript-61DAFB?logo=react" alt="React 19 TypeScript" />
  <img src="https://img.shields.io/badge/PostgreSQL-16-4169E1?logo=postgresql" alt="PostgreSQL 16" />
  <img src="https://img.shields.io/badge/Redis-7-DC382D?logo=redis" alt="Redis 7" />
  <img src="https://img.shields.io/badge/Nginx-1.30--alpine-009639?logo=nginx" alt="Nginx 1.30-alpine" />
  <img src="https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker" alt="Docker Compose" />
</p>

---

ZeroGate authenticates, authorizes, rate-limits, monitors, and audits every protected API request before forwarding it to upstream services. Built as a production-oriented **Java 21 / Spring Boot / React** portfolio project demonstrating distributed systems, application security, reactive architecture, and container hardening — runnable locally with a single Docker Compose command and zero paid cloud dependencies.

## Table of Contents
- [Architecture](#architecture)
- [Technology Stack](#technology-stack)
- [Key Security & Engineering Features](#key-security--engineering-features)
- [Screenshots](#screenshots)
- [Quick Start (Docker Compose)](#quick-start-docker-compose)
- [Demo Accounts & Health Endpoints](#demo-accounts--health-endpoints)
- [Core API Capabilities](#core-api-capabilities)
- [Testing & Verification](#testing--verification)
- [CI/CD & Supply-Chain Security](#cicd--supply-chain-security)
- [Design Decisions & Known Limitations](#design-decisions--known-limitations)
- [Documentation](#documentation)

---

## Architecture

ZeroGate isolates blocking database access from the reactive gateway request path. The management plane publishes an immutable `GatewaySnapshot` to Redis (invalidated via Pub/Sub), while the gateway emits sanitized audit events asynchronously onto a Redis Stream consumed idempotently into PostgreSQL.

```mermaid
flowchart TB
    Client["Web / API Clients"] --> Edge["Nginx Reverse Proxy (prod: TLS, UID 101)"]
    Edge --> GW["zerogate-gateway (Spring Cloud Gateway WebFlux)"]
    Edge --> UI["React 19 + TypeScript Console"]

    subgraph DataPlane["Reactive Data Plane (Zero JPA/JDBC)"]
        GW --> Sec["Header Strip + Path Guard + SSRF Pin"]
        Sec --> Auth["RS256 JWT (tenant_roles) / SHA-256 API Key"]
        Auth --> Pol["PolicyEvaluator (RBAC + ABAC, Default DENY)"]
        Pol --> RL["Redis Lua Token Bucket & Threat Detector"]
        RL --> Up["demo-users (8091) / demo-orders (8092)"]
    end

    UI --> MGMT["zerogate-management (Spring MVC + JPA)"]
    MGMT --> PG[("PostgreSQL 16 + Flyway V1/V2")]
    MGMT -->|Immutable Snapshot + Pub/Sub| Redis[("Redis 7 (noeviction, 384mb)")]
    Redis -.->|In-Memory Snapshot| GW
    GW -.->|Async XADD| Redis
    Redis -.->|XPENDING/XCLAIM + Exact MINID| MGMT

    Prom["Prometheus v3.2.1"] -->|Bearer credentials_file| GW
    Prom -->|Bearer credentials_file| MGMT
    Grafana["Grafana 11.5.2 (read-only)"] --> Prom
```

### Repository Modules
| Module | Responsibility |
|---|---|
| `backend/zerogate-common` | Pure-JDK shared components: `PolicyEvaluator`, `TenantRoleClaimParser`, `SsrfValidator`, `ClientIpResolver`, `CorrelationIdUtils`, `CryptoUtils`, immutable snapshot/audit DTOs |
| `backend/zerogate-management` | Control-plane REST APIs, RS256 JWT issuance & refresh rotation, `SecurityContextHelper`, SQL-aggregated `DashboardController`, `LoginRateLimitFilter`, `MetricsScrapeFilter`, `CorrelationIdFilter`, `SnapshotPublisherService`, `AuditStreamConsumer` |
| `backend/zerogate-gateway` | Non-blocking Spring Cloud Gateway WebFlux proxy, `ReactiveJwtVerifier`, `ZeroTrustGatewayFilter`, `ReactiveRateLimiter`, `ReactiveThreatDetector`, `ReactiveAuditPublisher`, `SsrfSafeAddressResolverGroup`, `SsrfConnectGuardHandler` |
| `frontend` | 11-page React 19 + TypeScript + Vite + Tailwind CSS security console with route-level lazy loading, role-aware API loading, accessible modal dialogs, and dedicated 404 page |
| `services/demo-users`, `services/demo-orders` | Real protected Spring Boot backend services demonstrating end-to-end gateway enforcement |

---

## Technology Stack

| Layer | Technologies |
|---|---|
| Backend | Java 21, Spring Boot `4.2.1` (Spring Framework `7.1.1`, Spring Security `7.2.1`), Spring Cloud `2026.0.1` (`gateway-server-webflux:5.1.1`), Jackson `3.1.10`, Spring Data JPA / Hibernate `7.4.18.Final` |
| Data & Messaging | PostgreSQL 16, Flyway `12.11.0`, Redis 7 (Lua scripts, Pub/Sub, Streams, AOF persistence) |
| Frontend | React 19, TypeScript 5.8, Vite 6.4, Tailwind CSS v4, Recharts, Axios (`15s` timeout) |
| Testing | JUnit 5, Mockito, Testcontainers (PostgreSQL 16), Vitest `5.1.2`, React Testing Library, Playwright config |
| Infrastructure & Observability | Docker, Docker Compose, `nginx:1.30-alpine`, Spring Boot ECS JSON logging, Actuator/Micrometer histograms, Prometheus `v3.2.1`, Grafana `11.5.2`, GitHub Actions, Dependabot |

---

## Key Security & Engineering Features

- **Strict Per-Tenant Authorization (`tenant_roles` Parity):** Both `zerogate-management` (`SecurityContextHelper`) and `zerogate-gateway` (`ReactiveJwtVerifier` + `ZeroTrustGatewayFilter`) share `TenantRoleClaimParser` from `zerogate-common`. Raw `tenant_ids` and flattened `roles` claims cannot grant cross-tenant access; global endpoints (`GET /api/v1/security/blocked-ips`, `POST /api/v1/system/sync-snapshot`, global threat alerts) require `PLATFORM_ADMIN`.
- **RS256 JWT & API-Key Lifecycle:** Asymmetric RS256-only allowlist (rejects HS256 confusion), issuer/audience/expiry validation, atomic conditional refresh-token rotation with replay-triggered session revocation, BCrypt(12) with dummy hash anti-enumeration, and one-time-display SHA-256 hashed API keys verified in constant time.
- **Connection-Boundary SSRF & DNS-Rebinding Defense:** Route validation (`SsrfValidator`), off-event-loop pinned DNS resolution (`SsrfSafeAddressResolverGroup` on `Schedulers.boundedElastic()`), socket-layer connect guard (`SsrfConnectGuardHandler`), and `followRedirect(false)`. Blocks metadata, link-local, multicast, obfuscated IPv4, IPv4-mapped IPv6, and trailing-dot hosts.
- **Fail-Closed Rate Limiting & Threat Detection:** Atomic Redis Lua token bucket (`ReactiveRateLimiter`) returns HTTP `503 RATE_LIMITER_UNAVAILABLE` on Redis outages or OOM without leaking internal details; login throttling (`LoginRateLimitFilter`) combines trusted-proxy CIDR resolution (`ClientIpResolver`), SHA-256 hashed per-account limits, `413` body-size enforcement (`>64 KB`), and a bounded per-process fallback that fails closed without evicting active counters.
- **Durable Audit Pipeline:** Async Redis Streams (`zerogate:audit:stream`) with `XPENDING`/`XCLAIM` crash recovery, Flyway `V2` partial unique `stream_record_id` idempotency, persist-before-`XACK` semantics, DLQ quarantine (`zerogate:audit:dlq`), and exact `XTRIM MINID` retention (single-group guarded).
- **SQL-Aggregated Dashboard Analytics:** `DashboardController` runs PostgreSQL `GROUP BY` and `date_trunc('hour', e.created_at, 'UTC')` aggregations using existing `V1` indexes (`idx_security_events_tenant_created`), avoiding raw entity loading into JVM memory.
- **Container & Observability Hardening:** Non-root Alpine images, `read_only: true` + explicit `tmpfs` (including Grafana `11.5.2` UID `472`), `cap_drop: [ALL]`, `no-new-privileges:true`, Docker `json-file` log rotation (`20m × 5`), Redis `--maxmemory 384mb --maxmemory-policy noeviction` (`512m` limit), ECS structured JSON logging (`prod`), reactive-safe `Reactor Context` correlation IDs, and bearer-authenticated Prometheus scraping.

---

## Screenshots

All screenshots are genuine captures of the running ZeroGate console (`docs/screenshots/`).

| Security Overview | Mobile Responsive (390px) |
|---|---|
| ![Dashboard](docs/screenshots/dashboard.png) | ![Mobile Dashboard](docs/screenshots/dashboard-mobile.png) |

| Policy Management | Policy Simulator |
|---|---|
| ![Policies](docs/screenshots/policy-management.png) | ![Policy Simulator](docs/screenshots/policy-simulator.png) |

| Threat Detection & IP Blocking | Security Events & Audit Trail |
|---|---|
| ![Threat Detection](docs/screenshots/threat-detection.png) | ![Security Events](docs/screenshots/security-events.png) |

| API Clients & Keys | Gateway Routes |
|---|---|
| ![API Clients](docs/screenshots/api-clients.png) | ![Gateway Routes](docs/screenshots/gateway-routes.png) |

| Rate Limiting | Tenants |
|---|---|
| ![Rate Limiting](docs/screenshots/rate-limiting.png) | ![Tenants](docs/screenshots/tenants.png) |

| Login | Settings & System Health |
|---|---|
| ![Login](docs/screenshots/login.png) | ![Settings](docs/screenshots/settings.png) |

---

## Quick Start (Docker Compose)

### Prerequisites
- Docker Desktop / Docker Engine with Compose v2

### Start the Local Stack
```bash
git clone https://github.com/Harishkumar1309/Zero-Trust-API-Access-Gateway.git
cd Zero-Trust-API-Access-Gateway

# Optional: copy .env.example to .env and customize local dev ports/values
cp .env.example .env

# Build and launch all 9 services (no external cloud infrastructure required)
docker compose up --build -d
```

Stop the stack when finished:
```bash
docker compose down
```

### Production-Mode Compose Validation
`docker-compose.prod.yml` fails fast via `${VAR:?...}` if any required secret is missing, enables TLS edge termination (`nginx:1.30-alpine`, non-root UID `101`), disables demo seeding and loopback upstreams, requires external RS256 PEM keys, and isolates PostgreSQL/Redis/management/Prometheus/Grafana on internal networks. See [docs/production-deployment.md](docs/production-deployment.md).

---

## Demo Accounts & Health Endpoints

In local development (`ZEROGATE_SEED_DEMO_DATA=true`, disabled in `prod`), bootstrap credentials are configured via `.env.example` (`ZEROGATE_BOOTSTRAP_ADMIN_EMAIL` / `ZEROGATE_BOOTSTRAP_ADMIN_PASSWORD`) and documented in [docs/local-development.md](docs/local-development.md). Never reuse development credentials in real deployments.

| Service | Default Local URL | Health Check |
|---|---|---|
| Console (Frontend) | `http://localhost:5175` | `GET /healthz` |
| API Gateway | `http://localhost:8082` | `GET /actuator/health` |
| Prometheus | `http://localhost:9091` | `GET /-/ready` |
| Grafana | `http://localhost:3001` *(or `GRAFANA_PORT`)* | `GET /api/health` |
| PostgreSQL 16 | `localhost:5433` | `pg_isready` |
| Redis 7 | `localhost:6380` | `redis-cli ping` |

*(Management API `8083`, `demo-users` `8091`, and `demo-orders` `8092` are internal to the Compose network and proxied through the gateway.)*

---

## Core API Capabilities

Full endpoint reference: [docs/api-documentation.md](docs/api-documentation.md)

- **Authentication:** `POST /api/v1/auth/login`, `/register` (disabled in `prod`), `/refresh`, `/logout`, `/change-password`, `GET /api/v1/auth/me`
- **Tenants & Members:** `GET/POST /api/v1/tenants`, `GET/PUT /api/v1/tenants/{id}`, `POST /api/v1/tenants/{id}/members` *(blocks `TENANT_ADMIN` from promoting/demoting `PLATFORM_ADMIN`)*
- **API Clients & Keys:** client CRUD, one-time-display key generation, expiration, revocation
- **Policies & Simulator:** versioned RBAC/ABAC CRUD (`policy_versions`), non-mutating simulation
- **Gateway Routes & Rate Limits:** allowlist/SSRF-validated route CRUD, tenant/client/route/policy quotas
- **Security & Threats:** paginated/filtered events, CSV export (formula-injection protected), threat alert review, tenant-scoped & `PLATFORM_ADMIN` global IP blocking
- **Dashboard Analytics:** SQL-aggregated `/overview`, `/traffic`, `/access-decisions`, `/threat-summary`, `/top-clients`
- **System:** `GET /api/v1/system/health`, `POST /api/v1/system/sync-snapshot` (`PLATFORM_ADMIN` only)

---

## Testing & Verification

```bash
# Backend unit, security, and PostgreSQL 16 Testcontainers integration tests
mvn -f backend/pom.xml clean verify

# Frontend unit tests, TypeScript check, and production build
npm --prefix frontend test
npm --prefix frontend run lint
npm --prefix frontend run build

# End-to-end Docker security verification (against running local dev stack)
python3 scripts/verify-e2e.py

# Static Compose validation
docker compose --env-file /dev/null -f docker-compose.yml config --quiet
```

See [docs/RELEASE_CHECKLIST.md](docs/RELEASE_CHECKLIST.md) for the latest verified test counts and status breakdown.

---

## CI/CD & Supply-Chain Security

- [`.github/workflows/ci-cd.yml`](.github/workflows/ci-cd.yml) pins all third-party GitHub Actions to full commit SHAs with top-level `permissions: { contents: read }`.
- Pipeline stages: **Gitleaks** secret scan → **Backend** (`clean test` incl. Testcontainers + packaging) → **Frontend** (`npm ci`, `lint`, `test`, `build`, `npm audit`) → **Docker builds**, Compose validation, **Trivy `0.77.0`** (`vuln,misconfig`, `CRITICAL/HIGH` gate with no `--ignore-unfixed`), and **CycloneDX SBOM** artifact uploads for all 5 images.
- [`.github/dependabot.yml`](.github/dependabot.yml) covers Maven (`backend`, `services/demo-users`, `services/demo-orders`), npm (`frontend`), Docker, and `github-actions`.
- Check live remote runs on GitHub: https://github.com/Harishkumar1309/Zero-Trust-API-Access-Gateway/actions

---

## Design Decisions & Known Limitations

- **Reactive vs. blocking separation:** Keeping JPA/Flyway out of `zerogate-gateway` prevents event-loop starvation and simplifies horizontal gateway scaling.
- **Exact `XTRIM MINID` vs. `MAXLEN ~`:** Audit trimming stops strictly at the oldest pending entry (`minPendingId`), guaranteeing unprocessed records are never removed.
- **Known portfolio limitations:**
  - Frontend stores JWTs in `localStorage` rather than `HttpOnly; Secure; SameSite=Strict` cookies (kept out of scope for the current release).
  - Stateless RS256 access tokens remain valid until their `15m` expiration after logout/password change; refresh tokens are revoked immediately.
  - Per-process login rate-limit fallback is not distributed across multiple replicas during a Redis outage (`redis` itself enforces distributed limits when healthy).
  - Single-key RS256 signing (multi-`kid` JWKS rotation is not implemented).
  - Optional `redis_exporter`, Alertmanager receivers, centralized log shipping, and OpenTelemetry trace collectors are documented as future extensions rather than bundled dependencies.
  - `demo-users` and `demo-orders` have no standalone unit tests.

---

## Documentation

- [Architecture](docs/architecture.md) · [Security Model](docs/security-model.md) · [Threat Model](docs/threat-model.md) · [Policy Engine](docs/policy-engine.md)
- [Database Schema](docs/database-schema.md) · [API Documentation](docs/api-documentation.md)
- [Local Development](docs/local-development.md) · [Docker Deployment](docs/docker-deployment.md) · [Production Deployment](docs/production-deployment.md)
- [Monitoring & Operations](docs/monitoring.md) · [Backup & Recovery](docs/backup-and-recovery.md) · [Troubleshooting](docs/troubleshooting.md)
- [Release Checklist](docs/RELEASE_CHECKLIST.md) · [Implementation Status](docs/IMPLEMENTATION_STATUS.md)

## License

MIT — intended as an educational and portfolio reference project.
