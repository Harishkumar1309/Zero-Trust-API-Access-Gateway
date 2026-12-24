# ZeroGate — Zero-Trust API Access Gateway

<p align="center">

  **An Enterprise-Grade Zero-Trust API Security Platform**

  Protect, authenticate, authorize, monitor, and control every API request through a centralized intelligent security gateway.

  ![Java](https://img.shields.io/badge/Java-21-orange?logo=openjdk)
  ![Spring Boot](https://img.shields.io/badge/Spring_Boot-4.2.1-brightgreen?logo=springboot)
  ![Spring Cloud](https://img.shields.io/badge/Spring_Cloud-Gateway-6DB33F?logo=spring)
  ![React](https://img.shields.io/badge/React-TypeScript-61DAFB?logo=react)
  ![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-4169E1?logo=postgresql)
  ![Redis](https://img.shields.io/badge/Redis-Cache-DC382D?logo=redis)
  ![Docker](https://img.shields.io/badge/Docker-Ready-2496ED?logo=docker)
  ![License](https://img.shields.io/badge/License-MIT-blue)

</p>

---

# 1. Project Overview

**ZeroGate** is a centralized Zero-Trust API Access Gateway designed to secure APIs using identity-based authentication, fine-grained authorization, tenant-aware policies, distributed rate limiting, suspicious request detection, and centralized security auditing.

Traditional API gateways commonly focus on routing, authentication, and basic rate limiting.

ZeroGate extends this concept by introducing a configurable policy evaluation layer that evaluates every protected request before allowing it to reach its destination.

The fundamental principle:

> Never trust a request simply because it originates from an authenticated user, application, network, or previously trusted session. Verify every access request using explicit identity, permissions, resource context, and security policies.

ZeroGate is designed as a production-oriented portfolio application demonstrating enterprise-level Java backend engineering, API security, reactive gateway development, distributed systems, and modern frontend development.

## 1.1 Core Objectives

- Centralize API authentication and authorization.
- Protect multiple backend applications through a single gateway.
- Implement RBAC and ABAC.
- Provide tenant-specific security policies.
- Support dynamically configurable access rules.
- Implement distributed rate limiting using Redis.
- Identify and respond to suspicious request patterns.
- Maintain detailed security audit trails.
- Provide a professional security administration dashboard.
- Deploy the complete application using Docker.

## 1.2 Project Differentiators

ZeroGate must demonstrate these capabilities:

1. **Explainable Access Decisions:** Explain exactly why a request was allowed, denied, or rate-limited.
2. **Dynamic Policy Engine:** Update access policies without restarting the application.
3. **Multi-Tenant Security:** Strictly isolate organizations, users, API clients, policies, and audit records.
4. **Security Intelligence:** Identify repeated failures, unusual request volumes, and suspicious access patterns.
5. **Centralized Observability:** Visualize traffic, security events, and gateway decisions.
6. **Real API Protection:** Demonstrate the gateway protecting actual backend services, not merely displaying simulated security metrics.

---

# 2. Technology Stack

Use the following technologies throughout the implementation.

| Component | Technology |
|---|---|
| Programming Language | Java 21 |
| Backend Framework | Spring Boot 4.2.1 (Spring Framework 7.1.1, Spring Security 7.2.1) |
| API Gateway | Spring Cloud Gateway 5.1.1 (Spring Cloud 2026.0.1) |
| Security | Spring Security |
| JWT | Spring OAuth2 Resource Server |
| ORM | Spring Data JPA / Hibernate |
| Validation | Jakarta Bean Validation |
| Database | PostgreSQL 16 |
| Database Migrations | Flyway |
| Distributed Cache | Redis |
| Frontend | React |
| Language | TypeScript |
| Build Tool | Vite |
| Styling | Tailwind CSS |
| Charts | Recharts |
| API Communication | Axios or Fetch |
| API Documentation | Springdoc OpenAPI |
| Backend Testing | JUnit 5, Mockito |
| Integration Testing | Testcontainers |
| Frontend Testing | Vitest, React Testing Library |
| E2E Testing | Playwright |
| Containerization | Docker |
| Orchestration | Docker Compose |
| Reverse Proxy | Nginx |
| Monitoring | Spring Actuator, Micrometer |
| Metrics | Prometheus |
| Visualization | Grafana |
| CI/CD | GitHub Actions |
| Version Control | Git and GitHub |

## 2.1 Compatibility Requirements

- Use Java 21.
- Use Spring Boot `4.2.1` (Spring Framework `7.1.1`, Spring Security `7.2.1`, Jackson `3.1.10`, Tomcat `11.0.30`, Netty `4.2.22.Final`).
- Use Spring Cloud `2026.0.1` (`spring-cloud-commons:5.1.1`, `spring-cloud-gateway-server-webflux:5.1.1`), which officially targets Spring Boot `4.2.1`.
- Use compatible PostgreSQL (`42.7.15`), Flyway (`12.11.0`), Hibernate (`7.4.18.Final`), `springdoc-openapi` (`3.3.1`), `nimbus-jose-jwt` (`10.11.1`), Testcontainers (`2.0.5`), and Redis clients.
- All frontend and reverse-proxy containers use supported **`nginx:1.30-alpine`** (Alpine `3.24.4`).
- Lock dependency versions.
- Avoid unnecessary libraries.
- Originally built on Spring Boot `3.5.x` / Spring Cloud `2025.0.x`, upgraded to `4.2.1` / `2026.0.1` on 2026-12-24 to remediate all fixable and upstream-pinned `CRITICAL`/`HIGH` Java CVEs.

---

# 3. System Architecture

## 3.1 High-Level Architecture

```mermaid
flowchart TB
    A[Web Applications]
    B[Mobile Applications]
    C[External API Clients]

    A --> G
    B --> G
    C --> G

    subgraph ZG[ZeroGate Security Platform]
        G[Spring Cloud API Gateway]

        G --> AUTH[Authentication]
        AUTH --> JWT[JWT Validation]
        AUTH --> KEY[API Key Validation]

        JWT --> POL[Policy Evaluation Engine]
        KEY --> POL

        POL --> RBAC[RBAC]
        POL --> ABAC[ABAC]
        POL --> TENANT[Tenant Isolation]

        RBAC --> RL[Redis Rate Limiting]
        ABAC --> RL
        TENANT --> RL

        RL --> THREAT[Threat Detection]

        THREAT --> DEC{Access Decision}

        DEC -->|ALLOW| ROUTE[Secure Gateway Routing]
        DEC -->|DENY| BLOCK[Reject Request]
        DEC -->|LIMIT| LIMIT[429 Response]

        ROUTE --> SERVICE[Registered Backend Services]

        DEC --> AUDIT[Security Audit Service]
        AUDIT --> DB[(PostgreSQL)]
        POL --> CACHE[(Redis)]
    end

    ADMIN[React Administration Dashboard]
    ADMIN --> API[Management REST APIs]
    API --> DB
    API --> CACHE
```

## 3.2 Access Decision Lifecycle

Every protected API request must follow this logical flow:

```mermaid
flowchart TD
    A[Incoming API Request]
    B[Generate Correlation ID]
    C{Registered Route?}
    D{Identity Valid?}
    E{Tenant Valid?}
    F{Policy Allows Access?}
    G{Rate Limit Exceeded?}
    H{Threat Detected?}
    I[Forward to Backend]
    J[Return 401 / 403]
    K[Return 429]
    L[Apply Configured Threat Response]
    M[Record Audit Event]

    A --> B --> C
    C -->|No| J
    C -->|Yes| D
    D -->|No| J
    D -->|Yes| E
    E -->|No| J
    E -->|Yes| F
    F -->|No| J
    F -->|Yes| G
    G -->|Yes| K
    G -->|No| H
    H -->|Yes| L
    H -->|No| I

    I --> M
    J --> M
    K --> M
    L --> M
```

The implementation must define the precise ordering of policy checks, rate limiting, and threat responses. Avoid unnecessary Redis or database calls after an early denial.

## 3.3 Architectural Rules

Use a modular monolith initially.

Maintain clear module boundaries:

- Identity
- Tenant
- API Client
- Authentication
- Authorization
- Policy Engine
- Gateway Routing
- Rate Limiting
- Threat Detection
- Audit
- Monitoring

**Important:** Spring Cloud Gateway uses reactive WebFlux processing.

Never execute blocking JPA operations directly inside reactive gateway filters.

Use reactive Redis operations for gateway-critical distributed state and a suitable asynchronous persistence boundary for security audit events.

Management REST APIs can use Spring MVC and JPA in a separate application module or a clearly separated administrative service.

Do not force blocking JPA and reactive gateway processing into the same execution path.

---

# 4. Backend Project Structure

Implement a clean, maintainable backend structure.

```text
backend/
├── src/
│   ├── main/
│   │   ├── java/com/zerogate/
│   │   │   ├── ZeroGateApplication.java
│   │   │   │
│   │   │   ├── config/
│   │   │   │   ├── ApplicationConfig.java
│   │   │   │   ├── CorsConfig.java
│   │   │   │   ├── RedisConfig.java
│   │   │   │   └── OpenApiConfig.java
│   │   │   │
│   │   │   ├── identity/
│   │   │   │   ├── controller/
│   │   │   │   ├── service/
│   │   │   │   ├── repository/
│   │   │   │   ├── entity/
│   │   │   │   └── dto/
│   │   │   │
│   │   │   ├── tenant/
│   │   │   ├── client/
│   │   │   ├── security/
│   │   │   ├── policy/
│   │   │   ├── gateway/
│   │   │   ├── routing/
│   │   │   ├── ratelimit/
│   │   │   ├── threat/
│   │   │   ├── audit/
│   │   │   ├── dashboard/
│   │   │   ├── monitoring/
│   │   │   └── common/
│   │   │
│   │   └── resources/
│   │       ├── application.yml
│   │       ├── application-dev.yml
│   │       ├── application-prod.yml
│   │       └── db/migration/
│   │
│   └── test/
│       └── java/com/zerogate/
│
├── Dockerfile
└── pom.xml
```

Use meaningful class names and keep controllers thin.

Business logic belongs in services and domain components.

---

# 5. Frontend Requirements

Build a modern enterprise cybersecurity SaaS dashboard.

The frontend must be visually polished, responsive, accessible, and connected to actual backend endpoints.

## 5.1 Visual Direction

Use a professional enterprise security-product aesthetic.

Design direction:

- Dark navy or graphite sidebar.
- Light neutral main workspace.
- Restrained security-oriented accent colors.
- Strong typography hierarchy.
- Consistent spacing.
- Professional data tables.
- Clean line charts.
- Minimal unnecessary gradients.
- Subtle borders and shadows.
- Clear visual distinction between ALLOW, DENY, WARNING, and BLOCKED.
- Responsive navigation.
- Useful empty and error states.

Avoid generic AI-generated dashboards.

Do not create excessive glassmorphism, oversized gradient backgrounds, decorative icons, or meaningless KPI cards.

## 5.2 Dashboard Reference Images

Use these visual reference searches when developing the UI.

**Reference A — Enterprise security overview**

https://www.google.com/search?tbm=isch&q=enterprise+cybersecurity+security+operations+dashboard+UI

**Reference B — API management**

https://www.google.com/search?tbm=isch&q=enterprise+API+management+dashboard+UI

**Reference C — Access control and policies**

https://www.google.com/search?tbm=isch&q=zero+trust+access+management+policy+dashboard+UI

**Reference D — Security event monitoring**

https://www.google.com/search?tbm=isch&q=enterprise+security+audit+logs+monitoring+dashboard

Use these as inspiration for layout, hierarchy, and information density. Do not copy copyrighted branding or existing product designs.

## 5.3 Required Screens

### A. Login

- Professional login screen.
- Email and password.
- Form validation.
- Authentication error handling.
- Secure session management.
- Logout functionality.

### B. Overview Dashboard

Display:

- Total API requests.
- Allowed requests.
- Denied requests.
- Rate-limited requests.
- Active API clients.
- Active tenants.
- Security alerts.
- Recent security events.

Charts:

- API traffic over time.
- Allowed vs denied requests.
- Request distribution by HTTP method.
- Security event distribution.
- Top API clients by traffic.

Use real API data.

### C. API Clients

Features:

- Register API clients.
- Edit client information.
- Activate/deactivate clients.
- Generate API keys.
- Revoke API keys.
- View key metadata.
- View last-used information.
- View client-level rate limits.

Never display stored API key hashes.

Display a generated API key only once.

### D. Policy Management

Features:

- Create access policies.
- Edit policies.
- Delete policies.
- Enable/disable policies.
- Configure priorities.
- Define ALLOW/DENY effects.
- Configure role requirements.
- Configure attributes.
- Configure resource matching.
- Configure HTTP methods.
- Configure rate limits.
- View policy versions.
- View policy evaluation history.

Include a visual policy builder and validated JSON editor.

### E. Policy Simulator

Allow administrators to provide:

- Tenant.
- API client.
- HTTP method.
- Request path.
- User role.
- Request attributes.

Return:

- Final decision.
- Matched policy.
- Evaluation steps.
- Denial reason.
- Rate-limit assessment.
- Relevant security signals.

Simulation must not forward requests or mutate production security state.

### F. Gateway Routes

Features:

- Register backend services.
- Configure route paths.
- Configure HTTP methods.
- Configure approved upstream targets.
- Activate/deactivate routes.
- View routing status.
- Test route configuration.
- Validate destination restrictions.

### G. Tenant Management

Features:

- Create tenants.
- View tenants.
- Edit tenant metadata.
- Manage tenant users.
- Assign roles.
- Activate/deactivate tenants.
- View tenant-specific statistics.

### H. Security Events

Features:

- Search audit records.
- Filter by event type.
- Filter by tenant.
- Filter by API client.
- Filter by time range.
- Filter by decision.
- View detailed event information.
- Export authorized audit records.

### I. Threat Detection

Display:

- Repeated authentication failures.
- Suspicious IP addresses.
- Unusual request volume.
- Repeated authorization failures.
- Temporary blocks.
- Threat severity.
- Detection timestamps.

Allow authorized administrators to block and unblock IP addresses.

### J. Rate Limiting

Features:

- Configure tenant-level limits.
- Configure API-client limits.
- Configure route-specific limits.
- View current usage.
- View rejected requests.
- Configure burst limits.
- Configure time windows.

### K. Settings

- Account information.
- Password management.
- Session management.
- Security settings.
- Audit configuration.
- System health.

## 5.4 Frontend Quality Requirements

- Responsive across desktop, tablet, and mobile.
- Reusable React components.
- Typed API responses.
- Centralized API client.
- Protected frontend routes.
- Loading states.
- Error boundaries.
- Empty states.
- Accessible forms.
- Keyboard navigation.
- Consistent design tokens.
- No hardcoded production metrics.
- No fake backend integration.

---

# 6. Database Design

Use PostgreSQL 16 and Flyway.

All migrations must be versioned and immutable after application.

Use UUID primary keys and explicit relationships.

## 6.1 Core Database Tables

### users

| Column | Type |
|---|---|
| id | UUID |
| email | VARCHAR |
| password_hash | VARCHAR |
| full_name | VARCHAR |
| status | VARCHAR |
| created_at | TIMESTAMP |
| updated_at | TIMESTAMP |

### tenants

| Column | Type |
|---|---|
| id | UUID |
| name | VARCHAR |
| slug | VARCHAR |
| status | VARCHAR |
| created_at | TIMESTAMP |
| updated_at | TIMESTAMP |

### tenant_members

| Column | Type |
|---|---|
| id | UUID |
| tenant_id | UUID |
| user_id | UUID |
| role | VARCHAR |
| created_at | TIMESTAMP |

### api_clients

| Column | Type |
|---|---|
| id | UUID |
| tenant_id | UUID |
| client_name | VARCHAR |
| client_identifier | VARCHAR |
| status | VARCHAR |
| created_at | TIMESTAMP |
| updated_at | TIMESTAMP |

### api_keys

| Column | Type |
|---|---|
| id | UUID |
| client_id | UUID |
| key_prefix | VARCHAR |
| key_hash | VARCHAR |
| status | VARCHAR |
| expires_at | TIMESTAMP |
| last_used_at | TIMESTAMP |
| created_at | TIMESTAMP |

### policies

| Column | Type |
|---|---|
| id | UUID |
| tenant_id | UUID |
| name | VARCHAR |
| description | TEXT |
| priority | INTEGER |
| effect | VARCHAR |
| rules | JSONB |
| version | INTEGER |
| enabled | BOOLEAN |
| created_at | TIMESTAMP |
| updated_at | TIMESTAMP |

### gateway_routes

| Column | Type |
|---|---|
| id | UUID |
| tenant_id | UUID |
| route_name | VARCHAR |
| path_pattern | VARCHAR |
| target_uri | VARCHAR |
| allowed_methods | JSONB |
| enabled | BOOLEAN |
| created_at | TIMESTAMP |
| updated_at | TIMESTAMP |

### security_events

| Column | Type |
|---|---|
| id | UUID |
| tenant_id | UUID |
| client_id | UUID |
| correlation_id | VARCHAR |
| event_type | VARCHAR |
| resource | VARCHAR |
| http_method | VARCHAR |
| decision | VARCHAR |
| reason | VARCHAR |
| source_ip | VARCHAR |
| metadata | JSONB |
| created_at | TIMESTAMP |

### rate_limit_configs

| Column | Type |
|---|---|
| id | UUID |
| tenant_id | UUID |
| client_id | UUID |
| route_id | UUID |
| requests_per_window | INTEGER |
| window_seconds | INTEGER |
| burst_capacity | INTEGER |
| enabled | BOOLEAN |
| created_at | TIMESTAMP |

### blocked_ips

| Column | Type |
|---|---|
| id | UUID |
| tenant_id | UUID |
| ip_address | VARCHAR |
| reason | VARCHAR |
| expires_at | TIMESTAMP |
| created_at | TIMESTAMP |

### refresh_tokens

| Column | Type |
|---|---|
| id | UUID |
| user_id | UUID |
| token_hash | VARCHAR |
| expires_at | TIMESTAMP |
| revoked_at | TIMESTAMP |
| created_at | TIMESTAMP |

## 6.2 Database Engineering Requirements

- Add foreign key constraints.
- Add unique constraints.
- Index tenant_id columns.
- Index frequently filtered timestamps.
- Index security event types and decisions.
- Enforce tenant ownership at the service/query level.
- Prevent cross-tenant access.
- Validate JSON policy structures.
- Use pagination for large event collections.
- Avoid N+1 queries.
- Add transaction boundaries.
- Use database connection pooling.
- Use Flyway for every schema change.

Use composite tenant-scoped constraints where appropriate.

Consider PostgreSQL row-level security as defense in depth, but do not treat it as a replacement for application-level authorization.

---

# 7. Authentication and Authorization

## 7.1 JWT Authentication

Implement:

- Secure token issuance.
- Signature validation.
- Expiration validation.
- Issuer validation.
- Audience validation.
- Algorithm allowlisting.
- Refresh token rotation.
- Token revocation.
- Session management.

Use asymmetric signing keys where practical.

Keep signing keys outside source control.

## 7.2 API Key Authentication

API keys must:

- Be generated using a cryptographically secure random generator.
- Have sufficient entropy.
- Be stored only as secure hashes.
- Have unique identifiers.
- Support expiration.
- Support revocation.
- Support rotation.
- Have a visible, non-secret prefix for identification.
- Be shown only once during creation.

Use constant-time hash comparison where applicable.

Never log API key values.

## 7.3 RBAC

Initial roles:

| Role | Permissions |
|---|---|
| PLATFORM_ADMIN | Platform-level administration |
| TENANT_ADMIN | Manage a specific tenant |
| SECURITY_ANALYST | View security events and threats |
| API_DEVELOPER | Manage permitted API clients and routes |
| VIEWER | Read-only access |

Enforce permissions on the backend.

Hiding frontend controls is not authorization.

## 7.4 ABAC

Support policy conditions based on:

- User identity.
- User role.
- Tenant identity.
- API client identity.
- Resource path.
- HTTP method.
- Request attributes.
- Time-based conditions.
- Approved device context.
- Security signals.

Do not trust arbitrary client-supplied headers as proof of identity, role, tenant, or device trust.

---

# 8. Dynamic Policy Engine

The policy engine is the central differentiating component of ZeroGate.

## 8.1 Example Policy

```json
{
  "name": "Admin API Protection",
  "priority": 100,
  "effect": "ALLOW",
  "enabled": true,
  "conditions": {
    "resource": "/api/admin/**",
    "methods": ["GET", "POST"],
    "roles": ["TENANT_ADMIN"],
    "requireTrustedDevice": true
  },
  "rateLimit": {
    "requests": 30,
    "windowSeconds": 60
  }
}
```

This is a policy-document example, not an executable expression.

## 8.2 Policy Evaluation

Implement:

- Path matching.
- HTTP method matching.
- Role evaluation.
- Attribute evaluation.
- Tenant validation.
- Client validation.
- Policy priority.
- Explicit conflict resolution.
- Default DENY.
- Decision explanation.

Define deterministic semantics.

For example:

- Explicit higher-priority DENY overrides lower-priority ALLOW.
- Policies are evaluated using documented ordering.
- No matching ALLOW policy results in DENY.
- Missing mandatory security attributes result in DENY.
- Disabled policies are ignored.
- Invalid policies cannot be activated.

The exact precedence must be documented and covered by tests.

## 8.3 Dynamic Updates

Policy modifications must become effective without application restarts.

Use:

- Policy versioning.
- Cache invalidation.
- Redis-based propagation or another reliable invalidation mechanism.
- Atomic policy activation.
- Safe rollback.
- Policy validation before activation.

Do not rely on indefinite local caching.

---

# 9. Gateway Routing

Use Spring Cloud Gateway.

Implement:

- Dynamic route registration.
- Secure request forwarding.
- JWT authentication.
- API key authentication.
- Authorization enforcement.
- Request correlation IDs.
- Distributed rate limiting.
- Audit event recording.
- Security response headers.

Only registered and approved upstream destinations can be accessed.

Prevent:

- SSRF.
- Arbitrary URL forwarding.
- Internal metadata endpoint access.
- Loopback access.
- Unauthorized private network access.
- DNS rebinding where applicable.
- Route configuration injection.

Use destination allowlists and network-level egress restrictions.

Do not expose internal backend service addresses to unauthorized users.

Ensure all gateway filters are reactive and non-blocking.

---

# 10. Rate Limiting

Use Redis-backed distributed rate limiting.

Support:

- API-client-level limits.
- Tenant-level limits.
- Route-level limits.
- Burst capacity.
- Configurable time windows.
- Rejected request metrics.
- Rate-limit headers.

Select and document an algorithm, such as token bucket.

Use atomic Redis operations or an appropriate distributed implementation.

Return HTTP 429 when the applicable limit is exceeded.

Redis failures must follow an explicit security policy. Do not silently disable rate limiting.

---

# 11. Threat Detection

Implement a configurable rule-based threat detection engine.

Initial detections:

1. Repeated failed authentication.
2. Repeated authorization denial.
3. Abnormally high request volume.
4. Requests from blocked IPs.
5. Access attempts against restricted resources.
6. Unusual request patterns.
7. Repeated invalid API key attempts.

For each detection, capture:

- Event ID.
- Tenant.
- Client.
- Source IP.
- Event type.
- Severity.
- Detection reason.
- Timestamp.
- Correlation ID.

Support configurable responses:

- LOG.
- ALERT.
- RATE_LIMIT.
- TEMPORARY_BLOCK.

Do not automatically block legitimate users based on one weak signal.

Provide configurable thresholds, expiration periods, and false-positive review.

---

# 12. Audit and Observability

## 12.1 Audit Events

Record:

- Authentication success.
- Authentication failure.
- Authorization success.
- Authorization failure.
- Rate-limit rejection.
- Threat detection.
- IP blocking.
- Policy modification.
- API key creation.
- API key revocation.
- Route modification.
- Tenant administration.

Audit records should be append-only from the application perspective.

For stronger integrity, introduce tamper-evident mechanisms or restricted database permissions.

Never store:

- Passwords.
- API keys.
- JWT values.
- Refresh tokens.
- Authorization headers.
- Sensitive request bodies.

## 12.2 Monitoring

Expose Spring Actuator endpoints with appropriate access controls.

Integrate:

- Micrometer.
- Prometheus.
- Grafana.

Track:

- Request count.
- Request latency.
- HTTP status distribution.
- Gateway errors.
- Access decisions.
- Rate-limit rejections.
- Active clients.
- Database health.
- Redis health.
- JVM metrics.

Do not expose unrestricted operational or metrics endpoints publicly.

---

# 13. REST API Specification

All administrative endpoints must be versioned under:

`/api/v1`

## 13.1 Authentication

| Method | Endpoint | Purpose |
|---|---|---|
| POST | /auth/register | Register administrator |
| POST | /auth/login | Authenticate |
| POST | /auth/refresh | Refresh session |
| POST | /auth/logout | Revoke session |
| GET | /auth/me | Current user |

## 13.2 Tenant Management

| Method | Endpoint | Purpose |
|---|---|---|
| GET | /tenants | List authorized tenants |
| POST | /tenants | Create tenant |
| GET | /tenants/{id} | Get tenant |
| PUT | /tenants/{id} | Update tenant |
| GET | /tenants/{id}/members | List members |
| POST | /tenants/{id}/members | Add member |

## 13.3 API Clients

| Method | Endpoint | Purpose |
|---|---|---|
| GET | /clients | List clients |
| POST | /clients | Register client |
| GET | /clients/{id} | Get client |
| PUT | /clients/{id} | Update client |
| POST | /clients/{id}/keys | Generate API key |
| GET | /clients/{id}/keys | List key metadata |
| POST | /clients/{id}/keys/{keyId}/revoke | Revoke key |

## 13.4 Policies

| Method | Endpoint | Purpose |
|---|---|---|
| GET | /policies | List policies |
| POST | /policies | Create policy |
| GET | /policies/{id} | Get policy |
| PUT | /policies/{id} | Update policy |
| DELETE | /policies/{id} | Delete policy |
| POST | /policies/{id}/simulate | Simulate policy |
| POST | /policies/{id}/activate | Activate policy |
| POST | /policies/{id}/rollback | Roll back version |

## 13.5 Routes

| Method | Endpoint | Purpose |
|---|---|---|
| GET | /routes | List routes |
| POST | /routes | Register route |
| GET | /routes/{id} | Get route |
| PUT | /routes/{id} | Update route |
| DELETE | /routes/{id} | Delete route |

## 13.6 Security

| Method | Endpoint | Purpose |
|---|---|---|
| GET | /security/events | Search security events |
| GET | /security/threats | List threats |
| GET | /security/blocked-ips | List blocked IPs |
| POST | /security/blocked-ips | Block IP |
| DELETE | /security/blocked-ips/{id} | Unblock IP |

## 13.7 Dashboard

| Method | Endpoint | Purpose |
|---|---|---|
| GET | /dashboard/overview | KPI data |
| GET | /dashboard/traffic | Traffic analytics |
| GET | /dashboard/access-decisions | Decision analytics |
| GET | /dashboard/threat-summary | Threat analytics |
| GET | /dashboard/top-clients | Top API clients |

Use pagination, filtering, validation, consistent errors, and documented response schemas.

Protect every management endpoint with backend authorization.

---

# 14. API Gateway Demonstration

The project must include at least two real, independently runnable sample backend services.

Suggested services:

- Demo User Service.
- Demo Order Service.

Example protected endpoints:

```http
GET /gateway/users/api/v1/users
GET /gateway/users/api/v1/users/{id}

GET /gateway/orders/api/v1/orders
POST /gateway/orders/api/v1/orders
```

The gateway should resolve these routes through approved registered configurations.

Demonstrate the following:

| Scenario | Expected Result |
|---|---|
| Valid JWT + valid policy | 200 |
| Invalid JWT | 401 |
| Missing authentication | 401 |
| Insufficient permissions | 403 |
| Tenant mismatch | 403 |
| Revoked API key | 401 |
| Expired API key | 401 |
| Rate limit exceeded | 429 |
| Blocked source IP | Rejected |
| Unknown protected route | 404 |
| Unregistered upstream | Rejected |

Do not make sample backend services directly publicly accessible in the production configuration.

---

# 15. Docker and Infrastructure

## 15.1 Docker Services

The complete deployment should include:

| Container | Purpose |
|---|---|
| frontend | React production build and Nginx |
| gateway | Spring Cloud Gateway |
| postgres | PostgreSQL |
| redis | Distributed cache |
| demo-users | Sample protected backend |
| demo-orders | Sample protected backend |
| prometheus | Metrics collection |
| grafana | Monitoring dashboards |
| reverse-proxy | HTTPS ingress |

## 15.2 Local Development Ports

Use the following host ports to avoid conflicts with other local projects.

| Service | Port |
|---|---:|
| Gateway/backend | 8082 |
| Frontend | 5175 |
| PostgreSQL | 5433 |
| Redis | 6380 |
| Prometheus | 9091 |
| Grafana | 3001 |

All internal Docker communication should use service names and container ports.

## 15.3 Docker Requirements

- Multi-stage Docker builds.
- Non-root runtime users.
- Health checks.
- Persistent PostgreSQL storage.
- Appropriate Redis configuration.
- Explicit resource configuration.
- Separate development and production Compose files.
- Environment-based secrets.
- Internal network isolation.
- Database migration handling.
- Container restart policies.
- Graceful shutdown.
- Backup and restore documentation.

## 15.4 Environment Variables

Create `.env.example` containing placeholders only.

Suggested variables:

```dotenv
SPRING_PROFILES_ACTIVE=prod

POSTGRES_DB=zerogate
POSTGRES_USER=zerogate_app
POSTGRES_PASSWORD=CHANGE_ME

REDIS_HOST=redis
REDIS_PORT=6379

JWT_ISSUER=https://auth.example.com
JWT_AUDIENCE=zerogate-api
JWT_PRIVATE_KEY_PATH=/run/secrets/jwt_private_key
JWT_PUBLIC_KEY_PATH=/run/secrets/jwt_public_key

FRONTEND_ORIGIN=https://your-domain.example
```

Never put real credentials in source control.

Use a secret manager or protected deployment secrets for production.

---

# 16. CI/CD

Create a GitHub Actions pipeline.

Required stages:

1. Checkout.
2. Java setup.
3. Backend compilation.
4. Backend unit tests.
5. Backend integration tests.
6. Frontend dependency installation.
7. Frontend lint.
8. Frontend tests.
9. Frontend production build.
10. Docker image build.
11. Dependency vulnerability scanning.
12. Container image scanning.
13. Artifact publishing.

Deploy only after required checks pass.

Do not expose deployment secrets in workflow logs.

Include a deployment rollback strategy.

---

# 17. Testing Strategy

Testing is mandatory.

## 17.1 Backend Unit Tests

Test:

- Password hashing.
- JWT validation.
- API key hashing and revocation.
- Policy evaluation.
- Role checks.
- Attribute checks.
- Tenant isolation.
- Rate-limit calculations.
- Threat detection thresholds.
- Audit event creation.

## 17.2 Integration Tests

Use Testcontainers for PostgreSQL and Redis.

Test:

- Database migrations.
- Repository queries.
- Authentication flows.
- Policy persistence.
- Policy updates.
- Tenant-scoped queries.
- Redis rate limiting.
- Gateway request processing.
- Audit persistence.
- Redis failure behavior.

## 17.3 Security Tests

Test:

- Unauthorized access.
- Privilege escalation.
- Cross-tenant data access.
- Invalid JWT.
- Expired JWT.
- Replayed refresh tokens.
- Revoked API keys.
- Brute-force attempts.
- SSRF attempts.
- Malicious route configuration.
- Untrusted forwarding headers.
- CORS misconfiguration.
- Sensitive information leakage.

## 17.4 Frontend Tests

Test:

- Login.
- Dashboard loading.
- Client creation.
- API key generation.
- Policy creation.
- Policy editing.
- Policy simulation.
- Route registration.
- Tenant management.
- Audit filtering.
- Error and empty states.

Use Playwright for end-to-end testing.

## 17.5 Quality Gates

Do not declare a phase complete unless its required tests pass.

Never invent test results.

Never disable failing tests to make the build green.

---

# 18. Documentation and Screenshots

Create the following documentation:

```text
docs/
├── architecture.md
├── database-schema.md
├── api-documentation.md
├── security-model.md
├── threat-model.md
├── policy-engine.md
├── local-development.md
├── docker-deployment.md
├── production-deployment.md
├── backup-restore.md
└── troubleshooting.md
```

Create a `docs/screenshots/` directory.

Capture real application screenshots after implementation:

- dashboard.png
- api-clients.png
- policy-management.png
- policy-simulator.png
- gateway-routes.png
- security-events.png
- threat-detection.png
- rate-limiting.png

Use the screenshots in this README once the application is running.

Do not fabricate screenshots or claim functionality that has not been implemented.

---

# 19. Repository Structure

The final repository should follow this structure:

```text
ZeroGate/
│
├── backend/
│   ├── src/
│   ├── pom.xml
│   └── Dockerfile
│
├── frontend/
│   ├── src/
│   ├── public/
│   ├── package.json
│   └── Dockerfile
│
├── services/
│   ├── demo-users/
│   └── demo-orders/
│
├── infrastructure/
│   ├── nginx/
│   ├── prometheus/
│   ├── grafana/
│   └── docker/
│
├── docs/
│   ├── screenshots/
│   └── architecture.md
│
├── .github/
│   └── workflows/
│
├── docker-compose.yml
├── docker-compose.prod.yml
├── .env.example
├── .gitignore
└── README.md
```

Adapt this structure if the chosen modular architecture requires separate deployable management and gateway applications. Keep the security boundaries explicit.

---

# 20. AI CODING ASSISTANT — EXECUTION INSTRUCTIONS

**THIS SECTION IS MANDATORY.**

If an AI coding assistant is reading this repository, treat this README as the authoritative project specification.

Your task is to IMPLEMENT THE ENTIRE APPLICATION.

Do not simply explain the architecture.

Do not stop after creating a plan.

Do not generate only boilerplate files.

Do not provide code snippets and ask the developer to manually assemble the application.

Create and modify the actual project files.

## 20.1 Initial Repository Inspection

Before modifying anything:

1. Inspect the complete repository.
2. Identify existing files.
3. Check the installed Java version.
4. Check Maven availability.
5. Check Node.js and npm.
6. Check Docker availability.
7. Identify existing applications or port conflicts.
8. Inspect existing Git configuration.
9. Review existing environment files without displaying secret values.
10. Determine whether any existing implementation must be preserved.

Never overwrite unrelated files.

Never expose secret values in terminal output or reports.

## 20.2 Full Implementation

Implement the complete application in this order:

**Phase 0 — Foundation**

- Architecture decisions.
- Project structure.
- Dependency compatibility.
- Threat model.
- Database design.

**Phase 1 — Backend Infrastructure**

- Spring Boot.
- PostgreSQL.
- Flyway.
- Redis.
- Global exception handling.
- Health endpoints.

**Phase 2 — Authentication**

- Admin authentication.
- JWT.
- API keys.
- Refresh token rotation.
- Tenant membership.

**Phase 3 — Authorization**

- RBAC.
- ABAC.
- Policy engine.
- Policy versioning.
- Dynamic policy updates.
- Policy simulation.

**Phase 4 — API Gateway**

- Gateway routing.
- Authentication filters.
- Authorization filters.
- Request correlation.
- Approved upstream services.
- Secure request forwarding.

**Phase 5 — Security Features**

- Rate limiting.
- Threat detection.
- IP blocking.
- Suspicious activity tracking.
- Security audit events.

**Phase 6 — Management APIs**

- Tenants.
- API clients.
- API keys.
- Policies.
- Routes.
- Security events.
- Dashboard analytics.

**Phase 7 — Frontend**

- Login.
- Dashboard.
- API client management.
- Policy management.
- Policy simulator.
- Route management.
- Tenant management.
- Threat detection.
- Security events.
- Rate-limit management.
- Settings.

**Phase 8 — Testing**

- Backend tests.
- Integration tests.
- Security tests.
- Frontend tests.
- Playwright tests.
- Full application verification.

**Phase 9 — Deployment**

- Dockerfiles.
- Development Compose.
- Production Compose.
- Nginx.
- PostgreSQL persistence.
- Redis.
- Monitoring.
- CI/CD.
- Deployment documentation.

## 20.3 Continuous Execution Rules

Work through all phases in one continuous implementation session wherever tool limits permit.

Do not stop after each phase to ask whether you should continue.

Make reasonable engineering decisions independently when requirements are clear.

If a technical issue prevents progress:

1. Diagnose the root cause.
2. Implement the correct solution.
3. Run the relevant tests again.
4. Document any remaining limitation.
5. Continue to the next phase.

Maintain a project progress file:

`docs/IMPLEMENTATION_STATUS.md`

Update it after each phase with:

- Completed work.
- Files created.
- Files modified.
- Tests executed.
- Test results.
- Known issues.
- Remaining tasks.

Do not mark unfinished functionality as complete.

## 20.4 Code Quality Rules

- Follow SOLID principles.
- Prefer composition over inheritance.
- Use dependency injection.
- Keep controllers thin.
- Use DTOs.
- Validate all external input.
- Use proper transaction boundaries.
- Avoid duplicated business logic.
- Use meaningful naming.
- Avoid unnecessary abstractions.
- Avoid oversized service classes.
- Avoid hardcoded credentials.
- Avoid fake API implementations.
- Avoid unnecessary dependencies.
- Avoid excessive logging.
- Avoid blocking calls in reactive gateway filters.
- Add comments for complex security decisions.

## 20.5 Frontend Quality Rules

- Use reusable components.
- Create consistent design tokens.
- Maintain a centralized API layer.
- Handle loading and error states.
- Implement responsive layouts.
- Implement accessible forms.
- Use real backend data.
- Avoid hardcoded dashboard statistics.
- Avoid non-functional buttons.
- Avoid fake security events.
- Verify all critical workflows using browser automation.

## 20.6 Deployment Quality Rules

- Ensure Docker Compose starts the complete system.
- Ensure containers have meaningful health checks.
- Ensure service dependencies are correctly configured.
- Ensure PostgreSQL data survives container restarts.
- Ensure migrations run correctly.
- Ensure application secrets are not embedded in images.
- Ensure production services are not unnecessarily exposed.
- Ensure deployment and rollback instructions work.

## 20.7 Definition of Done

The project is complete only when all the following conditions are met:

- [ ] Backend builds successfully.
- [ ] Frontend builds successfully.
- [ ] PostgreSQL connects successfully.
- [ ] Flyway migrations execute successfully.
- [ ] Redis connects successfully.
- [ ] Admin authentication works.
- [ ] JWT validation works.
- [ ] API key authentication works.
- [ ] API key revocation works.
- [ ] RBAC works.
- [ ] ABAC works.
- [ ] Tenant isolation works.
- [ ] Dynamic policy evaluation works.
- [ ] Policy simulation works.
- [ ] Gateway routing works.
- [ ] Unauthorized requests are rejected.
- [ ] Rate limiting works across instances.
- [ ] Threat detection works.
- [ ] Audit records are persisted.
- [ ] Dashboard displays real backend data.
- [ ] Frontend workflows work.
- [ ] Critical automated tests pass.
- [ ] Docker Compose starts the complete application.
- [ ] Health checks work.
- [ ] Monitoring works.
- [ ] CI pipeline passes.
- [ ] Documentation is complete.
- [ ] No secrets are committed.
- [ ] No known critical security vulnerabilities remain unresolved.

## 20.8 Final Execution Report

At the end of implementation, provide:

1. Project architecture implemented.
2. Backend modules completed.
3. Frontend screens completed.
4. Database tables and migrations created.
5. REST endpoints implemented.
6. Authentication and authorization features.
7. Security features.
8. Automated test results.
9. Docker deployment status.
10. CI/CD status.
11. Environment variables required.
12. Local startup instructions.
13. Production deployment instructions.
14. Known limitations.
15. Remaining tasks, if any.

Do not claim production readiness if critical requirements are incomplete.

**FINAL INSTRUCTION: START IMPLEMENTING THE COMPLETE ZEROGATE APPLICATION NOW. FOLLOW THIS SPECIFICATION, CREATE THE ACTUAL FILES, EXECUTE THE TESTS, FIX ERRORS, AND PREPARE THE COMPLETE DOCKER-DEPLOYABLE APPLICATION. DO NOT STOP AT PLANNING OR DOCUMENTATION.**

---

# 21. Local Setup and Execution

The commands below represent the intended local developer workflow. Update them if the actual build configuration differs.

## Prerequisites

- Java 21
- Maven
- Node.js LTS
- npm
- Docker Desktop
- Git

## Clone Repository

```bash
git clone https://github.com/YOUR_USERNAME/ZeroGate.git

cd ZeroGate
```

## Configure Environment

```bash
cp .env.example .env
```

Set appropriate local development values in `.env`.

Never commit `.env`.

## Start Infrastructure

```bash
docker compose up -d postgres redis
```

## Start Backend

```bash
cd backend

./mvnw spring-boot:run
```

## Start Frontend

Open another terminal:

```bash
cd frontend

npm install

npm run dev
```

## Start Complete Docker Deployment

From the root:

```bash
docker compose up --build -d
```

Inspect containers:

```bash
docker compose ps
```

Inspect logs:

```bash
docker compose logs -f gateway
```

Stop:

```bash
docker compose down
```

Persistent PostgreSQL volumes should remain intact unless explicitly removed.

---

# 22. Application URLs

| Application | Development URL |
|---|---|
| React Dashboard | http://localhost:5175 |
| API Gateway | http://localhost:8082 |
| OpenAPI Documentation | http://localhost:8082/swagger-ui.html |
| Health Endpoint | http://localhost:8082/actuator/health |
| Prometheus | http://localhost:9091 |
| Grafana | http://localhost:3001 |

These URLs are intended development defaults. Configure production URLs separately.

---

# 22.1 Verified Implementation Screenshots

Genuine headless Google Chrome screenshots captured from the live Docker stack (`http://localhost:5175`):

- **Security Overview**: `docs/screenshots/dashboard.png` (mobile 390px: `docs/screenshots/dashboard-mobile.png`)
- **Login**: `docs/screenshots/login.png`
- **API Clients & Keys**: `docs/screenshots/api-clients.png`
- **Policy Engine**: `docs/screenshots/policy-management.png`
- **Policy Simulator**: `docs/screenshots/policy-simulator.png`
- **Gateway Routes**: `docs/screenshots/gateway-routes.png`
- **Tenants**: `docs/screenshots/tenants.png`
- **Security Events**: `docs/screenshots/security-events.png`
- **Threat Detection**: `docs/screenshots/threat-detection.png`
- **Rate Limiting**: `docs/screenshots/rate-limiting.png`
- **Settings & System Health**: `docs/screenshots/settings.png`

Verified test suites & audit report: [docs/IMPLEMENTATION_STATUS.md](docs/IMPLEMENTATION_STATUS.md). Release checklist: [docs/RELEASE_CHECKLIST.md](docs/RELEASE_CHECKLIST.md). Re-run live E2E security checks with `python3 scripts/verify-e2e.py`.

> **Framework & Vulnerability Status (2026-12-24):** All 4 Java services run **Spring Boot `4.2.1`** + **Spring Cloud `2026.0.1`** + **Jackson `3.1.10`** (`CVE-2026-142547`/`CVE-2026-142546` patched), and Nginx runs **`nginx:1.30-alpine`** (Alpine `3.24.4`). Full `aquasec/trivy:0.77.0` scans (OS + Java DB, `CRITICAL/HIGH/MEDIUM/LOW`, vuln + misconfig, no `--ignore-unfixed`) report **`0` findings and no EOSL warnings across all 5 images**. `npm audit` reports **`0` vulnerabilities**, and `gitleaks:v8.21.2` reports **`0` leaks**.

---

# 23. Future Enhancements

After the core implementation is complete, consider:

- OpenTelemetry distributed tracing.
- External identity providers through OIDC.
- Multi-factor authentication.
- Mutual TLS between services.
- Device attestation integration.
- Web Application Firewall integration.
- Advanced anomaly detection.
- SIEM integration.
- Policy-as-code workflows.
- Signed policy bundles.
- High-availability Redis.
- PostgreSQL read replicas.
- Kubernetes deployment.
- Automated security posture reports.

These are extensions, not excuses to leave the core project incomplete.

---

# 24. Project Vision

ZeroGate aims to demonstrate how a modern API security platform can centralize access control, provide contextual authorization, enforce security policies, protect backend services, and provide operational visibility.

It combines:

- Java backend engineering.
- Spring Security.
- Reactive API gateway architecture.
- Distributed caching.
- Multi-tenant database design.
- Enterprise authorization.
- Security engineering.
- React application development.
- Docker deployment.
- Automated testing and CI/CD.

**The final outcome should be a real, runnable, demonstrable security platform — not merely a dashboard or a collection of CRUD endpoints.**

---

<p align="center">

  **ZeroGate — Verify Every Request. Trust Nothing by Default.**

  Built with Java 21 · Spring Boot · Spring Cloud Gateway · React · PostgreSQL · Redis · Docker

</p>