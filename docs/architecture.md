# ZeroGate Architecture

ZeroGate strictly separates **reactive gateway traffic processing** from **blocking administrative persistence**.

## System Architecture

```mermaid
flowchart TB
    CLIENT[Web / Mobile / External API Clients] --> EDGE[Nginx TLS Reverse Proxy]
    EDGE -->|/api/v1/**| GW[zerogate-gateway :8082\nSpring Cloud Gateway WebFlux]
    EDGE -->|/gateway/**| GW
    EDGE -->|/| FE[React + TypeScript Console :8080]

    GW -->|Proxy Mgmt API| MGMT[zerogate-management :8083\nSpring MVC + JPA + Flyway]
    GW -->|Verify & Rate Limit| REDIS[(Redis 7\nSnapshot + Token Bucket + Streams)]
    GW -->|Forward Approved| USERS[demo-users :8091]
    GW -->|Forward Approved| ORDERS[demo-orders :8092]

    MGMT --> PG[(PostgreSQL 16)]
    MGMT -->|Publish Snapshot + Consume Audit Stream| REDIS
```

## Authentication & Refresh Token Flow

```mermaid
sequenceDiagram
    participant U as Admin / Client
    participant G as Gateway (:8082)
    participant M as Management (:8083)
    participant DB as PostgreSQL

    U->>G: POST /api/v1/auth/login
    G->>M: Proxy request (LoginRateLimitFilter)
    M->>DB: Verify BCrypt password (dummy hash on miss)
    M->>DB: Store SHA-256 refresh token hash
    M-->>U: RS256 Access JWT + Opaque Refresh Token
    U->>G: POST /api/v1/auth/refresh
    G->>M: Atomic conditional revokeIfActive()
    alt Already revoked (Replay/Race)
        M->>DB: Revoke all user sessions + log THREAT_REFRESH_REPLAY
        M-->>U: 401 Unauthorized
    else Active
        M-->>U: New RS256 JWT + Rotated Refresh Token
    end
```

## Gateway Request Decision Lifecycle

```mermaid
flowchart LR
    A[Request /gateway/**] --> B[Strip Untrusted Headers\n+ Path Traversal 400]
    B --> C[Route Match 404\n+ SSRF/DNS Check 502]
    C --> D[Method Allowlist 405\n+ IP Block Check 403]
    D --> E[RS256 JWT / API Key\nConstant-Time Auth 401]
    E --> F[Tenant Isolation 403]
    F --> G[Deterministic Policy Engine\nDefault DENY 403]
    G --> H[Redis Lua Token Bucket\n+ Tenant Ceiling 429/503]
    H --> I[Async Audit Stream\n+ Forward followRedirect=false]
```

## Tenant Isolation & Policy Evaluation
- Every control-plane query filters strictly by `user.tenantIds()` unless `PLATFORM_ADMIN`.
- Policies execute deterministically: `priority DESC`, `DENY` before `ALLOW` on ties, `name ASC` tie-breaker, default `DENY`.
- Redis snapshots broadcast updates instantaneously over Pub/Sub with zero gateway restart.

## Deployment Architecture (Production)
- `zerogate-edge` network: `reverse-proxy`, `frontend`, `gateway`.
- `zerogate-data` (`internal: true`): `postgres`, `redis`, `management`, `gateway`.
- `zerogate-backend` (`internal: true`): `demo-users`, `demo-orders`, `management`, `gateway`, `prometheus`, `grafana`.
- Only `reverse-proxy` binds ports `80`/`443` publicly; `/actuator/*` and `/internal/*` return `403` at the edge.
