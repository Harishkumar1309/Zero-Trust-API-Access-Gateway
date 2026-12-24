# Database Schema

Engine: **PostgreSQL 16** managed via immutable **Flyway** migrations (`backend/zerogate-management/src/main/resources/db/migration/V1__initial_schema.sql`).

## Tables
| Table | Purpose | Key Indexes / Constraints |
|---|---|---|
| `users` | Administrator & console users | Unique `email`, status check constraint |
| `tenants` | Multi-tenant organizations | Unique `slug`, status check constraint |
| `tenant_members` | User-to-tenant RBAC mapping | Unique `(tenant_id, user_id)`, role allowlist |
| `api_clients` | External API consumer registrations | Unique `client_identifier`, indexed `tenant_id` |
| `api_keys` | SHA-256 hashed API keys & metadata | Unique `key_prefix`, unique `key_hash`, indexed `expires_at` |
| `policies` | Active RBAC/ABAC policy documents (JSONB) | Unique `(tenant_id, name)`, indexed `(enabled, priority DESC)` |
| `policy_versions` | Immutable policy version history for rollback | Unique `(policy_id, version)` |
| `gateway_routes` | Approved upstream route definitions | Unique `path_pattern`, JSONB `allowed_methods` |
| `security_events` | Append-only audit log (JSONB metadata) | Indexed `tenant_id`, `created_at DESC`, `decision`, `event_type`, `correlation_id` |
| `rate_limit_configs` | Scoped tenant/client/route token buckets | Check constraints `>= 1`, indexed foreign keys |
| `blocked_ips` | Static and expiring IP blocklist | Indexed `ip_address`, `expires_at` |
| `refresh_tokens` | Hashed refresh tokens for rotation & replay detection | Unique `token_hash`, indexed `user_id` |
| `threat_alerts` | Rule-based threat detections & review workflow | Severity/action/status checks, indexed `created_at DESC` |
