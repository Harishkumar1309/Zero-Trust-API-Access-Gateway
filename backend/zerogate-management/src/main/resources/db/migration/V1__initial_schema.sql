-- ZeroGate Initial Schema (PostgreSQL 16)
-- All primary keys are UUID; all tenant-owned records are indexed by tenant_id.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- 1. users
CREATE TABLE users (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email         VARCHAR(255) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    full_name     VARCHAR(255) NOT NULL,
    status        VARCHAR(32)  NOT NULL DEFAULT 'ACTIVE',
    created_at    TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    updated_at    TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_users_status CHECK (status IN ('ACTIVE', 'DISABLED', 'LOCKED'))
);

CREATE INDEX idx_users_status ON users(status);

-- 2. tenants
CREATE TABLE tenants (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name       VARCHAR(255) NOT NULL,
    slug       VARCHAR(100) NOT NULL UNIQUE,
    status     VARCHAR(32)  NOT NULL DEFAULT 'ACTIVE',
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_tenants_status CHECK (status IN ('ACTIVE', 'SUSPENDED', 'INACTIVE'))
);

CREATE INDEX idx_tenants_status ON tenants(status);

-- 3. tenant_members
CREATE TABLE tenant_members (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id  UUID        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    user_id    UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role       VARCHAR(40) NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_tenant_member UNIQUE (tenant_id, user_id),
    CONSTRAINT chk_tenant_members_role CHECK (
        role IN ('PLATFORM_ADMIN', 'TENANT_ADMIN', 'SECURITY_ANALYST', 'API_DEVELOPER', 'VIEWER')
    )
);

CREATE INDEX idx_tenant_members_tenant_id ON tenant_members(tenant_id);
CREATE INDEX idx_tenant_members_user_id ON tenant_members(user_id);

-- 4. api_clients
CREATE TABLE api_clients (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id         UUID         NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    client_name       VARCHAR(255) NOT NULL,
    client_identifier VARCHAR(120) NOT NULL,
    description       TEXT,
    status            VARCHAR(32)  NOT NULL DEFAULT 'ACTIVE',
    created_at        TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    updated_at        TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_api_clients_identifier UNIQUE (client_identifier),
    CONSTRAINT uq_api_clients_tenant_name UNIQUE (tenant_id, client_name),
    CONSTRAINT chk_api_clients_status CHECK (status IN ('ACTIVE', 'INACTIVE', 'SUSPENDED'))
);

CREATE INDEX idx_api_clients_tenant_id ON api_clients(tenant_id);
CREATE INDEX idx_api_clients_status ON api_clients(status);

-- 5. api_keys
CREATE TABLE api_keys (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    client_id    UUID         NOT NULL REFERENCES api_clients(id) ON DELETE CASCADE,
    key_prefix   VARCHAR(32)  NOT NULL UNIQUE,
    key_hash     VARCHAR(128) NOT NULL UNIQUE,
    label        VARCHAR(120),
    status       VARCHAR(32)  NOT NULL DEFAULT 'ACTIVE',
    expires_at   TIMESTAMP WITH TIME ZONE,
    last_used_at TIMESTAMP WITH TIME ZONE,
    created_at   TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_api_keys_status CHECK (status IN ('ACTIVE', 'REVOKED', 'EXPIRED'))
);

CREATE INDEX idx_api_keys_client_id ON api_keys(client_id);
CREATE INDEX idx_api_keys_status ON api_keys(status);
CREATE INDEX idx_api_keys_expires_at ON api_keys(expires_at);

-- 6. policies
CREATE TABLE policies (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   UUID         NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name        VARCHAR(255) NOT NULL,
    description TEXT,
    priority    INTEGER      NOT NULL DEFAULT 100,
    effect      VARCHAR(16)  NOT NULL,
    rules       JSONB        NOT NULL,
    version     INTEGER      NOT NULL DEFAULT 1,
    enabled     BOOLEAN      NOT NULL DEFAULT TRUE,
    created_at  TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_policies_tenant_name UNIQUE (tenant_id, name),
    CONSTRAINT chk_policies_effect CHECK (effect IN ('ALLOW', 'DENY')),
    CONSTRAINT chk_policies_priority CHECK (priority >= 1 AND priority <= 10000)
);

CREATE INDEX idx_policies_tenant_id ON policies(tenant_id);
CREATE INDEX idx_policies_enabled_priority ON policies(enabled, priority DESC);

-- 6b. policy_versions (immutable history for audit & rollback)
CREATE TABLE policy_versions (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    policy_id   UUID        NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
    tenant_id   UUID        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    version     INTEGER     NOT NULL,
    name        VARCHAR(255) NOT NULL,
    description TEXT,
    priority    INTEGER     NOT NULL,
    effect      VARCHAR(16) NOT NULL,
    rules       JSONB       NOT NULL,
    enabled     BOOLEAN     NOT NULL,
    created_by  UUID        REFERENCES users(id) ON DELETE SET NULL,
    created_at  TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_policy_versions UNIQUE (policy_id, version)
);

CREATE INDEX idx_policy_versions_policy_id ON policy_versions(policy_id);
CREATE INDEX idx_policy_versions_tenant_id ON policy_versions(tenant_id);

-- 7. gateway_routes
CREATE TABLE gateway_routes (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID         NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    route_name      VARCHAR(150) NOT NULL,
    path_pattern    VARCHAR(255) NOT NULL,
    target_uri      VARCHAR(512) NOT NULL,
    allowed_methods JSONB        NOT NULL,
    enabled         BOOLEAN      NOT NULL DEFAULT TRUE,
    created_at      TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_gateway_routes_path UNIQUE (path_pattern),
    CONSTRAINT uq_gateway_routes_tenant_name UNIQUE (tenant_id, route_name)
);

CREATE INDEX idx_gateway_routes_tenant_id ON gateway_routes(tenant_id);
CREATE INDEX idx_gateway_routes_enabled ON gateway_routes(enabled);

-- 8. security_events (append-only from application perspective)
CREATE TABLE security_events (
    id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id      UUID         REFERENCES tenants(id) ON DELETE SET NULL,
    client_id      UUID         REFERENCES api_clients(id) ON DELETE SET NULL,
    correlation_id VARCHAR(120) NOT NULL,
    event_type     VARCHAR(64)  NOT NULL,
    resource       VARCHAR(512),
    http_method    VARCHAR(16),
    decision       VARCHAR(32)  NOT NULL,
    reason         VARCHAR(512),
    source_ip      VARCHAR(64),
    metadata       JSONB        NOT NULL DEFAULT '{}'::jsonb,
    created_at     TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_security_events_tenant_id ON security_events(tenant_id);
CREATE INDEX idx_security_events_client_id ON security_events(client_id);
CREATE INDEX idx_security_events_created_at ON security_events(created_at DESC);
CREATE INDEX idx_security_events_event_type ON security_events(event_type);
CREATE INDEX idx_security_events_decision ON security_events(decision);
CREATE INDEX idx_security_events_correlation_id ON security_events(correlation_id);
CREATE INDEX idx_security_events_tenant_created ON security_events(tenant_id, created_at DESC);

-- 9. rate_limit_configs
CREATE TABLE rate_limit_configs (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id           UUID    NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    client_id           UUID    REFERENCES api_clients(id) ON DELETE CASCADE,
    route_id            UUID    REFERENCES gateway_routes(id) ON DELETE CASCADE,
    requests_per_window INTEGER NOT NULL,
    window_seconds      INTEGER NOT NULL,
    burst_capacity      INTEGER NOT NULL,
    enabled             BOOLEAN NOT NULL DEFAULT TRUE,
    created_at          TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_rl_requests CHECK (requests_per_window >= 1),
    CONSTRAINT chk_rl_window CHECK (window_seconds >= 1),
    CONSTRAINT chk_rl_burst CHECK (burst_capacity >= 1)
);

CREATE INDEX idx_rate_limit_configs_tenant_id ON rate_limit_configs(tenant_id);
CREATE INDEX idx_rate_limit_configs_client_id ON rate_limit_configs(client_id);
CREATE INDEX idx_rate_limit_configs_route_id ON rate_limit_configs(route_id);

-- 10. blocked_ips
CREATE TABLE blocked_ips (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id  UUID         REFERENCES tenants(id) ON DELETE CASCADE,
    ip_address VARCHAR(64)  NOT NULL,
    reason     VARCHAR(512) NOT NULL,
    expires_at TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_blocked_ips_tenant_id ON blocked_ips(tenant_id);
CREATE INDEX idx_blocked_ips_ip_address ON blocked_ips(ip_address);
CREATE INDEX idx_blocked_ips_expires_at ON blocked_ips(expires_at);

-- 11. refresh_tokens
CREATE TABLE refresh_tokens (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id    UUID         NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash VARCHAR(128) NOT NULL UNIQUE,
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
    revoked_at TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_refresh_tokens_user_id ON refresh_tokens(user_id);
CREATE INDEX idx_refresh_tokens_expires_at ON refresh_tokens(expires_at);

-- 12. threat_alerts
CREATE TABLE threat_alerts (
    id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id      UUID         REFERENCES tenants(id) ON DELETE SET NULL,
    client_id      UUID         REFERENCES api_clients(id) ON DELETE SET NULL,
    correlation_id VARCHAR(120),
    source_ip      VARCHAR(64),
    threat_type    VARCHAR(64)  NOT NULL,
    severity       VARCHAR(16)  NOT NULL,
    response_action VARCHAR(32) NOT NULL,
    reason         VARCHAR(512) NOT NULL,
    occurrence_count INTEGER    NOT NULL DEFAULT 1,
    status         VARCHAR(24)  NOT NULL DEFAULT 'OPEN',
    created_at     TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    resolved_at    TIMESTAMP WITH TIME ZONE,
    CONSTRAINT chk_threat_severity CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    CONSTRAINT chk_threat_action CHECK (response_action IN ('LOG', 'ALERT', 'RATE_LIMIT', 'TEMPORARY_BLOCK')),
    CONSTRAINT chk_threat_status CHECK (status IN ('OPEN', 'ACKNOWLEDGED', 'RESOLVED', 'FALSE_POSITIVE'))
);

CREATE INDEX idx_threat_alerts_tenant_id ON threat_alerts(tenant_id);
CREATE INDEX idx_threat_alerts_status ON threat_alerts(status);
CREATE INDEX idx_threat_alerts_severity ON threat_alerts(severity);
CREATE INDEX idx_threat_alerts_created_at ON threat_alerts(created_at DESC);
