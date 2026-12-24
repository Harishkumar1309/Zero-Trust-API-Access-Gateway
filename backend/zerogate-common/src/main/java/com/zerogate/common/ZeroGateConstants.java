package com.zerogate.common;

import java.util.Set;

public final class ZeroGateConstants {

    private ZeroGateConstants() {}

    // Redis keys & channels
    public static final String REDIS_SNAPSHOT_KEY = "zerogate:gateway:snapshot";
    public static final String REDIS_UPDATES_CHANNEL = "zerogate:gateway:updates";
    public static final String REDIS_AUDIT_STREAM = "zerogate:audit:stream";
    public static final String REDIS_AUDIT_DLQ_STREAM = "zerogate:audit:dlq";
    public static final String REDIS_AUDIT_GROUP = "zerogate-management-consumers";
    public static final String REDIS_RL_PREFIX = "zerogate:rl:";
    public static final String REDIS_THREAT_PREFIX = "zerogate:threat:";
    public static final String REDIS_TEMP_BLOCK_PREFIX = "zerogate:tempblock:";
    public static final String REDIS_REVOKED_KEY_PREFIX = "zerogate:revokedkey:";
    public static final String REDIS_BLOCKED_IP_PREFIX = "zerogate:blockedip:";

    // Security & tracing headers
    public static final String HEADER_CORRELATION_ID = "X-Correlation-Id";
    public static final String HEADER_API_KEY = "X-API-Key";
    public static final String HEADER_DECISION = "X-ZeroGate-Decision";
    public static final String HEADER_POLICY = "X-ZeroGate-Policy";
    public static final String HEADER_TENANT_ID = "X-ZeroGate-Tenant-Id";
    public static final String HEADER_CLIENT_ID = "X-ZeroGate-Client-Id";
    public static final String HEADER_INTERNAL_TOKEN = "X-ZeroGate-Internal-Token";
    public static final String HEADER_GATEWAY_ORIGIN = "X-ZeroGate-Gateway";
    public static final String HEADER_DEVICE_CONTEXT = "X-ZeroGate-Device-Trust";

    // Untrusted headers stripped on ingress from external callers
    public static final Set<String> UNTRUSTED_INGRESS_HEADERS = Set.of(
            "x-zerogate-decision",
            "x-zerogate-policy",
            "x-zerogate-tenant-id",
            "x-zerogate-client-id",
            "x-zerogate-internal-token",
            "x-zerogate-gateway",
            "x-zerogate-user-id",
            "x-zerogate-user-role",
            "x-user-role",
            "x-user-id",
            "x-tenant-role",
            "x-forwarded-user",
            "x-auth-role"
    );

    // Roles
    public static final String ROLE_PLATFORM_ADMIN = "PLATFORM_ADMIN";
    public static final String ROLE_TENANT_ADMIN = "TENANT_ADMIN";
    public static final String ROLE_SECURITY_ANALYST = "SECURITY_ANALYST";
    public static final String ROLE_API_DEVELOPER = "API_DEVELOPER";
    public static final String ROLE_VIEWER = "VIEWER";

    // Decisions
    public static final String DECISION_ALLOW = "ALLOW";
    public static final String DECISION_DENY = "DENY";
    public static final String DECISION_RATE_LIMITED = "RATE_LIMITED";
    public static final String DECISION_BLOCKED = "BLOCKED";
    public static final String DECISION_WARNING = "WARNING";

    // Sensitive keys never stored in audit metadata
    public static final Set<String> SENSITIVE_KEYS = Set.of(
            "password", "passwordhash", "password_hash",
            "authorization", "api_key", "apikey", "x-api-key",
            "token", "access_token", "refresh_token", "jwt", "secret",
            "cookie", "set-cookie", "private_key", "key_hash"
    );
}
