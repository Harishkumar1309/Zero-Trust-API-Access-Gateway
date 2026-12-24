package com.zerogate.common.snapshot;

import com.zerogate.common.policy.PolicySnapshot;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

/**
 * Immutable control-plane snapshot published from Management -> Redis -> Reactive Gateway.
 * Contains ONLY hashed API keys, never plaintext credentials.
 */
public record GatewaySnapshot(
        long version,
        Instant generatedAt,
        String jwtPublicKeyPem,
        String jwtIssuer,
        String jwtAudience,
        List<RouteSnapshot> routes,
        List<PolicySnapshot> policies,
        List<ApiKeySnapshot> apiKeys,
        List<RateLimitSnapshot> rateLimits,
        List<BlockedIpSnapshot> blockedIps
) {
    public record RouteSnapshot(
            UUID id,
            UUID tenantId,
            String tenantSlug,
            String routeName,
            String pathPattern,
            String targetUri,
            List<String> allowedMethods,
            boolean enabled
    ) {}

    public record ApiKeySnapshot(
            UUID keyId,
            UUID clientId,
            UUID tenantId,
            String tenantSlug,
            String clientIdentifier,
            String keyPrefix,
            String keyHash,
            String status,
            String clientStatus,
            String tenantStatus,
            Instant expiresAt
    ) {}

    public record RateLimitSnapshot(
            UUID id,
            UUID tenantId,
            UUID clientId,
            UUID routeId,
            int requestsPerWindow,
            int windowSeconds,
            int burstCapacity,
            boolean enabled
    ) {}

    public record BlockedIpSnapshot(
            UUID id,
            UUID tenantId,
            String ipAddress,
            String reason,
            Instant expiresAt
    ) {}
}
