package com.zerogate.common.audit;

import java.time.Instant;
import java.util.Map;
import java.util.UUID;

/**
 * Sanitized security audit event transferred asynchronously from the reactive gateway
 * to the management service via Redis Stream. Never contains secrets, tokens, keys, or bodies.
 */
public record AuditEventMessage(
        UUID tenantId,
        UUID clientId,
        String correlationId,
        String eventType,
        String resource,
        String httpMethod,
        String decision,
        String reason,
        String sourceIp,
        Map<String, Object> metadata,
        Instant createdAt
) {}
