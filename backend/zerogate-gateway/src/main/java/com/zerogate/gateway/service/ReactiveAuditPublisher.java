package com.zerogate.gateway.service;

import tools.jackson.databind.ObjectMapper;
import com.zerogate.common.CryptoUtils;
import com.zerogate.common.ZeroGateConstants;
import com.zerogate.common.audit.AuditEventMessage;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.redis.connection.stream.RecordId;
import org.springframework.data.redis.connection.stream.StreamRecords;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;

import java.time.Instant;
import java.util.Map;
import java.util.UUID;

/**
 * Publishes sanitized security audit events asynchronously onto a Redis Stream
 * so gateway filters never perform blocking JDBC/JPA operations.
 */
@Service
public class ReactiveAuditPublisher {

    private static final Logger log = LoggerFactory.getLogger(ReactiveAuditPublisher.class);

    private final ReactiveStringRedisTemplate redisTemplate;
    private final ObjectMapper objectMapper;

    public ReactiveAuditPublisher(ReactiveStringRedisTemplate redisTemplate, ObjectMapper objectMapper) {
        this.redisTemplate = redisTemplate;
        this.objectMapper = objectMapper;
    }

    public Mono<RecordId> publish(
            UUID tenantId,
            UUID clientId,
            String correlationId,
            String eventType,
            String resource,
            String httpMethod,
            String decision,
            String reason,
            String sourceIp,
            Map<String, Object> metadata
    ) {
        AuditEventMessage event = new AuditEventMessage(
                tenantId,
                clientId,
                correlationId,
                eventType,
                resource,
                httpMethod,
                decision,
                reason,
                sourceIp,
                CryptoUtils.sanitizeMetadata(metadata),
                Instant.now()
        );
        return Mono.fromCallable(() -> objectMapper.writeValueAsString(event))
                .flatMap(json -> redisTemplate.opsForStream().add(
                        StreamRecords.string(Map.of("payload", json))
                                .withStreamKey(ZeroGateConstants.REDIS_AUDIT_STREAM)
                ))
                .onErrorResume(ex -> {
                    log.warn("Failed to enqueue audit event {}: {}", eventType, ex.getClass().getSimpleName());
                    return Mono.empty();
                });
    }
}
