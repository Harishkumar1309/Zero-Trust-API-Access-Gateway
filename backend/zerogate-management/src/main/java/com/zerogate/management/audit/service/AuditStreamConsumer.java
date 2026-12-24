package com.zerogate.management.audit.service;

import tools.jackson.databind.ObjectMapper;
import com.zerogate.common.ZeroGateConstants;
import com.zerogate.common.audit.AuditEventMessage;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.data.redis.connection.stream.*;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.util.List;
import java.util.Map;

/**
 * Consumes sanitized security audit events emitted asynchronously by the reactive
 * gateway over a Redis Stream and persists them to PostgreSQL outside the request path.
 */
@Component
@ConditionalOnProperty(name = "zerogate.audit.stream-consumer-enabled", havingValue = "true", matchIfMissing = true)
public class AuditStreamConsumer {

    private static final Logger log = LoggerFactory.getLogger(AuditStreamConsumer.class);

    private final StringRedisTemplate redisTemplate;
    private final ObjectMapper objectMapper;
    private final AuditService auditService;
    private final int batchSize;
    private volatile boolean groupInitialized = false;

    public AuditStreamConsumer(
            StringRedisTemplate redisTemplate,
            ObjectMapper objectMapper,
            AuditService auditService,
            @Value("${zerogate.audit.batch-size:50}") int batchSize
    ) {
        this.redisTemplate = redisTemplate;
        this.objectMapper = objectMapper;
        this.auditService = auditService;
        this.batchSize = batchSize;
    }

    @Scheduled(fixedDelayString = "${zerogate.audit.poll-interval-ms:1000}")
    public void pollAuditStream() {
        try {
            ensureConsumerGroup();
            List<MapRecord<String, Object, Object>> records = redisTemplate.opsForStream().read(
                    Consumer.from(ZeroGateConstants.REDIS_AUDIT_GROUP, "mgmt-1"),
                    StreamReadOptions.empty().count(batchSize).block(Duration.ofMillis(200)),
                    StreamOffset.create(ZeroGateConstants.REDIS_AUDIT_STREAM, ReadOffset.lastConsumed())
            );
            if (records == null || records.isEmpty()) {
                return;
            }
            for (MapRecord<String, Object, Object> rec : records) {
                try {
                    Map<Object, Object> value = rec.getValue();
                    Object payload = value.get("payload");
                    if (payload != null) {
                        AuditEventMessage msg = objectMapper.readValue(payload.toString(), AuditEventMessage.class);
                        auditService.recordFromGateway(msg);
                    }
                    redisTemplate.opsForStream().acknowledge(
                            ZeroGateConstants.REDIS_AUDIT_STREAM,
                            ZeroGateConstants.REDIS_AUDIT_GROUP,
                            rec.getId()
                    );
                } catch (Exception ex) {
                    log.error("Failed to persist audit event {}: {}", rec.getId(), ex.getMessage());
                    // Acknowledge malformed messages to prevent poison pill loops
                    redisTemplate.opsForStream().acknowledge(
                            ZeroGateConstants.REDIS_AUDIT_STREAM,
                            ZeroGateConstants.REDIS_AUDIT_GROUP,
                            rec.getId()
                    );
                }
            }
        } catch (Exception ex) {
            log.debug("Audit stream poll skipped (Redis unavailable or stream initializing): {}", ex.getMessage());
        }
    }

    private void ensureConsumerGroup() {
        if (groupInitialized) return;
        try {
            redisTemplate.opsForStream().createGroup(
                    ZeroGateConstants.REDIS_AUDIT_STREAM,
                    ReadOffset.from("0"),
                    ZeroGateConstants.REDIS_AUDIT_GROUP
            );
            groupInitialized = true;
        } catch (Exception ex) {
            String msg = ex.getMessage() == null ? "" : ex.getMessage();
            if (msg.contains("BUSYGROUP")) {
                groupInitialized = true;
            }
        }
    }
}
