package com.zerogate.management.audit.service;

import com.zerogate.common.ZeroGateConstants;
import com.zerogate.common.audit.AuditEventMessage;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.Gauge;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.data.domain.Range;
import org.springframework.data.redis.connection.stream.*;
import org.springframework.data.redis.core.RedisCallback;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.ObjectMapper;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Consumes sanitized security audit events emitted asynchronously by the reactive
 * gateway over a Redis Stream and persists them to PostgreSQL outside the request path.
 *
 * Durability guarantees:
 * 1. Events are acknowledged (XACK) ONLY after PostgreSQL persistence commits
 *    (or after idempotent duplicate confirmation by stream record ID).
 * 2. Transient/database persistence failures are NEVER acknowledged; they remain in
 *    the Redis Pending Entries List (PEL) and are reclaimed for retry after idle timeout.
 * 3. Unparseable poison-pill payloads are copied to zerogate:audit:dlq BEFORE XACK so
 *    nothing is silently discarded; if DLQ write fails, the entry remains pending.
 * 4. Stream trimming uses exact Redis XTRIM MINID anchored strictly at the oldest
 *    pending entry (or lastDeliveredId when pending=0) and runs only when a single
 *    consumer group is present — unprocessed or pending entries are never removed.
 */
@Component
@ConditionalOnProperty(name = "zerogate.audit.stream-consumer-enabled", havingValue = "true", matchIfMissing = true)
public class AuditStreamConsumer {

    private static final Logger log = LoggerFactory.getLogger(AuditStreamConsumer.class);

    private final StringRedisTemplate redisTemplate;
    private final ObjectMapper objectMapper;
    private final AuditService auditService;
    private final int batchSize;
    private final String consumerName;
    private final Duration claimMinIdle;
    private final boolean exactTrimEnabled;

    private final AtomicLong streamLength = new AtomicLong(0);
    private final AtomicLong pendingCount = new AtomicLong(0);
    private final AtomicLong oldestPendingAgeSeconds = new AtomicLong(0);
    private final AtomicLong consumerLag = new AtomicLong(-1);

    private final Counter persistedCounter;
    private final Counter duplicateCounter;
    private final Counter persistenceFailureCounter;
    private final Counter malformedCounter;
    private final Counter trimmedCounter;

    private volatile boolean groupInitialized = false;

    public AuditStreamConsumer(
            StringRedisTemplate redisTemplate,
            ObjectMapper objectMapper,
            AuditService auditService,
            int batchSize
    ) {
        this(redisTemplate, objectMapper, auditService, new SimpleMeterRegistry(),
                batchSize, "mgmt-1", 30, true);
    }

    @Autowired
    public AuditStreamConsumer(
            StringRedisTemplate redisTemplate,
            ObjectMapper objectMapper,
            AuditService auditService,
            MeterRegistry meterRegistry,
            @Value("${zerogate.audit.batch-size:50}") int batchSize,
            @Value("${zerogate.audit.consumer-name:mgmt-1}") String consumerName,
            @Value("${zerogate.audit.claim-min-idle-seconds:30}") long claimMinIdleSeconds,
            @Value("${zerogate.audit.exact-trim-enabled:true}") boolean exactTrimEnabled
    ) {
        this.redisTemplate = redisTemplate;
        this.objectMapper = objectMapper;
        this.auditService = auditService;
        this.batchSize = Math.max(batchSize, 1);
        this.consumerName = (consumerName == null || consumerName.isBlank()) ? "mgmt-1" : consumerName.trim();
        this.claimMinIdle = Duration.ofSeconds(Math.max(claimMinIdleSeconds, 1));
        this.exactTrimEnabled = exactTrimEnabled;

        MeterRegistry registry = meterRegistry != null ? meterRegistry : new SimpleMeterRegistry();
        Gauge.builder("zerogate.audit.stream.length", streamLength, AtomicLong::get)
                .description("Current entry count in zerogate:audit:stream").register(registry);
        Gauge.builder("zerogate.audit.stream.pending", pendingCount, AtomicLong::get)
                .description("Pending unacknowledged entries in the audit consumer group").register(registry);
        Gauge.builder("zerogate.audit.stream.oldest_pending_age_seconds", oldestPendingAgeSeconds, AtomicLong::get)
                .description("Age in seconds of the oldest pending audit stream entry").register(registry);
        Gauge.builder("zerogate.audit.stream.consumer_lag", consumerLag, AtomicLong::get)
                .description("Consumer group lag reported by Redis XINFO GROUPS (-1 if unavailable)").register(registry);

        this.persistedCounter = Counter.builder("zerogate.audit.stream.persisted")
                .description("Audit stream events newly persisted to PostgreSQL").register(registry);
        this.duplicateCounter = Counter.builder("zerogate.audit.stream.duplicates")
                .description("Duplicate audit stream events skipped idempotently").register(registry);
        this.persistenceFailureCounter = Counter.builder("zerogate.audit.stream.persistence.failures")
                .description("Audit stream persistence failures left pending for retry").register(registry);
        this.malformedCounter = Counter.builder("zerogate.audit.stream.malformed")
                .description("Malformed audit stream payloads quarantined to DLQ").register(registry);
        this.trimmedCounter = Counter.builder("zerogate.audit.stream.trimmed")
                .description("Already-persisted audit stream entries removed via exact MINID trim").register(registry);
    }

    @Scheduled(fixedDelayString = "${zerogate.audit.poll-interval-ms:1000}")
    public void pollAuditStream() {
        try {
            ensureConsumerGroup();
            recoverPendingEntries();

            List<MapRecord<String, Object, Object>> records = redisTemplate.opsForStream().read(
                    Consumer.from(ZeroGateConstants.REDIS_AUDIT_GROUP, consumerName),
                    StreamReadOptions.empty().count(batchSize).block(Duration.ofMillis(200)),
                    StreamOffset.create(ZeroGateConstants.REDIS_AUDIT_STREAM, ReadOffset.lastConsumed())
            );
            processBatch(records);
            refreshMetricsAndTrim();
        } catch (Exception ex) {
            log.debug("Audit stream poll skipped ({})", ex.getClass().getSimpleName());
        }
    }

    void recoverPendingEntries() {
        try {
            PendingMessages pending = redisTemplate.opsForStream().pending(
                    ZeroGateConstants.REDIS_AUDIT_STREAM,
                    ZeroGateConstants.REDIS_AUDIT_GROUP,
                    Range.unbounded(),
                    batchSize
            );
            if (pending == null || pending.isEmpty()) {
                return;
            }
            RecordId[] staleIds = pending.stream()
                    .filter(pm -> pm.getElapsedTimeSinceLastDelivery() != null
                            && pm.getElapsedTimeSinceLastDelivery().compareTo(claimMinIdle) >= 0)
                    .map(PendingMessage::getId)
                    .toArray(RecordId[]::new);
            if (staleIds.length == 0) {
                return;
            }
            List<MapRecord<String, Object, Object>> claimed = redisTemplate.opsForStream().claim(
                    ZeroGateConstants.REDIS_AUDIT_STREAM,
                    ZeroGateConstants.REDIS_AUDIT_GROUP,
                    consumerName,
                    claimMinIdle,
                    staleIds
            );
            processBatch(claimed);
        } catch (Exception ex) {
            log.debug("Audit stream pending recovery skipped ({})", ex.getClass().getSimpleName());
        }
    }

    void processBatch(List<MapRecord<String, Object, Object>> records) {
        if (records == null || records.isEmpty()) {
            return;
        }
        for (MapRecord<String, Object, Object> rec : records) {
            processRecord(rec);
        }
    }

    void processRecord(MapRecord<String, Object, Object> rec) {
        String recordId = rec.getId() != null ? rec.getId().getValue() : null;
        Map<Object, Object> value = rec.getValue();
        Object payload = value != null ? value.get("payload") : null;

        if (payload == null) {
            quarantineMalformed(rec, "missing_payload");
            return;
        }

        AuditEventMessage msg;
        try {
            msg = objectMapper.readValue(payload.toString(), AuditEventMessage.class);
        } catch (JacksonException | IllegalArgumentException ex) {
            quarantineMalformed(rec, ex.getClass().getSimpleName());
            return;
        }

        try {
            boolean inserted = auditService.recordFromGateway(msg, recordId);
            if (inserted) {
                persistedCounter.increment();
            } else {
                duplicateCounter.increment();
            }
            acknowledge(rec.getId());
        } catch (DataIntegrityViolationException ex) {
            // Concurrent delivery race where unique partial index caught the duplicate.
            // Acknowledge only if the record is genuinely persisted in PostgreSQL.
            if (recordId != null && isAlreadyPersisted(recordId)) {
                duplicateCounter.increment();
                acknowledge(rec.getId());
            } else {
                persistenceFailureCounter.increment();
                log.warn("Audit integrity failure for record {} left pending for retry", recordId);
            }
        } catch (Exception ex) {
            // Transient DB / infrastructure failure: NEVER acknowledge!
            // Leave in Redis PEL so pending recovery retries after claimMinIdle.
            persistenceFailureCounter.increment();
            log.warn("Failed to persist audit event {} ({}); left pending for retry",
                    recordId, ex.getClass().getSimpleName());
        }
    }

    private boolean isAlreadyPersisted(String recordId) {
        try {
            // Re-invoking recordFromGateway returns false when existsByStreamRecordId is true
            // without risking a new insert; keep check lightweight and transactional inside AuditService.
            return auditService.isStreamRecordPersisted(recordId);
        } catch (Exception ignored) {
            return false;
        }
    }

    private void quarantineMalformed(MapRecord<String, Object, Object> rec, String reason) {
        String recordId = rec.getId() != null ? rec.getId().getValue() : "unknown";
        Object rawPayload = rec.getValue() != null ? rec.getValue().get("payload") : "";
        try {
            redisTemplate.opsForStream().add(
                    StreamRecords.string(Map.of(
                            "originalId", recordId,
                            "reason", reason,
                            "payload", rawPayload == null ? "" : rawPayload.toString()
                    )).withStreamKey(ZeroGateConstants.REDIS_AUDIT_DLQ_STREAM)
            );
            malformedCounter.increment();
            acknowledge(rec.getId());
            log.error("Quarantined malformed audit record {} to DLQ (reason={})", recordId, reason);
        } catch (Exception dlqEx) {
            // If DLQ write fails (e.g., Redis OOM), keep original record pending rather than dropping it.
            persistenceFailureCounter.increment();
            log.error("Failed to quarantine malformed audit record {} ({}); left pending",
                    recordId, dlqEx.getClass().getSimpleName());
        }
    }

    private void acknowledge(RecordId id) {
        if (id == null) return;
        redisTemplate.opsForStream().acknowledge(
                ZeroGateConstants.REDIS_AUDIT_STREAM,
                ZeroGateConstants.REDIS_AUDIT_GROUP,
                id
        );
    }

    void refreshMetricsAndTrim() {
        try {
            Long len = redisTemplate.opsForStream().size(ZeroGateConstants.REDIS_AUDIT_STREAM);
            streamLength.set(len != null ? len : 0);

            PendingMessagesSummary summary = redisTemplate.opsForStream().pending(
                    ZeroGateConstants.REDIS_AUDIT_STREAM,
                    ZeroGateConstants.REDIS_AUDIT_GROUP
            );
            long totalPending = summary != null ? summary.getTotalPendingMessages() : 0;
            pendingCount.set(totalPending);

            String minPendingId = summary != null ? summary.minMessageId() : null;
            if (totalPending > 0 && minPendingId != null) {
                oldestPendingAgeSeconds.set(estimateAgeSecondsFromStreamId(minPendingId));
            } else {
                oldestPendingAgeSeconds.set(0);
            }

            StreamInfo.XInfoGroups groups = redisTemplate.opsForStream().groups(ZeroGateConstants.REDIS_AUDIT_STREAM);
            if (groups == null || groups.size() != 1) {
                consumerLag.set(-1);
                return;
            }
            StreamInfo.XInfoGroup group = groups.get(0);
            Object rawLag = group.getRaw() != null ? group.getRaw().get("lag") : null;
            if (rawLag instanceof Number n) {
                consumerLag.set(n.longValue());
            } else {
                consumerLag.set(-1);
            }

            if (!exactTrimEnabled) {
                return;
            }
            String safeTrimBeforeId;
            if (totalPending > 0) {
                // Only remove entries strictly older than the oldest unacknowledged entry.
                safeTrimBeforeId = minPendingId;
            } else {
                // No pending entries: keep lastDeliveredId itself (preserves stream & group metadata)
                // and remove only strictly older entries that are already delivered and ACK'd.
                safeTrimBeforeId = group.lastDeliveredId();
            }
            if (safeTrimBeforeId != null && !"0-0".equals(safeTrimBeforeId) && !safeTrimBeforeId.isBlank()) {
                Long trimmed = redisTemplate.execute((RedisCallback<Long>) conn -> {
                    Object res = conn.execute("XTRIM",
                            ZeroGateConstants.REDIS_AUDIT_STREAM.getBytes(StandardCharsets.UTF_8),
                            "MINID".getBytes(StandardCharsets.UTF_8),
                            safeTrimBeforeId.getBytes(StandardCharsets.UTF_8));
                    return res instanceof Number n ? n.longValue() : 0L;
                });
                if (trimmed != null && trimmed > 0) {
                    trimmedCounter.increment(trimmed);
                }
            }
        } catch (Exception ex) {
            log.debug("Audit stream metrics/trim skipped ({})", ex.getClass().getSimpleName());
        }
    }

    static long estimateAgeSecondsFromStreamId(String streamId) {
        if (streamId == null) return 0;
        int dash = streamId.indexOf('-');
        String tsPart = dash > 0 ? streamId.substring(0, dash) : streamId;
        try {
            long tsMs = Long.parseLong(tsPart);
            long ageMs = System.currentTimeMillis() - tsMs;
            return Math.max(0, ageMs / 1000);
        } catch (NumberFormatException ignored) {
            return 0;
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
