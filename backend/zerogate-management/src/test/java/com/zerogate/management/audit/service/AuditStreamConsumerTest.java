package com.zerogate.management.audit.service;

import com.zerogate.common.ZeroGateConstants;
import com.zerogate.common.audit.AuditEventMessage;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.Test;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.dao.DataRetrievalFailureException;
import org.springframework.data.domain.Range;
import org.springframework.data.redis.connection.RedisConnection;
import org.springframework.data.redis.connection.stream.*;
import org.springframework.data.redis.core.RedisCallback;
import org.springframework.data.redis.core.StreamOperations;
import org.springframework.data.redis.core.StringRedisTemplate;
import tools.jackson.databind.json.JsonMapper;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class AuditStreamConsumerTest {

    private final JsonMapper mapper = JsonMapper.builder().build();

    private MapRecord<String, Object, Object> record(String id, String payload) {
        return StreamRecords.newRecord()
                .in(ZeroGateConstants.REDIS_AUDIT_STREAM)
                .withId(RecordId.of(id))
                .ofMap(Map.of("payload", payload));
    }

    private String validPayload(String eventType) throws Exception {
        var msg = new AuditEventMessage(
                UUID.randomUUID(), UUID.randomUUID(), "corr-1", eventType,
                "/gateway/users/api/v1/users", "GET", "ALLOW", "ok", "198.51.100.1",
                Map.of("severity", "HIGH"), Instant.now()
        );
        return mapper.writeValueAsString(msg);
    }

    @Test
    @SuppressWarnings("unchecked")
    void persistsBeforeAckAndCountsDuplicatesIdempotently() throws Exception {
        StringRedisTemplate redis = mock(StringRedisTemplate.class);
        StreamOperations<String, Object, Object> streamOps = mock(StreamOperations.class);
        when(redis.opsForStream()).thenReturn(streamOps);

        AuditService auditService = mock(AuditService.class);
        when(auditService.recordFromGateway(any(), eq("1000-0"))).thenReturn(true);
        when(auditService.recordFromGateway(any(), eq("1001-0"))).thenReturn(false);

        SimpleMeterRegistry meters = new SimpleMeterRegistry();
        AuditStreamConsumer consumer = new AuditStreamConsumer(redis, mapper, auditService, meters, 50, "mgmt-1", 30, true);

        String payload = validPayload("AUTHZ_ALLOW");
        consumer.processBatch(List.of(record("1000-0", payload), record("1001-0", payload)));

        verify(auditService).recordFromGateway(any(), eq("1000-0"));
        verify(auditService).recordFromGateway(any(), eq("1001-0"));
        verify(streamOps).acknowledge(ZeroGateConstants.REDIS_AUDIT_STREAM, ZeroGateConstants.REDIS_AUDIT_GROUP, RecordId.of("1000-0"));
        verify(streamOps).acknowledge(ZeroGateConstants.REDIS_AUDIT_STREAM, ZeroGateConstants.REDIS_AUDIT_GROUP, RecordId.of("1001-0"));
        assertThat(meters.counter("zerogate.audit.stream.persisted").count()).isEqualTo(1.0);
        assertThat(meters.counter("zerogate.audit.stream.duplicates").count()).isEqualTo(1.0);
        assertThat(meters.counter("zerogate.audit.stream.persistence.failures").count()).isEqualTo(0.0);
    }

    @Test
    @SuppressWarnings("unchecked")
    void doesNotAckOnTransientDatabaseFailureSoEntryRemainsPendingForRetry() throws Exception {
        StringRedisTemplate redis = mock(StringRedisTemplate.class);
        StreamOperations<String, Object, Object> streamOps = mock(StreamOperations.class);
        when(redis.opsForStream()).thenReturn(streamOps);

        AuditService auditService = mock(AuditService.class);
        when(auditService.recordFromGateway(any(), eq("2000-0")))
                .thenThrow(new DataRetrievalFailureException("PostgreSQL connection reset"));

        SimpleMeterRegistry meters = new SimpleMeterRegistry();
        AuditStreamConsumer consumer = new AuditStreamConsumer(redis, mapper, auditService, meters, 50, "mgmt-1", 30, true);

        consumer.processBatch(List.of(record("2000-0", validPayload("AUTHZ_DENY"))));

        verify(streamOps, never()).acknowledge(anyString(), anyString(), any(RecordId.class));
        assertThat(meters.counter("zerogate.audit.stream.persistence.failures").count()).isEqualTo(1.0);
        assertThat(meters.counter("zerogate.audit.stream.persisted").count()).isEqualTo(0.0);
    }

    @Test
    @SuppressWarnings("unchecked")
    void handlesConcurrentDuplicateIntegrityViolationSafely() throws Exception {
        StringRedisTemplate redis = mock(StringRedisTemplate.class);
        StreamOperations<String, Object, Object> streamOps = mock(StreamOperations.class);
        when(redis.opsForStream()).thenReturn(streamOps);

        AuditService auditService = mock(AuditService.class);
        when(auditService.recordFromGateway(any(), eq("3000-0")))
                .thenThrow(new DataIntegrityViolationException("duplicate key"));
        when(auditService.isStreamRecordPersisted("3000-0")).thenReturn(true);
        when(auditService.recordFromGateway(any(), eq("3001-0")))
                .thenThrow(new DataIntegrityViolationException("fk violation"));
        when(auditService.isStreamRecordPersisted("3001-0")).thenReturn(false);

        SimpleMeterRegistry meters = new SimpleMeterRegistry();
        AuditStreamConsumer consumer = new AuditStreamConsumer(redis, mapper, auditService, meters, 50, "mgmt-1", 30, true);

        String payload = validPayload("AUTHZ_ALLOW");
        consumer.processBatch(List.of(record("3000-0", payload), record("3001-0", payload)));

        // Confirmed duplicate -> ACK'd idempotently
        verify(streamOps).acknowledge(ZeroGateConstants.REDIS_AUDIT_STREAM, ZeroGateConstants.REDIS_AUDIT_GROUP, RecordId.of("3000-0"));
        // Unconfirmed integrity failure -> NOT ACK'd
        verify(streamOps, never()).acknowledge(ZeroGateConstants.REDIS_AUDIT_STREAM, ZeroGateConstants.REDIS_AUDIT_GROUP, RecordId.of("3001-0"));
        assertThat(meters.counter("zerogate.audit.stream.duplicates").count()).isEqualTo(1.0);
        assertThat(meters.counter("zerogate.audit.stream.persistence.failures").count()).isEqualTo(1.0);
    }

    @Test
    @SuppressWarnings("unchecked")
    void quarantinesMalformedPayloadToDlqBeforeAckAndLeavesPendingIfDlqFails() {
        StringRedisTemplate redis = mock(StringRedisTemplate.class);
        StreamOperations<String, Object, Object> streamOps = mock(StreamOperations.class);
        when(redis.opsForStream()).thenReturn(streamOps);
        when(streamOps.add(any(StringRecord.class)))
                .thenReturn(RecordId.of("9000-0"))
                .thenThrow(new RuntimeException("Redis OOM"));

        SimpleMeterRegistry meters = new SimpleMeterRegistry();
        AuditStreamConsumer consumer = new AuditStreamConsumer(redis, mapper, mock(AuditService.class), meters, 50, "mgmt-1", 30, true);

        // 1. DLQ succeeds -> ACK on main stream
        consumer.processBatch(List.of(record("4000-0", "{not-json")));
        verify(streamOps).acknowledge(ZeroGateConstants.REDIS_AUDIT_STREAM, ZeroGateConstants.REDIS_AUDIT_GROUP, RecordId.of("4000-0"));
        assertThat(meters.counter("zerogate.audit.stream.malformed").count()).isEqualTo(1.0);

        // 2. DLQ fails (e.g., Redis OOM) -> do NOT ACK main stream entry
        consumer.processBatch(List.of(record("4001-0", "{still-bad")));
        verify(streamOps, never()).acknowledge(ZeroGateConstants.REDIS_AUDIT_STREAM, ZeroGateConstants.REDIS_AUDIT_GROUP, RecordId.of("4001-0"));
        assertThat(meters.counter("zerogate.audit.stream.persistence.failures").count()).isEqualTo(1.0);
    }

    @Test
    @SuppressWarnings("unchecked")
    void recoversStalePendingEntriesViaClaimAndTrimsStrictlyAtOldestPendingId() throws Exception {
        StringRedisTemplate redis = mock(StringRedisTemplate.class);
        StreamOperations<String, Object, Object> streamOps = mock(StreamOperations.class);
        when(redis.opsForStream()).thenReturn(streamOps);

        PendingMessage stale = new PendingMessage(RecordId.of("5000-0"), Consumer.from(ZeroGateConstants.REDIS_AUDIT_GROUP, "crashed-node"), Duration.ofSeconds(60), 2);
        PendingMessage fresh = new PendingMessage(RecordId.of("5001-0"), Consumer.from(ZeroGateConstants.REDIS_AUDIT_GROUP, "mgmt-1"), Duration.ofSeconds(2), 1);
        PendingMessages pending = new PendingMessages(ZeroGateConstants.REDIS_AUDIT_GROUP, List.of(stale, fresh));

        when(streamOps.pending(eq(ZeroGateConstants.REDIS_AUDIT_STREAM), eq(ZeroGateConstants.REDIS_AUDIT_GROUP), eq(Range.unbounded()), eq(50L)))
                .thenReturn(pending);
        when(streamOps.claim(eq(ZeroGateConstants.REDIS_AUDIT_STREAM), eq(ZeroGateConstants.REDIS_AUDIT_GROUP), eq("mgmt-1"), eq(Duration.ofSeconds(30)), eq(RecordId.of("5000-0"))))
                .thenReturn(List.of(record("5000-0", validPayload("AUTHZ_ALLOW"))));

        AuditService auditService = mock(AuditService.class);
        when(auditService.recordFromGateway(any(), eq("5000-0"))).thenReturn(true);

        SimpleMeterRegistry meters = new SimpleMeterRegistry();
        AuditStreamConsumer consumer = new AuditStreamConsumer(redis, mapper, auditService, meters, 50, "mgmt-1", 30, true);

        consumer.recoverPendingEntries();

        verify(streamOps).claim(ZeroGateConstants.REDIS_AUDIT_STREAM, ZeroGateConstants.REDIS_AUDIT_GROUP, "mgmt-1", Duration.ofSeconds(30), RecordId.of("5000-0"));
        verify(streamOps).acknowledge(ZeroGateConstants.REDIS_AUDIT_STREAM, ZeroGateConstants.REDIS_AUDIT_GROUP, RecordId.of("5000-0"));

        // Verify exact MINID trim stops strictly at minPendingId when pending > 0
        long oldTs = System.currentTimeMillis() - 45_000;
        String minPendingId = oldTs + "-0";
        PendingMessagesSummary summary = mock(PendingMessagesSummary.class);
        when(summary.getTotalPendingMessages()).thenReturn(2L);
        when(summary.minMessageId()).thenReturn(minPendingId);
        when(streamOps.size(ZeroGateConstants.REDIS_AUDIT_STREAM)).thenReturn(10L);
        when(streamOps.pending(ZeroGateConstants.REDIS_AUDIT_STREAM, ZeroGateConstants.REDIS_AUDIT_GROUP)).thenReturn(summary);

        StreamInfo.XInfoGroup group = mock(StreamInfo.XInfoGroup.class);
        when(group.getRaw()).thenReturn(Map.of("lag", 3L));
        when(group.lastDeliveredId()).thenReturn((oldTs + 10_000) + "-0");
        StreamInfo.XInfoGroups groups = mock(StreamInfo.XInfoGroups.class);
        when(groups.size()).thenReturn(1);
        when(groups.get(0)).thenReturn(group);
        when(streamOps.groups(ZeroGateConstants.REDIS_AUDIT_STREAM)).thenReturn(groups);

        RedisConnection conn = mock(RedisConnection.class);
        when(conn.execute(eq("XTRIM"), any(byte[].class), any(byte[].class), any(byte[].class))).thenReturn(4L);
        when(redis.execute(any(RedisCallback.class))).thenAnswer(inv -> {
            RedisCallback<Long> cb = inv.getArgument(0);
            return cb.doInRedis(conn);
        });

        consumer.refreshMetricsAndTrim();

        verify(conn).execute(
                eq("XTRIM"),
                eq(ZeroGateConstants.REDIS_AUDIT_STREAM.getBytes(StandardCharsets.UTF_8)),
                eq("MINID".getBytes(StandardCharsets.UTF_8)),
                eq(minPendingId.getBytes(StandardCharsets.UTF_8))
        );
        assertThat(meters.get("zerogate.audit.stream.length").gauge().value()).isEqualTo(10.0);
        assertThat(meters.get("zerogate.audit.stream.pending").gauge().value()).isEqualTo(2.0);
        assertThat(meters.get("zerogate.audit.stream.oldest_pending_age_seconds").gauge().value()).isGreaterThanOrEqualTo(40.0);
        assertThat(meters.get("zerogate.audit.stream.consumer_lag").gauge().value()).isEqualTo(3.0);
        assertThat(meters.counter("zerogate.audit.stream.trimmed").count()).isEqualTo(4.0);
    }

    @Test
    @SuppressWarnings("unchecked")
    void skipsTrimWhenMultipleConsumerGroupsExist() {
        StringRedisTemplate redis = mock(StringRedisTemplate.class);
        StreamOperations<String, Object, Object> streamOps = mock(StreamOperations.class);
        when(redis.opsForStream()).thenReturn(streamOps);
        when(streamOps.size(ZeroGateConstants.REDIS_AUDIT_STREAM)).thenReturn(5L);

        PendingMessagesSummary summary = mock(PendingMessagesSummary.class);
        when(summary.getTotalPendingMessages()).thenReturn(0L);
        when(streamOps.pending(ZeroGateConstants.REDIS_AUDIT_STREAM, ZeroGateConstants.REDIS_AUDIT_GROUP)).thenReturn(summary);

        StreamInfo.XInfoGroups groups = mock(StreamInfo.XInfoGroups.class);
        when(groups.size()).thenReturn(2);
        when(streamOps.groups(ZeroGateConstants.REDIS_AUDIT_STREAM)).thenReturn(groups);

        SimpleMeterRegistry meters = new SimpleMeterRegistry();
        AuditStreamConsumer consumer = new AuditStreamConsumer(redis, mapper, mock(AuditService.class), meters, 50, "mgmt-1", 30, true);
        consumer.refreshMetricsAndTrim();

        verify(redis, never()).execute(any(RedisCallback.class));
        assertThat(meters.get("zerogate.audit.stream.consumer_lag").gauge().value()).isEqualTo(-1.0);
    }
}
