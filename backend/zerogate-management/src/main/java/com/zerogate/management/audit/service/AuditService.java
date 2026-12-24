package com.zerogate.management.audit.service;

import com.zerogate.common.CryptoUtils;
import com.zerogate.common.audit.AuditEventMessage;
import com.zerogate.management.audit.entity.SecurityEventEntity;
import com.zerogate.management.audit.repository.SecurityEventRepository;
import com.zerogate.management.threat.entity.ThreatAlertEntity;
import com.zerogate.management.threat.repository.ThreatAlertRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.Map;
import java.util.UUID;

@Service
public class AuditService {

    private static final Logger log = LoggerFactory.getLogger(AuditService.class);

    private final SecurityEventRepository eventRepository;
    private final ThreatAlertRepository threatAlertRepository;

    public AuditService(
            SecurityEventRepository eventRepository,
            ThreatAlertRepository threatAlertRepository
    ) {
        this.eventRepository = eventRepository;
        this.threatAlertRepository = threatAlertRepository;
    }

    @Transactional
    public SecurityEventEntity record(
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
        SecurityEventEntity entity = new SecurityEventEntity();
        entity.setTenantId(tenantId);
        entity.setClientId(clientId);
        entity.setCorrelationId(correlationId != null ? correlationId : UUID.randomUUID().toString());
        entity.setEventType(eventType);
        entity.setResource(resource);
        entity.setHttpMethod(httpMethod);
        entity.setDecision(decision);
        entity.setReason(truncate(reason, 500));
        entity.setSourceIp(sourceIp);
        entity.setMetadata(CryptoUtils.sanitizeMetadata(metadata));
        entity.setCreatedAt(Instant.now());
        return eventRepository.save(entity);
    }

    @Transactional
    public void recordFromGateway(AuditEventMessage msg) {
        recordFromGateway(msg, null);
    }

    /**
     * Persists a gateway audit event (and companion threat alert if applicable)
     * in a single PostgreSQL transaction. When {@code streamRecordId} is provided,
     * duplicate deliveries are skipped idempotently and return {@code false}.
     *
     * @return {@code true} if newly persisted, {@code false} if already present.
     */
    @Transactional
    public boolean recordFromGateway(AuditEventMessage msg, String streamRecordId) {
        String normalizedRecordId = (streamRecordId != null && !streamRecordId.isBlank())
                ? truncate(streamRecordId.trim(), 64)
                : null;
        if (normalizedRecordId != null && eventRepository.existsByStreamRecordId(normalizedRecordId)) {
            return false;
        }

        SecurityEventEntity entity = new SecurityEventEntity();
        entity.setTenantId(msg.tenantId());
        entity.setClientId(msg.clientId());
        entity.setCorrelationId(msg.correlationId() != null ? msg.correlationId() : UUID.randomUUID().toString());
        entity.setEventType(msg.eventType());
        entity.setResource(msg.resource());
        entity.setHttpMethod(msg.httpMethod());
        entity.setDecision(msg.decision());
        entity.setReason(truncate(msg.reason(), 500));
        entity.setSourceIp(msg.sourceIp());
        entity.setStreamRecordId(normalizedRecordId);
        entity.setMetadata(CryptoUtils.sanitizeMetadata(msg.metadata()));
        entity.setCreatedAt(msg.createdAt() != null ? msg.createdAt() : Instant.now());
        eventRepository.save(entity);

        if (msg.eventType() != null && msg.eventType().startsWith("THREAT_")) {
            ThreatAlertEntity alert = new ThreatAlertEntity();
            alert.setTenantId(msg.tenantId());
            alert.setClientId(msg.clientId());
            alert.setCorrelationId(msg.correlationId());
            alert.setSourceIp(msg.sourceIp());
            alert.setStreamRecordId(normalizedRecordId);
            alert.setThreatType(msg.eventType());
            String severity = msg.metadata() != null && msg.metadata().get("severity") != null
                    ? String.valueOf(msg.metadata().get("severity")) : "MEDIUM";
            String action = msg.metadata() != null && msg.metadata().get("responseAction") != null
                    ? String.valueOf(msg.metadata().get("responseAction")) : "ALERT";
            alert.setSeverity(severity);
            alert.setResponseAction(action);
            alert.setReason(truncate(msg.reason(), 500));
            alert.setOccurrenceCount(1);
            alert.setStatus("OPEN");
            threatAlertRepository.save(alert);
            log.warn("Threat alert recorded: type={} severity={} ip={}", msg.eventType(), severity, msg.sourceIp());
        }
        return true;
    }

    @Transactional(readOnly = true)
    public boolean isStreamRecordPersisted(String streamRecordId) {
        if (streamRecordId == null || streamRecordId.isBlank()) {
            return false;
        }
        return eventRepository.existsByStreamRecordId(truncate(streamRecordId.trim(), 64));
    }

    private static String truncate(String s, int max) {
        if (s == null) return null;
        return s.length() <= max ? s : s.substring(0, max);
    }
}
