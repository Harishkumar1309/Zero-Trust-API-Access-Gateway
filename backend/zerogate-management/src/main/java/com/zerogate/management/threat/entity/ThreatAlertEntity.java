package com.zerogate.management.threat.entity;

import jakarta.persistence.*;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "threat_alerts")
public class ThreatAlertEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "tenant_id")
    private UUID tenantId;

    @Column(name = "client_id")
    private UUID clientId;

    @Column(name = "correlation_id", length = 120)
    private String correlationId;

    @Column(name = "source_ip", length = 64)
    private String sourceIp;

    @Column(name = "stream_record_id", length = 64)
    private String streamRecordId;

    @Column(name = "threat_type", nullable = false, length = 64)
    private String threatType;

    @Column(nullable = false, length = 16)
    private String severity;

    @Column(name = "response_action", nullable = false, length = 32)
    private String responseAction;

    @Column(nullable = false, length = 512)
    private String reason;

    @Column(name = "occurrence_count", nullable = false)
    private int occurrenceCount = 1;

    @Column(nullable = false, length = 24)
    private String status = "OPEN";

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "resolved_at")
    private Instant resolvedAt;

    @PrePersist
    void onCreate() {
        this.createdAt = Instant.now();
    }

    public UUID getId() { return id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public UUID getClientId() { return clientId; }
    public void setClientId(UUID clientId) { this.clientId = clientId; }
    public String getCorrelationId() { return correlationId; }
    public void setCorrelationId(String correlationId) { this.correlationId = correlationId; }
    public String getSourceIp() { return sourceIp; }
    public void setSourceIp(String sourceIp) { this.sourceIp = sourceIp; }
    public String getStreamRecordId() { return streamRecordId; }
    public void setStreamRecordId(String streamRecordId) { this.streamRecordId = streamRecordId; }
    public String getThreatType() { return threatType; }
    public void setThreatType(String threatType) { this.threatType = threatType; }
    public String getSeverity() { return severity; }
    public void setSeverity(String severity) { this.severity = severity; }
    public String getResponseAction() { return responseAction; }
    public void setResponseAction(String responseAction) { this.responseAction = responseAction; }
    public String getReason() { return reason; }
    public void setReason(String reason) { this.reason = reason; }
    public int getOccurrenceCount() { return occurrenceCount; }
    public void setOccurrenceCount(int occurrenceCount) { this.occurrenceCount = occurrenceCount; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getResolvedAt() { return resolvedAt; }
    public void setResolvedAt(Instant resolvedAt) { this.resolvedAt = resolvedAt; }
}
