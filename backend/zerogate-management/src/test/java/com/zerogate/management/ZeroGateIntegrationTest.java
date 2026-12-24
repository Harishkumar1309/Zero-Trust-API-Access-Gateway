package com.zerogate.management;

import com.zerogate.common.policy.PolicyDocument;
import com.zerogate.management.policy.entity.PolicyEntity;
import com.zerogate.management.policy.repository.PolicyRepository;
import com.zerogate.management.tenant.entity.TenantEntity;
import com.zerogate.management.tenant.repository.TenantRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.test.context.TestPropertySource;
import org.testcontainers.postgresql.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

@Testcontainers(disabledWithoutDocker = true)
@SpringBootTest
@TestPropertySource(properties = {
        "zerogate.audit.stream-consumer-enabled=false",
        "zerogate.bootstrap.seed-demo-data=false",
        "spring.data.redis.host=localhost",
        "spring.data.redis.port=6399"
})
class ZeroGateIntegrationTest {

    @Container
    @ServiceConnection
    static PostgreSQLContainer postgres = new PostgreSQLContainer("postgres:16-alpine");

    @Autowired
    TenantRepository tenantRepository;

    @Autowired
    PolicyRepository policyRepository;

    @Autowired
    com.zerogate.management.audit.service.AuditService auditService;

    @Autowired
    com.zerogate.management.audit.repository.SecurityEventRepository securityEventRepository;

    @Autowired
    com.zerogate.management.threat.repository.ThreatAlertRepository threatAlertRepository;

    @Test
    void auditStreamIngestionIsIdempotentAcrossDuplicateRecordIdsAndThreatAlerts() {
        var msg = new com.zerogate.common.audit.AuditEventMessage(
                null, null, "corr-idem-1", "THREAT_REPEATED_AUTH_FAILURE",
                "/gateway/users/api/v1/users", "GET", "BLOCKED",
                "Repeated failures", "203.0.113.55",
                Map.of("severity", "HIGH", "responseAction", "ALERT"),
                java.time.Instant.now()
        );

        long eventsBefore = securityEventRepository.count();
        long alertsBefore = threatAlertRepository.count();

        boolean first = auditService.recordFromGateway(msg, "1735027200000-0");
        boolean duplicate = auditService.recordFromGateway(msg, "1735027200000-0");

        assertThat(first).isTrue();
        assertThat(duplicate).isFalse();
        assertThat(auditService.isStreamRecordPersisted("1735027200000-0")).isTrue();
        assertThat(securityEventRepository.count()).isEqualTo(eventsBefore + 1);
        assertThat(threatAlertRepository.count()).isEqualTo(alertsBefore + 1);
    }

    @Test
    void flywayMigratesAndPersistsTenantScopedJsonbPolicies() {
        TenantEntity tA = new TenantEntity();
        tA.setName("Tenant Alpha");
        tA.setSlug("tenant-alpha-it");
        tA.setStatus("ACTIVE");
        tA = tenantRepository.save(tA);

        TenantEntity tB = new TenantEntity();
        tB.setName("Tenant Beta");
        tB.setSlug("tenant-beta-it");
        tB.setStatus("ACTIVE");
        tB = tenantRepository.save(tB);

        PolicyEntity p = new PolicyEntity();
        p.setTenant(tA);
        p.setName("Alpha Read Only");
        p.setPriority(250);
        p.setEffect("ALLOW");
        p.setEnabled(true);
        p.setVersion(1);
        p.setRules(new PolicyDocument(
                new PolicyDocument.Conditions("/gateway/users/**", List.of("GET"), List.of("VIEWER"),
                        List.of(), false, null, Map.of("env", "prod")),
                new PolicyDocument.RateLimitSpec(30, 60, 40)
        ));
        policyRepository.save(p);

        assertThat(policyRepository.findByTenantIdAndEnabledTrueOrderByPriorityDesc(tA.getId())).hasSize(1);
        assertThat(policyRepository.findByTenantIdAndEnabledTrueOrderByPriorityDesc(tB.getId())).isEmpty();
    }
}
