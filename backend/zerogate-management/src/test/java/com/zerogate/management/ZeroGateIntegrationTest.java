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
