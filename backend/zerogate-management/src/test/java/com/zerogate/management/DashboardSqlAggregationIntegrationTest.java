package com.zerogate.management;

import com.zerogate.common.ZeroGateConstants;
import com.zerogate.management.audit.entity.SecurityEventEntity;
import com.zerogate.management.audit.repository.SecurityEventRepository;
import com.zerogate.management.client.entity.ApiClientEntity;
import com.zerogate.management.client.repository.ApiClientRepository;
import com.zerogate.management.dashboard.controller.DashboardController;
import com.zerogate.management.tenant.entity.TenantEntity;
import com.zerogate.management.tenant.repository.TenantRepository;
import com.zerogate.management.threat.entity.BlockedIpEntity;
import com.zerogate.management.threat.repository.BlockedIpRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.test.context.TestPropertySource;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.*;

import static org.assertj.core.api.Assertions.assertThat;

@Testcontainers(disabledWithoutDocker = true)
@SpringBootTest
@TestPropertySource(properties = {
        "zerogate.audit.stream-consumer-enabled=false",
        "zerogate.bootstrap.seed-demo-data=false",
        "spring.data.redis.host=localhost",
        "spring.data.redis.port=6399"
})
class DashboardSqlAggregationIntegrationTest {

    @Container
    @ServiceConnection
    static PostgreSQLContainer postgres = new PostgreSQLContainer("postgres:16-alpine");

    @Autowired DashboardController dashboardController;
    @Autowired TenantRepository tenantRepository;
    @Autowired ApiClientRepository clientRepository;
    @Autowired SecurityEventRepository eventRepository;
    @Autowired BlockedIpRepository blockedIpRepository;
    @Autowired JdbcTemplate jdbcTemplate;

    @BeforeEach
    void cleanDb() {
        eventRepository.deleteAll();
        blockedIpRepository.deleteAll();
        clientRepository.deleteAll();
        tenantRepository.deleteAll();
    }

    @AfterEach
    void clearAuth() {
        SecurityContextHolder.clearContext();
    }

    private void authenticate(List<String> flatRoles, UUID tenantId, String tenantRole) {
        Jwt.Builder builder = Jwt.withTokenValue("test-token")
                .header("alg", "RS256")
                .subject(UUID.randomUUID().toString())
                .issuedAt(Instant.now())
                .expiresAt(Instant.now().plusSeconds(300))
                .claim("email", "dash@example.com")
                .claim("name", "Dash User")
                .claim("roles", flatRoles);
        if (tenantId != null && tenantRole != null) {
            builder.claim("tenant_ids", List.of(tenantId.toString()))
                    .claim("tenant_roles", List.of(Map.of("tenantId", tenantId.toString(), "role", tenantRole)));
        } else {
            builder.claim("tenant_ids", List.of()).claim("tenant_roles", List.of());
        }
        SecurityContextHolder.getContext().setAuthentication(new JwtAuthenticationToken(builder.build()));
    }

    private TenantEntity createTenant(String name, String slug) {
        TenantEntity t = new TenantEntity();
        t.setName(name);
        t.setSlug(slug);
        t.setStatus("ACTIVE");
        return tenantRepository.save(t);
    }

    private ApiClientEntity createClient(TenantEntity tenant, String name, String identifier) {
        ApiClientEntity c = new ApiClientEntity();
        c.setTenant(tenant);
        c.setClientName(name);
        c.setClientIdentifier(identifier);
        c.setStatus("ACTIVE");
        return clientRepository.save(c);
    }

    private void saveEvent(UUID tenantId, UUID clientId, String eventType, String method, String decision, Instant createdAt) {
        SecurityEventEntity e = new SecurityEventEntity();
        e.setTenantId(tenantId);
        e.setClientId(clientId);
        e.setCorrelationId("corr-" + UUID.randomUUID());
        e.setEventType(eventType);
        e.setHttpMethod(method);
        e.setDecision(decision);
        e.setResource("/gateway/test");
        e.setReason("test");
        e.setCreatedAt(createdAt);
        eventRepository.save(e);
    }

    @Test
    @SuppressWarnings("unchecked")
    void emptyEventHistoryReturnsZeroedContractsSafely() {
        TenantEntity tA = createTenant("Empty A", "empty-a-" + UUID.randomUUID().toString().substring(0, 6));
        authenticate(List.of(ZeroGateConstants.ROLE_TENANT_ADMIN), tA.getId(), ZeroGateConstants.ROLE_TENANT_ADMIN);

        var overview = dashboardController.overview(24);
        assertThat(overview).containsKeys(
                "totalRequests", "allowedRequests", "deniedRequests", "rateLimitedRequests",
                "blockedRequests", "activeClients", "activeTenants", "openThreats",
                "blockedIpCount", "activePolicies", "activeRoutes", "recentEvents"
        );
        assertThat(overview.get("totalRequests")).isEqualTo(0L);
        assertThat((List<?>) overview.get("recentEvents")).isEmpty();

        var traffic = dashboardController.traffic(24);
        assertThat((List<?>) traffic.get("series")).hasSize(24);
        assertThat((List<?>) traffic.get("methods")).isEmpty();

        var decisions = dashboardController.accessDecisions(24);
        assertThat(decisions).hasSize(4);
        assertThat(decisions.stream().mapToLong(m -> (Long) m.get("count")).sum()).isZero();

        var summary = dashboardController.threatSummary(168);
        assertThat((List<?>) summary.get("distribution")).isEmpty();
        assertThat(summary.get("activeBlocks")).isEqualTo(0L);

        assertThat(dashboardController.topClients(24)).isEmpty();
    }

    @Test
    @SuppressWarnings("unchecked")
    void aggregatesAcrossTenantIsolationDateBoundariesAndPlatformAdmin() {
        TenantEntity tA = createTenant("Tenant A", "dash-a-" + UUID.randomUUID().toString().substring(0, 6));
        TenantEntity tB = createTenant("Tenant B", "dash-b-" + UUID.randomUUID().toString().substring(0, 6));
        ApiClientEntity cA1 = createClient(tA, "Client A1", "cid-a1-" + UUID.randomUUID().toString().substring(0, 6));
        ApiClientEntity cB1 = createClient(tB, "Client B1", "cid-b1-" + UUID.randomUUID().toString().substring(0, 6));

        Instant now = Instant.now().truncatedTo(ChronoUnit.MINUTES);
        Instant twoHoursAgo = now.minus(2, ChronoUnit.HOURS);
        Instant oldOutsideWindow = now.minus(48, ChronoUnit.HOURS);

        // Tenant A in-window events (3 total: 2 ALLOW, 1 DENY)
        saveEvent(tA.getId(), cA1.getId(), "AUTHZ_ALLOW", "GET", "ALLOW", now.minus(10, ChronoUnit.MINUTES));
        saveEvent(tA.getId(), cA1.getId(), "AUTHZ_ALLOW", "GET", "ALLOW", twoHoursAgo);
        saveEvent(tA.getId(), cA1.getId(), "AUTHZ_DENY", "POST", "DENY", now.minus(5, ChronoUnit.MINUTES));
        // Tenant A out-of-window (48h ago) — MUST be excluded from 24h queries
        saveEvent(tA.getId(), cA1.getId(), "AUTHZ_BLOCKED", "DELETE", "BLOCKED", oldOutsideWindow);

        // Tenant B in-window events (2 total)
        saveEvent(tB.getId(), cB1.getId(), "RATE_LIMIT_EXCEEDED", "POST", "RATE_LIMITED", now.minus(15, ChronoUnit.MINUTES));
        saveEvent(tB.getId(), cB1.getId(), "AUTHZ_ALLOW", "PUT", "ALLOW", now.minus(20, ChronoUnit.MINUTES));

        // Active blocked IPs: 1 global + 1 Tenant A + 1 Tenant B
        BlockedIpEntity globalBlock = new BlockedIpEntity();
        globalBlock.setTenantId(null);
        globalBlock.setIpAddress("203.0.113.1");
        globalBlock.setReason("global");
        blockedIpRepository.save(globalBlock);

        BlockedIpEntity blockA = new BlockedIpEntity();
        blockA.setTenantId(tA.getId());
        blockA.setIpAddress("203.0.113.2");
        blockA.setReason("tenant-a");
        blockedIpRepository.save(blockA);

        BlockedIpEntity blockB = new BlockedIpEntity();
        blockB.setTenantId(tB.getId());
        blockB.setIpAddress("203.0.113.3");
        blockB.setReason("tenant-b");
        blockedIpRepository.save(blockB);

        // Verify Tenant A view (strictly isolated, 24h window excludes 48h old event)
        authenticate(List.of(ZeroGateConstants.ROLE_TENANT_ADMIN), tA.getId(), ZeroGateConstants.ROLE_TENANT_ADMIN);

        var ovA = dashboardController.overview(24);
        assertThat(ovA.get("totalRequests")).isEqualTo(3L);
        assertThat(ovA.get("allowedRequests")).isEqualTo(2L);
        assertThat(ovA.get("deniedRequests")).isEqualTo(1L);
        assertThat(ovA.get("rateLimitedRequests")).isEqualTo(0L);
        assertThat(ovA.get("blockedRequests")).isEqualTo(0L);
        assertThat(ovA.get("blockedIpCount")).isEqualTo(1L); // excludes global & Tenant B

        var trA = dashboardController.traffic(24);
        List<Map<String, Object>> methodsA = (List<Map<String, Object>>) trA.get("methods");
        assertThat(methodsA).anyMatch(m -> "GET".equals(m.get("method")) && Long.valueOf(2L).equals(m.get("count")));
        assertThat(methodsA).anyMatch(m -> "POST".equals(m.get("method")) && Long.valueOf(1L).equals(m.get("count")));
        assertThat(methodsA).noneMatch(m -> "PUT".equals(m.get("method")) || "DELETE".equals(m.get("method")));
        long seriesTotalA = ((List<Map<String, Object>>) trA.get("series")).stream()
                .mapToLong(p -> (Long) p.get("total")).sum();
        assertThat(seriesTotalA).isEqualTo(3L);

        var topA = dashboardController.topClients(24);
        assertThat(topA).hasSize(1);
        assertThat(topA.get(0).get("clientId")).isEqualTo(cA1.getId());
        assertThat(topA.get(0).get("requests")).isEqualTo(3L);
        assertThat(topA.get(0).get("rejected")).isEqualTo(1L);

        var sumA = dashboardController.threatSummary(24);
        assertThat(sumA.get("activeBlocks")).isEqualTo(1L);
        List<Map<String, Object>> distA = (List<Map<String, Object>>) sumA.get("distribution");
        assertThat(distA).anyMatch(d -> "AUTHZ_ALLOW".equals(d.get("eventType")) && Long.valueOf(2L).equals(d.get("count")));
        assertThat(distA).noneMatch(d -> "RATE_LIMIT_EXCEEDED".equals(d.get("eventType")));

        // Verify PLATFORM_ADMIN view (sees Tenant A + Tenant B + all 3 blocked IPs)
        authenticate(List.of(ZeroGateConstants.ROLE_PLATFORM_ADMIN), tA.getId(), ZeroGateConstants.ROLE_PLATFORM_ADMIN);
        var ovAdmin = dashboardController.overview(24);
        assertThat(ovAdmin.get("totalRequests")).isEqualTo(5L);
        assertThat(ovAdmin.get("blockedIpCount")).isEqualTo(3L);
        assertThat(dashboardController.topClients(24)).hasSize(2);

        // Capture real PostgreSQL EXPLAIN ANALYZE plan on the tenant-scoped aggregation query
        List<String> plan = jdbcTemplate.queryForList(
                "EXPLAIN ANALYZE SELECT decision, COUNT(*) FROM security_events WHERE tenant_id = ? AND created_at >= ? GROUP BY decision",
                String.class, tA.getId(), java.sql.Timestamp.from(now.minus(24, ChronoUnit.HOURS))
        );
        assertThat(plan).isNotEmpty();
        System.out.println("=== PostgreSQL EXPLAIN ANALYZE (tenant decision agg) ===");
        plan.forEach(System.out::println);
    }
}
