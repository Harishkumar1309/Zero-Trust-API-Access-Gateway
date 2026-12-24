package com.zerogate.management;

import com.zerogate.common.ZeroGateConstants;
import com.zerogate.common.policy.PolicyDocument;
import com.zerogate.management.audit.service.AuditService;
import com.zerogate.management.common.ApiException;
import com.zerogate.management.gateway.SnapshotPublisherService;
import com.zerogate.management.policy.controller.PolicyController;
import com.zerogate.management.policy.repository.PolicyRepository;
import com.zerogate.management.policy.repository.PolicyVersionRepository;
import com.zerogate.management.security.SecurityContextHelper;
import com.zerogate.management.tenant.entity.TenantEntity;
import com.zerogate.management.tenant.repository.TenantRepository;
import com.zerogate.management.threat.controller.SecurityController;
import com.zerogate.management.threat.entity.ThreatAlertEntity;
import com.zerogate.management.threat.repository.BlockedIpRepository;
import com.zerogate.management.threat.repository.ThreatAlertRepository;
import com.zerogate.management.audit.repository.SecurityEventRepository;
import com.zerogate.management.client.repository.ApiClientRepository;
import com.zerogate.management.dashboard.controller.DashboardController;
import com.zerogate.management.monitoring.SystemHealthController;
import com.zerogate.management.routing.repository.GatewayRouteRepository;
import com.zerogate.management.threat.entity.BlockedIpEntity;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;

import javax.sql.DataSource;
import java.time.Instant;
import java.util.*;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class TenantRoleAuthorizationTest {

    private static final UUID TENANT_A = UUID.randomUUID();
    private static final UUID TENANT_B = UUID.randomUUID();
    private static final UUID USER_ID = UUID.randomUUID();

    private final SecurityContextHelper security = new SecurityContextHelper();

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
    }

    private void authenticateWithJwt(List<String> flatRoles, List<String> tenantIds, Object tenantRolesClaim) {
        Jwt.Builder builder = Jwt.withTokenValue("test-token")
                .header("alg", "RS256")
                .subject(USER_ID.toString())
                .issuedAt(Instant.now())
                .expiresAt(Instant.now().plusSeconds(300))
                .claim("email", "user@example.com")
                .claim("name", "Test User")
                .claim("roles", flatRoles)
                .claim("tenant_ids", tenantIds);
        if (tenantRolesClaim != null) {
            builder.claim("tenant_roles", tenantRolesClaim);
        }
        Jwt jwt = builder.build();
        SecurityContextHolder.getContext().setAuthentication(new JwtAuthenticationToken(jwt));
    }

    @Test
    void tenantAAdminWhoIsTenantBViewerCannotAdministerTenantB() {
        authenticateWithJwt(
                List.of(ZeroGateConstants.ROLE_TENANT_ADMIN, ZeroGateConstants.ROLE_VIEWER),
                List.of(TENANT_A.toString(), TENANT_B.toString()),
                List.of(
                        Map.of("tenantId", TENANT_A.toString(), "role", ZeroGateConstants.ROLE_TENANT_ADMIN),
                        Map.of("tenantId", TENANT_B.toString(), "role", ZeroGateConstants.ROLE_VIEWER)
                )
        );

        // Authorized in Tenant A
        security.requireTenantRole(TENANT_A, ZeroGateConstants.ROLE_TENANT_ADMIN);

        // MUST be denied in Tenant B despite flattened TENANT_ADMIN role
        assertThatThrownBy(() -> security.requireTenantRole(TENANT_B, ZeroGateConstants.ROLE_TENANT_ADMIN))
                .isInstanceOf(ApiException.class)
                .hasFieldOrPropertyWithValue("status", HttpStatus.FORBIDDEN);

        // PolicyController createPolicy on Tenant B must fail with 403
        PolicyController policyController = new PolicyController(
                mock(PolicyRepository.class), mock(PolicyVersionRepository.class),
                mock(TenantRepository.class), security, mock(AuditService.class),
                mock(SnapshotPublisherService.class)
        );
        var reqB = new PolicyController.CreatePolicyRequest(
                TENANT_B, "Escalated Policy", "desc", 100, "ALLOW",
                new PolicyDocument(new PolicyDocument.Conditions("/gateway/**", List.of("GET"), List.of(), List.of(), false, null, Map.of()), null),
                true
        );
        assertThatThrownBy(() -> policyController.createPolicy(reqB))
                .isInstanceOf(ApiException.class)
                .hasFieldOrPropertyWithValue("status", HttpStatus.FORBIDDEN);

        // Same PolicyController call on Tenant A succeeds past authorization
        TenantEntity tenantAEntity = new TenantEntity();
        tenantAEntity.setId(TENANT_A);
        tenantAEntity.setName("Tenant A");
        tenantAEntity.setSlug("tenant-a");
        TenantRepository tenantRepo = mock(TenantRepository.class);
        when(tenantRepo.findById(TENANT_A)).thenReturn(Optional.of(tenantAEntity));
        PolicyRepository policyRepo = mock(PolicyRepository.class);
        when(policyRepo.save(any())).thenAnswer(inv -> {
            com.zerogate.management.policy.entity.PolicyEntity saved = inv.getArgument(0);
            if (saved.getId() == null) saved.setId(UUID.randomUUID());
            return saved;
        });
        PolicyController controllerA = new PolicyController(
                policyRepo, mock(PolicyVersionRepository.class), tenantRepo,
                security, mock(AuditService.class), mock(SnapshotPublisherService.class)
        );
        var reqA = new PolicyController.CreatePolicyRequest(
                TENANT_A, "Allowed Policy", "desc", 100, "ALLOW",
                new PolicyDocument(new PolicyDocument.Conditions("/gateway/**", List.of("GET"), List.of(), List.of(), false, null, Map.of()), null),
                true
        );
        assertThat(controllerA.createPolicy(reqA).getStatusCode()).isEqualTo(HttpStatus.CREATED);
    }

    @Test
    void missingMalformedAndEmptyTenantRolesFailClosed() {
        // Missing tenant_roles claim must NEVER fall back to flattened roles
        authenticateWithJwt(List.of(ZeroGateConstants.ROLE_TENANT_ADMIN), List.of(TENANT_A.toString()), null);
        assertThatThrownBy(() -> security.requireTenantRole(TENANT_A, ZeroGateConstants.ROLE_TENANT_ADMIN))
                .isInstanceOf(ApiException.class)
                .hasFieldOrPropertyWithValue("status", HttpStatus.FORBIDDEN);

        // Malformed tenant_roles entry fails closed
        authenticateWithJwt(
                List.of(ZeroGateConstants.ROLE_TENANT_ADMIN),
                List.of(TENANT_A.toString()),
                List.of(Map.of("tenantId", "not-a-uuid", "role", ZeroGateConstants.ROLE_TENANT_ADMIN))
        );
        assertThatThrownBy(() -> security.requireTenantRole(TENANT_A, ZeroGateConstants.ROLE_TENANT_ADMIN))
                .isInstanceOf(ApiException.class)
                .hasFieldOrPropertyWithValue("status", HttpStatus.FORBIDDEN);

        // Null tenantId fails closed for non-platform admin
        assertThatThrownBy(() -> security.requireTenantRole(null, ZeroGateConstants.ROLE_TENANT_ADMIN))
                .isInstanceOf(ApiException.class)
                .hasFieldOrPropertyWithValue("status", HttpStatus.FORBIDDEN);

        // Empty tenant list fails closed
        authenticateWithJwt(List.of(ZeroGateConstants.ROLE_TENANT_ADMIN), List.of(), List.of());
        assertThatThrownBy(() -> security.requireTenantRole(TENANT_A, ZeroGateConstants.ROLE_TENANT_ADMIN))
                .isInstanceOf(ApiException.class)
                .hasFieldOrPropertyWithValue("status", HttpStatus.FORBIDDEN);
    }

    @Test
    void globalThreatAlertRequiresPlatformAdminAndTenantAlertEnforcesTenantRole() {
        ThreatAlertRepository threatRepo = mock(ThreatAlertRepository.class);
        ThreatAlertEntity globalAlert = new ThreatAlertEntity();
        globalAlert.setTenantId(null);
        globalAlert.setStatus("OPEN");
        UUID globalId = UUID.randomUUID();
        when(threatRepo.findById(globalId)).thenReturn(Optional.of(globalAlert));

        ThreatAlertEntity alertA = new ThreatAlertEntity();
        alertA.setTenantId(TENANT_A);
        alertA.setStatus("OPEN");
        UUID alertAId = UUID.randomUUID();
        when(threatRepo.findById(alertAId)).thenReturn(Optional.of(alertA));

        ThreatAlertEntity alertB = new ThreatAlertEntity();
        alertB.setTenantId(TENANT_B);
        alertB.setStatus("OPEN");
        UUID alertBId = UUID.randomUUID();
        when(threatRepo.findById(alertBId)).thenReturn(Optional.of(alertB));

        when(threatRepo.save(any())).thenAnswer(inv -> inv.getArgument(0));

        SecurityController controller = new SecurityController(
                mock(SecurityEventRepository.class), threatRepo, mock(BlockedIpRepository.class),
                security, mock(AuditService.class), mock(SnapshotPublisherService.class)
        );
        var resolve = new SecurityController.UpdateThreatStatusRequest("RESOLVED");

        // TENANT_ADMIN of A (SECURITY_ANALYST of B) cannot modify global alert
        authenticateWithJwt(
                List.of(ZeroGateConstants.ROLE_TENANT_ADMIN, ZeroGateConstants.ROLE_VIEWER),
                List.of(TENANT_A.toString(), TENANT_B.toString()),
                List.of(
                        Map.of("tenantId", TENANT_A.toString(), "role", ZeroGateConstants.ROLE_TENANT_ADMIN),
                        Map.of("tenantId", TENANT_B.toString(), "role", ZeroGateConstants.ROLE_VIEWER)
                )
        );
        assertThatThrownBy(() -> controller.updateThreatStatus(globalId, resolve))
                .isInstanceOf(ApiException.class)
                .hasFieldOrPropertyWithValue("status", HttpStatus.FORBIDDEN);

        // Cannot modify Tenant B's alert (only VIEWER there)
        assertThatThrownBy(() -> controller.updateThreatStatus(alertBId, resolve))
                .isInstanceOf(ApiException.class)
                .hasFieldOrPropertyWithValue("status", HttpStatus.FORBIDDEN);

        // CAN modify Tenant A's alert
        assertThat(controller.updateThreatStatus(alertAId, resolve).getStatus()).isEqualTo("RESOLVED");

        // SECURITY_ANALYST also cannot modify global alert
        authenticateWithJwt(
                List.of(ZeroGateConstants.ROLE_SECURITY_ANALYST),
                List.of(TENANT_A.toString()),
                List.of(Map.of("tenantId", TENANT_A.toString(), "role", ZeroGateConstants.ROLE_SECURITY_ANALYST))
        );
        assertThatThrownBy(() -> controller.updateThreatStatus(globalId, resolve))
                .isInstanceOf(ApiException.class)
                .hasFieldOrPropertyWithValue("status", HttpStatus.FORBIDDEN);

        // PLATFORM_ADMIN CAN modify global alert
        authenticateWithJwt(
                List.of(ZeroGateConstants.ROLE_PLATFORM_ADMIN),
                List.of(TENANT_A.toString()),
                List.of(Map.of("tenantId", TENANT_A.toString(), "role", ZeroGateConstants.ROLE_PLATFORM_ADMIN))
        );
        assertThat(controller.updateThreatStatus(globalId, resolve).getStatus()).isEqualTo("RESOLVED");
    }

    @Test
    void tenantAdminCannotDemoteExistingPlatformAdminOrPromoteToPlatformAdmin() {
        var tenantRepo = mock(TenantRepository.class);
        var memberRepo = mock(com.zerogate.management.tenant.repository.TenantMemberRepository.class);
        var userRepo = mock(com.zerogate.management.identity.repository.UserRepository.class);

        TenantEntity tenantA = new TenantEntity();
        tenantA.setId(TENANT_A);
        tenantA.setName("Tenant A");
        tenantA.setSlug("tenant-a");
        when(tenantRepo.findById(TENANT_A)).thenReturn(Optional.of(tenantA));

        var adminUser = new com.zerogate.management.identity.entity.UserEntity();
        adminUser.setId(UUID.randomUUID());
        adminUser.setEmail("platform@zerogate.local");
        adminUser.setFullName("Platform Admin");
        when(userRepo.findByEmailIgnoreCase("platform@zerogate.local")).thenReturn(Optional.of(adminUser));

        var existingPlatformMembership = new com.zerogate.management.tenant.entity.TenantMemberEntity();
        existingPlatformMembership.setId(UUID.randomUUID());
        existingPlatformMembership.setTenant(tenantA);
        existingPlatformMembership.setUser(adminUser);
        existingPlatformMembership.setRole(ZeroGateConstants.ROLE_PLATFORM_ADMIN);
        when(memberRepo.findByTenantIdAndUserId(TENANT_A, adminUser.getId()))
                .thenReturn(Optional.of(existingPlatformMembership));

        var devUser = new com.zerogate.management.identity.entity.UserEntity();
        devUser.setId(UUID.randomUUID());
        devUser.setEmail("dev@zerogate.local");
        devUser.setFullName("Developer");
        when(userRepo.findByEmailIgnoreCase("dev@zerogate.local")).thenReturn(Optional.of(devUser));

        var existingDevMembership = new com.zerogate.management.tenant.entity.TenantMemberEntity();
        existingDevMembership.setId(UUID.randomUUID());
        existingDevMembership.setTenant(tenantA);
        existingDevMembership.setUser(devUser);
        existingDevMembership.setRole(ZeroGateConstants.ROLE_VIEWER);
        when(memberRepo.findByTenantIdAndUserId(TENANT_A, devUser.getId()))
                .thenReturn(Optional.of(existingDevMembership));
        when(memberRepo.save(any())).thenAnswer(inv -> inv.getArgument(0));

        var tenantController = new com.zerogate.management.tenant.controller.TenantController(
                tenantRepo, memberRepo, userRepo, security, mock(AuditService.class),
                mock(SnapshotPublisherService.class)
        );

        // Authenticate as TENANT_ADMIN of Tenant A
        authenticateWithJwt(
                List.of(ZeroGateConstants.ROLE_TENANT_ADMIN),
                List.of(TENANT_A.toString()),
                List.of(Map.of("tenantId", TENANT_A.toString(), "role", ZeroGateConstants.ROLE_TENANT_ADMIN))
        );

        // Cannot demote existing PLATFORM_ADMIN to VIEWER
        assertThatThrownBy(() -> tenantController.addMember(
                TENANT_A,
                new com.zerogate.management.tenant.controller.TenantController.AddMemberRequest(
                        "platform@zerogate.local", ZeroGateConstants.ROLE_VIEWER)
        )).isInstanceOf(ApiException.class).hasFieldOrPropertyWithValue("status", HttpStatus.FORBIDDEN);

        // Cannot promote a member to PLATFORM_ADMIN
        assertThatThrownBy(() -> tenantController.addMember(
                TENANT_A,
                new com.zerogate.management.tenant.controller.TenantController.AddMemberRequest(
                        "dev@zerogate.local", ZeroGateConstants.ROLE_PLATFORM_ADMIN)
        )).isInstanceOf(ApiException.class).hasFieldOrPropertyWithValue("status", HttpStatus.FORBIDDEN);

        // CAN modify permitted non-platform role in own tenant
        var updated = tenantController.addMember(
                TENANT_A,
                new com.zerogate.management.tenant.controller.TenantController.AddMemberRequest(
                        "dev@zerogate.local", ZeroGateConstants.ROLE_API_DEVELOPER)
        );
        assertThat(updated.getStatusCode()).isEqualTo(HttpStatus.CREATED);
        assertThat(updated.getBody().role()).isEqualTo(ZeroGateConstants.ROLE_API_DEVELOPER);

        // PLATFORM_ADMIN CAN modify existing PLATFORM_ADMIN membership
        authenticateWithJwt(
                List.of(ZeroGateConstants.ROLE_PLATFORM_ADMIN),
                List.of(TENANT_A.toString()),
                List.of(Map.of("tenantId", TENANT_A.toString(), "role", ZeroGateConstants.ROLE_PLATFORM_ADMIN))
        );
        var platformUpdated = tenantController.addMember(
                TENANT_A,
                new com.zerogate.management.tenant.controller.TenantController.AddMemberRequest(
                        "platform@zerogate.local", ZeroGateConstants.ROLE_TENANT_ADMIN)
        );
        assertThat(platformUpdated.getStatusCode()).isEqualTo(HttpStatus.CREATED);
        assertThat(platformUpdated.getBody().role()).isEqualTo(ZeroGateConstants.ROLE_TENANT_ADMIN);
    }

    @Test
    void globalBlockedIpsRequirePlatformAdmin() {
        BlockedIpRepository blockedRepo = mock(BlockedIpRepository.class);
        BlockedIpEntity globalBlock = new BlockedIpEntity();
        globalBlock.setTenantId(null);
        globalBlock.setIpAddress("203.0.113.10");
        globalBlock.setReason("Global brute force");
        BlockedIpEntity tenantABlock = new BlockedIpEntity();
        tenantABlock.setTenantId(TENANT_A);
        tenantABlock.setIpAddress("203.0.113.20");
        tenantABlock.setReason("Tenant A abuse");
        when(blockedRepo.findAllByOrderByCreatedAtDesc()).thenReturn(List.of(globalBlock, tenantABlock));

        SecurityController controller = new SecurityController(
                mock(SecurityEventRepository.class), mock(ThreatAlertRepository.class), blockedRepo,
                security, mock(AuditService.class), mock(SnapshotPublisherService.class)
        );

        // TENANT_ADMIN must receive 403
        authenticateWithJwt(
                List.of(ZeroGateConstants.ROLE_TENANT_ADMIN),
                List.of(TENANT_A.toString()),
                List.of(Map.of("tenantId", TENANT_A.toString(), "role", ZeroGateConstants.ROLE_TENANT_ADMIN))
        );
        assertThatThrownBy(controller::listBlockedIps)
                .isInstanceOf(ApiException.class)
                .hasFieldOrPropertyWithValue("status", HttpStatus.FORBIDDEN);

        // VIEWER must receive 403
        authenticateWithJwt(
                List.of(ZeroGateConstants.ROLE_VIEWER),
                List.of(TENANT_A.toString()),
                List.of(Map.of("tenantId", TENANT_A.toString(), "role", ZeroGateConstants.ROLE_VIEWER))
        );
        assertThatThrownBy(controller::listBlockedIps)
                .isInstanceOf(ApiException.class)
                .hasFieldOrPropertyWithValue("status", HttpStatus.FORBIDDEN);

        // PLATFORM_ADMIN can access global blocked IP listing
        authenticateWithJwt(
                List.of(ZeroGateConstants.ROLE_PLATFORM_ADMIN),
                List.of(TENANT_A.toString()),
                List.of(Map.of("tenantId", TENANT_A.toString(), "role", ZeroGateConstants.ROLE_PLATFORM_ADMIN))
        );
        List<BlockedIpEntity> result = controller.listBlockedIps();
        assertThat(result).hasSize(2).containsExactly(globalBlock, tenantABlock);
    }

    @Test
    @SuppressWarnings("unchecked")
    void dashboardExcludesGlobalBlockedIpCountsForTenantUsers() {
        SecurityEventRepository eventRepo = mock(SecurityEventRepository.class);
        when(eventRepo.findAll(any(Specification.class), any(Pageable.class))).thenReturn(Page.empty());
        when(eventRepo.findAll(any(Pageable.class))).thenReturn(Page.empty());
        when(eventRepo.countByDecisionSince(any())).thenReturn(List.of());
        when(eventRepo.countByDecisionAndTenantIdsSince(any(), any())).thenReturn(List.of());
        when(eventRepo.countByEventTypeSince(any())).thenReturn(List.of());
        when(eventRepo.countByEventTypeAndTenantIdsSince(any(), any())).thenReturn(List.of());
        BlockedIpRepository blockedRepo = mock(BlockedIpRepository.class);
        when(blockedRepo.countActiveByTenantIds(eq(Set.of(TENANT_A)), any())).thenReturn(1L);
        when(blockedRepo.countActive(any())).thenReturn(2L);

        DashboardController dashboard = new DashboardController(
                eventRepo, mock(ApiClientRepository.class), mock(TenantRepository.class),
                mock(ThreatAlertRepository.class), blockedRepo, mock(PolicyRepository.class),
                mock(GatewayRouteRepository.class), security
        );

        // Tenant user sees only Tenant A's blocked IP count (1), never global blocks
        authenticateWithJwt(
                List.of(ZeroGateConstants.ROLE_VIEWER),
                List.of(TENANT_A.toString()),
                List.of(Map.of("tenantId", TENANT_A.toString(), "role", ZeroGateConstants.ROLE_VIEWER))
        );
        assertThat(dashboard.overview(24).get("blockedIpCount")).isEqualTo(1L);
        assertThat(dashboard.threatSummary(24).get("activeBlocks")).isEqualTo(1L);

        // PLATFORM_ADMIN sees both global and tenant blocked IP counts (2)
        authenticateWithJwt(
                List.of(ZeroGateConstants.ROLE_PLATFORM_ADMIN),
                List.of(TENANT_A.toString()),
                List.of(Map.of("tenantId", TENANT_A.toString(), "role", ZeroGateConstants.ROLE_PLATFORM_ADMIN))
        );
        assertThat(dashboard.overview(24).get("blockedIpCount")).isEqualTo(2L);
        assertThat(dashboard.threatSummary(24).get("activeBlocks")).isEqualTo(2L);
    }

    @Test
    void syncSnapshotRequiresPlatformAdmin() {
        SnapshotPublisherService snapshotPublisher = mock(SnapshotPublisherService.class);
        SystemHealthController controller = new SystemHealthController(
                mock(DataSource.class), mock(StringRedisTemplate.class), snapshotPublisher, security
        );

        // TENANT_ADMIN must receive 403 and snapshot must NOT publish
        authenticateWithJwt(
                List.of(ZeroGateConstants.ROLE_TENANT_ADMIN),
                List.of(TENANT_A.toString()),
                List.of(Map.of("tenantId", TENANT_A.toString(), "role", ZeroGateConstants.ROLE_TENANT_ADMIN))
        );
        assertThatThrownBy(controller::forceSync)
                .isInstanceOf(ApiException.class)
                .hasFieldOrPropertyWithValue("status", HttpStatus.FORBIDDEN);
        verify(snapshotPublisher, never()).publishSnapshot();

        // PLATFORM_ADMIN succeeds and triggers publishSnapshot once
        authenticateWithJwt(
                List.of(ZeroGateConstants.ROLE_PLATFORM_ADMIN),
                List.of(TENANT_A.toString()),
                List.of(Map.of("tenantId", TENANT_A.toString(), "role", ZeroGateConstants.ROLE_PLATFORM_ADMIN))
        );
        Map<String, Object> response = controller.forceSync();
        assertThat(response.get("synced")).isEqualTo(true);
        verify(snapshotPublisher, times(1)).publishSnapshot();
    }

    @Test
    void tenantIdWithoutMatchingTenantRolesEntryCannotGrantAccess() {
        // Direct CurrentUser construction: tenantIds has TENANT_A, tenantRoles has only TENANT_B
        var user = new SecurityContextHelper.CurrentUser(
                USER_ID, "user@example.com", "Test User",
                Set.of(ZeroGateConstants.ROLE_TENANT_ADMIN),
                Set.of(TENANT_A),
                Map.of(TENANT_B, Set.of(ZeroGateConstants.ROLE_VIEWER))
        );
        assertThat(user.hasTenantAccess(TENANT_A)).isFalse();
        assertThat(user.hasTenantAccess(TENANT_B)).isTrue();
        assertThat(user.authorizedTenantIds()).containsExactly(TENANT_B);

        // Blank or empty role map entries fail closed
        var blankRoleUser = new SecurityContextHelper.CurrentUser(
                USER_ID, "user@example.com", "Test User",
                Set.of(ZeroGateConstants.ROLE_TENANT_ADMIN),
                Set.of(TENANT_A),
                Map.of(TENANT_A, Set.of("  "))
        );
        assertThat(blankRoleUser.hasTenantAccess(TENANT_A)).isFalse();
        assertThat(blankRoleUser.authorizedTenantIds()).isEmpty();

        // JWT with extra unbacked tenant_ids entry (TENANT_B) and valid tenant_roles only for TENANT_A
        authenticateWithJwt(
                List.of(ZeroGateConstants.ROLE_VIEWER),
                List.of(TENANT_A.toString(), TENANT_B.toString()),
                List.of(Map.of("tenantId", TENANT_A.toString(), "role", ZeroGateConstants.ROLE_VIEWER))
        );
        SecurityContextHelper.CurrentUser current = security.currentUser();
        assertThat(current.tenantIds()).containsExactly(TENANT_A);
        assertThat(current.hasTenantAccess(TENANT_A)).isTrue();
        assertThat(current.hasTenantAccess(TENANT_B)).isFalse();
        security.requireTenantAccess(TENANT_A);
        assertThatThrownBy(() -> security.requireTenantAccess(TENANT_B))
                .isInstanceOf(ApiException.class)
                .hasFieldOrPropertyWithValue("status", HttpStatus.FORBIDDEN);
        assertThatThrownBy(() -> security.requireTenantRole(TENANT_B, ZeroGateConstants.ROLE_VIEWER))
                .isInstanceOf(ApiException.class)
                .hasFieldOrPropertyWithValue("status", HttpStatus.FORBIDDEN);

        // Legitimate tenant-scoped role access continues working
        security.requireTenantRole(TENANT_A, ZeroGateConstants.ROLE_VIEWER);

        // Non-collection malformed tenant_roles claim fails closed
        authenticateWithJwt(
                List.of(ZeroGateConstants.ROLE_TENANT_ADMIN),
                List.of(TENANT_A.toString()),
                "TENANT_ADMIN"
        );
        assertThat(security.currentUser().tenantIds()).isEmpty();
        assertThatThrownBy(() -> security.requireTenantAccess(TENANT_A))
                .isInstanceOf(ApiException.class)
                .hasFieldOrPropertyWithValue("status", HttpStatus.FORBIDDEN);
    }

    @Test
    void tenantScopedSecurityOperationsContinueWorkingWithoutLeakingGlobalIps() {
        ThreatAlertRepository threatRepo = mock(ThreatAlertRepository.class);
        ThreatAlertEntity alertA = new ThreatAlertEntity();
        alertA.setTenantId(TENANT_A);
        alertA.setStatus("OPEN");
        when(threatRepo.findByTenantIdInOrderByCreatedAtDesc(Set.of(TENANT_A))).thenReturn(List.of(alertA));

        BlockedIpRepository blockedRepo = mock(BlockedIpRepository.class);
        when(blockedRepo.save(any())).thenAnswer(inv -> inv.getArgument(0));

        SecurityController controller = new SecurityController(
                mock(SecurityEventRepository.class), threatRepo, blockedRepo,
                security, mock(AuditService.class), mock(SnapshotPublisherService.class)
        );

        authenticateWithJwt(
                List.of(ZeroGateConstants.ROLE_TENANT_ADMIN),
                List.of(TENANT_A.toString(), TENANT_B.toString()), // TENANT_B is unbacked!
                List.of(Map.of("tenantId", TENANT_A.toString(), "role", ZeroGateConstants.ROLE_TENANT_ADMIN))
        );

        // Legitimate tenant-scoped threat listing uses only authorized Tenant A
        assertThat(controller.listThreats()).containsExactly(alertA);

        // Tenant-scoped blockIp for authorized Tenant A succeeds
        var blockReqA = new SecurityController.BlockIpRequest(TENANT_A, "198.51.100.7", "Abuse", 30);
        assertThat(controller.blockIp(blockReqA).getStatusCode()).isEqualTo(HttpStatus.CREATED);

        // Global blockIp (tenantId == null) still rejected with 403
        var globalBlockReq = new SecurityController.BlockIpRequest(null, "198.51.100.8", "Global abuse", 30);
        assertThatThrownBy(() -> controller.blockIp(globalBlockReq))
                .isInstanceOf(ApiException.class)
                .hasFieldOrPropertyWithValue("status", HttpStatus.FORBIDDEN);

        // Unbacked Tenant B blockIp rejected with 403
        var blockReqB = new SecurityController.BlockIpRequest(TENANT_B, "198.51.100.9", "Cross-tenant abuse", 30);
        assertThatThrownBy(() -> controller.blockIp(blockReqB))
                .isInstanceOf(ApiException.class)
                .hasFieldOrPropertyWithValue("status", HttpStatus.FORBIDDEN);
    }
}
