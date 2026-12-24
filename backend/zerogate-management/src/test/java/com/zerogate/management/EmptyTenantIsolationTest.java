package com.zerogate.management;

import com.zerogate.management.audit.repository.SecurityEventRepository;
import com.zerogate.management.audit.service.AuditService;
import com.zerogate.management.client.controller.ApiClientController;
import com.zerogate.management.client.repository.ApiClientRepository;
import com.zerogate.management.client.repository.ApiKeyRepository;
import com.zerogate.management.common.ApiException;
import com.zerogate.management.dashboard.controller.DashboardController;
import com.zerogate.management.gateway.SnapshotPublisherService;
import com.zerogate.management.policy.controller.PolicyController;
import com.zerogate.management.policy.repository.PolicyRepository;
import com.zerogate.management.policy.repository.PolicyVersionRepository;
import com.zerogate.management.ratelimit.controller.RateLimitController;
import com.zerogate.management.ratelimit.repository.RateLimitConfigRepository;
import com.zerogate.management.routing.controller.RouteController;
import com.zerogate.management.routing.repository.GatewayRouteRepository;
import com.zerogate.management.security.SecurityContextHelper;
import com.zerogate.management.tenant.repository.TenantRepository;
import com.zerogate.management.threat.controller.SecurityController;
import com.zerogate.management.threat.repository.BlockedIpRepository;
import com.zerogate.management.threat.repository.ThreatAlertRepository;
import org.junit.jupiter.api.Test;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.domain.Specification;

import java.util.List;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

/**
 * Verifies empty-tenant-membership isolation across ALL 6 tenant-filtering controllers:
 * DashboardController, SecurityController, RateLimitController,
 * ApiClientController, PolicyController, and RouteController.
 */
class EmptyTenantIsolationTest {

    private SecurityContextHelper zeroTenantUser() {
        SecurityContextHelper helper = mock(SecurityContextHelper.class);
        var user = new SecurityContextHelper.CurrentUser(
                UUID.randomUUID(), "orphan@example.com", "Orphan User", Set.of("VIEWER"), Set.of()
        );
        when(helper.currentUser()).thenReturn(user);
        doThrow(ApiException.forbidden("Cross-tenant access denied")).when(helper).requireTenantAccess(any());
        return helper;
    }

    @Test
    @SuppressWarnings("unchecked")
    void allSixControllersReturnEmptyWithoutQueryingInvalidInClauseForZeroTenantUsers() {
        SecurityContextHelper sec = zeroTenantUser();

        // 1. DashboardController
        var eventRepo = mock(SecurityEventRepository.class);
        var clientRepo = mock(ApiClientRepository.class);
        var tenantRepo = mock(TenantRepository.class);
        var threatRepo = mock(ThreatAlertRepository.class);
        var blockedRepo = mock(BlockedIpRepository.class);
        var policyRepo = mock(PolicyRepository.class);
        var routeRepo = mock(GatewayRouteRepository.class);
        var dashboard = new DashboardController(eventRepo, clientRepo, tenantRepo, threatRepo, blockedRepo, policyRepo, routeRepo, sec);

        var overview = dashboard.overview(24);
        assertThat(overview.get("totalRequests")).isEqualTo(0L);
        assertThat(overview.get("activePolicies")).isEqualTo(0L);
        assertThat(overview.get("activeRoutes")).isEqualTo(0L);
        assertThat((List<?>) overview.get("recentEvents")).isEmpty();
        verify(policyRepo, never()).findByTenantIds(any());
        verify(routeRepo, never()).findByTenantIds(any());

        // 2. SecurityController
        when(eventRepo.findAll(any(Specification.class), any(Pageable.class))).thenReturn(Page.empty());
        var secCtrl = new SecurityController(eventRepo, threatRepo, blockedRepo, sec, mock(AuditService.class), mock(SnapshotPublisherService.class));
        assertThat(secCtrl.searchEvents(null, null, null, null, null, null, null, 0, 25).getContent()).isEmpty();
        assertThatThrownBy(() -> secCtrl.searchEvents(UUID.randomUUID(), null, null, null, null, null, null, 0, 25))
                .isInstanceOf(ApiException.class)
                .hasFieldOrPropertyWithValue("status", org.springframework.http.HttpStatus.FORBIDDEN);

        // 3. RateLimitController
        var rlRepo = mock(RateLimitConfigRepository.class);
        var rlCtrl = new RateLimitController(rlRepo, tenantRepo, clientRepo, routeRepo, sec, mock(AuditService.class), mock(SnapshotPublisherService.class));
        assertThat(rlCtrl.list()).isEmpty();
        verify(rlRepo, never()).findByTenantIdsWithRelations(any());

        // 4. ApiClientController
        var clientCtrl = new ApiClientController(clientRepo, mock(ApiKeyRepository.class), tenantRepo, sec, mock(AuditService.class), mock(SnapshotPublisherService.class));
        assertThat(clientCtrl.listClients(null)).isEmpty();
        verify(clientRepo, never()).findByTenantIds(any());

        // 5. PolicyController
        var policyCtrl = new PolicyController(policyRepo, mock(PolicyVersionRepository.class), tenantRepo, sec, mock(AuditService.class), mock(SnapshotPublisherService.class));
        assertThat(policyCtrl.listPolicies(null)).isEmpty();
        verify(policyRepo, never()).findByTenantIds(any());

        // 6. RouteController
        var routeCtrl = new RouteController(routeRepo, tenantRepo, sec, mock(AuditService.class), mock(SnapshotPublisherService.class), "demo-users", false);
        assertThat(routeCtrl.listRoutes(null)).isEmpty();
        verify(routeRepo, never()).findByTenantIds(any());
    }
}
