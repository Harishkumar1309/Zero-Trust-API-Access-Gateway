package com.zerogate.management.security;

import com.zerogate.common.TenantRoleClaimParser;
import com.zerogate.common.ZeroGateConstants;
import com.zerogate.management.common.ApiException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Component;

import java.util.*;

@Component
public class SecurityContextHelper {

    public record CurrentUser(
            UUID userId,
            String email,
            String fullName,
            Set<String> roles,
            Set<UUID> tenantIds,
            Map<UUID, Set<String>> tenantRoles
    ) {
        public CurrentUser(UUID userId, String email, String fullName, Set<String> roles, Set<UUID> tenantIds) {
            this(userId, email, fullName, roles, tenantIds, Map.of());
        }

        public boolean isPlatformAdmin() {
            return roles.contains(ZeroGateConstants.ROLE_PLATFORM_ADMIN);
        }

        public boolean hasRole(String... expected) {
            for (String r : expected) {
                if (roles.contains(r)) return true;
            }
            return false;
        }

        /**
         * Returns tenant IDs backed by at least one valid role entry in {@code tenant_roles}.
         */
        public Set<UUID> authorizedTenantIds() {
            return TenantRoleClaimParser.authorizedTenantIds(tenantRoles);
        }

        /**
         * Checks tenant membership strictly from the authoritative {@code tenant_roles}
         * claim (or {@code PLATFORM_ADMIN}). Unbacked {@code tenant_ids} entries never
         * grant access.
         */
        public boolean hasTenantAccess(UUID tenantId) {
            if (isPlatformAdmin()) {
                return true;
            }
            return !TenantRoleClaimParser.rolesForTenant(tenantRoles, tenantId).isEmpty();
        }

        /**
         * Checks whether the caller holds at least one of the expected roles
         * specifically within the given tenant. Never falls back to flattened
         * cross-tenant roles. Missing/empty tenantId or tenant_roles fails closed.
         */
        public boolean hasTenantRole(UUID tenantId, String... expected) {
            if (isPlatformAdmin()) {
                return true;
            }
            if (expected == null || expected.length == 0) {
                return false;
            }
            Set<String> assigned = TenantRoleClaimParser.rolesForTenant(tenantRoles, tenantId);
            if (assigned.isEmpty()) {
                return false;
            }
            for (String r : expected) {
                if (r != null && !r.isBlank() && assigned.contains(r)) {
                    return true;
                }
            }
            return false;
        }
    }

    public CurrentUser currentUser() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null || !(auth.getPrincipal() instanceof Jwt jwt)) {
            throw ApiException.unauthorized("Authentication required");
        }
        UUID userId;
        try {
            userId = UUID.fromString(jwt.getSubject());
        } catch (Exception e) {
            throw ApiException.unauthorized("Invalid subject claim");
        }
        String email = jwt.getClaimAsString("email");
        String name = jwt.getClaimAsString("name");

        List<String> roleList = jwt.getClaimAsStringList("roles");
        Set<String> roles = roleList == null ? Set.of() : Set.copyOf(roleList);

        // Derive effective tenantIds exclusively from validated tenant_roles entries
        // so unrelated or unbacked tenant_ids claims cannot grant tenant access.
        Map<UUID, Set<String>> tenantRoles = TenantRoleClaimParser.parse(jwt.getClaim("tenant_roles"));
        Set<UUID> effectiveTenantIds = TenantRoleClaimParser.authorizedTenantIds(tenantRoles);
        return new CurrentUser(userId, email, name, roles, effectiveTenantIds, tenantRoles);
    }

    public void requireTenantAccess(UUID tenantId) {
        CurrentUser u = currentUser();
        if (!u.hasTenantAccess(tenantId)) {
            throw ApiException.forbidden("Cross-tenant access denied");
        }
    }

    /**
     * Enforces tenant membership AND an allowed role specifically assigned for
     * that tenant (or PLATFORM_ADMIN). Never uses flattened roles from other tenants.
     */
    public void requireTenantRole(UUID tenantId, String... allowedRoles) {
        CurrentUser u = currentUser();
        if (u.isPlatformAdmin()) {
            return;
        }
        if (tenantId == null) {
            throw ApiException.forbidden("Tenant context is required");
        }
        if (!u.hasTenantAccess(tenantId)) {
            throw ApiException.forbidden("Cross-tenant access denied");
        }
        if (!u.hasTenantRole(tenantId, allowedRoles)) {
            throw ApiException.forbidden("Insufficient permissions for this tenant");
        }
    }

    public void requireAnyRole(String... allowedRoles) {
        CurrentUser u = currentUser();
        if (!u.isPlatformAdmin() && !u.hasRole(allowedRoles)) {
            throw ApiException.forbidden("Insufficient permissions for this action");
        }
    }

    public void requirePlatformAdmin() {
        if (!currentUser().isPlatformAdmin()) {
            throw ApiException.forbidden("Platform administrator role required");
        }
    }
}
