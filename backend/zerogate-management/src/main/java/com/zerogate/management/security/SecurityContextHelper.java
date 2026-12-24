package com.zerogate.management.security;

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

        public boolean hasTenantAccess(UUID tenantId) {
            return isPlatformAdmin() || (tenantId != null && (tenantIds.contains(tenantId) || tenantRoles.containsKey(tenantId)));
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
            if (tenantId == null || expected == null || expected.length == 0) {
                return false;
            }
            Set<String> assigned = tenantRoles.get(tenantId);
            if (assigned == null || assigned.isEmpty()) {
                return false;
            }
            for (String r : expected) {
                if (assigned.contains(r)) {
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

        List<String> tidList = jwt.getClaimAsStringList("tenant_ids");
        Set<UUID> tenantIds = new HashSet<>();
        if (tidList != null) {
            for (String t : tidList) {
                if (t == null || t.isBlank()) continue;
                try {
                    tenantIds.add(UUID.fromString(t.trim()));
                } catch (IllegalArgumentException ignored) {
                    // Ignore malformed tenant_ids entry (fail closed)
                }
            }
        }

        Map<UUID, Set<String>> tenantRoles = parseTenantRoles(jwt.getClaim("tenant_roles"));
        return new CurrentUser(userId, email, name, roles, Collections.unmodifiableSet(tenantIds), tenantRoles);
    }

    private static Map<UUID, Set<String>> parseTenantRoles(Object rawClaim) {
        if (!(rawClaim instanceof Collection<?> entries) || entries.isEmpty()) {
            return Map.of();
        }
        Map<UUID, Set<String>> parsed = new HashMap<>();
        for (Object entry : entries) {
            if (!(entry instanceof Map<?, ?> map)) {
                continue;
            }
            Object rawTid = map.get("tenantId");
            Object rawRole = map.get("role");
            if (!(rawTid instanceof String tidStr) || tidStr.isBlank()
                    || !(rawRole instanceof String roleStr) || roleStr.isBlank()) {
                continue;
            }
            try {
                UUID tid = UUID.fromString(tidStr.trim());
                parsed.computeIfAbsent(tid, k -> new HashSet<>()).add(roleStr.trim());
            } catch (IllegalArgumentException ignored) {
                // Malformed tenant_roles entry fails closed
            }
        }
        Map<UUID, Set<String>> immutable = new HashMap<>();
        for (var e : parsed.entrySet()) {
            immutable.put(e.getKey(), Collections.unmodifiableSet(e.getValue()));
        }
        return Collections.unmodifiableMap(immutable);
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
