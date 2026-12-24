package com.zerogate.common;

import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * Shared, dependency-free parser for the authoritative {@code tenant_roles} JWT claim.
 *
 * Expected claim format (emitted by {@code JwtTokenService#issueAccessToken}):
 * <pre>
 * "tenant_roles": [
 *   { "tenantId": "&lt;uuid&gt;", "tenantSlug": "&lt;slug&gt;", "role": "&lt;ROLE&gt;" }
 * ]
 * </pre>
 *
 * Security invariants:
 * - Missing, null, empty, or malformed structures fail closed (empty map).
 * - Invalid UUIDs, blank fields, and unrecognized role names are rejected safely.
 * - Callers must never fall back to raw {@code tenant_ids} or flattened {@code roles}
 *   claims for tenant-scoped authorization.
 */
public final class TenantRoleClaimParser {

    public static final Set<String> VALID_ROLES = Set.of(
            ZeroGateConstants.ROLE_PLATFORM_ADMIN,
            ZeroGateConstants.ROLE_TENANT_ADMIN,
            ZeroGateConstants.ROLE_SECURITY_ANALYST,
            ZeroGateConstants.ROLE_API_DEVELOPER,
            ZeroGateConstants.ROLE_VIEWER
    );

    private TenantRoleClaimParser() {}

    public static Map<UUID, Set<String>> parse(Object rawClaim) {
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
            String normalizedRole = roleStr.trim().toUpperCase(Locale.ROOT);
            if (!VALID_ROLES.contains(normalizedRole)) {
                continue;
            }
            try {
                UUID tid = UUID.fromString(tidStr.trim());
                parsed.computeIfAbsent(tid, k -> new HashSet<>()).add(normalizedRole);
            } catch (IllegalArgumentException ignored) {
                // Malformed UUID fails closed
            }
        }
        if (parsed.isEmpty()) {
            return Map.of();
        }
        Map<UUID, Set<String>> immutable = new HashMap<>();
        for (var e : parsed.entrySet()) {
            immutable.put(e.getKey(), Collections.unmodifiableSet(e.getValue()));
        }
        return Collections.unmodifiableMap(immutable);
    }

    public static Set<UUID> authorizedTenantIds(Map<UUID, Set<String>> tenantRoles) {
        if (tenantRoles == null || tenantRoles.isEmpty()) {
            return Set.of();
        }
        Set<UUID> valid = new HashSet<>();
        for (var entry : tenantRoles.entrySet()) {
            UUID tid = entry.getKey();
            Set<String> assigned = entry.getValue();
            if (tid != null && assigned != null && assigned.stream().anyMatch(r -> r != null && VALID_ROLES.contains(r))) {
                valid.add(tid);
            }
        }
        return Collections.unmodifiableSet(valid);
    }

    public static Set<String> rolesForTenant(Map<UUID, Set<String>> tenantRoles, UUID tenantId) {
        if (tenantId == null || tenantRoles == null || tenantRoles.isEmpty()) {
            return Set.of();
        }
        Set<String> assigned = tenantRoles.get(tenantId);
        if (assigned == null || assigned.isEmpty()) {
            return Set.of();
        }
        Set<String> valid = new HashSet<>();
        for (String role : assigned) {
            if (role == null || role.isBlank()) {
                continue;
            }
            String normalized = role.trim().toUpperCase(Locale.ROOT);
            if (VALID_ROLES.contains(normalized)) {
                valid.add(normalized);
            }
        }
        return valid.isEmpty() ? Set.of() : Collections.unmodifiableSet(valid);
    }
}
