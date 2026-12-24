package com.zerogate.common;

import org.junit.jupiter.api.Test;

import java.util.*;

import static org.assertj.core.api.Assertions.assertThat;

class TenantRoleClaimParserTest {

    private static final UUID TENANT_A = UUID.randomUUID();
    private static final UUID TENANT_B = UUID.randomUUID();

    @Test
    void parsesValidMultiTenantClaimAndIgnoresMalformedOrInvalidEntries() {
        List<Object> raw = new ArrayList<>();
        raw.add(Map.of("tenantId", TENANT_A.toString(), "tenantSlug", "acme", "role", "TENANT_ADMIN"));
        raw.add(Map.of("tenantId", TENANT_B.toString(), "tenantSlug", "globex", "role", "viewer"));
        // Invalid entries that must be safely ignored
        raw.add(Map.of("tenantId", "not-a-uuid", "role", "TENANT_ADMIN"));
        raw.add(Map.of("tenantId", TENANT_A.toString(), "role", "SUPER_ROOT_FAKE"));
        raw.add(Map.of("tenantId", TENANT_A.toString(), "role", "   "));
        raw.add(Map.of("tenantId", " ", "role", "TENANT_ADMIN"));
        raw.add("malformed-string-entry");
        raw.add(null);

        Map<UUID, Set<String>> parsed = TenantRoleClaimParser.parse(raw);

        assertThat(TenantRoleClaimParser.authorizedTenantIds(parsed))
                .containsExactlyInAnyOrder(TENANT_A, TENANT_B);
        assertThat(TenantRoleClaimParser.rolesForTenant(parsed, TENANT_A))
                .containsExactly(ZeroGateConstants.ROLE_TENANT_ADMIN);
        assertThat(TenantRoleClaimParser.rolesForTenant(parsed, TENANT_B))
                .containsExactly(ZeroGateConstants.ROLE_VIEWER);
        assertThat(TenantRoleClaimParser.rolesForTenant(parsed, UUID.randomUUID())).isEmpty();
    }

    @Test
    void failsClosedOnMissingEmptyOrNonCollectionClaims() {
        assertThat(TenantRoleClaimParser.parse(null)).isEmpty();
        assertThat(TenantRoleClaimParser.parse(List.of())).isEmpty();
        assertThat(TenantRoleClaimParser.parse("TENANT_ADMIN")).isEmpty();
        assertThat(TenantRoleClaimParser.parse(Map.of("tenantId", TENANT_A.toString(), "role", "TENANT_ADMIN"))).isEmpty();
        assertThat(TenantRoleClaimParser.authorizedTenantIds(Map.of())).isEmpty();
        assertThat(TenantRoleClaimParser.authorizedTenantIds(null)).isEmpty();
        assertThat(TenantRoleClaimParser.rolesForTenant(null, TENANT_A)).isEmpty();
        assertThat(TenantRoleClaimParser.rolesForTenant(Map.of(TENANT_A, Set.of("VIEWER")), null)).isEmpty();
    }
}
