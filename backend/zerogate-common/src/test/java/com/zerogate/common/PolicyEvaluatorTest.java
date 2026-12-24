package com.zerogate.common;

import com.zerogate.common.policy.PolicyDocument;
import com.zerogate.common.policy.PolicyEvaluator;
import com.zerogate.common.policy.PolicySnapshot;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

class PolicyEvaluatorTest {

    private static final UUID TENANT_A = UUID.randomUUID();
    private static final UUID TENANT_B = UUID.randomUUID();

    @Test
    void defaultsToDenyWhenNoPoliciesApply() {
        var req = new PolicySnapshot.EvaluationRequest(
                TENANT_A, "client-1", "GET", "/gateway/users/api/v1/users",
                List.of("VIEWER"), false, Map.of(), Instant.now()
        );
        var res = PolicyEvaluator.evaluate(List.of(), req);
        assertThat(res.decision()).isEqualTo(ZeroGateConstants.DECISION_DENY);
        assertThat(res.reason()).contains("Default DENY");
    }

    @Test
    void higherPriorityDenyOverridesLowerPriorityAllow() {
        var allow = policy("Allow Users", 100, "ALLOW", true, TENANT_A,
                new PolicyDocument.Conditions("/gateway/users/**", List.of("GET"), List.of(), List.of(), false, null, Map.of()));
        var deny = policy("Deny Admin Path", 500, "DENY", true, TENANT_A,
                new PolicyDocument.Conditions("/gateway/users/**/admin/**", List.of("*"), List.of(), List.of(), false, null, Map.of()));

        var req = new PolicySnapshot.EvaluationRequest(
                TENANT_A, "client-1", "GET", "/gateway/users/api/v1/admin/secrets",
                List.of("TENANT_ADMIN"), true, Map.of(), Instant.now()
        );
        var res = PolicyEvaluator.evaluate(List.of(allow, deny), req);
        assertThat(res.decision()).isEqualTo(ZeroGateConstants.DECISION_DENY);
        assertThat(res.matchedPolicyName()).isEqualTo("Deny Admin Path");
        assertThat(res.steps()).hasSize(1);
    }

    @Test
    void denyPrecedesAllowOnEqualPriority() {
        var allow = policy("Allow", 200, "ALLOW", true, TENANT_A,
                new PolicyDocument.Conditions("/gateway/**", List.of("GET"), List.of(), List.of(), false, null, Map.of()));
        var deny = policy("Deny", 200, "DENY", true, TENANT_A,
                new PolicyDocument.Conditions("/gateway/**", List.of("GET"), List.of(), List.of(), false, null, Map.of()));

        var req = new PolicySnapshot.EvaluationRequest(
                TENANT_A, "client-1", "GET", "/gateway/orders",
                List.of("VIEWER"), false, Map.of(), Instant.now()
        );
        var res = PolicyEvaluator.evaluate(List.of(allow, deny), req);
        assertThat(res.decision()).isEqualTo(ZeroGateConstants.DECISION_DENY);
        assertThat(res.matchedPolicyName()).isEqualTo("Deny");
    }

    @Test
    void enforcesRoleAndTrustedDeviceAbacConditions() {
        var strictPolicy = policy("Admin Trusted Only", 300, "ALLOW", true, TENANT_A,
                new PolicyDocument.Conditions("/gateway/orders/**", List.of("POST"),
                        List.of("TENANT_ADMIN"), List.of(), true, null, Map.of("region", "us-east")));

        // Missing trusted device -> DENY
        var untrustedReq = new PolicySnapshot.EvaluationRequest(
                TENANT_A, "client-1", "POST", "/gateway/orders/api/v1/orders",
                List.of("TENANT_ADMIN"), false, Map.of("region", "us-east"), Instant.now()
        );
        assertThat(PolicyEvaluator.evaluate(List.of(strictPolicy), untrustedReq).decision())
                .isEqualTo(ZeroGateConstants.DECISION_DENY);

        // Wrong role -> DENY
        var wrongRoleReq = new PolicySnapshot.EvaluationRequest(
                TENANT_A, "client-1", "POST", "/gateway/orders/api/v1/orders",
                List.of("VIEWER"), true, Map.of("region", "us-east"), Instant.now()
        );
        assertThat(PolicyEvaluator.evaluate(List.of(strictPolicy), wrongRoleReq).decision())
                .isEqualTo(ZeroGateConstants.DECISION_DENY);

        // Wrong attribute -> DENY
        var wrongAttrReq = new PolicySnapshot.EvaluationRequest(
                TENANT_A, "client-1", "POST", "/gateway/orders/api/v1/orders",
                List.of("TENANT_ADMIN"), true, Map.of("region", "eu-west"), Instant.now()
        );
        assertThat(PolicyEvaluator.evaluate(List.of(strictPolicy), wrongAttrReq).decision())
                .isEqualTo(ZeroGateConstants.DECISION_DENY);

        // All satisfied -> ALLOW
        var validReq = new PolicySnapshot.EvaluationRequest(
                TENANT_A, "client-1", "POST", "/gateway/orders/api/v1/orders",
                List.of("TENANT_ADMIN"), true, Map.of("region", "us-east"), Instant.now()
        );
        var validRes = PolicyEvaluator.evaluate(List.of(strictPolicy), validReq);
        assertThat(validRes.decision()).isEqualTo(ZeroGateConstants.DECISION_ALLOW);
        assertThat(validRes.matchedPolicyName()).isEqualTo("Admin Trusted Only");
    }

    @Test
    void enforcesTenantIsolationAndIgnoresDisabledPolicies() {
        var otherTenantAllow = policy("Other Tenant Allow", 500, "ALLOW", true, TENANT_B,
                new PolicyDocument.Conditions("/**", List.of("*"), List.of(), List.of(), false, null, Map.of()));
        var disabledAllow = policy("Disabled Allow", 500, "ALLOW", false, TENANT_A,
                new PolicyDocument.Conditions("/**", List.of("*"), List.of(), List.of(), false, null, Map.of()));

        var req = new PolicySnapshot.EvaluationRequest(
                TENANT_A, "c", "GET", "/gateway/users", List.of(), false, Map.of(), Instant.now()
        );
        var res = PolicyEvaluator.evaluate(List.of(otherTenantAllow, disabledAllow), req);
        assertThat(res.decision()).isEqualTo(ZeroGateConstants.DECISION_DENY);
    }

    @Test
    void evaluatesUtcTimeWindowProperly() {
        var p = policy("Business Hours", 100, "ALLOW", true, TENANT_A,
                new PolicyDocument.Conditions("/gateway/**", List.of("GET"), List.of(), List.of(),
                        false, new PolicyDocument.TimeWindow("09:00", "17:00"), Map.of()));

        var inside = new PolicySnapshot.EvaluationRequest(
                TENANT_A, "c", "GET", "/gateway/users", List.of(), false, Map.of(),
                Instant.parse("2026-06-01T12:30:00Z")
        );
        var outside = new PolicySnapshot.EvaluationRequest(
                TENANT_A, "c", "GET", "/gateway/users", List.of(), false, Map.of(),
                Instant.parse("2026-06-01T21:00:00Z")
        );
        assertThat(PolicyEvaluator.evaluate(List.of(p), inside).decision()).isEqualTo(ZeroGateConstants.DECISION_ALLOW);
        assertThat(PolicyEvaluator.evaluate(List.of(p), outside).decision()).isEqualTo(ZeroGateConstants.DECISION_DENY);
    }

    @Test
    void rejectsInvalidPolicyDocuments() {
        var badPath = new PolicyDocument(
                new PolicyDocument.Conditions("no-leading-slash", List.of("GET"), List.of(), List.of(), false, null, Map.of()),
                null
        );
        assertThat(PolicyEvaluator.validatePolicyDocument(badPath)).contains("starting with '/'");

        var badMethod = new PolicyDocument(
                new PolicyDocument.Conditions("/gateway/**", List.of("INVALID"), List.of(), List.of(), false, null, Map.of()),
                null
        );
        assertThat(PolicyEvaluator.validatePolicyDocument(badMethod)).contains("Invalid HTTP method");
    }

    private PolicySnapshot policy(String name, int priority, String effect, boolean enabled,
                                  UUID tenantId, PolicyDocument.Conditions conditions) {
        return new PolicySnapshot(UUID.randomUUID(), tenantId, name, priority, effect, enabled, 1,
                new PolicyDocument(conditions, null));
    }
}
