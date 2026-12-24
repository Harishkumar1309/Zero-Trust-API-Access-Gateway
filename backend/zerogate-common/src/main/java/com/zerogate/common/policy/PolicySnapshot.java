package com.zerogate.common.policy;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

public record PolicySnapshot(
        UUID id,
        UUID tenantId,
        String name,
        int priority,
        String effect, // ALLOW or DENY
        boolean enabled,
        int version,
        PolicyDocument rules
) {
    public record EvaluationRequest(
            UUID tenantId,
            String clientIdentifier,
            String httpMethod,
            String path,
            List<String> roles,
            boolean trustedDevice,
            Map<String, String> attributes,
            Instant evaluationTime
    ) {}

    public record EvaluationStep(
            UUID policyId,
            String policyName,
            int priority,
            String effect,
            boolean matched,
            String detail
    ) {}

    public record EvaluationResult(
            String decision,
            UUID matchedPolicyId,
            String matchedPolicyName,
            Integer matchedPolicyVersion,
            String reason,
            PolicyDocument.RateLimitSpec rateLimit,
            List<EvaluationStep> steps
    ) {}
}
