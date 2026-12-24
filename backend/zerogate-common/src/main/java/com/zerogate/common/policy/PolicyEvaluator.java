package com.zerogate.common.policy;

import com.zerogate.common.ZeroGateConstants;
import org.springframework.util.AntPathMatcher;

import java.time.Instant;
import java.time.LocalTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Pure, deterministic, side-effect-free RBAC + ABAC policy evaluator.
 *
 * Precedence rules:
 * 1. Only enabled policies scoped to the request's tenant (or global null tenant) are evaluated.
 * 2. Ordered by priority DESC; on equal priority, DENY precedes ALLOW; then policy name ASC.
 * 3. First matching policy wins immediately (so a higher-priority DENY overrides lower-priority ALLOW).
 * 4. Missing mandatory security attributes (e.g. requireTrustedDevice=true when false) prevent ALLOW
 *    and record an explicit reason.
 * 5. Default DENY when no policy matches.
 */
public final class PolicyEvaluator {

    private static final AntPathMatcher PATH_MATCHER = new AntPathMatcher();

    private PolicyEvaluator() {}

    public static PolicySnapshot.EvaluationResult evaluate(
            List<PolicySnapshot> policies,
            PolicySnapshot.EvaluationRequest request
    ) {
        List<PolicySnapshot.EvaluationStep> steps = new ArrayList<>();
        if (request == null || request.path() == null || request.httpMethod() == null) {
            return new PolicySnapshot.EvaluationResult(
                    ZeroGateConstants.DECISION_DENY,
                    null, null, null,
                    "Missing mandatory request context (path or HTTP method)",
                    null, steps
            );
        }

        List<PolicySnapshot> applicable = policies.stream()
                .filter(PolicySnapshot::enabled)
                .filter(p -> p.tenantId() == null || p.tenantId().equals(request.tenantId()))
                .sorted(Comparator
                        .comparingInt(PolicySnapshot::priority).reversed()
                        .thenComparing(p -> ZeroGateConstants.DECISION_DENY.equalsIgnoreCase(p.effect()) ? 0 : 1)
                        .thenComparing(p -> p.name() == null ? "" : p.name()))
                .toList();

        if (applicable.isEmpty()) {
            return new PolicySnapshot.EvaluationResult(
                    ZeroGateConstants.DECISION_DENY,
                    null, null, null,
                    "Default DENY: no enabled policies apply to this tenant",
                    null, steps
            );
        }

        String method = request.httpMethod().toUpperCase(Locale.ROOT);
        Set<String> requestRoles = request.roles() == null ? Set.of() :
                request.roles().stream()
                        .map(r -> r.toUpperCase(Locale.ROOT))
                        .collect(Collectors.toSet());
        Map<String, String> attrs = request.attributes() == null ? Map.of() : request.attributes();
        Instant now = request.evaluationTime() != null ? request.evaluationTime() : Instant.now();

        for (PolicySnapshot policy : applicable) {
            PolicyDocument doc = policy.rules();
            if (doc == null || doc.conditions() == null) {
                steps.add(step(policy, false, "Skipped: policy has no conditions document"));
                continue;
            }
            PolicyDocument.Conditions cond = doc.conditions();

            // 1. Resource path match
            String resourcePattern = (cond.resource() == null || cond.resource().isBlank())
                    ? "/**" : cond.resource().trim();
            if (!PATH_MATCHER.match(resourcePattern, request.path())) {
                steps.add(step(policy, false,
                        "Path '" + request.path() + "' does not match pattern '" + resourcePattern + "'"));
                continue;
            }

            // 2. HTTP method match
            if (cond.methods() != null && !cond.methods().isEmpty()) {
                boolean methodMatch = cond.methods().stream()
                        .anyMatch(m -> m.equalsIgnoreCase("*") || m.equalsIgnoreCase(method));
                if (!methodMatch) {
                    steps.add(step(policy, false,
                            "HTTP method '" + method + "' not in " + cond.methods()));
                    continue;
                }
            }

            // 3. Client identifier match
            if (cond.clientIdentifiers() != null && !cond.clientIdentifiers().isEmpty()) {
                boolean clientMatch = request.clientIdentifier() != null
                        && cond.clientIdentifiers().stream()
                        .anyMatch(c -> c.equalsIgnoreCase(request.clientIdentifier()));
                if (!clientMatch) {
                    steps.add(step(policy, false,
                            "Client '" + request.clientIdentifier() + "' not in allowed client list"));
                    continue;
                }
            }

            // 4. Role match (RBAC)
            if (cond.roles() != null && !cond.roles().isEmpty()) {
                boolean roleMatch = cond.roles().stream()
                        .map(r -> r.toUpperCase(Locale.ROOT))
                        .anyMatch(requestRoles::contains);
                if (!roleMatch) {
                    steps.add(step(policy, false,
                            "Required roles " + cond.roles() + " not satisfied by " + requestRoles));
                    continue;
                }
            }

            // 5. Trusted device check (ABAC)
            if (Boolean.TRUE.equals(cond.requireTrustedDevice()) && !request.trustedDevice()) {
                steps.add(step(policy, false,
                        "Policy requires a verified trusted device context"));
                continue;
            }

            // 6. Time window check (UTC)
            if (cond.timeWindow() != null
                    && cond.timeWindow().startUtc() != null
                    && cond.timeWindow().endUtc() != null
                    && !cond.timeWindow().startUtc().isBlank()
                    && !cond.timeWindow().endUtc().isBlank()) {
                if (!isWithinWindow(now, cond.timeWindow().startUtc(), cond.timeWindow().endUtc())) {
                    steps.add(step(policy, false,
                            "Request time outside allowed UTC window "
                                    + cond.timeWindow().startUtc() + "-" + cond.timeWindow().endUtc()));
                    continue;
                }
            }

            // 7. Attribute equality checks (ABAC)
            if (cond.attributes() != null && !cond.attributes().isEmpty()) {
                String mismatch = null;
                for (Map.Entry<String, String> reqAttr : cond.attributes().entrySet()) {
                    String actual = attrs.get(reqAttr.getKey());
                    if (actual == null || !actual.equalsIgnoreCase(reqAttr.getValue())) {
                        mismatch = "Attribute '" + reqAttr.getKey() + "' expected '"
                                + reqAttr.getValue() + "' but got '" + actual + "'";
                        break;
                    }
                }
                if (mismatch != null) {
                    steps.add(step(policy, false, mismatch));
                    continue;
                }
            }

            // Matched!
            String effect = ZeroGateConstants.DECISION_ALLOW.equalsIgnoreCase(policy.effect())
                    ? ZeroGateConstants.DECISION_ALLOW
                    : ZeroGateConstants.DECISION_DENY;
            String reason = effect.equals(ZeroGateConstants.DECISION_ALLOW)
                    ? "Allowed by policy '" + policy.name() + "' (priority " + policy.priority() + ")"
                    : "Denied by explicit DENY policy '" + policy.name() + "' (priority " + policy.priority() + ")";
            steps.add(step(policy, true, reason));

            return new PolicySnapshot.EvaluationResult(
                    effect,
                    policy.id(),
                    policy.name(),
                    policy.version(),
                    reason,
                    doc.rateLimit(),
                    steps
            );
        }

        return new PolicySnapshot.EvaluationResult(
                ZeroGateConstants.DECISION_DENY,
                null, null, null,
                "Default DENY: no policy matched the request context",
                null, steps
        );
    }

    private static PolicySnapshot.EvaluationStep step(PolicySnapshot policy, boolean matched, String detail) {
        return new PolicySnapshot.EvaluationStep(
                policy.id(),
                policy.name(),
                policy.priority(),
                policy.effect(),
                matched,
                detail
        );
    }

    private static boolean isWithinWindow(Instant instant, String startStr, String endStr) {
        try {
            LocalTime current = instant.atZone(ZoneOffset.UTC).toLocalTime();
            LocalTime start = LocalTime.parse(startStr.trim());
            LocalTime end = LocalTime.parse(endStr.trim());
            if (!end.isBefore(start)) {
                return !current.isBefore(start) && !current.isAfter(end);
            } else {
                // Overnight window (e.g. 22:00 to 06:00)
                return !current.isBefore(start) || !current.isAfter(end);
            }
        } catch (DateTimeParseException e) {
            return false;
        }
    }

    public static String validatePolicyDocument(PolicyDocument doc) {
        if (doc == null || doc.conditions() == null) {
            return "Policy rules must contain a 'conditions' object";
        }
        PolicyDocument.Conditions c = doc.conditions();
        if (c.resource() == null || c.resource().isBlank() || !c.resource().startsWith("/")) {
            return "conditions.resource must be a path pattern starting with '/'";
        }
        if (c.methods() != null) {
            Set<String> valid = Set.of("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "*");
            for (String m : c.methods()) {
                if (m == null || !valid.contains(m.toUpperCase(Locale.ROOT))) {
                    return "Invalid HTTP method in conditions.methods: " + m;
                }
            }
        }
        if (c.timeWindow() != null) {
            boolean hasStart = c.timeWindow().startUtc() != null && !c.timeWindow().startUtc().isBlank();
            boolean hasEnd = c.timeWindow().endUtc() != null && !c.timeWindow().endUtc().isBlank();
            if (hasStart != hasEnd) {
                return "conditions.timeWindow must specify both startUtc and endUtc";
            }
            if (hasStart) {
                try {
                    LocalTime.parse(c.timeWindow().startUtc().trim());
                    LocalTime.parse(c.timeWindow().endUtc().trim());
                } catch (DateTimeParseException e) {
                    return "conditions.timeWindow times must be valid HH:mm UTC format";
                }
            }
        }
        if (doc.rateLimit() != null) {
            if (doc.rateLimit().requests() == null || doc.rateLimit().requests() < 1) {
                return "rateLimit.requests must be >= 1";
            }
            if (doc.rateLimit().windowSeconds() == null || doc.rateLimit().windowSeconds() < 1) {
                return "rateLimit.windowSeconds must be >= 1";
            }
            if (doc.rateLimit().burstCapacity() != null && doc.rateLimit().burstCapacity() < 1) {
                return "rateLimit.burstCapacity must be >= 1";
            }
        }
        return null;
    }
}
