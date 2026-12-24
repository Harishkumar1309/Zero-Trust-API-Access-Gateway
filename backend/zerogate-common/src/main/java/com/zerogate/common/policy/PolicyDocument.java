package com.zerogate.common.policy;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import java.util.List;
import java.util.Map;

/**
 * Structured, non-executable JSON policy rule document.
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record PolicyDocument(
        Conditions conditions,
        RateLimitSpec rateLimit
) {
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record Conditions(
            String resource,
            List<String> methods,
            List<String> roles,
            List<String> clientIdentifiers,
            Boolean requireTrustedDevice,
            TimeWindow timeWindow,
            Map<String, String> attributes
    ) {}

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record TimeWindow(
            String startUtc, // HH:mm
            String endUtc    // HH:mm
    ) {}

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record RateLimitSpec(
            Integer requests,
            Integer windowSeconds,
            Integer burstCapacity
    ) {}

    public static PolicyDocument empty() {
        return new PolicyDocument(
                new Conditions("/**", List.of(), List.of(), List.of(), false, null, Map.of()),
                null
        );
    }
}
