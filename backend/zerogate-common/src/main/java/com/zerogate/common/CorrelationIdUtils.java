package com.zerogate.common;

import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Shared request correlation ID validation, generation, and log-sanitization helpers.
 * Safe for both servlet (management) and reactive (gateway) pipelines.
 */
public final class CorrelationIdUtils {

    private static final Pattern VALID_CORRELATION_ID = Pattern.compile("^[a-zA-Z0-9._-]{4,80}$");
    private static final int MAX_LOG_LENGTH = 200;

    private CorrelationIdUtils() {}

    public static boolean isValid(String value) {
        if (value == null) return false;
        String trimmed = value.trim();
        return VALID_CORRELATION_ID.matcher(trimmed).matches();
    }

    public static String resolveOrGenerate(String incoming) {
        if (incoming != null) {
            String trimmed = incoming.trim();
            if (VALID_CORRELATION_ID.matcher(trimmed).matches()) {
                return trimmed;
            }
        }
        return UUID.randomUUID().toString();
    }

    /**
     * Neutralizes CRLF / control characters and bounds length before logging
     * any untrusted value (e.g. request URI or header fragments).
     */
    public static String sanitizeForLog(String raw) {
        if (raw == null) return "";
        StringBuilder sb = new StringBuilder(Math.min(raw.length(), MAX_LOG_LENGTH));
        for (int i = 0; i < raw.length() && sb.length() < MAX_LOG_LENGTH; i++) {
            char c = raw.charAt(i);
            if (c == '\r' || c == '\n' || c == '\t' || Character.isISOControl(c)) {
                sb.append('_');
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }
}
