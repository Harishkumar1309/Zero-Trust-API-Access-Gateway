package com.zerogate.common;

import org.junit.jupiter.api.Test;

import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

class CorrelationIdUtilsTest {

    @Test
    void preservesValidCorrelationIdAndReplacesInvalidOrOversizedOnes() {
        assertThat(CorrelationIdUtils.resolveOrGenerate("req-abc_123.45")).isEqualTo("req-abc_123.45");
        assertThat(CorrelationIdUtils.isValid("req-abc_123.45")).isTrue();

        // Missing / blank / too short / oversized / CRLF injection all regenerate UUID
        for (String bad : new String[]{
                null,
                "",
                "   ",
                "ab",
                "bad\r\nid-value",
                "bad id with spaces",
                "a".repeat(81),
                "bad;drop=table"
        }) {
            String resolved = CorrelationIdUtils.resolveOrGenerate(bad);
            assertThat(UUID.fromString(resolved)).isNotNull();
            assertThat(CorrelationIdUtils.isValid(bad)).isFalse();
        }
    }

    @Test
    void sanitizesControlCharactersAndBoundsLogValues() {
        String dirty = "hello\r\nworld\tinjected\0value";
        assertThat(CorrelationIdUtils.sanitizeForLog(dirty)).isEqualTo("hello__world_injected_value");
        assertThat(CorrelationIdUtils.sanitizeForLog("x".repeat(300))).hasSize(200);
        assertThat(CorrelationIdUtils.sanitizeForLog(null)).isEmpty();
    }

    @Test
    void redactsAllSensitiveMetadataKeys() {
        Map<String, Object> sanitized = CryptoUtils.sanitizeMetadata(Map.of(
                "Authorization", "Bearer secret-jwt",
                "refresh_token", "rt-123",
                "db_credential", "pass",
                "bearer_header", "abc",
                "client_cookie", "sid=xyz",
                "private_key_pem", "-----BEGIN",
                "route", "users"
        ));
        assertThat(sanitized.get("Authorization")).isEqualTo("[REDACTED]");
        assertThat(sanitized.get("refresh_token")).isEqualTo("[REDACTED]");
        assertThat(sanitized.get("db_credential")).isEqualTo("[REDACTED]");
        assertThat(sanitized.get("bearer_header")).isEqualTo("[REDACTED]");
        assertThat(sanitized.get("client_cookie")).isEqualTo("[REDACTED]");
        assertThat(sanitized.get("private_key_pem")).isEqualTo("[REDACTED]");
        assertThat(sanitized.get("route")).isEqualTo("users");
    }
}
