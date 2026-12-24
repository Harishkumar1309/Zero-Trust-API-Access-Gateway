package com.zerogate.common;

import org.junit.jupiter.api.Test;

import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

class SecurityUtilitiesTest {

    private static final Set<String> ALLOWLIST = Set.of("demo-users", "demo-orders", "localhost");

    @Test
    void ssrfValidatorBlocksMetadataLoopbackAndUnknownHosts() {
        assertThat(SsrfValidator.validateTargetUri("http://169.254.169.254/latest/meta-data", ALLOWLIST, true).valid())
                .isFalse();
        assertThat(SsrfValidator.validateTargetUri("http://metadata.google.internal", ALLOWLIST, true).valid())
                .isFalse();
        assertThat(SsrfValidator.validateTargetUri("http://metadata.google.internal.", ALLOWLIST, true).valid())
                .isFalse();
        assertThat(SsrfValidator.validateTargetUri("http://2130706433:8091", ALLOWLIST, true).valid())
                .isFalse();
        assertThat(SsrfValidator.validateTargetUri("http://0x7f000001:8091", ALLOWLIST, true).valid())
                .isFalse();
        assertThat(SsrfValidator.validateTargetUri("http://0177.0.0.1:8091", ALLOWLIST, true).valid())
                .isFalse();
        assertThat(SsrfValidator.validateTargetUri("http://127.1:8091", ALLOWLIST, true).valid())
                .isFalse();
        assertThat(SsrfValidator.validateTargetUri("http://evil.example.com", ALLOWLIST, true).valid())
                .isFalse();
        assertThat(SsrfValidator.validateTargetUri("http://localhost:8091", ALLOWLIST, false).valid())
                .isFalse();
        assertThat(SsrfValidator.validateTargetUri("http://localhost.:8091", ALLOWLIST, true).valid())
                .isFalse();
        assertThat(SsrfValidator.validateTargetUri("file:///etc/passwd", ALLOWLIST, true).valid())
                .isFalse();
        assertThat(SsrfValidator.validateTargetUri("http://user:pass@demo-users:8091", ALLOWLIST, true).valid())
                .isFalse();
        assertThat(SsrfValidator.validateTargetUri("http://demo-users:8091?redirect=evil", ALLOWLIST, true).valid())
                .isFalse();
        assertThat(SsrfValidator.validateTargetUri("http://demo-users:8091\\@evil.com", ALLOWLIST, true).valid())
                .isFalse();
        assertThat(SsrfValidator.validateTargetUri("http://0.0.0.0:8080", ALLOWLIST, true).valid())
                .isFalse();
        assertThat(SsrfValidator.validateTargetUri("http://[::ffff:169.254.169.254]:80", ALLOWLIST, true).valid())
                .isFalse();
        assertThat(SsrfValidator.validateTargetUri("http://[::ffff:127.0.0.1]:8091", ALLOWLIST, false).valid())
                .isFalse();
        assertThat(SsrfValidator.validateTargetUri("http://[fe80::1]:8091", ALLOWLIST, true).valid())
                .isFalse();
        assertThat(SsrfValidator.validateTargetUri("http://[fd00:ec2::254]:80", ALLOWLIST, true).valid())
                .isFalse();
        assertThat(SsrfValidator.validateTargetUri("http://100.64.0.1:8091", ALLOWLIST, true).valid())
                .isFalse();
    }

    @Test
    void ssrfValidatorAllowsExplicitlyAllowlistedTargets() {
        assertThat(SsrfValidator.validateTargetUri("http://demo-users:8091", ALLOWLIST, false).valid())
                .isTrue();
        assertThat(SsrfValidator.validateTargetUri("https://demo-orders:8443", ALLOWLIST, false).valid())
                .isTrue();
        assertThat(SsrfValidator.validateTargetUri("http://localhost:8091", ALLOWLIST, true).valid())
                .isTrue();
    }

    @Test
    void apiKeyGenerationProducesPrefixHashAndMatchesConstantTime() {
        CryptoUtils.GeneratedApiKey key = CryptoUtils.generateApiKey();
        assertThat(key.prefix()).startsWith("zg_");
        assertThat(key.plainKey()).startsWith(key.prefix() + "_");
        assertThat(key.plainKey().length()).isGreaterThan(40);
        assertThat(key.keyHash()).isEqualTo(CryptoUtils.sha256Hex(key.plainKey()));
        assertThat(CryptoUtils.constantTimeEquals(key.keyHash(), CryptoUtils.sha256Hex(key.plainKey()))).isTrue();
        assertThat(CryptoUtils.constantTimeEquals(key.keyHash(), CryptoUtils.sha256Hex("wrong"))).isFalse();
    }

    @Test
    void sanitizeMetadataRedactsSensitiveFields() {
        Map<String, Object> sanitized = CryptoUtils.sanitizeMetadata(Map.of(
                "route", "demo-users",
                "password", "super-secret",
                "Authorization", "Bearer abc.def.ghi",
                "x-api-key", "zg_123_secret",
                "refresh_token", "tok"
        ));
        assertThat(sanitized.get("route")).isEqualTo("demo-users");
        assertThat(sanitized.get("password")).isEqualTo("[REDACTED]");
        assertThat(sanitized.get("Authorization")).isEqualTo("[REDACTED]");
        assertThat(sanitized.get("x-api-key")).isEqualTo("[REDACTED]");
        assertThat(sanitized.get("refresh_token")).isEqualTo("[REDACTED]");
    }
}
