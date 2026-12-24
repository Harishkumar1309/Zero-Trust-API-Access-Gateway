package com.zerogate.common;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;

public final class CryptoUtils {

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final HexFormat HEX = HexFormat.of();

    private CryptoUtils() {}

    public static String sha256Hex(String input) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(input.getBytes(StandardCharsets.UTF_8));
            return HEX.formatHex(hash);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 algorithm unavailable", e);
        }
    }

    public static boolean constantTimeEquals(String a, String b) {
        if (a == null || b == null) {
            return false;
        }
        return MessageDigest.isEqual(
                a.getBytes(StandardCharsets.UTF_8),
                b.getBytes(StandardCharsets.UTF_8)
        );
    }

    /**
     * Generates a cryptographically secure API key with visible non-secret prefix.
     * Format: zg_<8-char-prefix>_<32-byte-base64url-secret>
     */
    public static GeneratedApiKey generateApiKey() {
        byte[] prefixBytes = new byte[6];
        byte[] secretBytes = new byte[32];
        SECURE_RANDOM.nextBytes(prefixBytes);
        SECURE_RANDOM.nextBytes(secretBytes);

        String prefix = "zg_" + HEX.formatHex(prefixBytes).substring(0, 8);
        String secret = Base64.getUrlEncoder().withoutPadding().encodeToString(secretBytes);
        String fullKey = prefix + "_" + secret;
        String hash = sha256Hex(fullKey);
        return new GeneratedApiKey(prefix, fullKey, hash);
    }

    public static String generateOpaqueToken() {
        byte[] bytes = new byte[32];
        SECURE_RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    public static Map<String, Object> sanitizeMetadata(Map<String, Object> raw) {
        if (raw == null || raw.isEmpty()) {
            return Map.of();
        }
        Map<String, Object> sanitized = new LinkedHashMap<>();
        for (Map.Entry<String, Object> entry : raw.entrySet()) {
            String key = entry.getKey();
            if (key == null) continue;
            String normalized = key.toLowerCase(Locale.ROOT).trim();
            if (ZeroGateConstants.SENSITIVE_KEYS.contains(normalized)
                    || normalized.contains("password")
                    || normalized.contains("secret")
                    || normalized.contains("token")
                    || normalized.contains("apikey")
                    || normalized.contains("api_key")
                    || normalized.contains("credential")
                    || normalized.contains("bearer")
                    || normalized.contains("private_key")
                    || normalized.contains("cookie")) {
                sanitized.put(key, "[REDACTED]");
            } else {
                sanitized.put(key, entry.getValue());
            }
        }
        return sanitized;
    }

    public record GeneratedApiKey(String prefix, String plainKey, String keyHash) {}
}
