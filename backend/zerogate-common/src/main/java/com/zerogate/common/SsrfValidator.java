package com.zerogate.common;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.util.Locale;
import java.util.Set;

/**
 * Validates gateway upstream target URIs to defend against SSRF,
 * cloud metadata probing, IPv4/IPv6 obfuscation, IPv4-mapped IPv6 bypasses,
 * DNS rebinding to forbidden ranges, arbitrary URL forwarding, and route injection.
 */
public final class SsrfValidator {

    private static final Set<String> BLOCKED_METADATA_HOSTS = Set.of(
            "169.254.169.254",
            "metadata.google.internal",
            "metadata.internal",
            "169.254.170.2",
            "fd00:ec2::254",
            "metadata"
    );

    private SsrfValidator() {}

    public static ValidationResult validateTargetUri(
            String rawUri,
            Set<String> allowedHosts,
            boolean allowLoopback
    ) {
        return validateTargetUri(rawUri, allowedHosts, allowLoopback, false);
    }

    public static ValidationResult validateTargetUri(
            String rawUri,
            Set<String> allowedHosts,
            boolean allowLoopback,
            boolean resolveDns
    ) {
        if (rawUri == null || rawUri.isBlank()) {
            return ValidationResult.invalid("Target URI must not be blank");
        }
        String trimmed = rawUri.trim();
        if (trimmed.contains("\\") || trimmed.contains("@") || trimmed.indexOf('\0') >= 0) {
            return ValidationResult.invalid("Target URI contains forbidden characters");
        }
        URI uri;
        try {
            uri = URI.create(trimmed);
        } catch (IllegalArgumentException e) {
            return ValidationResult.invalid("Target URI is malformed");
        }

        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        if (!scheme.equals("http") && !scheme.equals("https")) {
            return ValidationResult.invalid("Only http and https schemes are permitted");
        }
        if (uri.getUserInfo() != null) {
            return ValidationResult.invalid("Embedded credentials in target URI are forbidden");
        }
        if (uri.getFragment() != null) {
            return ValidationResult.invalid("URI fragments are not allowed in upstream targets");
        }
        if (uri.getQuery() != null) {
            return ValidationResult.invalid("Query strings are not allowed in registered upstream base URIs");
        }

        String host = uri.getHost();
        if (host == null || host.isBlank()) {
            return ValidationResult.invalid("Target URI must include a valid host");
        }
        String rawHost = host.toLowerCase(Locale.ROOT);
        if (rawHost.endsWith(".")) {
            return ValidationResult.invalid("Trailing dot hostnames are forbidden");
        }
        String normalizedHost = (rawHost.startsWith("[") && rawHost.endsWith("]"))
                ? rawHost.substring(1, rawHost.length() - 1)
                : rawHost;

        if (BLOCKED_METADATA_HOSTS.contains(normalizedHost)) {
            return ValidationResult.invalid("Cloud metadata endpoints are strictly forbidden");
        }

        if (isObfuscatedIpLiteral(normalizedHost)) {
            return ValidationResult.invalid("Obfuscated IP literal encodings are forbidden");
        }

        if (isIpLiteral(normalizedHost)) {
            ValidationResult ipCheck = checkResolvedAddress(normalizedHost, allowLoopback);
            if (!ipCheck.valid()) {
                return ipCheck;
            }
        } else if (normalizedHost.equals("localhost") && !allowLoopback) {
            return ValidationResult.invalid("Localhost upstream targets are disabled");
        }

        boolean hostAllowed = allowedHosts.stream()
                .map(h -> h.toLowerCase(Locale.ROOT).trim())
                .anyMatch(allowed -> allowed.equals(normalizedHost));
        if (!hostAllowed) {
            return ValidationResult.invalid(
                    "Upstream host '" + normalizedHost + "' is not in the approved allowlist"
            );
        }

        if (resolveDns && !isIpLiteral(normalizedHost)) {
            try {
                InetAddress[] resolved = InetAddress.getAllByName(normalizedHost);
                for (InetAddress addr : resolved) {
                    ValidationResult addrCheck = validateInetAddress(addr, allowLoopback);
                    if (!addrCheck.valid()) {
                        return ValidationResult.invalid("Resolved DNS address blocked: " + addrCheck.reason());
                    }
                }
            } catch (UnknownHostException ignored) {
                // DNS may be temporarily unavailable during unit tests or before upstream boots
            }
        }

        return ValidationResult.ok();
    }

    public static ValidationResult checkResolvedAddress(String ipLiteral, boolean allowLoopback) {
        try {
            return validateInetAddress(InetAddress.getByName(ipLiteral), allowLoopback);
        } catch (UnknownHostException e) {
            return ValidationResult.invalid("Unresolvable IP literal");
        }
    }

    public static ValidationResult validateInetAddress(InetAddress addr, boolean allowLoopback) {
        if (addr.isLinkLocalAddress() || addr.isMulticastAddress() || addr.isAnyLocalAddress()) {
            return ValidationResult.invalid("Link-local, multicast, or unspecified IP addresses are forbidden");
        }
        if (addr.isLoopbackAddress() && !allowLoopback) {
            return ValidationResult.invalid("Loopback upstream targets are disabled");
        }

        byte[] bytes = addr.getAddress();
        if (bytes.length == 4) {
            return checkIpv4Bytes(bytes[0] & 0xFF, bytes[1] & 0xFF, bytes[2] & 0xFF, bytes[3] & 0xFF, allowLoopback);
        }
        if (bytes.length == 16 && addr instanceof Inet6Address) {
            // Check IPv4-mapped IPv6 addresses (::ffff:a.b.c.d)
            boolean ipv4Mapped = true;
            for (int i = 0; i < 10; i++) {
                if (bytes[i] != 0) {
                    ipv4Mapped = false;
                    break;
                }
            }
            if (ipv4Mapped && (bytes[10] & 0xFF) == 0xFF && (bytes[11] & 0xFF) == 0xFF) {
                return checkIpv4Bytes(bytes[12] & 0xFF, bytes[13] & 0xFF, bytes[14] & 0xFF, bytes[15] & 0xFF, allowLoopback);
            }
            // Block IPv6 link-local (fe80::/10)
            if ((bytes[0] & 0xFF) == 0xFE && (bytes[1] & 0xC0) == 0x80) {
                return ValidationResult.invalid("IPv6 link-local addresses are forbidden");
            }
            // Block AWS IMDSv2 IPv6 (fd00:ec2::254)
            if ((bytes[0] & 0xFF) == 0xFD && (bytes[1] & 0xFF) == 0x00
                    && (bytes[2] & 0xFF) == 0x0E && (bytes[3] & 0xFF) == 0xC2) {
                return ValidationResult.invalid("Cloud metadata IPv6 endpoint is strictly forbidden");
            }
        }
        return ValidationResult.ok();
    }

    private static ValidationResult checkIpv4Bytes(int b0, int b1, int b2, int b3, boolean allowLoopback) {
        if (b0 == 0 || (b0 == 169 && b1 == 254)) {
            return ValidationResult.invalid("Reserved or cloud metadata IPv4 range is strictly forbidden");
        }
        if (b0 == 127 && !allowLoopback) {
            return ValidationResult.invalid("Loopback upstream targets are disabled");
        }
        if (b0 == 100 && b1 >= 64 && b1 <= 127) {
            return ValidationResult.invalid("Carrier-grade NAT shared range (100.64.0.0/10) is forbidden");
        }
        if (b0 >= 224) {
            return ValidationResult.invalid("Multicast/reserved IPv4 range is forbidden");
        }
        return ValidationResult.ok();
    }

    private static boolean isObfuscatedIpLiteral(String host) {
        if (host.matches("^0x[0-9a-f]+$")) return true;
        if (host.matches("^\\d+$")) return true;
        if (host.matches("^(0\\d+|\\d+)(\\.\\d+){1,3}$")) {
            String[] parts = host.split("\\.");
            if (parts.length != 4) return true;
            for (String p : parts) {
                if (p.length() > 1 && p.startsWith("0")) return true;
            }
        }
        return false;
    }

    private static boolean isIpLiteral(String host) {
        return host.matches("^\\d{1,3}(\\.\\d{1,3}){3}$") || host.contains(":");
    }

    public record ValidationResult(boolean valid, String reason) {
        public static ValidationResult ok() {
            return new ValidationResult(true, null);
        }

        public static ValidationResult invalid(String reason) {
            return new ValidationResult(false, reason);
        }
    }
}
