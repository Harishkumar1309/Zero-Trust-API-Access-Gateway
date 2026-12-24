package com.zerogate.common;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/**
 * Resolves the real client IP address safely behind reverse proxies.
 *
 * Security invariants:
 * 1. Forwarded headers (X-Forwarded-For / X-Real-IP) are IGNORED unless the
 *    immediate peer (remoteAddr) matches an explicitly configured trusted proxy CIDR.
 * 2. When trusted, X-Forwarded-For is walked right-to-left and stops at the first
 *    valid IP literal outside trustedProxyCidrs (preventing prefix spoofing).
 * 3. Only strict numeric IPv4/IPv6 literals are parsed (no DNS resolution).
 */
public final class ClientIpResolver {

    private final List<CidrBlock> trustedProxies;

    public ClientIpResolver(String trustedProxyCidrsCsv) {
        List<CidrBlock> parsed = new ArrayList<>();
        if (trustedProxyCidrsCsv != null && !trustedProxyCidrsCsv.isBlank()) {
            for (String token : trustedProxyCidrsCsv.split(",")) {
                String trimmed = token.trim();
                if (!trimmed.isEmpty()) {
                    CidrBlock block = CidrBlock.parse(trimmed);
                    if (block != null) {
                        parsed.add(block);
                    }
                }
            }
        }
        this.trustedProxies = List.copyOf(parsed);
    }

    public static ClientIpResolver defaultInternal() {
        return new ClientIpResolver("127.0.0.1/32,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16");
    }

    public static ClientIpResolver loopbackOnly() {
        return new ClientIpResolver("127.0.0.1/32,::1/128");
    }

    public String resolve(String remoteAddr, List<String> xForwardedForHeaders, String xRealIp) {
        String peer = normalizeIp(remoteAddr);
        if (peer == null) {
            return "unknown";
        }
        if (!isTrusted(peer)) {
            return peer;
        }

        // Walk X-Forwarded-For right-to-left; stop at the first untrusted hop
        if (xForwardedForHeaders != null && !xForwardedForHeaders.isEmpty()) {
            List<String> hops = new ArrayList<>();
            for (String header : xForwardedForHeaders) {
                if (header == null || header.isBlank()) continue;
                for (String part : header.split(",")) {
                    String candidate = normalizeIp(part);
                    if (candidate != null) {
                        hops.add(candidate);
                    }
                }
            }
            if (!hops.isEmpty()) {
                for (int i = hops.size() - 1; i >= 0; i--) {
                    String hop = hops.get(i);
                    if (!isTrusted(hop)) {
                        return hop;
                    }
                }
                return hops.get(0);
            }
        }

        String realIp = normalizeIp(xRealIp);
        if (realIp != null) {
            return realIp;
        }
        return peer;
    }

    public boolean isTrusted(String ipLiteral) {
        byte[] bytes = parseIpBytes(ipLiteral);
        if (bytes == null) return false;
        for (CidrBlock cidr : trustedProxies) {
            if (cidr.matches(bytes)) return true;
        }
        return false;
    }

    public static String normalizeIp(String raw) {
        if (raw == null) return null;
        String s = raw.trim();
        if (s.isEmpty() || s.length() > 64) return null;
        if (s.startsWith("[") && s.endsWith("]")) {
            s = s.substring(1, s.length() - 1);
        }
        // Strip optional zone ID from IPv6 literals
        int pct = s.indexOf('%');
        if (pct > 0) {
            s = s.substring(0, pct);
        }
        byte[] bytes = parseIpBytes(s);
        if (bytes == null) return null;
        try {
            return InetAddress.getByAddress(bytes).getHostAddress();
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * Parses strictly numeric IPv4 or IPv6 literals without triggering DNS lookup.
     */
    private static byte[] parseIpBytes(String s) {
        if (s == null || s.isEmpty()) return null;
        if (s.indexOf(':') >= 0) {
            if (!s.matches("^[0-9a-fA-F:.]+$")) return null;
            try {
                return InetAddress.getByName(s).getAddress();
            } catch (Exception e) {
                return null;
            }
        }
        if (!s.matches("^\\d{1,3}(\\.\\d{1,3}){3}$")) return null;
        String[] parts = s.split("\\.");
        byte[] out = new byte[4];
        for (int i = 0; i < 4; i++) {
            int val = Integer.parseInt(parts[i]);
            if (val < 0 || val > 255) return null;
            out[i] = (byte) val;
        }
        return out;
    }

    private record CidrBlock(byte[] network, int prefixLen) {
        static CidrBlock parse(String cidr) {
            String addrPart = cidr;
            int slash = cidr.indexOf('/');
            int prefix = -1;
            if (slash >= 0) {
                addrPart = cidr.substring(0, slash).trim();
                try {
                    prefix = Integer.parseInt(cidr.substring(slash + 1).trim());
                } catch (NumberFormatException e) {
                    return null;
                }
            }
            byte[] bytes = parseIpBytes(addrPart);
            if (bytes == null) return null;
            int maxBits = bytes.length * 8;
            if (prefix < 0) prefix = maxBits;
            if (prefix > maxBits) return null;
            return new CidrBlock(bytes, prefix);
        }

        boolean matches(byte[] candidate) {
            if (candidate.length != network.length) return false;
            int fullBytes = prefixLen / 8;
            int remBits = prefixLen % 8;
            for (int i = 0; i < fullBytes; i++) {
                if (candidate[i] != network[i]) return false;
            }
            if (remBits > 0) {
                int mask = (0xFF << (8 - remBits)) & 0xFF;
                return (candidate[fullBytes] & mask) == (network[fullBytes] & mask);
            }
            return true;
        }
    }
}
