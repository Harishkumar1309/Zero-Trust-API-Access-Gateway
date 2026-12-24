package com.zerogate.common;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class ClientIpResolverTest {

    private final ClientIpResolver resolver = new ClientIpResolver("127.0.0.1/32,::1/128,172.16.0.0/12,10.0.0.0/8");

    @Test
    void separatesClientsBehindTrustedReverseProxy() {
        String c1 = resolver.resolve("172.18.0.5", List.of("203.0.113.10"), null);
        String c2 = resolver.resolve("172.18.0.5", List.of("203.0.113.20"), null);
        assertThat(c1).isEqualTo("203.0.113.10");
        assertThat(c2).isEqualTo("203.0.113.20");
    }

    @Test
    void walksRightToLeftToDefeatSpoofedForwardedForPrefix() {
        // Attacker sent "X-Forwarded-For: 1.2.3.4", edge proxy appended real client 198.51.100.42,
        // internal gateway appended proxy 172.18.0.2
        String resolved = resolver.resolve("172.18.0.3", List.of("1.2.3.4, 198.51.100.42, 172.18.0.2"), null);
        assertThat(resolved).isEqualTo("198.51.100.42");
    }

    @Test
    void ignoresForwardedHeadersFromUntrustedDirectSender() {
        String resolved = resolver.resolve("198.51.100.99", List.of("203.0.113.1"), "203.0.113.2");
        assertThat(resolved).isEqualTo("198.51.100.99");
    }

    @Test
    void normalizesIpv6AddressesAndIgnoresMalformedHeaders() {
        assertThat(resolver.resolve("::1", List.of("[2001:db8::1]"), null)).isEqualTo("2001:db8:0:0:0:0:0:1");
        assertThat(resolver.resolve("172.18.0.5", List.of("not-an-ip"), "also-invalid")).isEqualTo("172.18.0.5");
        assertThat(resolver.resolve("172.18.0.5", List.of(), "203.0.113.77")).isEqualTo("203.0.113.77");
    }
}
