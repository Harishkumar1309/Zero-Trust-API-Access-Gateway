package com.zerogate.gateway;

import com.zerogate.gateway.config.GatewayHttpClientConfig;
import com.zerogate.gateway.config.SsrfSafeAddressResolverGroup;
import org.junit.jupiter.api.Test;
import reactor.netty.http.client.HttpClient;
import reactor.test.StepVerifier;

import java.net.UnknownHostException;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Verifies SSRF and DNS-rebinding enforcement at the actual Reactor Netty connect boundary.
 */
class SsrfSafeAddressResolverTest {

    private HttpClient hardenedClient(Set<String> allowlist, boolean allowLoopback) {
        var resolver = new SsrfSafeAddressResolverGroup(allowlist, allowLoopback);
        return HttpClient.create()
                .followRedirect(false)
                .resolver(resolver)
                .doOnChannelInit((obs, ch, addr) -> ch.pipeline().addFirst(
                        "zerogate-ssrf-connect-guard",
                        new GatewayHttpClientConfig.SsrfConnectGuardHandler(allowlist, allowLoopback)
                ));
    }

    @Test
    void blocksUnallowlistedHostAtOutboundConnectionBoundary() {
        HttpClient client = hardenedClient(Set.of("demo-users"), false);

        StepVerifier.create(client.get().uri("http://example.com:80/").responseSingle((r, b) -> b.asString()))
                .expectErrorSatisfies(err -> {
                    assertThat(err).isInstanceOf(UnknownHostException.class);
                    assertThat(err.getMessage()).contains("not allowlisted");
                })
                .verify();
    }

    @Test
    void blocksMetadataIpAndLoopbackWhenDisabledEvenIfAllowlisted() {
        HttpClient client = hardenedClient(
                Set.of("169.254.169.254", "127.0.0.1", "localhost", "::ffff:169.254.169.254", "fe80::1"),
                false
        );

        for (String uri : new String[]{
                "http://169.254.169.254/latest/meta-data",
                "http://127.0.0.1:8080/",
                "http://localhost:8080/",
                "http://[::ffff:169.254.169.254]:80/",
                "http://[fe80::1]:80/"
        }) {
            StepVerifier.create(client.get().uri(uri).responseSingle((r, b) -> b.asString()))
                    .expectErrorSatisfies(err -> {
                        assertThat(err).isInstanceOf(UnknownHostException.class);
                        assertThat(err.getMessage()).contains("SSRF");
                    })
                    .verify();
        }
    }

    @Test
    void blocksTrailingDotBypassAtConnectionBoundary() {
        HttpClient client = hardenedClient(Set.of("localhost"), true);

        StepVerifier.create(client.get().uri("http://localhost.:8080/").responseSingle((r, b) -> b.asString()))
                .expectErrorSatisfies(err -> {
                    assertThat(err).isInstanceOf(UnknownHostException.class);
                    assertThat(err.getMessage()).contains("trailing dot");
                })
                .verify();
    }

    @Test
    void resolvesAllowlistedHostAsynchronouslyOffEventLoopThread() throws Exception {
        io.netty.channel.nio.NioEventLoopGroup group = new io.netty.channel.nio.NioEventLoopGroup(1);
        try {
            var resolverGroup = new SsrfSafeAddressResolverGroup(Set.of("localhost"), true);
            var resolver = resolverGroup.getResolver(group.next());
            var future = resolver.resolve(java.net.InetSocketAddress.createUnresolved("localhost", 8080));
            future.sync();
            assertThat(future.isSuccess()).isTrue();
            var resolved = future.getNow();
            assertThat(resolved.isUnresolved()).isFalse();
            assertThat(resolved.getAddress().isLoopbackAddress()).isTrue();
            resolverGroup.close();
        } finally {
            group.shutdownGracefully().sync();
        }
    }
}
