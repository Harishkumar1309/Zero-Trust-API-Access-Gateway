package com.zerogate.gateway.config;

import com.zerogate.common.SsrfValidator;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelOption;
import io.netty.channel.ChannelOutboundHandlerAdapter;
import io.netty.channel.ChannelPromise;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.cloud.gateway.config.HttpClientCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.time.Duration;
import java.util.Arrays;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Hardens the outbound Reactor Netty HTTP client used by Spring Cloud Gateway:
 * 1. Disables automatic HTTP redirect following (prevents 3xx SSRF redirects).
 * 2. Pins outbound DNS resolution through {@link SsrfSafeAddressResolverGroup} so
 *    hostnames cannot rebind between validation and TCP connect().
 * 3. Installs a Netty connect-boundary {@link ChannelOutboundHandlerAdapter} that
 *    validates every target {@link InetSocketAddress} — including pre-resolved IP
 *    literals (IPv4, IPv6, IPv4-mapped IPv6) — immediately before native connect().
 */
@Configuration
public class GatewayHttpClientConfig {

    @Bean
    public HttpClientCustomizer ssrfSafeHttpClientCustomizer(
            @Value("${zerogate.security.allowed-upstream-hosts:demo-users,demo-orders,localhost,127.0.0.1}") String allowedHostsCsv,
            @Value("${zerogate.security.allow-loopback-upstreams:true}") boolean allowLoopback,
            @Value("${MANAGEMENT_API_URI:http://localhost:8083}") String managementApiUri,
            @Value("${zerogate.http.connect-timeout-ms:5000}") int connectTimeoutMs,
            @Value("${zerogate.http.response-timeout-seconds:15}") long responseTimeoutSeconds
    ) {
        Set<String> allowed = Arrays.stream(allowedHostsCsv.split(","))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .map(s -> s.toLowerCase(Locale.ROOT))
                .collect(Collectors.toSet());

        // Ensure the gateway can always reach its configured management control plane
        try {
            String mgmtHost = URI.create(managementApiUri).getHost();
            if (mgmtHost != null && !mgmtHost.isBlank()) {
                allowed.add(mgmtHost.toLowerCase(Locale.ROOT));
            }
        } catch (IllegalArgumentException ignored) {}

        SsrfSafeAddressResolverGroup resolverGroup = new SsrfSafeAddressResolverGroup(allowed, allowLoopback);
        int safeConnectMs = Math.max(connectTimeoutMs, 500);
        Duration safeResponseTimeout = Duration.ofSeconds(Math.max(responseTimeoutSeconds, 1));

        return httpClient -> httpClient
                .option(ChannelOption.CONNECT_TIMEOUT_MILLIS, safeConnectMs)
                .responseTimeout(safeResponseTimeout)
                .followRedirect(false)
                .resolver(resolverGroup)
                .doOnChannelInit((obs, ch, remoteAddr) -> ch.pipeline().addFirst(
                        "zerogate-ssrf-connect-guard",
                        new SsrfConnectGuardHandler(allowed, allowLoopback)
                ))
                .compress(true);
    }

    /**
     * Final socket-layer guard executed immediately before Netty issues native connect0().
     * Blocks already-resolved IP literals (e.g. 169.254.169.254, [::ffff:169.254.169.254])
     * and re-verifies resolved InetAddresses against SsrfValidator.
     */
    public static class SsrfConnectGuardHandler extends ChannelOutboundHandlerAdapter {

        private final Set<String> allowedHosts;
        private final boolean allowLoopback;

        public SsrfConnectGuardHandler(Set<String> allowedHosts, boolean allowLoopback) {
            this.allowedHosts = allowedHosts.stream()
                    .map(h -> h.trim().toLowerCase(Locale.ROOT))
                    .collect(Collectors.toSet());
            this.allowLoopback = allowLoopback;
        }

        @Override
        public void connect(ChannelHandlerContext ctx, SocketAddress remoteAddress,
                            SocketAddress localAddress, ChannelPromise promise) throws Exception {
            if (remoteAddress instanceof InetSocketAddress isa) {
                String rawHost = isa.getHostString();
                String normalized = rawHost == null ? "" : rawHost.trim().toLowerCase(Locale.ROOT);
                if (normalized.startsWith("[") && normalized.endsWith("]")) {
                    normalized = normalized.substring(1, normalized.length() - 1);
                }
                if (normalized.endsWith(".")) {
                    promise.setFailure(new UnknownHostException("SSRF blocked at socket connect: trailing dot host '" + rawHost + "'"));
                    return;
                }
                if (!allowedHosts.contains(normalized) && (isa.getAddress() == null || !allowedHosts.contains(isa.getAddress().getHostAddress()))) {
                    promise.setFailure(new UnknownHostException("SSRF blocked at socket connect: host '" + normalized + "' is not allowlisted"));
                    return;
                }
                if (isa.getAddress() != null) {
                    SsrfValidator.ValidationResult check = SsrfValidator.validateInetAddress(isa.getAddress(), allowLoopback);
                    if (!check.valid()) {
                        promise.setFailure(new UnknownHostException(
                                "SSRF blocked at socket connect for '" + normalized + "': " + check.reason()
                        ));
                        return;
                    }
                }
            }
            super.connect(ctx, remoteAddress, localAddress, promise);
        }
    }
}
