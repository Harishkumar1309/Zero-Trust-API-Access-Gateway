package com.zerogate.gateway;

import tools.jackson.databind.json.JsonMapper;
import com.zerogate.common.CryptoUtils;
import com.zerogate.common.ZeroGateConstants;
import com.zerogate.common.policy.PolicyDocument;
import com.zerogate.common.policy.PolicySnapshot;
import com.zerogate.common.snapshot.GatewaySnapshot;
import com.zerogate.gateway.filter.ReactiveMetricsScrapeWebFilter;
import com.zerogate.gateway.filter.ZeroTrustGatewayFilter;
import com.zerogate.gateway.service.*;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.Test;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class ZeroTrustGatewayFilterTest {

    private static final UUID TENANT_A = UUID.randomUUID();
    private static final UUID TENANT_B = UUID.randomUUID();

    private ZeroTrustGatewayFilter buildFilter(GatewaySnapshot snapshot, ReactiveRateLimiter rl) {
        SnapshotStoreService store = mock(SnapshotStoreService.class);
        when(store.getSnapshot()).thenReturn(snapshot);
        ReactiveJwtVerifier verifier = new ReactiveJwtVerifier();
        ReactiveThreatDetector threat = mock(ReactiveThreatDetector.class);
        when(threat.checkTempBlock(anyString()))
                .thenReturn(Mono.just(new ReactiveThreatDetector.TempBlockCheck(false, false)));
        when(threat.recordAuthFailure(any(), any(), any(), any(), any(), any())).thenReturn(Mono.empty());
        when(threat.recordInvalidApiKey(any(), any(), any(), any(), any())).thenReturn(Mono.empty());
        when(threat.recordAuthzDeny(any(), any(), any(), any(), any(), any())).thenReturn(Mono.empty());
        when(threat.recordRequestVolume(any(), any(), any(), any(), any(), any())).thenReturn(Mono.empty());
        ReactiveAuditPublisher audit = mock(ReactiveAuditPublisher.class);
        when(audit.publish(any(), any(), any(), any(), any(), any(), any(), any(), any(), any())).thenReturn(Mono.empty());

        return new ZeroTrustGatewayFilter(
                store, verifier, rl, threat, audit,
                JsonMapper.builder().build(),
                new SimpleMeterRegistry(),
                "demo-users,demo-orders",
                false, 60, 60, 60
        );
    }

    @Test
    void blocksPathTraversalWithEncodedSeparators() {
        GatewaySnapshot snap = new GatewaySnapshot(1, Instant.now(), null, null, null,
                List.of(), List.of(), List.of(), List.of(), List.of());
        ReactiveRateLimiter rl = mock(ReactiveRateLimiter.class);
        ZeroTrustGatewayFilter filter = buildFilter(snap, rl);
        GatewayFilterChain chain = ex -> Mono.empty();

        var ex = MockServerWebExchange.from(
                MockServerHttpRequest.get("/gateway/users/..%2f..%2factuator/health").build()
        );
        StepVerifier.create(filter.filter(ex, chain)).verifyComplete();
        assertThat(ex.getResponse().getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
    }

    @Test
    void stripsUntrustedSpoofedHeadersAndReturns401() {
        var route = new GatewaySnapshot.RouteSnapshot(UUID.randomUUID(), TENANT_A, "acme",
                "users", "/gateway/users/**", "http://demo-users:8091", List.of("GET"), true);
        GatewaySnapshot snap = new GatewaySnapshot(1, Instant.now(), null, null, null,
                List.of(route), List.of(), List.of(), List.of(), List.of());
        ZeroTrustGatewayFilter filter = buildFilter(snap, mock(ReactiveRateLimiter.class));

        var ex = MockServerWebExchange.from(
                MockServerHttpRequest.get("/gateway/users/api/v1/users")
                        .header("X-User-Role", "PLATFORM_ADMIN")
                        .header("X-ZeroGate-Decision", "ALLOW")
                        .build()
        );
        StepVerifier.create(filter.filter(ex, e -> Mono.empty())).verifyComplete();
        assertThat(ex.getResponse().getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(ex.getResponse().getHeaders().getFirst("Content-Security-Policy")).contains("default-src 'none'");
        assertThat(ex.getResponse().getHeaders().getFirst("Cache-Control")).isEqualTo("no-store");
    }

    @Test
    void enforcesFailClosed503WhenRedisRateLimiterUnavailable() {
        CryptoUtils.GeneratedApiKey gen = CryptoUtils.generateApiKey();
        var route = new GatewaySnapshot.RouteSnapshot(UUID.randomUUID(), TENANT_A, "acme",
                "users", "/gateway/users/**", "http://demo-users:8091", List.of("GET"), true);
        var key = new GatewaySnapshot.ApiKeySnapshot(UUID.randomUUID(), UUID.randomUUID(), TENANT_A, "acme",
                "web", gen.prefix(), gen.keyHash(), "ACTIVE", "ACTIVE", "ACTIVE", null);
        var policy = new PolicySnapshot(UUID.randomUUID(), TENANT_A, "Allow", 100, "ALLOW", true, 1,
                new PolicyDocument(new PolicyDocument.Conditions("/gateway/users/**", List.of("GET"), List.of(), List.of(), false, null, Map.of()), null));
        GatewaySnapshot snap = new GatewaySnapshot(1, Instant.now(), null, null, null,
                List.of(route), List.of(policy), List.of(key), List.of(), List.of());

        ReactiveRateLimiter rl = mock(ReactiveRateLimiter.class);
        when(rl.checkLimit(anyString(), anyInt(), anyInt(), anyInt()))
                .thenReturn(Mono.just(new ReactiveRateLimiter.RateLimitResult(false, true, 60, 0, 5)));
        ZeroTrustGatewayFilter filter = buildFilter(snap, rl);

        var ex = MockServerWebExchange.from(
                MockServerHttpRequest.get("/gateway/users/api/v1/users")
                        .header(ZeroGateConstants.HEADER_API_KEY, gen.plainKey())
                        .build()
        );
        StepVerifier.create(filter.filter(ex, e -> Mono.empty())).verifyComplete();
        assertThat(ex.getResponse().getStatusCode()).isEqualTo(HttpStatus.SERVICE_UNAVAILABLE);
    }

    @Test
    void rejectsCrossTenantApiKeyWith403() {
        CryptoUtils.GeneratedApiKey gen = CryptoUtils.generateApiKey();
        var route = new GatewaySnapshot.RouteSnapshot(UUID.randomUUID(), TENANT_A, "acme",
                "users", "/gateway/users/**", "http://demo-users:8091", List.of("GET"), true);
        var foreignKey = new GatewaySnapshot.ApiKeySnapshot(UUID.randomUUID(), UUID.randomUUID(), TENANT_B, "globex",
                "bot", gen.prefix(), gen.keyHash(), "ACTIVE", "ACTIVE", "ACTIVE", null);
        GatewaySnapshot snap = new GatewaySnapshot(1, Instant.now(), null, null, null,
                List.of(route), List.of(), List.of(foreignKey), List.of(), List.of());

        ZeroTrustGatewayFilter filter = buildFilter(snap, mock(ReactiveRateLimiter.class));
        var ex = MockServerWebExchange.from(
                MockServerHttpRequest.get("/gateway/users/api/v1/users")
                        .header(ZeroGateConstants.HEADER_API_KEY, gen.plainKey())
                        .build()
        );
        StepVerifier.create(filter.filter(ex, e -> Mono.empty())).verifyComplete();
        assertThat(ex.getResponse().getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
    }

    @Test
    void metricsScrapeWebFilterEnforcesTokenWhenConfigured() {
        ReactiveMetricsScrapeWebFilter filter = new ReactiveMetricsScrapeWebFilter("super-secret-scrape-token");

        var unauthorized = MockServerWebExchange.from(MockServerHttpRequest.get("/actuator/prometheus").build());
        StepVerifier.create(filter.filter(unauthorized, e -> Mono.empty())).verifyComplete();
        assertThat(unauthorized.getResponse().getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);

        var authorized = MockServerWebExchange.from(
                MockServerHttpRequest.get("/actuator/prometheus")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer super-secret-scrape-token")
                        .build()
        );
        StepVerifier.create(filter.filter(authorized, e -> {
            e.getResponse().setStatusCode(HttpStatus.OK);
            return Mono.empty();
        })).verifyComplete();
        assertThat(authorized.getResponse().getStatusCode()).isEqualTo(HttpStatus.OK);
    }

    @Test
    void returns503OnRedisTempBlockOutageAnd403OnGenuineTempBlock() {
        var route = new GatewaySnapshot.RouteSnapshot(UUID.randomUUID(), TENANT_A, "acme",
                "users", "/gateway/users/**", "http://demo-users:8091", List.of("GET"), true);
        GatewaySnapshot snap = new GatewaySnapshot(1, Instant.now(), null, null, null,
                List.of(route), List.of(), List.of(), List.of(), List.of());

        SnapshotStoreService store = mock(SnapshotStoreService.class);
        when(store.getSnapshot()).thenReturn(snap);
        ReactiveAuditPublisher audit = mock(ReactiveAuditPublisher.class);
        when(audit.publish(any(), any(), any(), any(), any(), any(), any(), any(), any(), any())).thenReturn(Mono.empty());

        ReactiveThreatDetector threatOutage = mock(ReactiveThreatDetector.class);
        when(threatOutage.checkTempBlock(anyString()))
                .thenReturn(Mono.just(new ReactiveThreatDetector.TempBlockCheck(true, true)));
        var outageFilter = new ZeroTrustGatewayFilter(
                store, new ReactiveJwtVerifier(), mock(ReactiveRateLimiter.class), threatOutage, audit,
                JsonMapper.builder().build(), new SimpleMeterRegistry(),
                "demo-users,demo-orders", false, 60, 60, 60
        );
        var outageEx = MockServerWebExchange.from(MockServerHttpRequest.get("/gateway/users/api/v1/users").build());
        StepVerifier.create(outageFilter.filter(outageEx, e -> Mono.empty())).verifyComplete();
        assertThat(outageEx.getResponse().getStatusCode()).isEqualTo(HttpStatus.SERVICE_UNAVAILABLE);
        assertThat(outageEx.getResponse().getHeaders().getFirst("X-ZeroGate-Decision")).isEqualTo("BLOCKED");

        ReactiveThreatDetector threatBlocked = mock(ReactiveThreatDetector.class);
        when(threatBlocked.checkTempBlock(anyString()))
                .thenReturn(Mono.just(new ReactiveThreatDetector.TempBlockCheck(true, false)));
        var blockedFilter = new ZeroTrustGatewayFilter(
                store, new ReactiveJwtVerifier(), mock(ReactiveRateLimiter.class), threatBlocked, audit,
                JsonMapper.builder().build(), new SimpleMeterRegistry(),
                "demo-users,demo-orders", false, 60, 60, 60
        );
        var blockedEx = MockServerWebExchange.from(MockServerHttpRequest.get("/gateway/users/api/v1/users").build());
        StepVerifier.create(blockedFilter.filter(blockedEx, e -> Mono.empty())).verifyComplete();
        assertThat(blockedEx.getResponse().getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
    }

    @Test
    void propagatesValidatedCorrelationIdThroughReactiveContextAndUpstreamHeader() {
        GatewaySnapshot snap = new GatewaySnapshot(1, Instant.now(), null, null, null,
                List.of(), List.of(), List.of(), List.of(), List.of());
        ZeroTrustGatewayFilter filter = buildFilter(snap, mock(ReactiveRateLimiter.class));

        var capturedCtx = new java.util.concurrent.atomic.AtomicReference<String>();
        var capturedHeader = new java.util.concurrent.atomic.AtomicReference<String>();
        GatewayFilterChain chain = ex -> Mono.deferContextual(ctx -> {
            capturedCtx.set(ctx.getOrDefault(ZeroGateConstants.HEADER_CORRELATION_ID, null));
            capturedHeader.set(ex.getRequest().getHeaders().getFirst(ZeroGateConstants.HEADER_CORRELATION_ID));
            return Mono.empty();
        });

        // 1. Valid incoming correlation ID preserved
        var validEx = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/v1/tenants")
                        .header(ZeroGateConstants.HEADER_CORRELATION_ID, "corr-react-1234")
                        .build()
        );
        StepVerifier.create(filter.filter(validEx, chain)).verifyComplete();
        assertThat(capturedCtx.get()).isEqualTo("corr-react-1234");
        assertThat(capturedHeader.get()).isEqualTo("corr-react-1234");
        assertThat(validEx.getResponse().getHeaders().getFirst(ZeroGateConstants.HEADER_CORRELATION_ID))
                .isEqualTo("corr-react-1234");

        // 2. Malicious/oversized incoming correlation ID replaced with UUID
        var badEx = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/v1/tenants")
                        .header(ZeroGateConstants.HEADER_CORRELATION_ID, "bad".repeat(40))
                        .build()
        );
        StepVerifier.create(filter.filter(badEx, chain)).verifyComplete();
        assertThat(UUID.fromString(capturedCtx.get())).isNotNull();
        assertThat(capturedHeader.get()).isEqualTo(capturedCtx.get());
        assertThat(badEx.getResponse().getHeaders().getFirst(ZeroGateConstants.HEADER_CORRELATION_ID))
                .isEqualTo(capturedCtx.get());
    }

    @Test
    void httpClientCustomizerConfiguresConnectAndResponseTimeouts() {
        var cfg = new com.zerogate.gateway.config.GatewayHttpClientConfig();
        var customizer = cfg.ssrfSafeHttpClientCustomizer("demo-users", false, "http://management:8083", 3000, 12);
        var customized = customizer.customize(reactor.netty.http.client.HttpClient.create());
        assertThat((Object) customized.configuration().options().get(io.netty.channel.ChannelOption.CONNECT_TIMEOUT_MILLIS))
                .isEqualTo(3000);
        assertThat(customized.configuration().responseTimeout())
                .isEqualTo(java.time.Duration.ofSeconds(12));
        assertThat(customized.configuration().followRedirectPredicate()).isNull();
    }
}
