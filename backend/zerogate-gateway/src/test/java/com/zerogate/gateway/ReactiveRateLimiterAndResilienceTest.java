package com.zerogate.gateway;

import com.zerogate.common.CryptoUtils;
import com.zerogate.common.ZeroGateConstants;
import com.zerogate.common.policy.PolicyDocument;
import com.zerogate.common.policy.PolicySnapshot;
import com.zerogate.common.snapshot.GatewaySnapshot;
import com.zerogate.gateway.filter.ZeroTrustGatewayFilter;
import com.zerogate.gateway.service.ReactiveAuditPublisher;
import com.zerogate.gateway.service.ReactiveJwtVerifier;
import com.zerogate.gateway.service.ReactiveRateLimiter;
import com.zerogate.gateway.service.ReactiveThreatDetector;
import com.zerogate.gateway.service.SnapshotStoreService;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.RedisSystemException;
import org.springframework.data.redis.connection.stream.StringRecord;
import org.springframework.data.redis.core.ReactiveStreamOperations;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import org.springframework.data.redis.core.ReactiveValueOperations;
import org.springframework.data.redis.core.script.RedisScript;
import org.springframework.data.redis.listener.ReactiveRedisMessageListenerContainer;
import org.springframework.http.HttpStatus;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;
import tools.jackson.databind.json.JsonMapper;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class ReactiveRateLimiterAndResilienceTest {

    private static final UUID TENANT_A = UUID.randomUUID();
    private static final String REDIS_OOM_MSG =
            "OOM command not allowed when used memory > 'maxmemory' on redis://10.0.0.99:6379";

    @Test
    @SuppressWarnings("unchecked")
    void failsClosedOnRedisOomWriteErrorWithoutBypassingRateLimit() {
        ReactiveStringRedisTemplate redis = mock(ReactiveStringRedisTemplate.class);
        when(redis.execute(any(RedisScript.class), anyList(), anyList()))
                .thenReturn(Flux.error(new RedisSystemException(REDIS_OOM_MSG, new RuntimeException("ERR OOM"))));

        ReactiveRateLimiter limiter = new ReactiveRateLimiter(redis, true);

        StepVerifier.create(limiter.checkLimit("t:" + TENANT_A, 60, 60, 60))
                .assertNext(res -> {
                    assertThat(res.allowed()).isFalse();
                    assertThat(res.unavailable()).isTrue();
                    assertThat(res.remaining()).isZero();
                    assertThat(res.retryAfterSeconds()).isEqualTo(5L);
                })
                .verifyComplete();
    }

    @Test
    @SuppressWarnings("unchecked")
    void failsClosedWhenRedisReturnsEmptyReply() {
        ReactiveStringRedisTemplate redis = mock(ReactiveStringRedisTemplate.class);
        when(redis.execute(any(RedisScript.class), anyList(), anyList()))
                .thenReturn(Flux.empty());

        ReactiveRateLimiter limiter = new ReactiveRateLimiter(redis, true);

        StepVerifier.create(limiter.checkLimit("t:" + TENANT_A, 60, 60, 60))
                .assertNext(res -> {
                    assertThat(res.allowed()).isFalse();
                    assertThat(res.unavailable()).isTrue();
                    assertThat(res.remaining()).isZero();
                })
                .verifyComplete();
    }

    @Test
    @SuppressWarnings("unchecked")
    void gatewayReturnsSafe503WithoutLeakingRedisOomExceptionDetails() {
        ReactiveStringRedisTemplate redis = mock(ReactiveStringRedisTemplate.class);
        when(redis.execute(any(RedisScript.class), anyList(), anyList()))
                .thenReturn(Flux.error(new RedisSystemException(REDIS_OOM_MSG, new RuntimeException("ERR OOM"))));

        ReactiveRateLimiter realLimiter = new ReactiveRateLimiter(redis, true);
        CryptoUtils.GeneratedApiKey gen = CryptoUtils.generateApiKey();

        var route = new GatewaySnapshot.RouteSnapshot(UUID.randomUUID(), TENANT_A, "acme",
                "users", "/gateway/users/**", "http://demo-users:8091", List.of("GET"), true);
        var key = new GatewaySnapshot.ApiKeySnapshot(UUID.randomUUID(), UUID.randomUUID(), TENANT_A, "acme",
                "web", gen.prefix(), gen.keyHash(), "ACTIVE", "ACTIVE", "ACTIVE", null);
        var policy = new PolicySnapshot(UUID.randomUUID(), TENANT_A, "Allow", 100, "ALLOW", true, 1,
                new PolicyDocument(new PolicyDocument.Conditions("/gateway/users/**", List.of("GET"), List.of(), List.of(), false, null, Map.of()), null));
        GatewaySnapshot snap = new GatewaySnapshot(1, Instant.now(), null, null, null,
                List.of(route), List.of(policy), List.of(key), List.of(), List.of());

        SnapshotStoreService store = mock(SnapshotStoreService.class);
        when(store.getSnapshot()).thenReturn(snap);
        ReactiveThreatDetector threat = mock(ReactiveThreatDetector.class);
        when(threat.checkTempBlock(anyString()))
                .thenReturn(Mono.just(new ReactiveThreatDetector.TempBlockCheck(false, false)));
        when(threat.recordRequestVolume(any(), any(), any(), any(), any(), any())).thenReturn(Mono.empty());
        ReactiveAuditPublisher audit = mock(ReactiveAuditPublisher.class);
        when(audit.publish(any(), any(), any(), any(), any(), any(), any(), any(), any(), any())).thenReturn(Mono.empty());

        SimpleMeterRegistry meters = new SimpleMeterRegistry();
        ZeroTrustGatewayFilter filter = new ZeroTrustGatewayFilter(
                store, new ReactiveJwtVerifier(), realLimiter, threat, audit,
                JsonMapper.builder().build(), meters,
                "demo-users,demo-orders", false, 60, 60, 60
        );

        var exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("/gateway/users/api/v1/users")
                        .header(ZeroGateConstants.HEADER_API_KEY, gen.plainKey())
                        .build()
        );
        StepVerifier.create(filter.filter(exchange, e -> Mono.empty())).verifyComplete();

        assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.SERVICE_UNAVAILABLE);
        assertThat(exchange.getResponse().getHeaders().getFirst(ZeroGateConstants.HEADER_DECISION))
                .isEqualTo(ZeroGateConstants.DECISION_BLOCKED);

        String body = exchange.getResponse().getBodyAsString().block();
        assertThat(body).contains("RATE_LIMITER_UNAVAILABLE");
        assertThat(body).doesNotContain("OOM")
                .doesNotContain("maxmemory")
                .doesNotContain("10.0.0.99")
                .doesNotContain("6379")
                .doesNotContain("RedisSystemException");
        assertThat(meters.counter("zerogate.gateway.decisions",
                "decision", "BLOCKED", "outcome", "rate_limiter_unavailable").count()).isEqualTo(1.0);
    }

    @Test
    @SuppressWarnings("unchecked")
    void auditEnqueueAndSnapshotRefreshHandleRedisOomWithoutCrashingOrWipingState() throws Exception {
        var jsonMapper = JsonMapper.builder().build();

        // 1. Audit stream write failure (disposable async enqueue) completes empty without throwing
        ReactiveStringRedisTemplate auditRedis = mock(ReactiveStringRedisTemplate.class);
        ReactiveStreamOperations<String, Object, Object> streamOps = mock(ReactiveStreamOperations.class);
        when(auditRedis.opsForStream()).thenReturn(streamOps);
        when(streamOps.add(any(StringRecord.class)))
                .thenReturn(Mono.error(new RedisSystemException(REDIS_OOM_MSG, new RuntimeException("ERR OOM"))));

        ReactiveAuditPublisher publisher = new ReactiveAuditPublisher(auditRedis, jsonMapper);
        StepVerifier.create(publisher.publish(TENANT_A, null, "corr-1", "AUTHZ_ALLOW",
                        "/gateway/users/api/v1/users", "GET", "ALLOW", "ok", "198.51.100.1", Map.of()))
                .verifyComplete();

        // 2. SnapshotStoreService keeps last valid immutable snapshot when Redis errors
        ReactiveStringRedisTemplate snapRedis = mock(ReactiveStringRedisTemplate.class);
        ReactiveValueOperations<String, String> valueOps = mock(ReactiveValueOperations.class);
        when(snapRedis.opsForValue()).thenReturn(valueOps);
        GatewaySnapshot valid = new GatewaySnapshot(42L, Instant.now(), null, "iss", "aud",
                List.of(), List.of(), List.of(), List.of(), List.of());
        String validJson = jsonMapper.writeValueAsString(valid);
        when(valueOps.get(ZeroGateConstants.REDIS_SNAPSHOT_KEY))
                .thenReturn(Mono.just(validJson))
                .thenReturn(Mono.error(new RedisSystemException(REDIS_OOM_MSG, new RuntimeException("ERR OOM"))));

        SnapshotStoreService store = new SnapshotStoreService(
                snapRedis, mock(ReactiveRedisMessageListenerContainer.class), jsonMapper, new ReactiveJwtVerifier()
        );
        StepVerifier.create(store.refreshSnapshot()).verifyComplete();
        assertThat(store.getSnapshot().version()).isEqualTo(42L);

        StepVerifier.create(store.refreshSnapshot()).verifyComplete();
        assertThat(store.getSnapshot().version()).isEqualTo(42L);
    }
}
