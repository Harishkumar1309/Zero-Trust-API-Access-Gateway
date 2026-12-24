package com.zerogate.gateway;

import com.zerogate.gateway.service.ReactiveAuditPublisher;
import com.zerogate.gateway.service.ReactiveThreatDetector;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import org.springframework.data.redis.core.ReactiveValueOperations;
import org.springframework.data.redis.core.script.RedisScript;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import java.time.Duration;
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class ReactiveThreatDetectorTest {

    @Test
    @SuppressWarnings("unchecked")
    void usesAtomicLuaScriptForIncrementAndExpiryAndSetsBlockWithTtl() {
        ReactiveStringRedisTemplate redis = mock(ReactiveStringRedisTemplate.class);
        ReactiveValueOperations<String, String> valueOps = mock(ReactiveValueOperations.class);
        when(redis.opsForValue()).thenReturn(valueOps);
        when(valueOps.set(anyString(), anyString(), any(Duration.class))).thenReturn(Mono.just(true));

        // Simulate concurrent increments reaching alert (2) and block (3) thresholds
        when(redis.execute(any(RedisScript.class), anyList(), anyList()))
                .thenReturn(Flux.just(1L), Flux.just(2L), Flux.just(3L));

        ReactiveAuditPublisher audit = mock(ReactiveAuditPublisher.class);
        when(audit.publish(any(), any(), any(), any(), any(), any(), any(), any(), any(), any()))
                .thenReturn(Mono.empty());

        ReactiveThreatDetector detector = new ReactiveThreatDetector(
                redis, audit, 2, 3, 5, 100, 60, 900, true
        );

        UUID tid = UUID.randomUUID();
        StepVerifier.create(detector.recordAuthFailure(tid, "c1", "203.0.113.10", "/gateway/users", "GET", "bad"))
                .verifyComplete();
        StepVerifier.create(detector.recordAuthFailure(tid, "c2", "203.0.113.10", "/gateway/users", "GET", "bad"))
                .verifyComplete();
        StepVerifier.create(detector.recordAuthFailure(tid, "c3", "203.0.113.10", "/gateway/users", "GET", "bad"))
                .verifyComplete();

        assertThat(ReactiveThreatDetector.ATOMIC_INCR_EXPIRE_LUA)
                .contains("INCR")
                .contains("TTL")
                .contains("EXPIRE");

        // Never calls non-atomic increment() or separate expire()
        verify(valueOps, never()).increment(anyString());
        verify(redis, never()).expire(anyString(), any(Duration.class));
        verify(redis, times(3)).execute(any(RedisScript.class),
                eq(List.of("zerogate:threat:authfail:203.0.113.10")), eq(List.of("60")));
        verify(valueOps, times(1)).set(
                eq("zerogate:tempblock:203.0.113.10"), eq("bad"), eq(Duration.ofSeconds(900)));
    }

    @Test
    void failsClosedWhenRedisTempBlockLookupErrors() {
        ReactiveStringRedisTemplate redis = mock(ReactiveStringRedisTemplate.class);
        when(redis.hasKey(anyString()))
                .thenReturn(Mono.error(new RuntimeException("Redis connection lost")))
                .thenReturn(Mono.just(true))
                .thenReturn(Mono.just(false));

        ReactiveThreatDetector detector = new ReactiveThreatDetector(
                redis, mock(ReactiveAuditPublisher.class), 5, 10, 8, 120, 60, 900, true
        );

        // Redis outage -> unavailable=true, blocked=true (fail-closed)
        StepVerifier.create(detector.checkTempBlock("203.0.113.99"))
                .expectNext(new ReactiveThreatDetector.TempBlockCheck(true, true))
                .verifyComplete();

        // Genuine temporary block -> unavailable=false, blocked=true
        StepVerifier.create(detector.checkTempBlock("203.0.113.99"))
                .expectNext(new ReactiveThreatDetector.TempBlockCheck(true, false))
                .verifyComplete();

        // Redis recovered & IP not blocked -> unavailable=false, blocked=false
        StepVerifier.create(detector.checkTempBlock("203.0.113.99"))
                .expectNext(new ReactiveThreatDetector.TempBlockCheck(false, false))
                .verifyComplete();
    }
}
