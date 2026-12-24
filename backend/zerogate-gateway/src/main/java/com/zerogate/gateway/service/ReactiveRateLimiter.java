package com.zerogate.gateway.service;

import com.zerogate.common.ZeroGateConstants;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;

import java.time.Instant;
import java.util.List;

/**
 * Distributed Redis Token Bucket rate limiter using an atomic Lua script.
 * Implements an explicit fail-closed policy when Redis is unavailable.
 */
@Service
public class ReactiveRateLimiter {

    private static final Logger log = LoggerFactory.getLogger(ReactiveRateLimiter.class);

    // Atomic Token Bucket Lua script:
    // KEYS[1] = bucket hash key
    // ARGV[1] = refill_rate (tokens per second)
    // ARGV[2] = capacity (burst capacity)
    // ARGV[3] = now_ms
    // ARGV[4] = requested tokens (1)
    // ARGV[5] = ttl_seconds
    // Returns: {allowed (1|0), remaining_tokens, retry_after_seconds}
    private static final String TOKEN_BUCKET_LUA = """
            local key = KEYS[1]
            local rate = tonumber(ARGV[1])
            local capacity = tonumber(ARGV[2])
            local now = tonumber(ARGV[3])
            local requested = tonumber(ARGV[4])
            local ttl = tonumber(ARGV[5])

            local bucket = redis.call('HMGET', key, 'tokens', 'ts')
            local tokens = tonumber(bucket[1])
            local last_ts = tonumber(bucket[2])

            if tokens == nil or last_ts == nil then
                tokens = capacity
                last_ts = now
            else
                local elapsed = math.max(0, (now - last_ts) / 1000.0)
                tokens = math.min(capacity, tokens + (elapsed * rate))
                last_ts = now
            end

            local allowed = 0
            local retry_after = 0
            if tokens >= requested then
                tokens = tokens - requested
                allowed = 1
            else
                local deficit = requested - tokens
                retry_after = math.ceil(deficit / rate)
            end

            redis.call('HMSET', key, 'tokens', tostring(tokens), 'ts', tostring(last_ts))
            redis.call('EXPIRE', key, ttl)
            return {allowed, math.floor(tokens), retry_after}
            """;

    private final ReactiveStringRedisTemplate redisTemplate;
    private final DefaultRedisScript<List> script;
    private final boolean failClosed;

    public record RateLimitResult(boolean allowed, boolean unavailable, int limit, int remaining, long retryAfterSeconds) {}

    public ReactiveRateLimiter(
            ReactiveStringRedisTemplate redisTemplate,
            @Value("${zerogate.security.rate-limit-fail-closed:true}") boolean failClosed
    ) {
        this.redisTemplate = redisTemplate;
        this.failClosed = failClosed;
        this.script = new DefaultRedisScript<>();
        this.script.setScriptText(TOKEN_BUCKET_LUA);
        this.script.setResultType(List.class);
    }

    public Mono<RateLimitResult> checkLimit(String scopeKey, int requestsPerWindow, int windowSeconds, int burstCapacity) {
        int safeWindow = Math.max(windowSeconds, 1);
        int safeReqs = Math.max(requestsPerWindow, 1);
        int safeBurst = Math.max(burstCapacity, safeReqs);
        double rate = (double) safeReqs / (double) safeWindow;
        long ttl = Math.max(safeWindow * 2L, 60L);
        String key = ZeroGateConstants.REDIS_RL_PREFIX + scopeKey;

        return redisTemplate.execute(
                        script,
                        List.of(key),
                        List.of(
                                String.valueOf(rate),
                                String.valueOf(safeBurst),
                                String.valueOf(Instant.now().toEpochMilli()),
                                "1",
                                String.valueOf(ttl)
                        )
                )
                .next()
                .map(res -> {
                    long allowed = toLong(res.get(0));
                    long remaining = toLong(res.get(1));
                    long retryAfter = toLong(res.get(2));
                    return new RateLimitResult(allowed == 1L, false, safeReqs, (int) remaining, retryAfter);
                })
                .switchIfEmpty(Mono.fromSupplier(() -> {
                    log.error("Redis rate limiter returned empty response (failClosed={})", failClosed);
                    return failClosed
                            ? new RateLimitResult(false, true, safeReqs, 0, 5)
                            : new RateLimitResult(true, false, safeReqs, safeReqs, 0);
                }))
                .onErrorResume(ex -> {
                    log.error("Redis rate limiter error on key {} (failClosed={}): {}", key, failClosed, ex.getClass().getSimpleName());
                    if (failClosed) {
                        return Mono.just(new RateLimitResult(false, true, safeReqs, 0, 5));
                    }
                    return Mono.just(new RateLimitResult(true, false, safeReqs, safeReqs, 0));
                });
    }

    private static long toLong(Object val) {
        if (val instanceof Number n) return n.longValue();
        return Long.parseLong(String.valueOf(val));
    }
}
