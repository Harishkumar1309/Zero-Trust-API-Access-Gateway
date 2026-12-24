package com.zerogate.gateway.service;

import com.zerogate.common.ZeroGateConstants;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Reactive rule-based threat detection engine backed by Redis atomic Lua counters.
 *
 * Security guarantees:
 * 1. Counter increment and TTL assignment/repair execute atomically inside Redis Lua,
 *    preventing permanent counter keys if a process crashes between commands.
 * 2. Temporary-block lookup fails closed by default when Redis is unavailable.
 */
@Service
public class ReactiveThreatDetector {

    private static final Logger log = LoggerFactory.getLogger(ReactiveThreatDetector.class);

    public static final String ATOMIC_INCR_EXPIRE_LUA = """
            local count = redis.call('INCR', KEYS[1])
            local ttl = redis.call('TTL', KEYS[1])
            if count == 1 or ttl < 0 then
                redis.call('EXPIRE', KEYS[1], tonumber(ARGV[1]))
            end
            return count
            """;

    private final ReactiveStringRedisTemplate redisTemplate;
    private final ReactiveAuditPublisher auditPublisher;
    private final DefaultRedisScript<Long> incrExpireScript;
    private final int authFailAlert;
    private final int authFailBlock;
    private final int authzDenyAlert;
    private final int volumeAlert;
    private final Duration window;
    private final Duration tempBlockDuration;
    private final boolean failClosedOnBlockLookup;

    public ReactiveThreatDetector(
            ReactiveStringRedisTemplate redisTemplate,
            ReactiveAuditPublisher auditPublisher,
            int authFailAlert,
            int authFailBlock,
            int authzDenyAlert,
            int volumeAlert,
            int windowSeconds,
            int tempBlockSeconds
    ) {
        this(redisTemplate, auditPublisher, authFailAlert, authFailBlock, authzDenyAlert,
                volumeAlert, windowSeconds, tempBlockSeconds, true);
    }

    @Autowired
    public ReactiveThreatDetector(
            ReactiveStringRedisTemplate redisTemplate,
            ReactiveAuditPublisher auditPublisher,
            @Value("${zerogate.threat.auth-failure-alert-threshold:5}") int authFailAlert,
            @Value("${zerogate.threat.auth-failure-block-threshold:10}") int authFailBlock,
            @Value("${zerogate.threat.authz-deny-alert-threshold:8}") int authzDenyAlert,
            @Value("${zerogate.threat.volume-alert-threshold:120}") int volumeAlert,
            @Value("${zerogate.threat.window-seconds:60}") int windowSeconds,
            @Value("${zerogate.threat.temp-block-seconds:900}") int tempBlockSeconds,
            @Value("${zerogate.threat.temp-block-fail-closed:true}") boolean failClosedOnBlockLookup
    ) {
        this.redisTemplate = redisTemplate;
        this.auditPublisher = auditPublisher;
        this.authFailAlert = authFailAlert;
        this.authFailBlock = authFailBlock;
        this.authzDenyAlert = authzDenyAlert;
        this.volumeAlert = volumeAlert;
        this.window = Duration.ofSeconds(Math.max(windowSeconds, 1));
        this.tempBlockDuration = Duration.ofSeconds(Math.max(tempBlockSeconds, 1));
        this.failClosedOnBlockLookup = failClosedOnBlockLookup;
        this.incrExpireScript = new DefaultRedisScript<>();
        this.incrExpireScript.setScriptText(ATOMIC_INCR_EXPIRE_LUA);
        this.incrExpireScript.setResultType(Long.class);
    }

    public record TempBlockCheck(boolean blocked, boolean unavailable) {}

    public Mono<TempBlockCheck> checkTempBlock(String sourceIp) {
        if (sourceIp == null || sourceIp.isBlank()) {
            return Mono.just(new TempBlockCheck(false, false));
        }
        return redisTemplate.hasKey(ZeroGateConstants.REDIS_TEMP_BLOCK_PREFIX + sourceIp)
                .map(blocked -> new TempBlockCheck(Boolean.TRUE.equals(blocked), false))
                .onErrorResume(ex -> {
                    log.warn("Redis temp-block lookup failed (failClosed={}): {}",
                            failClosedOnBlockLookup, ex.getMessage());
                    return Mono.just(new TempBlockCheck(failClosedOnBlockLookup, true));
                });
    }

    public Mono<Boolean> isTempBlocked(String sourceIp) {
        return checkTempBlock(sourceIp).map(TempBlockCheck::blocked);
    }

    public Mono<Void> recordAuthFailure(UUID tenantId, String correlationId, String sourceIp, String path, String method, String reason) {
        return incrementCounter("authfail:" + sourceIp)
                .flatMap(count -> {
                    if (count >= authFailBlock) {
                        return redisTemplate.opsForValue()
                                .set(ZeroGateConstants.REDIS_TEMP_BLOCK_PREFIX + sourceIp, reason, tempBlockDuration)
                                .then(auditPublisher.publish(tenantId, null, correlationId,
                                        "THREAT_REPEATED_AUTH_FAILURE", path, method,
                                        ZeroGateConstants.DECISION_BLOCKED,
                                        "Temporary IP block applied after " + count + " auth failures",
                                        sourceIp, Map.of("severity", "CRITICAL", "responseAction", "TEMPORARY_BLOCK", "count", count))).then();
                    } else if (count == authFailAlert) {
                        return auditPublisher.publish(tenantId, null, correlationId,
                                "THREAT_REPEATED_AUTH_FAILURE", path, method,
                                ZeroGateConstants.DECISION_WARNING,
                                "Detected " + count + " repeated authentication failures",
                                sourceIp, Map.of("severity", "HIGH", "responseAction", "ALERT", "count", count)).then();
                    }
                    return Mono.empty();
                })
                .onErrorResume(ex -> {
                    log.debug("Threat counter error: {}", ex.getMessage());
                    return Mono.empty();
                });
    }

    public Mono<Void> recordInvalidApiKey(UUID tenantId, String correlationId, String sourceIp, String path, String method) {
        return incrementCounter("badkey:" + sourceIp)
                .flatMap(count -> {
                    if (count == authFailAlert) {
                        return auditPublisher.publish(tenantId, null, correlationId,
                                "THREAT_INVALID_API_KEY", path, method,
                                ZeroGateConstants.DECISION_WARNING,
                                "Repeated invalid API key attempts (" + count + " in window)",
                                sourceIp, Map.of("severity", "HIGH", "responseAction", "ALERT", "count", count)).then();
                    }
                    return Mono.empty();
                })
                .onErrorResume(ex -> Mono.empty());
    }

    public Mono<Void> recordAuthzDeny(UUID tenantId, UUID clientId, String correlationId, String sourceIp, String path, String method) {
        return incrementCounter("authzdeny:" + sourceIp)
                .flatMap(count -> {
                    if (count == authzDenyAlert) {
                        return auditPublisher.publish(tenantId, clientId, correlationId,
                                "THREAT_REPEATED_AUTHZ_DENY", path, method,
                                ZeroGateConstants.DECISION_WARNING,
                                "Repeated authorization denials (" + count + " in window)",
                                sourceIp, Map.of("severity", "MEDIUM", "responseAction", "ALERT", "count", count)).then();
                    }
                    return Mono.empty();
                })
                .onErrorResume(ex -> Mono.empty());
    }

    public Mono<Void> recordRequestVolume(UUID tenantId, UUID clientId, String correlationId, String sourceIp, String path, String method) {
        return incrementCounter("vol:" + sourceIp)
                .flatMap(count -> {
                    if (count == volumeAlert) {
                        return auditPublisher.publish(tenantId, clientId, correlationId,
                                "THREAT_HIGH_VOLUME", path, method,
                                ZeroGateConstants.DECISION_WARNING,
                                "Abnormal request volume detected (" + count + " requests in window)",
                                sourceIp, Map.of("severity", "MEDIUM", "responseAction", "ALERT", "count", count)).then();
                    }
                    return Mono.empty();
                })
                .onErrorResume(ex -> Mono.empty());
    }

    private Mono<Long> incrementCounter(String suffix) {
        String key = ZeroGateConstants.REDIS_THREAT_PREFIX + suffix;
        return redisTemplate.execute(
                        incrExpireScript,
                        List.of(key),
                        List.of(String.valueOf(window.toSeconds()))
                )
                .next();
    }
}
