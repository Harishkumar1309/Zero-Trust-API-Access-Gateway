package com.zerogate.gateway.service;

import tools.jackson.databind.ObjectMapper;
import com.zerogate.common.ZeroGateConstants;
import com.zerogate.common.snapshot.GatewaySnapshot;
import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import org.springframework.data.redis.listener.ChannelTopic;
import org.springframework.data.redis.listener.ReactiveRedisMessageListenerContainer;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;

import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Maintains the latest immutable GatewaySnapshot in memory synced reactively
 * from Redis + Pub/Sub notifications. Zero blocking database access.
 */
@Service
public class SnapshotStoreService {

    private static final Logger log = LoggerFactory.getLogger(SnapshotStoreService.class);

    private final ReactiveStringRedisTemplate redisTemplate;
    private final ReactiveRedisMessageListenerContainer listenerContainer;
    private final ObjectMapper objectMapper;
    private final ReactiveJwtVerifier jwtVerifier;
    private final AtomicReference<GatewaySnapshot> currentSnapshot = new AtomicReference<>(
            new GatewaySnapshot(0, null, null, null, null, List.of(), List.of(), List.of(), List.of(), List.of())
    );

    public SnapshotStoreService(
            ReactiveStringRedisTemplate redisTemplate,
            ReactiveRedisMessageListenerContainer listenerContainer,
            ObjectMapper objectMapper,
            ReactiveJwtVerifier jwtVerifier
    ) {
        this.redisTemplate = redisTemplate;
        this.listenerContainer = listenerContainer;
        this.objectMapper = objectMapper;
        this.jwtVerifier = jwtVerifier;
    }

    @PostConstruct
    public void init() {
        refreshSnapshot().subscribe();
        listenerContainer.receive(ChannelTopic.of(ZeroGateConstants.REDIS_UPDATES_CHANNEL))
                .flatMap(msg -> {
                    log.debug("Received snapshot update signal v{}", msg.getMessage());
                    return refreshSnapshot();
                })
                .onErrorContinue((err, obj) -> log.warn("Pub/Sub update listener error: {}", err.getMessage()))
                .subscribe();
    }

    @Scheduled(fixedDelay = 15000, initialDelay = 5000)
    public void periodicRefresh() {
        refreshSnapshot().subscribe();
    }

    public Mono<Void> refreshSnapshot() {
        return redisTemplate.opsForValue().get(ZeroGateConstants.REDIS_SNAPSHOT_KEY)
                .flatMap(json -> {
                    try {
                        GatewaySnapshot snap = objectMapper.readValue(json, GatewaySnapshot.class);
                        GatewaySnapshot prev = currentSnapshot.get();
                        if (snap.version() >= prev.version()) {
                            currentSnapshot.set(snap);
                            jwtVerifier.updateKey(snap.jwtPublicKeyPem(), snap.jwtIssuer(), snap.jwtAudience());
                            log.debug("Loaded gateway snapshot v{} (routes={}, policies={}, keys={})",
                                    snap.version(), snap.routes().size(), snap.policies().size(), snap.apiKeys().size());
                        }
                    } catch (Exception ex) {
                        log.error("Failed to deserialize gateway snapshot: {}", ex.getMessage());
                    }
                    return Mono.<Void>empty();
                })
                .onErrorResume(ex -> {
                    log.warn("Redis snapshot refresh failed: {}", ex.getMessage());
                    return Mono.empty();
                });
    }

    public GatewaySnapshot getSnapshot() {
        return currentSnapshot.get();
    }
}
