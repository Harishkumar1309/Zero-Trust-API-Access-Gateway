package com.zerogate.management.gateway;

import tools.jackson.databind.ObjectMapper;
import com.zerogate.common.ZeroGateConstants;
import com.zerogate.common.policy.PolicySnapshot;
import com.zerogate.common.snapshot.GatewaySnapshot;
import com.zerogate.management.client.entity.ApiKeyEntity;
import com.zerogate.management.client.repository.ApiKeyRepository;
import com.zerogate.management.policy.entity.PolicyEntity;
import com.zerogate.management.policy.repository.PolicyRepository;
import com.zerogate.management.ratelimit.entity.RateLimitConfigEntity;
import com.zerogate.management.ratelimit.repository.RateLimitConfigRepository;
import com.zerogate.management.routing.entity.GatewayRouteEntity;
import com.zerogate.management.routing.repository.GatewayRouteRepository;
import com.zerogate.management.security.JwtTokenService;
import com.zerogate.management.threat.entity.BlockedIpEntity;
import com.zerogate.management.threat.repository.BlockedIpRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Publishes an atomic immutable control-plane snapshot into Redis and broadcasts
 * an invalidation signal on Redis Pub/Sub so every reactive gateway instance
 * picks up policy, route, API key, rate-limit, and IP-block changes with zero restart.
 */
@Service
public class SnapshotPublisherService {

    private static final Logger log = LoggerFactory.getLogger(SnapshotPublisherService.class);

    private final GatewayRouteRepository routeRepository;
    private final PolicyRepository policyRepository;
    private final ApiKeyRepository apiKeyRepository;
    private final RateLimitConfigRepository rateLimitRepository;
    private final BlockedIpRepository blockedIpRepository;
    private final JwtTokenService jwtTokenService;
    private final StringRedisTemplate redisTemplate;
    private final ObjectMapper objectMapper;
    private final AtomicLong versionCounter = new AtomicLong(System.currentTimeMillis());

    public SnapshotPublisherService(
            GatewayRouteRepository routeRepository,
            PolicyRepository policyRepository,
            ApiKeyRepository apiKeyRepository,
            RateLimitConfigRepository rateLimitRepository,
            BlockedIpRepository blockedIpRepository,
            JwtTokenService jwtTokenService,
            StringRedisTemplate redisTemplate,
            ObjectMapper objectMapper
    ) {
        this.routeRepository = routeRepository;
        this.policyRepository = policyRepository;
        this.apiKeyRepository = apiKeyRepository;
        this.rateLimitRepository = rateLimitRepository;
        this.blockedIpRepository = blockedIpRepository;
        this.jwtTokenService = jwtTokenService;
        this.redisTemplate = redisTemplate;
        this.objectMapper = objectMapper;
    }

    @Transactional(readOnly = true)
    public void publishSnapshot() {
        try {
            long version = versionCounter.incrementAndGet();
            List<GatewaySnapshot.RouteSnapshot> routes = routeRepository.findAllWithTenant().stream()
                    .map(this::toRouteSnapshot).toList();
            List<PolicySnapshot> policies = policyRepository.findAllWithTenant().stream()
                    .map(this::toPolicySnapshot).toList();
            List<GatewaySnapshot.ApiKeySnapshot> keys = apiKeyRepository.findAllActiveWithClientAndTenant().stream()
                    .map(this::toApiKeySnapshot).toList();
            List<GatewaySnapshot.RateLimitSnapshot> rateLimits = rateLimitRepository.findAllWithRelations().stream()
                    .map(this::toRateLimitSnapshot).toList();
            List<GatewaySnapshot.BlockedIpSnapshot> blockedIps = blockedIpRepository.findActive(Instant.now()).stream()
                    .map(this::toBlockedIpSnapshot).toList();

            GatewaySnapshot snapshot = new GatewaySnapshot(
                    version,
                    Instant.now(),
                    jwtTokenService.getPublicKeyPem(),
                    jwtTokenService.getIssuer(),
                    jwtTokenService.getAudience(),
                    routes,
                    policies,
                    keys,
                    rateLimits,
                    blockedIps
            );

            String json = objectMapper.writeValueAsString(snapshot);
            redisTemplate.opsForValue().set(ZeroGateConstants.REDIS_SNAPSHOT_KEY, json);
            redisTemplate.convertAndSend(ZeroGateConstants.REDIS_UPDATES_CHANNEL, String.valueOf(version));
            log.debug("Published gateway snapshot v{} (routes={}, policies={}, keys={}, rl={}, blockedIps={})",
                    version, routes.size(), policies.size(), keys.size(), rateLimits.size(), blockedIps.size());
        } catch (Exception ex) {
            log.warn("Failed to publish gateway snapshot to Redis: {}", ex.getMessage());
        }
    }

    @Scheduled(fixedDelayString = "${zerogate.snapshot.sync-interval-ms:30000}", initialDelay = 3000)
    public void scheduledSync() {
        publishSnapshot();
    }

    private GatewaySnapshot.RouteSnapshot toRouteSnapshot(GatewayRouteEntity r) {
        return new GatewaySnapshot.RouteSnapshot(
                r.getId(),
                r.getTenant().getId(),
                r.getTenant().getSlug(),
                r.getRouteName(),
                r.getPathPattern(),
                r.getTargetUri(),
                r.getAllowedMethods() == null ? List.of() : r.getAllowedMethods(),
                r.isEnabled()
        );
    }

    private PolicySnapshot toPolicySnapshot(PolicyEntity p) {
        return new PolicySnapshot(
                p.getId(),
                p.getTenant().getId(),
                p.getName(),
                p.getPriority(),
                p.getEffect(),
                p.isEnabled(),
                p.getVersion(),
                p.getRules()
        );
    }

    private GatewaySnapshot.ApiKeySnapshot toApiKeySnapshot(ApiKeyEntity k) {
        return new GatewaySnapshot.ApiKeySnapshot(
                k.getId(),
                k.getClient().getId(),
                k.getClient().getTenant().getId(),
                k.getClient().getTenant().getSlug(),
                k.getClient().getClientIdentifier(),
                k.getKeyPrefix(),
                k.getKeyHash(),
                k.getStatus(),
                k.getClient().getStatus(),
                k.getClient().getTenant().getStatus(),
                k.getExpiresAt()
        );
    }

    private GatewaySnapshot.RateLimitSnapshot toRateLimitSnapshot(RateLimitConfigEntity rl) {
        return new GatewaySnapshot.RateLimitSnapshot(
                rl.getId(),
                rl.getTenant().getId(),
                rl.getClient() != null ? rl.getClient().getId() : null,
                rl.getRoute() != null ? rl.getRoute().getId() : null,
                rl.getRequestsPerWindow(),
                rl.getWindowSeconds(),
                rl.getBurstCapacity(),
                rl.isEnabled()
        );
    }

    private GatewaySnapshot.BlockedIpSnapshot toBlockedIpSnapshot(BlockedIpEntity b) {
        return new GatewaySnapshot.BlockedIpSnapshot(
                b.getId(),
                b.getTenantId(),
                b.getIpAddress(),
                b.getReason(),
                b.getExpiresAt()
        );
    }
}
