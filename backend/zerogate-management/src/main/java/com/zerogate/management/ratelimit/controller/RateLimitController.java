package com.zerogate.management.ratelimit.controller;

import com.zerogate.common.ZeroGateConstants;
import com.zerogate.management.audit.service.AuditService;
import com.zerogate.management.client.entity.ApiClientEntity;
import com.zerogate.management.client.repository.ApiClientRepository;
import com.zerogate.management.common.ApiException;
import com.zerogate.management.gateway.SnapshotPublisherService;
import com.zerogate.management.ratelimit.entity.RateLimitConfigEntity;
import com.zerogate.management.ratelimit.repository.RateLimitConfigRepository;
import com.zerogate.management.routing.entity.GatewayRouteEntity;
import com.zerogate.management.routing.repository.GatewayRouteRepository;
import com.zerogate.management.security.SecurityContextHelper;
import com.zerogate.management.tenant.entity.TenantEntity;
import com.zerogate.management.tenant.repository.TenantRepository;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotNull;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1/rate-limits")
@Tag(name = "Rate Limiting")
public class RateLimitController {

    private final RateLimitConfigRepository rateLimitRepository;
    private final TenantRepository tenantRepository;
    private final ApiClientRepository clientRepository;
    private final GatewayRouteRepository routeRepository;
    private final SecurityContextHelper security;
    private final AuditService auditService;
    private final SnapshotPublisherService snapshotPublisher;

    public RateLimitController(
            RateLimitConfigRepository rateLimitRepository,
            TenantRepository tenantRepository,
            ApiClientRepository clientRepository,
            GatewayRouteRepository routeRepository,
            SecurityContextHelper security,
            AuditService auditService,
            SnapshotPublisherService snapshotPublisher
    ) {
        this.rateLimitRepository = rateLimitRepository;
        this.tenantRepository = tenantRepository;
        this.clientRepository = clientRepository;
        this.routeRepository = routeRepository;
        this.security = security;
        this.auditService = auditService;
        this.snapshotPublisher = snapshotPublisher;
    }

    public record RateLimitDto(
            UUID id,
            UUID tenantId,
            String tenantName,
            UUID clientId,
            String clientName,
            UUID routeId,
            String routeName,
            int requestsPerWindow,
            int windowSeconds,
            int burstCapacity,
            boolean enabled,
            Instant createdAt
    ) {}

    public record CreateRateLimitRequest(
            @NotNull UUID tenantId,
            UUID clientId,
            UUID routeId,
            @Min(1) int requestsPerWindow,
            @Min(1) int windowSeconds,
            @Min(1) int burstCapacity,
            Boolean enabled
    ) {}

    public record UpdateRateLimitRequest(
            @Min(1) int requestsPerWindow,
            @Min(1) int windowSeconds,
            @Min(1) int burstCapacity,
            boolean enabled
    ) {}

    @GetMapping
    @Transactional(readOnly = true)
    public List<RateLimitDto> list() {
        var user = security.currentUser();
        List<RateLimitConfigEntity> configs = user.isPlatformAdmin()
                ? rateLimitRepository.findAllWithRelations()
                : (user.tenantIds().isEmpty() ? List.of() : rateLimitRepository.findByTenantIdsWithRelations(user.tenantIds()));
        return configs.stream().map(this::toDto).toList();
    }

    @PostMapping
    @Transactional
    public ResponseEntity<RateLimitDto> create(@Valid @RequestBody CreateRateLimitRequest req) {
        security.requireTenantRole(req.tenantId(), ZeroGateConstants.ROLE_PLATFORM_ADMIN, ZeroGateConstants.ROLE_TENANT_ADMIN);

        TenantEntity tenant = tenantRepository.findById(req.tenantId())
                .orElseThrow(() -> ApiException.notFound("Tenant not found"));
        ApiClientEntity client = null;
        if (req.clientId() != null) {
            client = clientRepository.findByIdWithTenant(req.clientId())
                    .orElseThrow(() -> ApiException.notFound("API client not found"));
            if (!client.getTenant().getId().equals(tenant.getId())) {
                throw ApiException.badRequest("API client does not belong to specified tenant");
            }
        }
        GatewayRouteEntity route = null;
        if (req.routeId() != null) {
            route = routeRepository.findByIdWithTenant(req.routeId())
                    .orElseThrow(() -> ApiException.notFound("Route not found"));
            if (!route.getTenant().getId().equals(tenant.getId())) {
                throw ApiException.badRequest("Route does not belong to specified tenant");
            }
        }

        RateLimitConfigEntity entity = new RateLimitConfigEntity();
        entity.setTenant(tenant);
        entity.setClient(client);
        entity.setRoute(route);
        entity.setRequestsPerWindow(req.requestsPerWindow());
        entity.setWindowSeconds(req.windowSeconds());
        entity.setBurstCapacity(Math.max(req.burstCapacity(), req.requestsPerWindow()));
        entity.setEnabled(req.enabled() == null || req.enabled());
        entity = rateLimitRepository.save(entity);

        auditService.record(tenant.getId(), client != null ? client.getId() : null, null,
                "RATE_LIMIT_CREATED", "/api/v1/rate-limits", "POST", "ALLOW",
                "Configured limit " + entity.getRequestsPerWindow() + "/" + entity.getWindowSeconds() + "s",
                null, Map.of("burst", entity.getBurstCapacity()));
        snapshotPublisher.publishSnapshot();
        return ResponseEntity.status(HttpStatus.CREATED).body(toDto(entity));
    }

    @PutMapping("/{id}")
    @Transactional
    public RateLimitDto update(@PathVariable UUID id, @Valid @RequestBody UpdateRateLimitRequest req) {
        RateLimitConfigEntity entity = rateLimitRepository.findById(id)
                .orElseThrow(() -> ApiException.notFound("Rate limit config not found"));
        security.requireTenantRole(entity.getTenant().getId(), ZeroGateConstants.ROLE_PLATFORM_ADMIN, ZeroGateConstants.ROLE_TENANT_ADMIN);

        entity.setRequestsPerWindow(req.requestsPerWindow());
        entity.setWindowSeconds(req.windowSeconds());
        entity.setBurstCapacity(req.burstCapacity());
        entity.setEnabled(req.enabled());
        entity = rateLimitRepository.save(entity);
        snapshotPublisher.publishSnapshot();
        return toDto(entity);
    }

    @DeleteMapping("/{id}")
    @Transactional
    public ResponseEntity<Void> delete(@PathVariable UUID id) {
        RateLimitConfigEntity entity = rateLimitRepository.findById(id)
                .orElseThrow(() -> ApiException.notFound("Rate limit config not found"));
        security.requireTenantRole(entity.getTenant().getId(), ZeroGateConstants.ROLE_PLATFORM_ADMIN, ZeroGateConstants.ROLE_TENANT_ADMIN);

        rateLimitRepository.delete(entity);
        snapshotPublisher.publishSnapshot();
        return ResponseEntity.noContent().build();
    }

    private RateLimitDto toDto(RateLimitConfigEntity e) {
        return new RateLimitDto(
                e.getId(),
                e.getTenant().getId(),
                e.getTenant().getName(),
                e.getClient() != null ? e.getClient().getId() : null,
                e.getClient() != null ? e.getClient().getClientName() : null,
                e.getRoute() != null ? e.getRoute().getId() : null,
                e.getRoute() != null ? e.getRoute().getRouteName() : null,
                e.getRequestsPerWindow(),
                e.getWindowSeconds(),
                e.getBurstCapacity(),
                e.isEnabled(),
                e.getCreatedAt()
        );
    }
}
