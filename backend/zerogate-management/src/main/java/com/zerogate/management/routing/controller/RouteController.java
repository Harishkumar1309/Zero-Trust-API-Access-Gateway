package com.zerogate.management.routing.controller;

import com.zerogate.common.SsrfValidator;
import com.zerogate.common.ZeroGateConstants;
import com.zerogate.management.audit.service.AuditService;
import com.zerogate.management.common.ApiException;
import com.zerogate.management.gateway.SnapshotPublisherService;
import com.zerogate.management.routing.entity.GatewayRouteEntity;
import com.zerogate.management.routing.repository.GatewayRouteRepository;
import com.zerogate.management.security.SecurityContextHelper;
import com.zerogate.management.tenant.entity.TenantEntity;
import com.zerogate.management.tenant.repository.TenantRepository;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.NotNull;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;

import java.time.Instant;
import java.util.*;
import java.util.stream.Collectors;

@RestController
@RequestMapping("/api/v1/routes")
@Tag(name = "Gateway Routes")
public class RouteController {

    private static final Set<String> VALID_METHODS = Set.of("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS");

    private final GatewayRouteRepository routeRepository;
    private final TenantRepository tenantRepository;
    private final SecurityContextHelper security;
    private final AuditService auditService;
    private final SnapshotPublisherService snapshotPublisher;
    private final Set<String> allowedHosts;
    private final boolean allowLoopback;

    public RouteController(
            GatewayRouteRepository routeRepository,
            TenantRepository tenantRepository,
            SecurityContextHelper security,
            AuditService auditService,
            SnapshotPublisherService snapshotPublisher,
            @Value("${zerogate.security.allowed-upstream-hosts:demo-users,demo-orders,localhost,127.0.0.1}") String allowedHostsCsv,
            @Value("${zerogate.security.allow-loopback-upstreams:true}") boolean allowLoopback
    ) {
        this.routeRepository = routeRepository;
        this.tenantRepository = tenantRepository;
        this.security = security;
        this.auditService = auditService;
        this.snapshotPublisher = snapshotPublisher;
        this.allowedHosts = Arrays.stream(allowedHostsCsv.split(","))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .map(String::toLowerCase)
                .collect(Collectors.toSet());
        this.allowLoopback = allowLoopback;
    }

    public record RouteDto(
            UUID id,
            UUID tenantId,
            String tenantName,
            String tenantSlug,
            String routeName,
            String pathPattern,
            String targetUri,
            List<String> allowedMethods,
            boolean enabled,
            Instant createdAt,
            Instant updatedAt
    ) {}

    public record CreateRouteRequest(
            @NotNull UUID tenantId,
            @NotBlank String routeName,
            @NotBlank String pathPattern,
            @NotBlank String targetUri,
            @NotEmpty List<String> allowedMethods,
            Boolean enabled
    ) {}

    public record UpdateRouteRequest(
            @NotBlank String routeName,
            @NotBlank String pathPattern,
            @NotBlank String targetUri,
            @NotEmpty List<String> allowedMethods,
            boolean enabled
    ) {}

    @GetMapping
    @Transactional(readOnly = true)
    public List<RouteDto> listRoutes(@RequestParam(required = false) UUID tenantId) {
        var user = security.currentUser();
        List<GatewayRouteEntity> routes;
        if (tenantId != null) {
            security.requireTenantAccess(tenantId);
            routes = routeRepository.findByTenantIds(List.of(tenantId));
        } else {
            routes = user.isPlatformAdmin()
                    ? routeRepository.findAllWithTenant()
                    : (user.tenantIds().isEmpty() ? List.of() : routeRepository.findByTenantIds(user.tenantIds()));
        }
        return routes.stream().map(this::toDto).toList();
    }

    @GetMapping("/allowed-hosts")
    public Map<String, Object> allowedHosts() {
        security.currentUser();
        return Map.of("allowedHosts", allowedHosts, "allowLoopback", allowLoopback);
    }

    @PostMapping
    @Transactional
    public ResponseEntity<RouteDto> createRoute(@Valid @RequestBody CreateRouteRequest req) {
        security.requireTenantRole(req.tenantId(), ZeroGateConstants.ROLE_PLATFORM_ADMIN,
                ZeroGateConstants.ROLE_TENANT_ADMIN, ZeroGateConstants.ROLE_API_DEVELOPER);

        validatePathAndMethods(req.pathPattern(), req.allowedMethods());
        validateTarget(req.targetUri());

        if (routeRepository.existsByPathPattern(req.pathPattern().trim())) {
            throw ApiException.conflict("A route with this path pattern already exists");
        }
        TenantEntity tenant = tenantRepository.findById(req.tenantId())
                .orElseThrow(() -> ApiException.notFound("Tenant not found"));

        GatewayRouteEntity route = new GatewayRouteEntity();
        route.setTenant(tenant);
        route.setRouteName(req.routeName().trim());
        route.setPathPattern(req.pathPattern().trim());
        route.setTargetUri(req.targetUri().trim());
        route.setAllowedMethods(normalizeMethods(req.allowedMethods()));
        route.setEnabled(req.enabled() == null || req.enabled());
        route = routeRepository.save(route);

        auditService.record(tenant.getId(), null, null, "ROUTE_CREATED",
                "/api/v1/routes", "POST", "ALLOW",
                "Registered route " + route.getRouteName() + " (" + route.getPathPattern() + ")",
                null, Map.of("pathPattern", route.getPathPattern()));
        snapshotPublisher.publishSnapshot();
        return ResponseEntity.status(HttpStatus.CREATED).body(toDto(route));
    }

    @GetMapping("/{id}")
    @Transactional(readOnly = true)
    public RouteDto getRoute(@PathVariable UUID id) {
        GatewayRouteEntity route = routeRepository.findByIdWithTenant(id)
                .orElseThrow(() -> ApiException.notFound("Route not found"));
        security.requireTenantAccess(route.getTenant().getId());
        return toDto(route);
    }

    @PutMapping("/{id}")
    @Transactional
    public RouteDto updateRoute(@PathVariable UUID id, @Valid @RequestBody UpdateRouteRequest req) {
        GatewayRouteEntity route = routeRepository.findByIdWithTenant(id)
                .orElseThrow(() -> ApiException.notFound("Route not found"));
        security.requireTenantRole(route.getTenant().getId(), ZeroGateConstants.ROLE_PLATFORM_ADMIN,
                ZeroGateConstants.ROLE_TENANT_ADMIN, ZeroGateConstants.ROLE_API_DEVELOPER);

        validatePathAndMethods(req.pathPattern(), req.allowedMethods());
        validateTarget(req.targetUri());

        route.setRouteName(req.routeName().trim());
        route.setPathPattern(req.pathPattern().trim());
        route.setTargetUri(req.targetUri().trim());
        route.setAllowedMethods(normalizeMethods(req.allowedMethods()));
        route.setEnabled(req.enabled());
        route = routeRepository.save(route);

        auditService.record(route.getTenant().getId(), null, null, "ROUTE_UPDATED",
                "/api/v1/routes/" + id, "PUT", "ALLOW",
                "Updated route " + route.getRouteName(), null, Map.of("enabled", route.isEnabled()));
        snapshotPublisher.publishSnapshot();
        return toDto(route);
    }

    @DeleteMapping("/{id}")
    @Transactional
    public ResponseEntity<Void> deleteRoute(@PathVariable UUID id) {
        GatewayRouteEntity route = routeRepository.findByIdWithTenant(id)
                .orElseThrow(() -> ApiException.notFound("Route not found"));
        security.requireTenantRole(route.getTenant().getId(), ZeroGateConstants.ROLE_PLATFORM_ADMIN, ZeroGateConstants.ROLE_TENANT_ADMIN);

        UUID tenantId = route.getTenant().getId();
        String name = route.getRouteName();
        routeRepository.delete(route);

        auditService.record(tenantId, null, null, "ROUTE_DELETED",
                "/api/v1/routes/" + id, "DELETE", "ALLOW", "Deleted route " + name,
                null, Map.of("routeName", name));
        snapshotPublisher.publishSnapshot();
        return ResponseEntity.noContent().build();
    }

    private void validateTarget(String targetUri) {
        SsrfValidator.ValidationResult result = SsrfValidator.validateTargetUri(targetUri, allowedHosts, allowLoopback, true);
        if (!result.valid()) {
            throw ApiException.badRequest("Blocked upstream target (SSRF protection): " + result.reason());
        }
    }

    private void validatePathAndMethods(String pathPattern, List<String> methods) {
        String p = pathPattern.trim();
        if (!p.startsWith("/gateway/")) {
            throw ApiException.badRequest("Gateway routes must start with '/gateway/'");
        }
        if (p.contains("..") || p.contains(" ")) {
            throw ApiException.badRequest("Route path contains forbidden characters");
        }
        for (String m : methods) {
            if (m == null || !VALID_METHODS.contains(m.toUpperCase(Locale.ROOT))) {
                throw ApiException.badRequest("Invalid HTTP method: " + m);
            }
        }
    }

    private List<String> normalizeMethods(List<String> methods) {
        return methods.stream().map(m -> m.trim().toUpperCase(Locale.ROOT)).distinct().toList();
    }

    private RouteDto toDto(GatewayRouteEntity r) {
        return new RouteDto(r.getId(), r.getTenant().getId(), r.getTenant().getName(),
                r.getTenant().getSlug(), r.getRouteName(), r.getPathPattern(),
                r.getTargetUri(), r.getAllowedMethods(), r.isEnabled(),
                r.getCreatedAt(), r.getUpdatedAt());
    }
}
