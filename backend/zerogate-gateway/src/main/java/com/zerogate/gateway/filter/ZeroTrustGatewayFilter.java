package com.zerogate.gateway.filter;

import tools.jackson.databind.ObjectMapper;
import com.zerogate.common.ClientIpResolver;
import com.zerogate.common.CorrelationIdUtils;
import com.zerogate.common.CryptoUtils;
import com.zerogate.common.SsrfValidator;
import com.zerogate.common.TenantRoleClaimParser;
import com.zerogate.common.ZeroGateConstants;
import com.zerogate.common.policy.PolicyEvaluator;
import com.zerogate.common.policy.PolicySnapshot;
import com.zerogate.common.snapshot.GatewaySnapshot;
import com.zerogate.gateway.service.*;
import io.micrometer.core.instrument.MeterRegistry;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.cloud.gateway.filter.RouteToRequestUrlFilter;
import org.springframework.cloud.gateway.support.ServerWebExchangeUtils;
import org.springframework.core.Ordered;
import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.http.server.reactive.ServerHttpResponse;
import org.springframework.stereotype.Component;
import org.springframework.util.AntPathMatcher;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.*;
import java.util.stream.Collectors;

/**
 * Core non-blocking Zero-Trust API Gateway filter executing the full access decision lifecycle
 * for protected requests under /gateway/** without any blocking JDBC/JPA operations.
 *
 * Lifecycle:
 * 1. Generate/propagate X-Correlation-Id & strip untrusted client identity/role headers
 * 2. Match enabled registered route & verify upstream URI against SSRF allowlist (404 / 403)
 * 3. Enforce HTTP method allowlist (405)
 * 4. Check static blocked IPs & dynamic temporary blocks (403)
 * 5. Authenticate via RS256 JWT or hashed API Key (401)
 * 6. Enforce Tenant Isolation (403)
 * 7. Evaluate Dynamic RBAC + ABAC Policies deterministically (default DENY -> 403)
 * 8. Enforce distributed Redis Token Bucket rate limit (fail-closed 503 / 429)
 * 9. Record threat volume signal & enqueue sanitized async audit event to Redis Stream
 * 10. Rewrite request URL to validated upstream & apply security response headers
 */
@Component
public class ZeroTrustGatewayFilter implements GlobalFilter, Ordered {

    private static final Logger log = LoggerFactory.getLogger(ZeroTrustGatewayFilter.class);
    private static final AntPathMatcher PATH_MATCHER = new AntPathMatcher();

    private final SnapshotStoreService snapshotStore;
    private final ReactiveJwtVerifier jwtVerifier;
    private final ReactiveRateLimiter rateLimiter;
    private final ReactiveThreatDetector threatDetector;
    private final ReactiveAuditPublisher auditPublisher;
    private final ObjectMapper objectMapper;
    private final MeterRegistry meterRegistry;
    private final Set<String> allowedHosts;
    private final boolean allowLoopback;
    private final int defaultRlRequests;
    private final int defaultRlWindowSeconds;
    private final int defaultRlBurst;
    private final ClientIpResolver clientIpResolver;

    public ZeroTrustGatewayFilter(
            SnapshotStoreService snapshotStore,
            ReactiveJwtVerifier jwtVerifier,
            ReactiveRateLimiter rateLimiter,
            ReactiveThreatDetector threatDetector,
            ReactiveAuditPublisher auditPublisher,
            ObjectMapper objectMapper,
            MeterRegistry meterRegistry,
            String allowedHostsCsv,
            boolean allowLoopback,
            int defaultRlRequests,
            int defaultRlWindowSeconds,
            int defaultRlBurst
    ) {
        this(snapshotStore, jwtVerifier, rateLimiter, threatDetector, auditPublisher, objectMapper,
                meterRegistry, allowedHostsCsv, allowLoopback, defaultRlRequests, defaultRlWindowSeconds,
                defaultRlBurst, "127.0.0.1/32,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16");
    }

    @org.springframework.beans.factory.annotation.Autowired
    public ZeroTrustGatewayFilter(
            SnapshotStoreService snapshotStore,
            ReactiveJwtVerifier jwtVerifier,
            ReactiveRateLimiter rateLimiter,
            ReactiveThreatDetector threatDetector,
            ReactiveAuditPublisher auditPublisher,
            ObjectMapper objectMapper,
            MeterRegistry meterRegistry,
            @Value("${zerogate.security.allowed-upstream-hosts:demo-users,demo-orders,localhost,127.0.0.1}") String allowedHostsCsv,
            @Value("${zerogate.security.allow-loopback-upstreams:true}") boolean allowLoopback,
            @Value("${zerogate.security.default-rate-limit-requests:120}") int defaultRlRequests,
            @Value("${zerogate.security.default-rate-limit-window-seconds:60}") int defaultRlWindowSeconds,
            @Value("${zerogate.security.default-rate-limit-burst:150}") int defaultRlBurst,
            @Value("${zerogate.security.trusted-proxy-cidrs:127.0.0.1/32,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16}") String trustedProxyCidrs
    ) {
        this.snapshotStore = snapshotStore;
        this.jwtVerifier = jwtVerifier;
        this.rateLimiter = rateLimiter;
        this.threatDetector = threatDetector;
        this.auditPublisher = auditPublisher;
        this.objectMapper = objectMapper;
        this.meterRegistry = meterRegistry;
        this.allowedHosts = Arrays.stream(allowedHostsCsv.split(","))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .map(String::toLowerCase)
                .collect(Collectors.toSet());
        this.allowLoopback = allowLoopback;
        this.defaultRlRequests = defaultRlRequests;
        this.defaultRlWindowSeconds = defaultRlWindowSeconds;
        this.defaultRlBurst = defaultRlBurst;
        this.clientIpResolver = new ClientIpResolver(trustedProxyCidrs);
    }

    @Override
    public int getOrder() {
        // Run right after RouteToRequestUrlFilter so we can override GATEWAY_REQUEST_URL_ATTR safely
        return RouteToRequestUrlFilter.ROUTE_TO_URL_FILTER_ORDER + 1;
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
        ServerHttpRequest request = exchange.getRequest();
        String path = request.getURI().getPath();
        String method = request.getMethod() != null ? request.getMethod().name() : "GET";

        // Apply security response headers universally
        addSecurityHeaders(exchange.getResponse());

        // Generate/sanitize correlation ID and propagate via header + Reactor Context (never ThreadLocal)
        String incomingCorr = request.getHeaders().getFirst(ZeroGateConstants.HEADER_CORRELATION_ID);
        String correlationId = CorrelationIdUtils.resolveOrGenerate(incomingCorr);
        exchange.getResponse().getHeaders().set(ZeroGateConstants.HEADER_CORRELATION_ID, correlationId);

        // Management APIs & docs are handled directly by zerogate-management Spring Security
        if (!path.startsWith("/gateway/")) {
            if (path.startsWith("/api/v1/auth/")) {
                exchange.getResponse().getHeaders().set(HttpHeaders.CACHE_CONTROL, "no-store");
            }
            ServerHttpRequest withCorr = request.mutate()
                    .header(ZeroGateConstants.HEADER_CORRELATION_ID, correlationId)
                    .build();
            return chain.filter(exchange.mutate().request(withCorr).build())
                    .contextWrite(ctx -> ctx.put(ZeroGateConstants.HEADER_CORRELATION_ID, correlationId));
        }

        // Defend against path traversal & encoded dot-segment attacks before routing
        String rawPath = request.getURI().getRawPath();
        if (containsPathTraversal(rawPath)) {
            recordMetric("BLOCKED", "path_traversal");
            ServerHttpRequest sanitized = stripUntrustedHeaders(request, correlationId);
            return rejectAndAudit(exchange.mutate().request(sanitized).build(),
                    HttpStatus.BAD_REQUEST, null, null, correlationId,
                    "PATH_TRAVERSAL_BLOCKED", path, method, ZeroGateConstants.DECISION_BLOCKED,
                    "Forbidden path traversal or encoded separator sequence detected",
                    extractClientIp(request), Map.of());
        }

        exchange.getResponse().getHeaders().set(HttpHeaders.CACHE_CONTROL, "no-store");

        // Strip untrusted client-supplied identity/role/decision headers immediately
        ServerHttpRequest sanitizedRequest = stripUntrustedHeaders(request, correlationId);
        ServerWebExchange cleanExchange = exchange.mutate().request(sanitizedRequest).build();
        String sourceIp = extractClientIp(request);

        GatewaySnapshot snapshot = snapshotStore.getSnapshot();

        // 1. Route resolution (must match an enabled registered route)
        GatewaySnapshot.RouteSnapshot route = findRoute(snapshot.routes(), path);
        if (route == null) {
            recordMetric("DENY", "route_not_found");
            return rejectAndAudit(cleanExchange, HttpStatus.NOT_FOUND, null, null, correlationId,
                    "ROUTE_NOT_FOUND", path, method, ZeroGateConstants.DECISION_DENY,
                    "No active registered gateway route matches path '" + path + "'", sourceIp, Map.of());
        }

        // 2. Runtime SSRF + DNS resolution re-validation on boundedElastic (never blocks Netty event loop)
        return Mono.fromCallable(() -> SsrfValidator.validateTargetUri(
                        route.targetUri(), allowedHosts, allowLoopback, true))
                .subscribeOn(reactor.core.scheduler.Schedulers.boundedElastic())
                .flatMap(ssrf -> {
                    if (!ssrf.valid()) {
                        recordMetric("BLOCKED", "ssrf_blocked");
                        return rejectAndAudit(cleanExchange, HttpStatus.BAD_GATEWAY, route.tenantId(), null, correlationId,
                                "SSRF_TARGET_REJECTED", path, method, ZeroGateConstants.DECISION_BLOCKED,
                                "Upstream target rejected: " + ssrf.reason(), sourceIp, Map.of());
                    }
                    return continueAfterSsrfCheck(cleanExchange, chain, sanitizedRequest, snapshot, route,
                            correlationId, path, method, sourceIp);
                })
                .contextWrite(ctx -> ctx.put(ZeroGateConstants.HEADER_CORRELATION_ID, correlationId));
    }

    private Mono<Void> continueAfterSsrfCheck(
            ServerWebExchange cleanExchange,
            GatewayFilterChain chain,
            ServerHttpRequest sanitizedRequest,
            GatewaySnapshot snapshot,
            GatewaySnapshot.RouteSnapshot route,
            String correlationId,
            String path,
            String method,
            String sourceIp
    ) {

        // 3. Allowed HTTP methods on route
        if (!route.allowedMethods().isEmpty()
                && route.allowedMethods().stream().noneMatch(m -> m.equalsIgnoreCase(method))) {
            recordMetric("DENY", "method_not_allowed");
            return rejectAndAudit(cleanExchange, HttpStatus.METHOD_NOT_ALLOWED, route.tenantId(), null, correlationId,
                    "METHOD_NOT_ALLOWED", path, method, ZeroGateConstants.DECISION_DENY,
                    "HTTP method '" + method + "' is not allowed on route '" + route.routeName() + "'",
                    sourceIp, Map.of("allowedMethods", route.allowedMethods()));
        }

        // 4. Static IP blocklist check + dynamic Redis temporary block check
        boolean staticallyBlocked = snapshot.blockedIps().stream()
                .filter(b -> b.expiresAt() == null || b.expiresAt().isAfter(Instant.now()))
                .filter(b -> b.tenantId() == null || b.tenantId().equals(route.tenantId()))
                .anyMatch(b -> b.ipAddress().equals(sourceIp));

        if (staticallyBlocked) {
            recordMetric("BLOCKED", "ip_blocked");
            return rejectAndAudit(cleanExchange, HttpStatus.FORBIDDEN, route.tenantId(), null, correlationId,
                    "IP_BLOCKED", path, method, ZeroGateConstants.DECISION_BLOCKED,
                    "Source IP is blocked by security policy", sourceIp, Map.of());
        }

        return threatDetector.checkTempBlock(sourceIp).flatMap(tempBlock -> {
            if (tempBlock.unavailable() && tempBlock.blocked()) {
                recordMetric("BLOCKED", "rate_limiter_unavailable");
                return rejectAndAudit(cleanExchange, HttpStatus.SERVICE_UNAVAILABLE, route.tenantId(), null, correlationId,
                        "RATE_LIMITER_UNAVAILABLE", path, method, ZeroGateConstants.DECISION_BLOCKED,
                        "Rate limiting backend unavailable; fail-closed policy enforced",
                        sourceIp, Map.of("failClosed", true, "stage", "temp_block_lookup"));
            }
            if (tempBlock.blocked()) {
                recordMetric("BLOCKED", "temp_blocked");
                return rejectAndAudit(cleanExchange, HttpStatus.FORBIDDEN, route.tenantId(), null, correlationId,
                        "IP_TEMP_BLOCKED", path, method, ZeroGateConstants.DECISION_BLOCKED,
                        "Source IP is temporarily blocked due to repeated security violations", sourceIp, Map.of());
            }

            // 5. Authenticate via JWT (Bearer) OR API Key (X-API-Key)
            AuthResult auth = authenticate(sanitizedRequest, snapshot);
            if (!auth.authenticated()) {
                recordMetric("DENY", "auth_failure");
                Mono<Void> threatHook = auth.invalidApiKey()
                        ? threatDetector.recordInvalidApiKey(route.tenantId(), correlationId, sourceIp, path, method)
                        : threatDetector.recordAuthFailure(route.tenantId(), correlationId, sourceIp, path, method, auth.error());
                return threatHook.then(rejectAndAudit(
                        cleanExchange, HttpStatus.UNAUTHORIZED, route.tenantId(), null, correlationId,
                        "AUTH_FAILURE", path, method, ZeroGateConstants.DECISION_DENY,
                        auth.error(), sourceIp, Map.of("authMethod", auth.authMethod())));
            }

            // 6. Strict Tenant Isolation check (derived from validated tenant_roles for JWTs)
            if (!auth.platformAdmin() && !auth.tenantIds().contains(route.tenantId())) {
                recordMetric("DENY", "tenant_mismatch");
                return threatDetector.recordAuthzDeny(route.tenantId(), auth.clientId(), correlationId, sourceIp, path, method)
                        .then(rejectAndAudit(cleanExchange, HttpStatus.FORBIDDEN, route.tenantId(), auth.clientId(),
                                correlationId, "TENANT_MISMATCH", path, method, ZeroGateConstants.DECISION_DENY,
                                "Authenticated principal does not belong to route tenant '" + route.tenantSlug() + "'",
                                sourceIp, Map.of("authMethod", auth.authMethod())));
            }

            // 7. Dynamic RBAC + ABAC Policy Evaluation (deterministic, default DENY)
            // Uses ONLY roles assigned for this specific route tenant (or API_CLIENT for API keys).
            // Never trust client headers for device trust; only explicit authenticated attributes count.
            List<String> routeRoles = auth.rolesForTenant(route.tenantId());
            PolicySnapshot.EvaluationRequest evalReq = new PolicySnapshot.EvaluationRequest(
                    route.tenantId(),
                    auth.clientIdentifier(),
                    method,
                    path,
                    routeRoles,
                    false,
                    Map.of("authMethod", auth.authMethod(), "tenantSlug", route.tenantSlug()),
                    Instant.now()
            );
            PolicySnapshot.EvaluationResult eval = PolicyEvaluator.evaluate(snapshot.policies(), evalReq);

            cleanExchange.getResponse().getHeaders().set(ZeroGateConstants.HEADER_DECISION, eval.decision());
            if (eval.matchedPolicyName() != null) {
                cleanExchange.getResponse().getHeaders().set(ZeroGateConstants.HEADER_POLICY, eval.matchedPolicyName());
            }

            if (!ZeroGateConstants.DECISION_ALLOW.equals(eval.decision())) {
                recordMetric("DENY", "policy_denied");
                return threatDetector.recordAuthzDeny(route.tenantId(), auth.clientId(), correlationId, sourceIp, path, method)
                        .then(rejectAndAudit(cleanExchange, HttpStatus.FORBIDDEN, route.tenantId(), auth.clientId(),
                                correlationId, "AUTHZ_DENY", path, method, ZeroGateConstants.DECISION_DENY,
                                eval.reason(), sourceIp, Map.of(
                                        "authMethod", auth.authMethod(),
                                        "matchedPolicy", eval.matchedPolicyName() != null ? eval.matchedPolicyName() : "default-deny"
                                )));
            }

            // 8. Distributed Redis Token Bucket Rate Limiting (enforces exact scope + tenant ceiling)
            EffectiveRateLimit rl = resolveEffectiveRateLimit(snapshot, route, auth.clientId(), eval);
            String rlScope = buildRateLimitScope(rl.scopeType(), route, auth);

            // Also enforce tenant-level quota if a tenant rule exists and differs from the specific rule
            var tenantCeiling = (!"TENANT".equals(rl.scopeType()))
                    ? snapshot.rateLimits().stream()
                        .filter(GatewaySnapshot.RateLimitSnapshot::enabled)
                        .filter(c -> c.tenantId().equals(route.tenantId()) && c.clientId() == null && c.routeId() == null)
                        .findFirst()
                    : Optional.<GatewaySnapshot.RateLimitSnapshot>empty();

            Mono<ReactiveRateLimiter.RateLimitResult> checkMono = rateLimiter
                    .checkLimit(rlScope, rl.requests(), rl.windowSeconds(), rl.burst())
                    .flatMap(specificRes -> {
                        if (!specificRes.allowed() || specificRes.unavailable() || tenantCeiling.isEmpty()) {
                            return Mono.just(specificRes);
                        }
                        var tc = tenantCeiling.get();
                        return rateLimiter.checkLimit("t:" + route.tenantId(),
                                        tc.requestsPerWindow(), tc.windowSeconds(), tc.burstCapacity())
                                .map(tenantRes -> (!tenantRes.allowed() || tenantRes.unavailable()) ? tenantRes : specificRes);
                    });

            return checkMono
                    .flatMap(rlResult -> {
                        HttpHeaders respHeaders = cleanExchange.getResponse().getHeaders();
                        respHeaders.set("X-RateLimit-Limit", String.valueOf(rlResult.limit()));
                        respHeaders.set("X-RateLimit-Remaining", String.valueOf(rlResult.remaining()));

                        if (rlResult.unavailable()) {
                            recordMetric("BLOCKED", "rate_limiter_unavailable");
                            return rejectAndAudit(cleanExchange, HttpStatus.SERVICE_UNAVAILABLE,
                                    route.tenantId(), auth.clientId(), correlationId,
                                    "RATE_LIMITER_UNAVAILABLE", path, method, ZeroGateConstants.DECISION_BLOCKED,
                                    "Rate limiting backend unavailable; fail-closed policy enforced",
                                    sourceIp, Map.of("failClosed", true));
                        }
                        if (!rlResult.allowed()) {
                            respHeaders.set("Retry-After", String.valueOf(rlResult.retryAfterSeconds()));
                            recordMetric("RATE_LIMITED", "rate_limit_exceeded");
                            return rejectAndAudit(cleanExchange, HttpStatus.TOO_MANY_REQUESTS,
                                    route.tenantId(), auth.clientId(), correlationId,
                                    "RATE_LIMIT_EXCEEDED", path, method, ZeroGateConstants.DECISION_RATE_LIMITED,
                                    "Rate limit exceeded (" + rl.requests() + " req/" + rl.windowSeconds() + "s)",
                                    sourceIp, Map.of("limit", rl.requests(), "windowSeconds", rl.windowSeconds()));
                        }

                        // 9. Rewrite target URI securely (stripping /gateway/{segment} prefix)
                        URI forwardedUri = buildTargetUri(route, sanitizedRequest.getURI());
                        ServerHttpRequest upstreamReq = sanitizedRequest.mutate()
                                .uri(forwardedUri)
                                .header(ZeroGateConstants.HEADER_GATEWAY_ORIGIN, "zerogate-v1")
                                .header(ZeroGateConstants.HEADER_TENANT_ID, route.tenantId().toString())
                                .header(ZeroGateConstants.HEADER_CLIENT_ID,
                                        auth.clientIdentifier() != null ? auth.clientIdentifier() : auth.subject())
                                .build();
                        ServerWebExchange forwardExchange = cleanExchange.mutate().request(upstreamReq).build();
                        forwardExchange.getAttributes().put(ServerWebExchangeUtils.GATEWAY_REQUEST_URL_ATTR, forwardedUri);

                        recordMetric("ALLOW", "allowed");
                        return threatDetector.recordRequestVolume(route.tenantId(), auth.clientId(), correlationId, sourceIp, path, method)
                                .then(auditPublisher.publish(route.tenantId(), auth.clientId(), correlationId,
                                        "AUTHZ_ALLOW", path, method, ZeroGateConstants.DECISION_ALLOW,
                                        eval.reason(), sourceIp, Map.of(
                                                "authMethod", auth.authMethod(),
                                                "matchedPolicy", eval.matchedPolicyName() != null ? eval.matchedPolicyName() : "",
                                                "route", route.routeName()
                                        )))
                                .then(chain.filter(forwardExchange));
                    });
        });
    }

    private AuthResult authenticate(ServerHttpRequest request, GatewaySnapshot snapshot) {
        String apiKeyHeader = request.getHeaders().getFirst(ZeroGateConstants.HEADER_API_KEY);
        String authHeader = request.getHeaders().getFirst(HttpHeaders.AUTHORIZATION);

        if (apiKeyHeader != null && !apiKeyHeader.isBlank()) {
            String presentedHash = CryptoUtils.sha256Hex(apiKeyHeader.trim());
            for (GatewaySnapshot.ApiKeySnapshot key : snapshot.apiKeys()) {
                if (CryptoUtils.constantTimeEquals(key.keyHash(), presentedHash)) {
                    if (!"ACTIVE".equals(key.status())) {
                        return AuthResult.fail("API_KEY", "API key has been revoked", true);
                    }
                    if (!"ACTIVE".equals(key.clientStatus())) {
                        return AuthResult.fail("API_KEY", "API client is inactive", true);
                    }
                    if (!"ACTIVE".equals(key.tenantStatus())) {
                        return AuthResult.fail("API_KEY", "Tenant is suspended", true);
                    }
                    if (key.expiresAt() != null && key.expiresAt().isBefore(Instant.now())) {
                        return AuthResult.fail("API_KEY", "API key has expired", true);
                    }
                    return new AuthResult(true, "API_KEY", key.clientIdentifier(), key.clientId(),
                            key.clientIdentifier(), false, List.of("API_CLIENT"), List.of(key.tenantId()),
                            Map.of(), null, false);
                }
            }
            return AuthResult.fail("API_KEY", "Invalid or revoked API key", true);
        }

        if (authHeader != null && authHeader.startsWith("Bearer ")) {
            String token = authHeader.substring(7).trim();
            try {
                ReactiveJwtVerifier.VerifiedPrincipal principal = jwtVerifier.verify(token);
                return new AuthResult(true, "JWT", principal.subject(), null,
                        principal.email(), principal.platformAdmin(), List.of(), principal.tenantIds(),
                        principal.tenantRoles(), null, false);
            } catch (IllegalArgumentException e) {
                return AuthResult.fail("JWT", e.getMessage(), false);
            }
        }

        return AuthResult.fail("NONE", "Authentication required (provide Bearer JWT or X-API-Key)", false);
    }

    private GatewaySnapshot.RouteSnapshot findRoute(List<GatewaySnapshot.RouteSnapshot> routes, String path) {
        return routes.stream()
                .filter(GatewaySnapshot.RouteSnapshot::enabled)
                .filter(r -> PATH_MATCHER.match(r.pathPattern(), path))
                .max(Comparator.comparingInt(r -> r.pathPattern().length()))
                .orElse(null);
    }

    private URI buildTargetUri(GatewaySnapshot.RouteSnapshot route, URI originalUri) {
        // Strip /gateway/{serviceName} prefix (2 segments)
        String rawPath = originalUri.getRawPath();
        String stripped = rawPath.replaceFirst("^/gateway/[^/]+", "");
        if (stripped.isEmpty()) stripped = "/";
        String base = route.targetUri().endsWith("/")
                ? route.targetUri().substring(0, route.targetUri().length() - 1)
                : route.targetUri();
        String query = originalUri.getRawQuery() != null ? "?" + originalUri.getRawQuery() : "";
        return URI.create(base + stripped + query);
    }

    private EffectiveRateLimit resolveEffectiveRateLimit(
            GatewaySnapshot snapshot,
            GatewaySnapshot.RouteSnapshot route,
            UUID clientId,
            PolicySnapshot.EvaluationResult eval
    ) {
        // Precedence: client+route > client > route > policy > tenant > global default
        var configs = snapshot.rateLimits().stream()
                .filter(GatewaySnapshot.RateLimitSnapshot::enabled)
                .filter(c -> c.tenantId().equals(route.tenantId()))
                .toList();

        var clientRoute = configs.stream()
                .filter(c -> clientId != null && clientId.equals(c.clientId()) && route.id().equals(c.routeId()))
                .findFirst();
        if (clientRoute.isPresent()) {
            var rl = clientRoute.get();
            return new EffectiveRateLimit("CLIENT_ROUTE", rl.requestsPerWindow(), rl.windowSeconds(), rl.burstCapacity());
        }
        var clientOnly = configs.stream()
                .filter(c -> clientId != null && clientId.equals(c.clientId()) && c.routeId() == null)
                .findFirst();
        if (clientOnly.isPresent()) {
            var rl = clientOnly.get();
            return new EffectiveRateLimit("CLIENT", rl.requestsPerWindow(), rl.windowSeconds(), rl.burstCapacity());
        }
        var routeOnly = configs.stream()
                .filter(c -> c.clientId() == null && route.id().equals(c.routeId()))
                .findFirst();
        if (routeOnly.isPresent()) {
            var rl = routeOnly.get();
            return new EffectiveRateLimit("ROUTE", rl.requestsPerWindow(), rl.windowSeconds(), rl.burstCapacity());
        }
        if (eval.rateLimit() != null && eval.rateLimit().requests() != null && eval.rateLimit().windowSeconds() != null) {
            int burst = eval.rateLimit().burstCapacity() != null ? eval.rateLimit().burstCapacity() : eval.rateLimit().requests();
            return new EffectiveRateLimit("POLICY", eval.rateLimit().requests(), eval.rateLimit().windowSeconds(), burst);
        }
        var tenantOnly = configs.stream()
                .filter(c -> c.clientId() == null && c.routeId() == null)
                .findFirst();
        if (tenantOnly.isPresent()) {
            var rl = tenantOnly.get();
            return new EffectiveRateLimit("TENANT", rl.requestsPerWindow(), rl.windowSeconds(), rl.burstCapacity());
        }
        return new EffectiveRateLimit("DEFAULT", defaultRlRequests, defaultRlWindowSeconds, defaultRlBurst);
    }

    private String buildRateLimitScope(String scopeType, GatewaySnapshot.RouteSnapshot route, AuthResult auth) {
        String principal = auth.clientId() != null ? auth.clientId().toString() : auth.subject();
        return switch (scopeType) {
            case "TENANT" -> "t:" + route.tenantId();
            case "CLIENT" -> "c:" + route.tenantId() + ":" + principal;
            case "ROUTE" -> "r:" + route.tenantId() + ":" + route.id() + ":" + principal;
            case "CLIENT_ROUTE" -> "cr:" + route.tenantId() + ":" + principal + ":" + route.id();
            default -> "d:" + route.tenantId() + ":" + principal + ":" + route.id();
        };
    }

    private static boolean containsPathTraversal(String rawPath) {
        if (rawPath == null) return false;
        String lower = rawPath.toLowerCase(Locale.ROOT);
        return lower.contains("..")
                || lower.contains("%2e")
                || lower.contains("%2f")
                || lower.contains("%5c")
                || lower.contains("\\")
                || lower.contains("%00")
                || lower.indexOf('\0') >= 0;
    }

    private ServerHttpRequest stripUntrustedHeaders(ServerHttpRequest request, String correlationId) {
        return request.mutate()
                .headers(headers -> {
                    List<String> toRemove = headers.headerNames().stream()
                            .filter(k -> ZeroGateConstants.UNTRUSTED_INGRESS_HEADERS.contains(k.toLowerCase(Locale.ROOT)))
                            .toList();
                    toRemove.forEach(headers::remove);
                    headers.set(ZeroGateConstants.HEADER_CORRELATION_ID, correlationId);
                })
                .build();
    }

    private void addSecurityHeaders(ServerHttpResponse response) {
        HttpHeaders h = response.getHeaders();
        h.set("X-Content-Type-Options", "nosniff");
        h.set("X-Frame-Options", "DENY");
        h.set("Referrer-Policy", "strict-origin-when-cross-origin");
        h.set("X-XSS-Protection", "0");
        h.set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'");
        h.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
    }

    private String extractClientIp(ServerHttpRequest request) {
        InetSocketAddress remote = request.getRemoteAddress();
        String peer = remote != null && remote.getAddress() != null ? remote.getAddress().getHostAddress() : null;
        return clientIpResolver.resolve(
                peer,
                request.getHeaders().getOrEmpty("X-Forwarded-For"),
                request.getHeaders().getFirst("X-Real-IP")
        );
    }

    private Mono<Void> rejectAndAudit(
            ServerWebExchange exchange,
            HttpStatus status,
            UUID tenantId,
            UUID clientId,
            String correlationId,
            String eventType,
            String resource,
            String method,
            String decision,
            String reason,
            String sourceIp,
            Map<String, Object> metadata
    ) {
        ServerHttpResponse response = exchange.getResponse();
        response.setStatusCode(status);
        response.getHeaders().setContentType(MediaType.APPLICATION_JSON);
        response.getHeaders().set(ZeroGateConstants.HEADER_DECISION, decision);

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("timestamp", Instant.now().toString());
        body.put("status", status.value());
        body.put("decision", decision);
        body.put("eventType", eventType);
        body.put("reason", reason);
        body.put("correlationId", correlationId);
        body.put("path", resource);

        byte[] bytes;
        try {
            bytes = objectMapper.writeValueAsString(body).getBytes(StandardCharsets.UTF_8);
        } catch (Exception e) {
            bytes = ("{\"decision\":\"" + decision + "\"}").getBytes(StandardCharsets.UTF_8);
        }
        DataBuffer buffer = response.bufferFactory().wrap(bytes);
        return auditPublisher.publish(tenantId, clientId, correlationId, eventType, resource, method,
                        decision, reason, sourceIp, metadata)
                .then(response.writeWith(Mono.just(buffer)));
    }

    private void recordMetric(String decision, String outcome) {
        meterRegistry.counter("zerogate.gateway.decisions", "decision", decision, "outcome", outcome).increment();
    }

    private record EffectiveRateLimit(String scopeType, int requests, int windowSeconds, int burst) {}

    private record AuthResult(
            boolean authenticated,
            String authMethod,
            String subject,
            UUID clientId,
            String clientIdentifier,
            boolean platformAdmin,
            List<String> staticRoles,
            List<UUID> tenantIds,
            Map<UUID, Set<String>> tenantRoles,
            String error,
            boolean invalidApiKey
    ) {
        List<String> rolesForTenant(UUID tenantId) {
            if ("API_KEY".equals(authMethod)) {
                return staticRoles;
            }
            Set<String> scoped = TenantRoleClaimParser.rolesForTenant(tenantRoles, tenantId);
            if (!platformAdmin) {
                return List.copyOf(scoped);
            }
            Set<String> combined = new LinkedHashSet<>();
            combined.add(ZeroGateConstants.ROLE_PLATFORM_ADMIN);
            combined.addAll(scoped);
            return List.copyOf(combined);
        }

        static AuthResult fail(String method, String error, boolean invalidApiKey) {
            return new AuthResult(false, method, null, null, null, false, List.of(), List.of(), Map.of(), error, invalidApiKey);
        }
    }
}
