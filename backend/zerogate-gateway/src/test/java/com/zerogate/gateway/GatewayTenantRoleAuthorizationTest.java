package com.zerogate.gateway;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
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
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;
import tools.jackson.databind.json.JsonMapper;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Instant;
import java.util.*;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * End-to-end reactive gateway authorization regression tests exercising real RS256-signed
 * JWTs through ReactiveJwtVerifier -> ZeroTrustGatewayFilter -> PolicyEvaluator.
 */
class GatewayTenantRoleAuthorizationTest {

    private static final String ISSUER = "https://auth.zerogate.local";
    private static final String AUDIENCE = "zerogate-api";
    private static final UUID TENANT_A = UUID.randomUUID();
    private static final UUID TENANT_B = UUID.randomUUID();
    private static final UUID TENANT_C = UUID.randomUUID();

    private KeyPair keyPair;
    private ReactiveJwtVerifier jwtVerifier;
    private CryptoUtils.GeneratedApiKey apiKeyA;
    private ZeroTrustGatewayFilter filter;

    @BeforeEach
    void setUp() throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
        gen.initialize(2048);
        keyPair = gen.generateKeyPair();

        String pem = "-----BEGIN PUBLIC KEY-----\n"
                + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII))
                        .encodeToString(keyPair.getPublic().getEncoded())
                + "\n-----END PUBLIC KEY-----\n";

        jwtVerifier = new ReactiveJwtVerifier();
        jwtVerifier.updateKey(pem, ISSUER, AUDIENCE);

        apiKeyA = CryptoUtils.generateApiKey();

        var routeA = new GatewaySnapshot.RouteSnapshot(UUID.randomUUID(), TENANT_A, "tenant-a",
                "a-admin", "/gateway/a/**", "http://demo-users:8091", List.of("GET", "POST"), true);
        var routeB = new GatewaySnapshot.RouteSnapshot(UUID.randomUUID(), TENANT_B, "tenant-b",
                "b-admin", "/gateway/b/**", "http://demo-orders:8092", List.of("GET", "POST"), true);
        var routeC = new GatewaySnapshot.RouteSnapshot(UUID.randomUUID(), TENANT_C, "tenant-c",
                "c-admin", "/gateway/c/**", "http://demo-orders:8092", List.of("GET", "POST"), true);

        var policyATenantAdmin = new PolicySnapshot(UUID.randomUUID(), TENANT_A, "A Admin Only", 100, "ALLOW", true, 1,
                new PolicyDocument(new PolicyDocument.Conditions("/gateway/a/**", List.of("GET", "POST"),
                        List.of("TENANT_ADMIN"), List.of(), false, null, Map.of()), null));
        var policyAApiClient = new PolicySnapshot(UUID.randomUUID(), TENANT_A, "A API Client", 90, "ALLOW", true, 1,
                new PolicyDocument(new PolicyDocument.Conditions("/gateway/a/**", List.of("GET"),
                        List.of("API_CLIENT"), List.of(), false, null, Map.of()), null));
        var policyBTenantAdmin = new PolicySnapshot(UUID.randomUUID(), TENANT_B, "B Admin Only", 100, "ALLOW", true, 1,
                new PolicyDocument(new PolicyDocument.Conditions("/gateway/b/**", List.of("GET", "POST"),
                        List.of("TENANT_ADMIN"), List.of(), false, null, Map.of()), null));
        var policyBPlatformAdmin = new PolicySnapshot(UUID.randomUUID(), TENANT_B, "B Platform Admin", 95, "ALLOW", true, 1,
                new PolicyDocument(new PolicyDocument.Conditions("/gateway/b/**", List.of("GET"),
                        List.of("PLATFORM_ADMIN"), List.of(), false, null, Map.of()), null));
        var policyCSecurityAnalyst = new PolicySnapshot(UUID.randomUUID(), TENANT_C, "C Analyst Only", 100, "ALLOW", true, 1,
                new PolicyDocument(new PolicyDocument.Conditions("/gateway/c/**", List.of("GET"),
                        List.of("SECURITY_ANALYST"), List.of(), false, null, Map.of()), null));

        var keySnapshotA = new GatewaySnapshot.ApiKeySnapshot(UUID.randomUUID(), UUID.randomUUID(), TENANT_A, "tenant-a",
                "svc-a", apiKeyA.prefix(), apiKeyA.keyHash(), "ACTIVE", "ACTIVE", "ACTIVE", null);

        GatewaySnapshot snap = new GatewaySnapshot(1L, Instant.now(), pem, ISSUER, AUDIENCE,
                List.of(routeA, routeB, routeC),
                List.of(policyATenantAdmin, policyAApiClient, policyBTenantAdmin, policyBPlatformAdmin, policyCSecurityAnalyst),
                List.of(keySnapshotA),
                List.of(),
                List.of());

        SnapshotStoreService store = mock(SnapshotStoreService.class);
        when(store.getSnapshot()).thenReturn(snap);
        ReactiveRateLimiter rl = mock(ReactiveRateLimiter.class);
        when(rl.checkLimit(anyString(), anyInt(), anyInt(), anyInt()))
                .thenReturn(Mono.just(new ReactiveRateLimiter.RateLimitResult(true, false, 100, 99, 0)));
        ReactiveThreatDetector threat = mock(ReactiveThreatDetector.class);
        when(threat.checkTempBlock(anyString()))
                .thenReturn(Mono.just(new ReactiveThreatDetector.TempBlockCheck(false, false)));
        when(threat.recordAuthFailure(any(), any(), any(), any(), any(), any())).thenReturn(Mono.empty());
        when(threat.recordInvalidApiKey(any(), any(), any(), any(), any())).thenReturn(Mono.empty());
        when(threat.recordAuthzDeny(any(), any(), any(), any(), any(), any())).thenReturn(Mono.empty());
        when(threat.recordRequestVolume(any(), any(), any(), any(), any(), any())).thenReturn(Mono.empty());
        ReactiveAuditPublisher audit = mock(ReactiveAuditPublisher.class);
        when(audit.publish(any(), any(), any(), any(), any(), any(), any(), any(), any(), any())).thenReturn(Mono.empty());

        filter = new ZeroTrustGatewayFilter(
                store, jwtVerifier, rl, threat, audit,
                JsonMapper.builder().build(), new SimpleMeterRegistry(),
                "demo-users,demo-orders", false, 100, 60, 100
        );
    }

    private String signJwt(List<String> flatRoles, List<String> rawTenantIds, Object tenantRolesClaim) throws Exception {
        JWTClaimsSet.Builder claims = new JWTClaimsSet.Builder()
                .subject(UUID.randomUUID().toString())
                .issuer(ISSUER)
                .audience(AUDIENCE)
                .expirationTime(Date.from(Instant.now().plusSeconds(300)))
                .claim("email", "user@example.com")
                .claim("roles", flatRoles)
                .claim("tenant_ids", rawTenantIds);
        if (tenantRolesClaim != null) {
            claims.claim("tenant_roles", tenantRolesClaim);
        }
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).build(), claims.build());
        jwt.sign(new RSASSASigner(keyPair.getPrivate()));
        return jwt.serialize();
    }

    private MockServerWebExchange callGatewayWithJwt(String path, String jwt) {
        var exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get(path)
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + jwt)
                        .build()
        );
        GatewayFilterChain chain = ex -> {
            ex.getResponse().setStatusCode(HttpStatus.OK);
            return Mono.empty();
        };
        StepVerifier.create(filter.filter(exchange, chain)).verifyComplete();
        return exchange;
    }

    @Test
    void scenariosA_B_C_preventCrossTenantRoleEscalationAndAllowOwnTenantAdmin() throws Exception {
        String jwt = signJwt(
                List.of("TENANT_ADMIN", "VIEWER"),
                List.of(TENANT_A.toString(), TENANT_B.toString()),
                List.of(
                        Map.of("tenantId", TENANT_A.toString(), "tenantSlug", "tenant-a", "role", "TENANT_ADMIN"),
                        Map.of("tenantId", TENANT_B.toString(), "tenantSlug", "tenant-b", "role", "VIEWER")
                )
        );

        // Scenario A & C: TENANT_ADMIN in A (VIEWER in B) MUST be denied on Tenant B's TENANT_ADMIN-only policy
        var resB = callGatewayWithJwt("/gateway/b/admin/orders", jwt);
        assertThat(resB.getResponse().getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
        assertThat(resB.getResponse().getHeaders().getFirst(ZeroGateConstants.HEADER_DECISION))
                .isEqualTo(ZeroGateConstants.DECISION_DENY);

        // Scenario B: Same user MUST succeed on Tenant A's TENANT_ADMIN-only policy
        var resA = callGatewayWithJwt("/gateway/a/admin/users", jwt);
        assertThat(resA.getResponse().getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(resA.getResponse().getHeaders().getFirst(ZeroGateConstants.HEADER_DECISION))
                .isEqualTo(ZeroGateConstants.DECISION_ALLOW);
    }

    @Test
    void scenariosD_E_F_failClosedOnMissingMalformedAndInconsistentClaims() throws Exception {
        // Scenario D: Missing tenant_roles despite flattened TENANT_ADMIN + raw tenant_ids
        String missing = signJwt(List.of("TENANT_ADMIN"), List.of(TENANT_A.toString()), null);
        assertThat(callGatewayWithJwt("/gateway/a/admin/users", missing).getResponse().getStatusCode())
                .isEqualTo(HttpStatus.FORBIDDEN);

        // Scenario E: Malformed tenant_roles (string, invalid UUID, fake role)
        String strClaim = signJwt(List.of("TENANT_ADMIN"), List.of(TENANT_A.toString()), "TENANT_ADMIN");
        assertThat(callGatewayWithJwt("/gateway/a/admin/users", strClaim).getResponse().getStatusCode())
                .isEqualTo(HttpStatus.FORBIDDEN);

        String badEntries = signJwt(
                List.of("TENANT_ADMIN"),
                List.of(TENANT_A.toString()),
                List.of(
                        Map.of("tenantId", "not-a-uuid", "role", "TENANT_ADMIN"),
                        Map.of("tenantId", TENANT_A.toString(), "role", "FAKE_ROLE")
                )
        );
        assertThat(callGatewayWithJwt("/gateway/a/admin/users", badEntries).getResponse().getStatusCode())
                .isEqualTo(HttpStatus.FORBIDDEN);

        // Scenario F: Raw tenant_ids includes Tenant B and flattened roles includes TENANT_ADMIN,
        // but tenant_roles only grants VIEWER in Tenant A
        String inconsistent = signJwt(
                List.of("TENANT_ADMIN"),
                List.of(TENANT_A.toString(), TENANT_B.toString()),
                List.of(Map.of("tenantId", TENANT_A.toString(), "tenantSlug", "tenant-a", "role", "VIEWER"))
        );
        assertThat(callGatewayWithJwt("/gateway/b/admin/orders", inconsistent).getResponse().getStatusCode())
                .isEqualTo(HttpStatus.FORBIDDEN);
        assertThat(callGatewayWithJwt("/gateway/a/admin/users", inconsistent).getResponse().getStatusCode())
                .isEqualTo(HttpStatus.FORBIDDEN);
    }

    @Test
    void scenarioG_multipleTenantAssignmentsStayStrictlyIsolated() throws Exception {
        // A = TENANT_ADMIN, B = VIEWER, C = SECURITY_ANALYST
        String jwt = signJwt(
                List.of("TENANT_ADMIN", "VIEWER", "SECURITY_ANALYST"),
                List.of(TENANT_A.toString(), TENANT_B.toString(), TENANT_C.toString()),
                List.of(
                        Map.of("tenantId", TENANT_A.toString(), "role", "TENANT_ADMIN"),
                        Map.of("tenantId", TENANT_B.toString(), "role", "VIEWER"),
                        Map.of("tenantId", TENANT_C.toString(), "role", "SECURITY_ANALYST")
                )
        );
        assertThat(callGatewayWithJwt("/gateway/a/admin/users", jwt).getResponse().getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(callGatewayWithJwt("/gateway/b/admin/orders", jwt).getResponse().getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
        assertThat(callGatewayWithJwt("/gateway/c/alerts", jwt).getResponse().getStatusCode()).isEqualTo(HttpStatus.OK);
    }

    @Test
    void scenarioH_platformAdminAuthorizationRemainsPreserved() throws Exception {
        String jwt = signJwt(
                List.of("PLATFORM_ADMIN"),
                List.of(TENANT_A.toString()),
                List.of(Map.of("tenantId", TENANT_A.toString(), "role", "PLATFORM_ADMIN"))
        );
        assertThat(callGatewayWithJwt("/gateway/b/admin/orders", jwt).getResponse().getStatusCode())
                .isEqualTo(HttpStatus.OK);
    }

    @Test
    void scenarioI_apiKeyAuthenticationAndTenantIsolationContinueWorking() {
        var allowedEx = MockServerWebExchange.from(
                MockServerHttpRequest.get("/gateway/a/items")
                        .header(ZeroGateConstants.HEADER_API_KEY, apiKeyA.plainKey())
                        .build()
        );
        StepVerifier.create(filter.filter(allowedEx, ex -> {
            ex.getResponse().setStatusCode(HttpStatus.OK);
            return Mono.empty();
        })).verifyComplete();
        assertThat(allowedEx.getResponse().getStatusCode()).isEqualTo(HttpStatus.OK);

        var crossTenantEx = MockServerWebExchange.from(
                MockServerHttpRequest.get("/gateway/b/items")
                        .header(ZeroGateConstants.HEADER_API_KEY, apiKeyA.plainKey())
                        .build()
        );
        StepVerifier.create(filter.filter(crossTenantEx, ex -> {
            ex.getResponse().setStatusCode(HttpStatus.OK);
            return Mono.empty();
        })).verifyComplete();
        assertThat(crossTenantEx.getResponse().getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
    }
}
