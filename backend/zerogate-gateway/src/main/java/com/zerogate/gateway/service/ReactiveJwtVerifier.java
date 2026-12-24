package com.zerogate.gateway.service;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.zerogate.common.TenantRoleClaimParser;
import com.zerogate.common.ZeroGateConstants;
import org.springframework.stereotype.Service;

import java.security.KeyFactory;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Non-blocking RS256 JWT verifier with strict algorithm allowlist,
 * signature, expiration, issuer, and audience validation.
 */
@Service
public class ReactiveJwtVerifier {

    public record VerifiedPrincipal(
            UUID userId,
            String subject,
            String email,
            boolean platformAdmin,
            List<UUID> tenantIds,
            Map<UUID, Set<String>> tenantRoles
    ) {
        /**
         * Returns only the validated roles assigned specifically to {@code tenantId}
         * (plus {@code PLATFORM_ADMIN} if the caller holds platform-level admin privilege).
         * Never leaks roles from other tenants.
         */
        public List<String> rolesForTenant(UUID tenantId) {
            Set<String> scoped = TenantRoleClaimParser.rolesForTenant(tenantRoles, tenantId);
            if (!platformAdmin) {
                return List.copyOf(scoped);
            }
            Set<String> combined = new LinkedHashSet<>();
            combined.add(ZeroGateConstants.ROLE_PLATFORM_ADMIN);
            combined.addAll(scoped);
            return List.copyOf(combined);
        }
    }

    private record KeyState(RSAPublicKey publicKey, String issuer, String audience, String pem) {}

    private final AtomicReference<KeyState> keyState = new AtomicReference<>();

    public void updateKey(String publicKeyPem, String issuer, String audience) {
        if (publicKeyPem == null || publicKeyPem.isBlank()) return;
        KeyState prev = keyState.get();
        if (prev != null && publicKeyPem.equals(prev.pem())
                && Objects.equals(issuer, prev.issuer())
                && Objects.equals(audience, prev.audience())) {
            return;
        }
        try {
            String clean = publicKeyPem
                    .replaceAll("-----BEGIN PUBLIC KEY-----", "")
                    .replaceAll("-----END PUBLIC KEY-----", "")
                    .replaceAll("\\s+", "");
            byte[] decoded = Base64.getDecoder().decode(clean);
            RSAPublicKey rsa = (RSAPublicKey) KeyFactory.getInstance("RSA")
                    .generatePublic(new X509EncodedKeySpec(decoded));
            keyState.set(new KeyState(rsa, issuer, audience, publicKeyPem));
        } catch (Exception e) {
            throw new IllegalStateException("Invalid RS256 public key PEM in snapshot", e);
        }
    }

    public VerifiedPrincipal verify(String token) {
        KeyState state = keyState.get();
        if (state == null || state.publicKey() == null) {
            throw new IllegalArgumentException("JWT signing key not yet loaded");
        }
        try {
            SignedJWT jwt = SignedJWT.parse(token);
            // Strict algorithm allowlist: only RS256
            if (!JWSAlgorithm.RS256.equals(jwt.getHeader().getAlgorithm())) {
                throw new IllegalArgumentException("Disallowed JWT algorithm: " + jwt.getHeader().getAlgorithm());
            }
            if (!jwt.verify(new RSASSAVerifier(state.publicKey()))) {
                throw new IllegalArgumentException("Invalid JWT signature");
            }
            JWTClaimsSet claims = jwt.getJWTClaimsSet();
            Instant now = Instant.now();
            if (claims.getExpirationTime() == null || claims.getExpirationTime().toInstant().isBefore(now)) {
                throw new IllegalArgumentException("JWT token expired");
            }
            if (claims.getNotBeforeTime() != null && claims.getNotBeforeTime().toInstant().isAfter(now)) {
                throw new IllegalArgumentException("JWT token not yet valid");
            }
            if (state.issuer() != null && !state.issuer().equals(claims.getIssuer())) {
                throw new IllegalArgumentException("Invalid JWT issuer");
            }
            if (state.audience() != null && (claims.getAudience() == null || !claims.getAudience().contains(state.audience()))) {
                throw new IllegalArgumentException("Invalid JWT audience");
            }

            UUID userId = null;
            try {
                userId = UUID.fromString(claims.getSubject());
            } catch (Exception ignored) {}

            List<String> flatRoles = claims.getStringListClaim("roles");
            boolean platformAdmin = flatRoles != null && flatRoles.contains(ZeroGateConstants.ROLE_PLATFORM_ADMIN);

            // Derive tenant membership & per-tenant roles strictly from validated tenant_roles.
            // Never fall back to raw tenant_ids or flattened roles for tenant-scoped authorization.
            Map<UUID, Set<String>> tenantRoles = TenantRoleClaimParser.parse(claims.getClaim("tenant_roles"));
            List<UUID> tenantIds = List.copyOf(TenantRoleClaimParser.authorizedTenantIds(tenantRoles));

            return new VerifiedPrincipal(
                    userId,
                    claims.getSubject(),
                    claims.getStringClaim("email"),
                    platformAdmin,
                    tenantIds,
                    tenantRoles
            );
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalArgumentException("Malformed JWT token");
        }
    }
}
