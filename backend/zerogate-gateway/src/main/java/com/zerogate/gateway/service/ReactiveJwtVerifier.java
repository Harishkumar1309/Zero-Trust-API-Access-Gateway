package com.zerogate.gateway.service;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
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
            List<String> roles,
            List<UUID> tenantIds
    ) {}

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

            List<String> roles = claims.getStringListClaim("roles");
            List<String> rawTenants = claims.getStringListClaim("tenant_ids");
            List<UUID> tenantIds = new ArrayList<>();
            if (rawTenants != null) {
                for (String t : rawTenants) {
                    try {
                        tenantIds.add(UUID.fromString(t));
                    } catch (Exception ignored) {}
                }
            }
            return new VerifiedPrincipal(
                    userId,
                    claims.getSubject(),
                    claims.getStringClaim("email"),
                    roles == null ? List.of() : roles,
                    tenantIds
            );
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalArgumentException("Malformed JWT token");
        }
    }
}
