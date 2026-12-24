package com.zerogate.gateway;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.zerogate.gateway.service.ReactiveJwtVerifier;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ReactiveJwtVerifierTest {

    @Test
    void verifiesValidRs256AndRejectsExpiredWrongIssuerAndHs256() throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
        gen.initialize(2048);
        KeyPair kp = gen.generateKeyPair();

        String pem = "-----BEGIN PUBLIC KEY-----\n"
                + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII)).encodeToString(kp.getPublic().getEncoded())
                + "\n-----END PUBLIC KEY-----\n";

        ReactiveJwtVerifier verifier = new ReactiveJwtVerifier();
        verifier.updateKey(pem, "https://auth.zerogate.local", "zerogate-api");

        UUID userId = UUID.randomUUID();
        UUID tenantA = UUID.randomUUID();
        UUID tenantB = UUID.randomUUID();

        // Valid token with tenant_roles for A and extra unbacked raw tenant_ids entry for B
        SignedJWT valid = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.RS256).build(),
                new JWTClaimsSet.Builder()
                        .subject(userId.toString())
                        .issuer("https://auth.zerogate.local")
                        .audience("zerogate-api")
                        .expirationTime(Date.from(Instant.now().plusSeconds(300)))
                        .claim("email", "ops@acme.io")
                        .claim("roles", List.of("TENANT_ADMIN", "VIEWER"))
                        .claim("tenant_ids", List.of(tenantA.toString(), tenantB.toString()))
                        .claim("tenant_roles", List.of(
                                Map.of("tenantId", tenantA.toString(), "tenantSlug", "acme", "role", "TENANT_ADMIN")
                        ))
                        .build()
        );
        valid.sign(new RSASSASigner(kp.getPrivate()));
        var principal = verifier.verify(valid.serialize());
        assertThat(principal.userId()).isEqualTo(userId);
        assertThat(principal.platformAdmin()).isFalse();
        assertThat(principal.tenantIds()).containsExactly(tenantA);
        assertThat(principal.rolesForTenant(tenantA)).containsExactly("TENANT_ADMIN");
        assertThat(principal.rolesForTenant(tenantB)).isEmpty();

        // Missing tenant_roles fails closed even when raw tenant_ids and flattened roles exist
        SignedJWT missingTenantRoles = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.RS256).build(),
                new JWTClaimsSet.Builder()
                        .subject(userId.toString())
                        .issuer("https://auth.zerogate.local")
                        .audience("zerogate-api")
                        .expirationTime(Date.from(Instant.now().plusSeconds(300)))
                        .claim("roles", List.of("TENANT_ADMIN"))
                        .claim("tenant_ids", List.of(tenantA.toString()))
                        .build()
        );
        missingTenantRoles.sign(new RSASSASigner(kp.getPrivate()));
        var emptyPrincipal = verifier.verify(missingTenantRoles.serialize());
        assertThat(emptyPrincipal.tenantIds()).isEmpty();
        assertThat(emptyPrincipal.rolesForTenant(tenantA)).isEmpty();

        // Expired token
        SignedJWT expired = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.RS256).build(),
                new JWTClaimsSet.Builder()
                        .subject(userId.toString())
                        .issuer("https://auth.zerogate.local")
                        .audience("zerogate-api")
                        .expirationTime(Date.from(Instant.now().minusSeconds(60)))
                        .build()
        );
        expired.sign(new RSASSASigner(kp.getPrivate()));
        assertThatThrownBy(() -> verifier.verify(expired.serialize())).hasMessageContaining("expired");

        // Wrong issuer
        SignedJWT badIss = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.RS256).build(),
                new JWTClaimsSet.Builder()
                        .subject(userId.toString())
                        .issuer("https://evil.example")
                        .audience("zerogate-api")
                        .expirationTime(Date.from(Instant.now().plusSeconds(300)))
                        .build()
        );
        badIss.sign(new RSASSASigner(kp.getPrivate()));
        assertThatThrownBy(() -> verifier.verify(badIss.serialize())).hasMessageContaining("issuer");

        // Disallowed HS256 algorithm confusion attempt
        SignedJWT hs256 = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.HS256).build(),
                new JWTClaimsSet.Builder()
                        .subject(userId.toString())
                        .issuer("https://auth.zerogate.local")
                        .audience("zerogate-api")
                        .expirationTime(Date.from(Instant.now().plusSeconds(300)))
                        .build()
        );
        hs256.sign(new MACSigner("01234567890123456789012345678901"));
        assertThatThrownBy(() -> verifier.verify(hs256.serialize())).hasMessageContaining("Disallowed JWT algorithm");
    }
}
