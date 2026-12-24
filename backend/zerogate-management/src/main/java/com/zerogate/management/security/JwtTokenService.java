package com.zerogate.management.security;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.zerogate.management.identity.entity.UserEntity;
import com.zerogate.management.tenant.entity.TenantMemberEntity;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.*;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@Service
public class JwtTokenService {

    private final JwtEncoder jwtEncoder;
    private final JwtKeyProvider keyProvider;
    private final String issuer;
    private final String audience;
    private final Duration accessTtl;

    public JwtTokenService(
            JwtKeyProvider keyProvider,
            @Value("${zerogate.jwt.issuer}") String issuer,
            @Value("${zerogate.jwt.audience}") String audience,
            @Value("${zerogate.jwt.access-ttl-minutes:15}") long accessTtlMinutes
    ) {
        this.keyProvider = keyProvider;
        this.issuer = issuer;
        this.audience = audience;
        this.accessTtl = Duration.ofMinutes(accessTtlMinutes);

        RSAKey rsaKey = new RSAKey.Builder(keyProvider.getPublicKey())
                .privateKey(keyProvider.getPrivateKey())
                .keyID("zerogate-rs256-1")
                .build();
        this.jwtEncoder = new NimbusJwtEncoder(new ImmutableJWKSet<>(new JWKSet(rsaKey)));
    }

    public String issueAccessToken(UserEntity user, List<TenantMemberEntity> memberships) {
        Instant now = Instant.now();
        Instant expiresAt = now.plus(accessTtl);

        List<String> roles = memberships.stream()
                .map(TenantMemberEntity::getRole)
                .distinct()
                .toList();
        List<String> tenantIds = memberships.stream()
                .map(m -> m.getTenant().getId().toString())
                .distinct()
                .toList();
        List<Map<String, String>> tenantRoles = memberships.stream()
                .map(m -> Map.of(
                        "tenantId", m.getTenant().getId().toString(),
                        "tenantSlug", m.getTenant().getSlug(),
                        "role", m.getRole()
                ))
                .toList();

        JwtClaimsSet claims = JwtClaimsSet.builder()
                .issuer(issuer)
                .audience(List.of(audience))
                .subject(user.getId().toString())
                .id(UUID.randomUUID().toString())
                .issuedAt(now)
                .expiresAt(expiresAt)
                .claim("email", user.getEmail())
                .claim("name", user.getFullName())
                .claim("roles", roles)
                .claim("tenant_ids", tenantIds)
                .claim("tenant_roles", tenantRoles)
                .build();

        JwsHeader header = JwsHeader.with(SignatureAlgorithm.RS256)
                .keyId("zerogate-rs256-1")
                .build();
        return jwtEncoder.encode(JwtEncoderParameters.from(header, claims)).getTokenValue();
    }

    public long getAccessTtlSeconds() {
        return accessTtl.toSeconds();
    }

    public String getIssuer() { return issuer; }
    public String getAudience() { return audience; }
    public String getPublicKeyPem() { return keyProvider.getPublicKeyPem(); }
}
