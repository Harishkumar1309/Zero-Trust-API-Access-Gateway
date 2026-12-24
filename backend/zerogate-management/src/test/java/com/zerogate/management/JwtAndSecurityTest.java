package com.zerogate.management;

import com.zerogate.management.identity.entity.UserEntity;
import com.zerogate.management.security.JwtKeyProvider;
import com.zerogate.management.security.JwtTokenService;
import com.zerogate.management.tenant.entity.TenantEntity;
import com.zerogate.management.tenant.entity.TenantMemberEntity;
import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;

import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

class JwtAndSecurityTest {

    @Test
    void issuesAndDecodesValidRs256JwtWithTenantClaims() {
        JwtKeyProvider provider = new JwtKeyProvider("", "", false);
        JwtTokenService tokenService = new JwtTokenService(provider, "https://auth.zerogate.local", "zerogate-api", 15);

        UserEntity user = new UserEntity();
        user.setId(UUID.randomUUID());
        user.setEmail("admin@zerogate.local");
        user.setFullName("Admin User");

        TenantEntity tenant = new TenantEntity();
        tenant.setId(UUID.randomUUID());
        tenant.setSlug("acme-corp");

        TenantMemberEntity member = new TenantMemberEntity();
        member.setTenant(tenant);
        member.setUser(user);
        member.setRole("PLATFORM_ADMIN");

        String token = tokenService.issueAccessToken(user, List.of(member));
        assertThat(token).isNotBlank();

        var decoder = NimbusJwtDecoder.withPublicKey(provider.getPublicKey())
                .signatureAlgorithm(SignatureAlgorithm.RS256)
                .build();
        var jwt = decoder.decode(token);

        assertThat(jwt.getSubject()).isEqualTo(user.getId().toString());
        assertThat(jwt.getIssuer().toString()).isEqualTo("https://auth.zerogate.local");
        assertThat(jwt.getAudience()).contains("zerogate-api");
        assertThat(jwt.getClaimAsStringList("roles")).containsExactly("PLATFORM_ADMIN");
        assertThat(jwt.getClaimAsStringList("tenant_ids")).containsExactly(tenant.getId().toString());
    }

    @Test
    void bcryptHashesAndVerifiesPasswordsProperly() {
        BCryptPasswordEncoder encoder = new BCryptPasswordEncoder(12);
        String raw = "SecureZeroGate#2026";
        String hash = encoder.encode(raw);
        assertThat(hash).isNotEqualTo(raw);
        assertThat(encoder.matches(raw, hash)).isTrue();
        assertThat(encoder.matches("wrong", hash)).isFalse();
    }

    @Test
    void jwtKeyProviderFailsFastInProductionWithoutExternalKeys() {
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> new JwtKeyProvider("", "", true))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("mandatory in production");
    }

    @Test
    void authServiceRejectsSelfRegistrationWhenDisabledWith403() {
        var audit = org.mockito.Mockito.mock(com.zerogate.management.audit.service.AuditService.class);
        var service = new com.zerogate.management.identity.service.AuthService(
                org.mockito.Mockito.mock(com.zerogate.management.identity.repository.UserRepository.class),
                org.mockito.Mockito.mock(com.zerogate.management.identity.repository.RefreshTokenRepository.class),
                org.mockito.Mockito.mock(com.zerogate.management.tenant.repository.TenantRepository.class),
                org.mockito.Mockito.mock(com.zerogate.management.tenant.repository.TenantMemberRepository.class),
                new BCryptPasswordEncoder(4),
                org.mockito.Mockito.mock(com.zerogate.management.security.JwtTokenService.class),
                audit, 7, false
        );
        org.assertj.core.api.Assertions.assertThatThrownBy(
                        () -> service.register("x@example.com", "StrongPass#1234", "Test User", "1.2.3.4"))
                .isInstanceOf(com.zerogate.management.common.ApiException.class)
                .hasFieldOrPropertyWithValue("status", org.springframework.http.HttpStatus.FORBIDDEN);
    }
}
