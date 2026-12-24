package com.zerogate.management.identity.service;

import com.zerogate.common.CryptoUtils;
import com.zerogate.common.ZeroGateConstants;
import com.zerogate.management.audit.service.AuditService;
import com.zerogate.management.common.ApiException;
import com.zerogate.management.identity.entity.RefreshTokenEntity;
import com.zerogate.management.identity.entity.UserEntity;
import com.zerogate.management.identity.repository.RefreshTokenRepository;
import com.zerogate.management.identity.repository.UserRepository;
import com.zerogate.management.security.JwtTokenService;
import com.zerogate.management.tenant.entity.TenantEntity;
import com.zerogate.management.tenant.entity.TenantMemberEntity;
import com.zerogate.management.tenant.repository.TenantMemberRepository;
import com.zerogate.management.tenant.repository.TenantRepository;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@Service
public class AuthService {

    // Pre-computed BCrypt dummy hash for constant-time resistance against account enumeration
    private static final String DUMMY_BCRYPT_HASH =
            "$2a$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW";

    private final UserRepository userRepository;
    private final RefreshTokenRepository refreshTokenRepository;
    private final TenantRepository tenantRepository;
    private final TenantMemberRepository tenantMemberRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtTokenService jwtTokenService;
    private final AuditService auditService;
    private final Duration refreshTtl;
    private final boolean allowSelfRegistration;

    public AuthService(
            UserRepository userRepository,
            RefreshTokenRepository refreshTokenRepository,
            TenantRepository tenantRepository,
            TenantMemberRepository tenantMemberRepository,
            PasswordEncoder passwordEncoder,
            JwtTokenService jwtTokenService,
            AuditService auditService,
            @Value("${zerogate.jwt.refresh-ttl-days:7}") long refreshTtlDays,
            @Value("${zerogate.auth.allow-self-registration:true}") boolean allowSelfRegistration
    ) {
        this.userRepository = userRepository;
        this.refreshTokenRepository = refreshTokenRepository;
        this.tenantRepository = tenantRepository;
        this.tenantMemberRepository = tenantMemberRepository;
        this.passwordEncoder = passwordEncoder;
        this.jwtTokenService = jwtTokenService;
        this.auditService = auditService;
        this.refreshTtl = Duration.ofDays(refreshTtlDays);
        this.allowSelfRegistration = allowSelfRegistration;
    }

    public record MembershipView(UUID tenantId, String tenantName, String tenantSlug, String role) {}

    public record UserProfile(
            UUID id,
            String email,
            String fullName,
            String status,
            List<String> roles,
            List<MembershipView> memberships,
            Instant createdAt
    ) {}

    public record AuthResponse(
            String accessToken,
            String refreshToken,
            String tokenType,
            long expiresIn,
            UserProfile user
    ) {}

    @Transactional(noRollbackFor = ApiException.class)
    public AuthResponse register(String email, String password, String fullName, String sourceIp) {
        if (!allowSelfRegistration) {
            auditService.record(null, null, null, "AUTH_FAILURE",
                    "/api/v1/auth/register", "POST", "DENY",
                    "Self-registration is disabled in this environment", sourceIp, Map.of());
            throw ApiException.forbidden("Public registration is disabled. Contact a platform administrator.");
        }
        String normalizedEmail = email.trim().toLowerCase();
        if (userRepository.existsByEmailIgnoreCase(normalizedEmail)) {
            throw ApiException.conflict("An account with this email already exists");
        }
        boolean firstUser = userRepository.count() == 0;

        UserEntity user = new UserEntity();
        user.setEmail(normalizedEmail);
        user.setPasswordHash(passwordEncoder.encode(password));
        user.setFullName(fullName.trim());
        user.setStatus("ACTIVE");
        user = userRepository.save(user);

        // First registered user becomes PLATFORM_ADMIN; subsequent self-registrations get least-privilege VIEWER
        String assignedRole = firstUser ? ZeroGateConstants.ROLE_PLATFORM_ADMIN : ZeroGateConstants.ROLE_VIEWER;
        TenantEntity defaultTenant = tenantRepository.findBySlug("acme-corp")
                .orElseGet(() -> {
                    TenantEntity t = new TenantEntity();
                    t.setName("Default Organization");
                    t.setSlug("default-org-" + UUID.randomUUID().toString().substring(0, 6));
                    t.setStatus("ACTIVE");
                    return tenantRepository.save(t);
                });

        TenantMemberEntity member = new TenantMemberEntity();
        member.setTenant(defaultTenant);
        member.setUser(user);
        member.setRole(firstUser ? assignedRole : ZeroGateConstants.ROLE_VIEWER);
        tenantMemberRepository.save(member);

        auditService.record(defaultTenant.getId(), null, null, "USER_REGISTERED",
                "/api/v1/auth/register", "POST", "ALLOW",
                "Registered user " + normalizedEmail + " with role " + member.getRole(),
                sourceIp, Map.of("email", normalizedEmail, "role", member.getRole()));

        return issueTokens(user);
    }

    @Transactional
    public AuthResponse login(String email, String password, String sourceIp) {
        String normalizedEmail = email.trim().toLowerCase();
        UserEntity user = userRepository.findByEmailIgnoreCase(normalizedEmail).orElse(null);

        if (user == null) {
            // Perform dummy BCrypt verification to equalize latency and resist account enumeration
            passwordEncoder.matches(password, DUMMY_BCRYPT_HASH);
            auditService.record(null, null, null, "AUTH_FAILURE",
                    "/api/v1/auth/login", "POST", "DENY",
                    "Invalid email or password", sourceIp, Map.of("email", normalizedEmail));
            throw ApiException.unauthorized("Invalid email or password");
        }
        if (!"ACTIVE".equals(user.getStatus())
                || !passwordEncoder.matches(password, user.getPasswordHash())) {
            auditService.record(null, null, null, "AUTH_FAILURE",
                    "/api/v1/auth/login", "POST", "DENY",
                    "Invalid email or password", sourceIp, Map.of("email", normalizedEmail));
            throw ApiException.unauthorized("Invalid email or password");
        }

        AuthResponse response = issueTokens(user);
        auditService.record(null, null, null, "AUTH_SUCCESS",
                "/api/v1/auth/login", "POST", "ALLOW",
                "Administrator authenticated successfully", sourceIp, Map.of("userId", user.getId().toString()));
        return response;
    }

    @Transactional
    public AuthResponse refresh(String rawRefreshToken, String sourceIp) {
        String hash = CryptoUtils.sha256Hex(rawRefreshToken);
        RefreshTokenEntity stored = refreshTokenRepository.findByTokenHash(hash)
                .orElseThrow(() -> {
                    auditService.record(null, null, null, "AUTH_FAILURE",
                            "/api/v1/auth/refresh", "POST", "DENY",
                            "Unknown refresh token presented", sourceIp, Map.of());
                    return ApiException.unauthorized("Invalid refresh token");
                });

        // Replay detection: presenting an already revoked refresh token revokes all user sessions!
        if (stored.getRevokedAt() != null) {
            refreshTokenRepository.revokeAllForUser(stored.getUser().getId(), Instant.now());
            auditService.record(null, null, null, "THREAT_REFRESH_REPLAY",
                    "/api/v1/auth/refresh", "POST", "BLOCKED",
                    "Revoked refresh token replayed; all active user sessions revoked",
                    sourceIp, Map.of("userId", stored.getUser().getId().toString(), "severity", "HIGH"));
            throw ApiException.unauthorized("Refresh token has been revoked");
        }

        if (stored.getExpiresAt().isBefore(Instant.now())) {
            stored.setRevokedAt(Instant.now());
            refreshTokenRepository.save(stored);
            throw ApiException.unauthorized("Refresh token expired");
        }

        UserEntity user = stored.getUser();
        if (!"ACTIVE".equals(user.getStatus())) {
            throw ApiException.unauthorized("Account is not active");
        }

        // Atomic conditional revoke prevents concurrent double-rotation races
        int revoked = refreshTokenRepository.revokeIfActive(stored.getId(), Instant.now());
        if (revoked == 0) {
            refreshTokenRepository.revokeAllForUser(user.getId(), Instant.now());
            auditService.record(null, null, null, "THREAT_REFRESH_REPLAY",
                    "/api/v1/auth/refresh", "POST", "BLOCKED",
                    "Concurrent refresh token race/replay detected; all sessions revoked",
                    sourceIp, Map.of("userId", user.getId().toString(), "severity", "HIGH"));
            throw ApiException.unauthorized("Refresh token has already been used");
        }
        return issueTokens(user);
    }

    @Transactional
    public void logout(String rawRefreshToken, String sourceIp) {
        if (rawRefreshToken != null && !rawRefreshToken.isBlank()) {
            String hash = CryptoUtils.sha256Hex(rawRefreshToken);
            refreshTokenRepository.findByTokenHash(hash).ifPresent(token -> {
                if (token.getRevokedAt() == null) {
                    token.setRevokedAt(Instant.now());
                    refreshTokenRepository.save(token);
                }
            });
        }
        auditService.record(null, null, null, "AUTH_LOGOUT",
                "/api/v1/auth/logout", "POST", "ALLOW", "Session revoked", sourceIp, Map.of());
    }

    @Transactional(readOnly = true)
    public UserProfile getProfile(UUID userId) {
        UserEntity user = userRepository.findById(userId)
                .orElseThrow(() -> ApiException.notFound("User not found"));
        return buildProfile(user, tenantMemberRepository.findByUserIdWithTenant(user.getId()));
    }

    @Transactional
    public void changePassword(UUID userId, String currentPassword, String newPassword, String sourceIp) {
        UserEntity user = userRepository.findById(userId)
                .orElseThrow(() -> ApiException.notFound("User not found"));
        if (!passwordEncoder.matches(currentPassword, user.getPasswordHash())) {
            throw ApiException.badRequest("Current password is incorrect");
        }
        user.setPasswordHash(passwordEncoder.encode(newPassword));
        userRepository.save(user);
        refreshTokenRepository.revokeAllForUser(user.getId(), Instant.now());
        auditService.record(null, null, null, "PASSWORD_CHANGED",
                "/api/v1/auth/change-password", "POST", "ALLOW",
                "User password changed and existing refresh tokens revoked",
                sourceIp, Map.of("userId", user.getId().toString()));
    }

    private AuthResponse issueTokens(UserEntity user) {
        List<TenantMemberEntity> memberships = tenantMemberRepository.findByUserIdWithTenant(user.getId());
        String accessToken = jwtTokenService.issueAccessToken(user, memberships);

        String rawRefresh = CryptoUtils.generateOpaqueToken();
        RefreshTokenEntity rt = new RefreshTokenEntity();
        rt.setUser(user);
        rt.setTokenHash(CryptoUtils.sha256Hex(rawRefresh));
        rt.setExpiresAt(Instant.now().plus(refreshTtl));
        refreshTokenRepository.save(rt);

        return new AuthResponse(
                accessToken,
                rawRefresh,
                "Bearer",
                jwtTokenService.getAccessTtlSeconds(),
                buildProfile(user, memberships)
        );
    }

    private UserProfile buildProfile(UserEntity user, List<TenantMemberEntity> memberships) {
        List<String> roles = memberships.stream().map(TenantMemberEntity::getRole).distinct().toList();
        List<MembershipView> views = memberships.stream()
                .map(m -> new MembershipView(
                        m.getTenant().getId(),
                        m.getTenant().getName(),
                        m.getTenant().getSlug(),
                        m.getRole()
                ))
                .toList();
        return new UserProfile(
                user.getId(),
                user.getEmail(),
                user.getFullName(),
                user.getStatus(),
                roles,
                views,
                user.getCreatedAt()
        );
    }
}
