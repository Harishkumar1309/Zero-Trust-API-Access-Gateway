package com.zerogate.management.tenant.controller;

import com.zerogate.common.ZeroGateConstants;
import com.zerogate.management.audit.service.AuditService;
import com.zerogate.management.common.ApiException;
import com.zerogate.management.gateway.SnapshotPublisherService;
import com.zerogate.management.identity.entity.UserEntity;
import com.zerogate.management.identity.repository.UserRepository;
import com.zerogate.management.security.SecurityContextHelper;
import com.zerogate.management.tenant.entity.TenantEntity;
import com.zerogate.management.tenant.entity.TenantMemberEntity;
import com.zerogate.management.tenant.repository.TenantMemberRepository;
import com.zerogate.management.tenant.repository.TenantRepository;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1/tenants")
@Tag(name = "Tenants")
public class TenantController {

    private static final Set<String> VALID_ROLES = Set.of(
            ZeroGateConstants.ROLE_PLATFORM_ADMIN,
            ZeroGateConstants.ROLE_TENANT_ADMIN,
            ZeroGateConstants.ROLE_SECURITY_ANALYST,
            ZeroGateConstants.ROLE_API_DEVELOPER,
            ZeroGateConstants.ROLE_VIEWER
    );

    private final TenantRepository tenantRepository;
    private final TenantMemberRepository memberRepository;
    private final UserRepository userRepository;
    private final SecurityContextHelper security;
    private final AuditService auditService;
    private final SnapshotPublisherService snapshotPublisher;

    public TenantController(
            TenantRepository tenantRepository,
            TenantMemberRepository memberRepository,
            UserRepository userRepository,
            SecurityContextHelper security,
            AuditService auditService,
            SnapshotPublisherService snapshotPublisher
    ) {
        this.tenantRepository = tenantRepository;
        this.memberRepository = memberRepository;
        this.userRepository = userRepository;
        this.security = security;
        this.auditService = auditService;
        this.snapshotPublisher = snapshotPublisher;
    }

    public record TenantDto(UUID id, String name, String slug, String status, int memberCount, Instant createdAt, Instant updatedAt) {}

    public record MemberDto(UUID id, UUID userId, String email, String fullName, String role, Instant createdAt) {}

    public record CreateTenantRequest(
            @NotBlank String name,
            @NotBlank @Pattern(regexp = "^[a-z0-9-]+$", message = "Slug must be lowercase alphanumeric with hyphens") String slug
    ) {}

    public record UpdateTenantRequest(
            @NotBlank String name,
            @Pattern(regexp = "ACTIVE|SUSPENDED|INACTIVE") String status
    ) {}

    public record AddMemberRequest(
            @NotBlank @Email String email,
            @NotBlank String role
    ) {}

    @GetMapping
    @Transactional(readOnly = true)
    public List<TenantDto> listTenants() {
        var user = security.currentUser();
        List<TenantEntity> tenants = user.isPlatformAdmin()
                ? tenantRepository.findAll()
                : tenantRepository.findAllById(user.tenantIds());
        return tenants.stream().map(this::toDto).toList();
    }

    @PostMapping
    @Transactional
    public ResponseEntity<TenantDto> createTenant(@Valid @RequestBody CreateTenantRequest req) {
        security.requirePlatformAdmin();
        if (tenantRepository.existsBySlug(req.slug().trim().toLowerCase())) {
            throw ApiException.conflict("Tenant slug already exists");
        }
        TenantEntity entity = new TenantEntity();
        entity.setName(req.name().trim());
        entity.setSlug(req.slug().trim().toLowerCase());
        entity.setStatus("ACTIVE");
        entity = tenantRepository.save(entity);

        auditService.record(entity.getId(), null, null, "TENANT_CREATED",
                "/api/v1/tenants", "POST", "ALLOW", "Created tenant " + entity.getSlug(),
                null, Map.of("slug", entity.getSlug()));
        snapshotPublisher.publishSnapshot();
        return ResponseEntity.status(HttpStatus.CREATED).body(toDto(entity));
    }

    @GetMapping("/{id}")
    @Transactional(readOnly = true)
    public TenantDto getTenant(@PathVariable UUID id) {
        security.requireTenantAccess(id);
        TenantEntity tenant = tenantRepository.findById(id)
                .orElseThrow(() -> ApiException.notFound("Tenant not found"));
        return toDto(tenant);
    }

    @PutMapping("/{id}")
    @Transactional
    public TenantDto updateTenant(@PathVariable UUID id, @Valid @RequestBody UpdateTenantRequest req) {
        security.requireTenantRole(id, ZeroGateConstants.ROLE_PLATFORM_ADMIN, ZeroGateConstants.ROLE_TENANT_ADMIN);
        TenantEntity tenant = tenantRepository.findById(id)
                .orElseThrow(() -> ApiException.notFound("Tenant not found"));
        tenant.setName(req.name().trim());
        if (req.status() != null) {
            tenant.setStatus(req.status());
        }
        tenant = tenantRepository.save(tenant);
        auditService.record(tenant.getId(), null, null, "TENANT_UPDATED",
                "/api/v1/tenants/" + id, "PUT", "ALLOW", "Updated tenant " + tenant.getSlug(),
                null, Map.of("status", tenant.getStatus()));
        snapshotPublisher.publishSnapshot();
        return toDto(tenant);
    }

    @GetMapping("/{id}/members")
    @Transactional(readOnly = true)
    public List<MemberDto> listMembers(@PathVariable UUID id) {
        security.requireTenantAccess(id);
        return memberRepository.findByTenantIdWithUser(id).stream()
                .map(m -> new MemberDto(m.getId(), m.getUser().getId(), m.getUser().getEmail(),
                        m.getUser().getFullName(), m.getRole(), m.getCreatedAt()))
                .toList();
    }

    @PostMapping("/{id}/members")
    @Transactional
    public ResponseEntity<MemberDto> addMember(@PathVariable UUID id, @Valid @RequestBody AddMemberRequest req) {
        security.requireTenantRole(id, ZeroGateConstants.ROLE_PLATFORM_ADMIN, ZeroGateConstants.ROLE_TENANT_ADMIN);
        String role = req.role().toUpperCase();
        if (!VALID_ROLES.contains(role)) {
            throw ApiException.badRequest("Invalid role: " + role);
        }
        if (ZeroGateConstants.ROLE_PLATFORM_ADMIN.equals(role) && !security.currentUser().isPlatformAdmin()) {
            throw ApiException.forbidden("Only PLATFORM_ADMIN can grant PLATFORM_ADMIN role");
        }
        TenantEntity tenant = tenantRepository.findById(id)
                .orElseThrow(() -> ApiException.notFound("Tenant not found"));
        UserEntity user = userRepository.findByEmailIgnoreCase(req.email().trim())
                .orElseThrow(() -> ApiException.notFound("User with email not found"));

        TenantMemberEntity member = memberRepository.findByTenantIdAndUserId(id, user.getId())
                .orElseGet(() -> {
                    TenantMemberEntity nm = new TenantMemberEntity();
                    nm.setTenant(tenant);
                    nm.setUser(user);
                    return nm;
                });
        if (member.getId() != null
                && ZeroGateConstants.ROLE_PLATFORM_ADMIN.equals(member.getRole())
                && !security.currentUser().isPlatformAdmin()) {
            throw ApiException.forbidden("Only PLATFORM_ADMIN can modify an existing PLATFORM_ADMIN membership");
        }
        member.setRole(role);
        member = memberRepository.save(member);

        auditService.record(tenant.getId(), null, null, "TENANT_MEMBER_UPDATED",
                "/api/v1/tenants/" + id + "/members", "POST", "ALLOW",
                "Assigned role " + role + " to " + user.getEmail(), null, Map.of("role", role));
        return ResponseEntity.status(HttpStatus.CREATED).body(new MemberDto(
                member.getId(), user.getId(), user.getEmail(), user.getFullName(), member.getRole(), member.getCreatedAt()
        ));
    }

    private TenantDto toDto(TenantEntity t) {
        int members = memberRepository.findByTenantIdWithUser(t.getId()).size();
        return new TenantDto(t.getId(), t.getName(), t.getSlug(), t.getStatus(), members, t.getCreatedAt(), t.getUpdatedAt());
    }
}
