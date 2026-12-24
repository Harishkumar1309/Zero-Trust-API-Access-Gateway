package com.zerogate.management.policy.controller;

import com.zerogate.common.ZeroGateConstants;
import com.zerogate.common.policy.PolicyDocument;
import com.zerogate.common.policy.PolicyEvaluator;
import com.zerogate.common.policy.PolicySnapshot;
import com.zerogate.management.audit.service.AuditService;
import com.zerogate.management.common.ApiException;
import com.zerogate.management.gateway.SnapshotPublisherService;
import com.zerogate.management.policy.entity.PolicyEntity;
import com.zerogate.management.policy.entity.PolicyVersionEntity;
import com.zerogate.management.policy.repository.PolicyRepository;
import com.zerogate.management.policy.repository.PolicyVersionRepository;
import com.zerogate.management.security.SecurityContextHelper;
import com.zerogate.management.tenant.entity.TenantEntity;
import com.zerogate.management.tenant.repository.TenantRepository;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import jakarta.validation.constraints.*;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1/policies")
@Tag(name = "Policies & Simulator")
public class PolicyController {

    private final PolicyRepository policyRepository;
    private final PolicyVersionRepository versionRepository;
    private final TenantRepository tenantRepository;
    private final SecurityContextHelper security;
    private final AuditService auditService;
    private final SnapshotPublisherService snapshotPublisher;

    public PolicyController(
            PolicyRepository policyRepository,
            PolicyVersionRepository versionRepository,
            TenantRepository tenantRepository,
            SecurityContextHelper security,
            AuditService auditService,
            SnapshotPublisherService snapshotPublisher
    ) {
        this.policyRepository = policyRepository;
        this.versionRepository = versionRepository;
        this.tenantRepository = tenantRepository;
        this.security = security;
        this.auditService = auditService;
        this.snapshotPublisher = snapshotPublisher;
    }

    public record PolicyDto(
            UUID id,
            UUID tenantId,
            String tenantName,
            String tenantSlug,
            String name,
            String description,
            int priority,
            String effect,
            PolicyDocument rules,
            int version,
            boolean enabled,
            Instant createdAt,
            Instant updatedAt
    ) {}

    public record PolicyVersionDto(
            UUID id,
            UUID policyId,
            int version,
            String name,
            String description,
            int priority,
            String effect,
            PolicyDocument rules,
            boolean enabled,
            UUID createdBy,
            Instant createdAt
    ) {}

    public record CreatePolicyRequest(
            @NotNull UUID tenantId,
            @NotBlank String name,
            String description,
            @Min(1) @Max(10000) int priority,
            @NotBlank @Pattern(regexp = "ALLOW|DENY") String effect,
            @NotNull PolicyDocument rules,
            Boolean enabled
    ) {}

    public record UpdatePolicyRequest(
            @NotBlank String name,
            String description,
            @Min(1) @Max(10000) int priority,
            @NotBlank @Pattern(regexp = "ALLOW|DENY") String effect,
            @NotNull PolicyDocument rules,
            boolean enabled
    ) {}

    public record SimulateRequest(
            @NotNull UUID tenantId,
            String clientIdentifier,
            @NotBlank String httpMethod,
            @NotBlank String path,
            List<String> roles,
            boolean trustedDevice,
            Map<String, String> attributes
    ) {}

    public record RollbackRequest(@Min(1) int targetVersion) {}

    @GetMapping
    @Transactional(readOnly = true)
    public List<PolicyDto> listPolicies(@RequestParam(required = false) UUID tenantId) {
        var user = security.currentUser();
        List<PolicyEntity> policies;
        if (tenantId != null) {
            security.requireTenantAccess(tenantId);
            policies = policyRepository.findByTenantIds(List.of(tenantId));
        } else {
            policies = user.isPlatformAdmin()
                    ? policyRepository.findAllWithTenant()
                    : (user.tenantIds().isEmpty() ? List.of() : policyRepository.findByTenantIds(user.tenantIds()));
        }
        return policies.stream().map(this::toDto).toList();
    }

    @PostMapping
    @Transactional
    public ResponseEntity<PolicyDto> createPolicy(@Valid @RequestBody CreatePolicyRequest req) {
        security.requireTenantRole(req.tenantId(), ZeroGateConstants.ROLE_PLATFORM_ADMIN, ZeroGateConstants.ROLE_TENANT_ADMIN);

        String validationError = PolicyEvaluator.validatePolicyDocument(req.rules());
        if (validationError != null) {
            throw ApiException.badRequest(validationError);
        }
        if (policyRepository.existsByTenantIdAndName(req.tenantId(), req.name().trim())) {
            throw ApiException.conflict("A policy with this name already exists in the tenant");
        }
        TenantEntity tenant = tenantRepository.findById(req.tenantId())
                .orElseThrow(() -> ApiException.notFound("Tenant not found"));

        PolicyEntity policy = new PolicyEntity();
        policy.setTenant(tenant);
        policy.setName(req.name().trim());
        policy.setDescription(req.description());
        policy.setPriority(req.priority());
        policy.setEffect(req.effect().toUpperCase());
        policy.setRules(req.rules());
        policy.setVersion(1);
        policy.setEnabled(req.enabled() == null || req.enabled());
        policy = policyRepository.save(policy);

        saveVersion(policy, security.currentUser().userId());
        auditService.record(tenant.getId(), null, null, "POLICY_CREATED",
                "/api/v1/policies", "POST", "ALLOW",
                "Created policy '" + policy.getName() + "' (" + policy.getEffect() + ")",
                null, Map.of("policyId", policy.getId().toString(), "version", 1));
        snapshotPublisher.publishSnapshot();
        return ResponseEntity.status(HttpStatus.CREATED).body(toDto(policy));
    }

    @GetMapping("/{id}")
    @Transactional(readOnly = true)
    public PolicyDto getPolicy(@PathVariable UUID id) {
        PolicyEntity policy = policyRepository.findByIdWithTenant(id)
                .orElseThrow(() -> ApiException.notFound("Policy not found"));
        security.requireTenantAccess(policy.getTenant().getId());
        return toDto(policy);
    }

    @GetMapping("/{id}/versions")
    @Transactional(readOnly = true)
    public List<PolicyVersionDto> listVersions(@PathVariable UUID id) {
        PolicyEntity policy = policyRepository.findByIdWithTenant(id)
                .orElseThrow(() -> ApiException.notFound("Policy not found"));
        security.requireTenantAccess(policy.getTenant().getId());
        return versionRepository.findByPolicyIdOrderByVersionDesc(id).stream()
                .map(v -> new PolicyVersionDto(v.getId(), v.getPolicyId(), v.getVersion(),
                        v.getName(), v.getDescription(), v.getPriority(), v.getEffect(),
                        v.getRules(), v.isEnabled(), v.getCreatedBy(), v.getCreatedAt()))
                .toList();
    }

    @PutMapping("/{id}")
    @Transactional
    public PolicyDto updatePolicy(@PathVariable UUID id, @Valid @RequestBody UpdatePolicyRequest req) {
        PolicyEntity policy = policyRepository.findByIdWithTenant(id)
                .orElseThrow(() -> ApiException.notFound("Policy not found"));
        security.requireTenantRole(policy.getTenant().getId(), ZeroGateConstants.ROLE_PLATFORM_ADMIN, ZeroGateConstants.ROLE_TENANT_ADMIN);

        String validationError = PolicyEvaluator.validatePolicyDocument(req.rules());
        if (validationError != null) {
            throw ApiException.badRequest(validationError);
        }

        policy.setName(req.name().trim());
        policy.setDescription(req.description());
        policy.setPriority(req.priority());
        policy.setEffect(req.effect().toUpperCase());
        policy.setRules(req.rules());
        policy.setEnabled(req.enabled());
        policy.setVersion(policy.getVersion() + 1);
        policy = policyRepository.save(policy);

        saveVersion(policy, security.currentUser().userId());
        auditService.record(policy.getTenant().getId(), null, null, "POLICY_UPDATED",
                "/api/v1/policies/" + id, "PUT", "ALLOW",
                "Updated policy '" + policy.getName() + "' to v" + policy.getVersion(),
                null, Map.of("policyId", id.toString(), "version", policy.getVersion()));
        snapshotPublisher.publishSnapshot();
        return toDto(policy);
    }

    @DeleteMapping("/{id}")
    @Transactional
    public ResponseEntity<Void> deletePolicy(@PathVariable UUID id) {
        PolicyEntity policy = policyRepository.findByIdWithTenant(id)
                .orElseThrow(() -> ApiException.notFound("Policy not found"));
        security.requireTenantRole(policy.getTenant().getId(), ZeroGateConstants.ROLE_PLATFORM_ADMIN, ZeroGateConstants.ROLE_TENANT_ADMIN);

        UUID tenantId = policy.getTenant().getId();
        String name = policy.getName();
        policyRepository.delete(policy);

        auditService.record(tenantId, null, null, "POLICY_DELETED",
                "/api/v1/policies/" + id, "DELETE", "ALLOW",
                "Deleted policy '" + name + "'", null, Map.of("policyId", id.toString()));
        snapshotPublisher.publishSnapshot();
        return ResponseEntity.noContent().build();
    }

    @PostMapping("/{id}/activate")
    @Transactional
    public PolicyDto activatePolicy(@PathVariable UUID id) {
        PolicyEntity policy = policyRepository.findByIdWithTenant(id)
                .orElseThrow(() -> ApiException.notFound("Policy not found"));
        security.requireTenantRole(policy.getTenant().getId(), ZeroGateConstants.ROLE_PLATFORM_ADMIN, ZeroGateConstants.ROLE_TENANT_ADMIN);

        String validationError = PolicyEvaluator.validatePolicyDocument(policy.getRules());
        if (validationError != null) {
            throw ApiException.badRequest("Cannot activate invalid policy: " + validationError);
        }
        policy.setEnabled(true);
        policy.setVersion(policy.getVersion() + 1);
        policy = policyRepository.save(policy);
        saveVersion(policy, security.currentUser().userId());
        snapshotPublisher.publishSnapshot();
        return toDto(policy);
    }

    @PostMapping("/{id}/rollback")
    @Transactional
    public PolicyDto rollbackPolicy(@PathVariable UUID id, @Valid @RequestBody RollbackRequest req) {
        PolicyEntity policy = policyRepository.findByIdWithTenant(id)
                .orElseThrow(() -> ApiException.notFound("Policy not found"));
        security.requireTenantRole(policy.getTenant().getId(), ZeroGateConstants.ROLE_PLATFORM_ADMIN, ZeroGateConstants.ROLE_TENANT_ADMIN);

        PolicyVersionEntity target = versionRepository.findByPolicyIdAndVersion(id, req.targetVersion())
                .orElseThrow(() -> ApiException.notFound("Policy version " + req.targetVersion() + " not found"));

        policy.setName(target.getName());
        policy.setDescription(target.getDescription());
        policy.setPriority(target.getPriority());
        policy.setEffect(target.getEffect());
        policy.setRules(target.getRules());
        policy.setEnabled(target.isEnabled());
        policy.setVersion(policy.getVersion() + 1);
        policy = policyRepository.save(policy);
        saveVersion(policy, security.currentUser().userId());

        auditService.record(policy.getTenant().getId(), null, null, "POLICY_ROLLBACK",
                "/api/v1/policies/" + id + "/rollback", "POST", "ALLOW",
                "Rolled back policy '" + policy.getName() + "' to v" + req.targetVersion(),
                null, Map.of("targetVersion", req.targetVersion(), "newVersion", policy.getVersion()));
        snapshotPublisher.publishSnapshot();
        return toDto(policy);
    }

    /**
     * Simulates a single policy (by id) in isolation without forwarding or mutating state.
     */
    @PostMapping("/{id}/simulate")
    @Transactional(readOnly = true)
    public PolicySnapshot.EvaluationResult simulatePolicy(
            @PathVariable UUID id,
            @Valid @RequestBody SimulateRequest req
    ) {
        PolicyEntity policy = policyRepository.findByIdWithTenant(id)
                .orElseThrow(() -> ApiException.notFound("Policy not found"));
        security.requireTenantAccess(policy.getTenant().getId());
        security.requireTenantAccess(req.tenantId());

        PolicySnapshot snapshot = new PolicySnapshot(
                policy.getId(), policy.getTenant().getId(), policy.getName(),
                policy.getPriority(), policy.getEffect(), true, policy.getVersion(), policy.getRules()
        );
        return PolicyEvaluator.evaluate(List.of(snapshot), new PolicySnapshot.EvaluationRequest(
                req.tenantId(), req.clientIdentifier(), req.httpMethod(), req.path(),
                req.roles(), req.trustedDevice(), req.attributes(), Instant.now()
        ));
    }

    /**
     * Simulates the full active policy set for a tenant without forwarding or mutating state.
     */
    @PostMapping("/simulate")
    @Transactional(readOnly = true)
    public PolicySnapshot.EvaluationResult simulateTenantPolicies(@Valid @RequestBody SimulateRequest req) {
        security.requireTenantAccess(req.tenantId());
        List<PolicySnapshot> snapshots = policyRepository.findByTenantIdAndEnabledTrueOrderByPriorityDesc(req.tenantId())
                .stream()
                .map(p -> new PolicySnapshot(p.getId(), p.getTenant().getId(), p.getName(),
                        p.getPriority(), p.getEffect(), p.isEnabled(), p.getVersion(), p.getRules()))
                .toList();
        return PolicyEvaluator.evaluate(snapshots, new PolicySnapshot.EvaluationRequest(
                req.tenantId(), req.clientIdentifier(), req.httpMethod(), req.path(),
                req.roles(), req.trustedDevice(), req.attributes(), Instant.now()
        ));
    }

    private void saveVersion(PolicyEntity p, UUID userId) {
        PolicyVersionEntity v = new PolicyVersionEntity();
        v.setPolicyId(p.getId());
        v.setTenantId(p.getTenant().getId());
        v.setVersion(p.getVersion());
        v.setName(p.getName());
        v.setDescription(p.getDescription());
        v.setPriority(p.getPriority());
        v.setEffect(p.getEffect());
        v.setRules(p.getRules());
        v.setEnabled(p.isEnabled());
        v.setCreatedBy(userId);
        versionRepository.save(v);
    }

    private PolicyDto toDto(PolicyEntity p) {
        return new PolicyDto(p.getId(), p.getTenant().getId(), p.getTenant().getName(),
                p.getTenant().getSlug(), p.getName(), p.getDescription(), p.getPriority(),
                p.getEffect(), p.getRules(), p.getVersion(), p.isEnabled(),
                p.getCreatedAt(), p.getUpdatedAt());
    }
}
