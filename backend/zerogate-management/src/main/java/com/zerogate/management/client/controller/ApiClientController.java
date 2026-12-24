package com.zerogate.management.client.controller;

import com.zerogate.common.CryptoUtils;
import com.zerogate.common.ZeroGateConstants;
import com.zerogate.management.audit.service.AuditService;
import com.zerogate.management.client.entity.ApiClientEntity;
import com.zerogate.management.client.entity.ApiKeyEntity;
import com.zerogate.management.client.repository.ApiClientRepository;
import com.zerogate.management.client.repository.ApiKeyRepository;
import com.zerogate.management.common.ApiException;
import com.zerogate.management.gateway.SnapshotPublisherService;
import com.zerogate.management.security.SecurityContextHelper;
import com.zerogate.management.tenant.entity.TenantEntity;
import com.zerogate.management.tenant.repository.TenantRepository;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1/clients")
@Tag(name = "API Clients & Keys")
public class ApiClientController {

    private final ApiClientRepository clientRepository;
    private final ApiKeyRepository apiKeyRepository;
    private final TenantRepository tenantRepository;
    private final SecurityContextHelper security;
    private final AuditService auditService;
    private final SnapshotPublisherService snapshotPublisher;

    public ApiClientController(
            ApiClientRepository clientRepository,
            ApiKeyRepository apiKeyRepository,
            TenantRepository tenantRepository,
            SecurityContextHelper security,
            AuditService auditService,
            SnapshotPublisherService snapshotPublisher
    ) {
        this.clientRepository = clientRepository;
        this.apiKeyRepository = apiKeyRepository;
        this.tenantRepository = tenantRepository;
        this.security = security;
        this.auditService = auditService;
        this.snapshotPublisher = snapshotPublisher;
    }

    public record ClientDto(
            UUID id,
            UUID tenantId,
            String tenantName,
            String tenantSlug,
            String clientName,
            String clientIdentifier,
            String description,
            String status,
            int activeKeys,
            Instant createdAt,
            Instant updatedAt
    ) {}

    /**
     * Metadata-only API key view. Key hashes are NEVER exposed.
     */
    public record ApiKeyMetadataDto(
            UUID id,
            UUID clientId,
            String keyPrefix,
            String label,
            String status,
            Instant expiresAt,
            Instant lastUsedAt,
            Instant createdAt
    ) {}

    /**
     * Returned ONLY ONCE during key creation.
     */
    public record GeneratedApiKeyResponse(
            ApiKeyMetadataDto metadata,
            String plainApiKey
    ) {}

    public record CreateClientRequest(
            @NotNull UUID tenantId,
            @NotBlank String clientName,
            @NotBlank @Pattern(regexp = "^[a-zA-Z0-9._-]+$") String clientIdentifier,
            String description
    ) {}

    public record UpdateClientRequest(
            @NotBlank String clientName,
            String description,
            @Pattern(regexp = "ACTIVE|INACTIVE|SUSPENDED") String status
    ) {}

    public record CreateKeyRequest(
            String label,
            Integer expiresInDays
    ) {}

    @GetMapping
    @Transactional(readOnly = true)
    public List<ClientDto> listClients(@RequestParam(required = false) UUID tenantId) {
        var user = security.currentUser();
        List<ApiClientEntity> clients;
        if (tenantId != null) {
            security.requireTenantAccess(tenantId);
            clients = clientRepository.findByTenantIds(List.of(tenantId));
        } else {
            clients = user.isPlatformAdmin()
                    ? clientRepository.findAllWithTenant()
                    : (user.tenantIds().isEmpty() ? List.of() : clientRepository.findByTenantIds(user.tenantIds()));
        }
        return clients.stream().map(this::toDto).toList();
    }

    @PostMapping
    @Transactional
    public ResponseEntity<ClientDto> createClient(@Valid @RequestBody CreateClientRequest req) {
        security.requireTenantRole(req.tenantId(), ZeroGateConstants.ROLE_PLATFORM_ADMIN,
                ZeroGateConstants.ROLE_TENANT_ADMIN, ZeroGateConstants.ROLE_API_DEVELOPER);
        if (clientRepository.existsByClientIdentifier(req.clientIdentifier().trim())) {
            throw ApiException.conflict("Client identifier already exists");
        }
        TenantEntity tenant = tenantRepository.findById(req.tenantId())
                .orElseThrow(() -> ApiException.notFound("Tenant not found"));

        ApiClientEntity client = new ApiClientEntity();
        client.setTenant(tenant);
        client.setClientName(req.clientName().trim());
        client.setClientIdentifier(req.clientIdentifier().trim());
        client.setDescription(req.description());
        client.setStatus("ACTIVE");
        client = clientRepository.save(client);

        auditService.record(tenant.getId(), client.getId(), null, "API_CLIENT_CREATED",
                "/api/v1/clients", "POST", "ALLOW", "Created API client " + client.getClientIdentifier(),
                null, Map.of("clientIdentifier", client.getClientIdentifier()));
        snapshotPublisher.publishSnapshot();
        return ResponseEntity.status(HttpStatus.CREATED).body(toDto(client));
    }

    @GetMapping("/{id}")
    @Transactional(readOnly = true)
    public ClientDto getClient(@PathVariable UUID id) {
        ApiClientEntity client = clientRepository.findByIdWithTenant(id)
                .orElseThrow(() -> ApiException.notFound("API client not found"));
        security.requireTenantAccess(client.getTenant().getId());
        return toDto(client);
    }

    @PutMapping("/{id}")
    @Transactional
    public ClientDto updateClient(@PathVariable UUID id, @Valid @RequestBody UpdateClientRequest req) {
        ApiClientEntity client = clientRepository.findByIdWithTenant(id)
                .orElseThrow(() -> ApiException.notFound("API client not found"));
        security.requireTenantRole(client.getTenant().getId(), ZeroGateConstants.ROLE_PLATFORM_ADMIN,
                ZeroGateConstants.ROLE_TENANT_ADMIN, ZeroGateConstants.ROLE_API_DEVELOPER);
        client.setClientName(req.clientName().trim());
        client.setDescription(req.description());
        if (req.status() != null) {
            client.setStatus(req.status());
        }
        client = clientRepository.save(client);

        auditService.record(client.getTenant().getId(), client.getId(), null, "API_CLIENT_UPDATED",
                "/api/v1/clients/" + id, "PUT", "ALLOW", "Updated client status=" + client.getStatus(),
                null, Map.of("status", client.getStatus()));
        snapshotPublisher.publishSnapshot();
        return toDto(client);
    }

    @PostMapping("/{id}/keys")
    @Transactional
    public ResponseEntity<GeneratedApiKeyResponse> generateKey(
            @PathVariable UUID id,
            @RequestBody(required = false) CreateKeyRequest req
    ) {
        ApiClientEntity client = clientRepository.findByIdWithTenant(id)
                .orElseThrow(() -> ApiException.notFound("API client not found"));
        security.requireTenantRole(client.getTenant().getId(), ZeroGateConstants.ROLE_PLATFORM_ADMIN,
                ZeroGateConstants.ROLE_TENANT_ADMIN, ZeroGateConstants.ROLE_API_DEVELOPER);

        CryptoUtils.GeneratedApiKey generated = CryptoUtils.generateApiKey();
        ApiKeyEntity entity = new ApiKeyEntity();
        entity.setClient(client);
        entity.setKeyPrefix(generated.prefix());
        entity.setKeyHash(generated.keyHash());
        entity.setLabel(req != null && req.label() != null ? req.label().trim() : "default-key");
        entity.setStatus("ACTIVE");
        if (req != null && req.expiresInDays() != null && req.expiresInDays() > 0) {
            entity.setExpiresAt(Instant.now().plusSeconds(req.expiresInDays() * 86400L));
        }
        entity = apiKeyRepository.save(entity);

        auditService.record(client.getTenant().getId(), client.getId(), null, "API_KEY_CREATED",
                "/api/v1/clients/" + id + "/keys", "POST", "ALLOW",
                "Generated API key with prefix " + generated.prefix(),
                null, Map.of("keyPrefix", generated.prefix()));
        snapshotPublisher.publishSnapshot();

        return ResponseEntity.status(HttpStatus.CREATED)
                .body(new GeneratedApiKeyResponse(toKeyDto(entity), generated.plainKey()));
    }

    @GetMapping("/{id}/keys")
    @Transactional(readOnly = true)
    public List<ApiKeyMetadataDto> listKeys(@PathVariable UUID id) {
        ApiClientEntity client = clientRepository.findByIdWithTenant(id)
                .orElseThrow(() -> ApiException.notFound("API client not found"));
        security.requireTenantAccess(client.getTenant().getId());
        return apiKeyRepository.findByClientIdOrderByCreatedAtDesc(id).stream()
                .map(this::toKeyDto).toList();
    }

    @PostMapping("/{id}/keys/{keyId}/revoke")
    @Transactional
    public ApiKeyMetadataDto revokeKey(@PathVariable UUID id, @PathVariable UUID keyId) {
        ApiClientEntity client = clientRepository.findByIdWithTenant(id)
                .orElseThrow(() -> ApiException.notFound("API client not found"));
        security.requireTenantRole(client.getTenant().getId(), ZeroGateConstants.ROLE_PLATFORM_ADMIN,
                ZeroGateConstants.ROLE_TENANT_ADMIN, ZeroGateConstants.ROLE_API_DEVELOPER);

        ApiKeyEntity key = apiKeyRepository.findByIdAndClientId(keyId, id)
                .orElseThrow(() -> ApiException.notFound("API key not found"));
        key.setStatus("REVOKED");
        key = apiKeyRepository.save(key);

        auditService.record(client.getTenant().getId(), client.getId(), null, "API_KEY_REVOKED",
                "/api/v1/clients/" + id + "/keys/" + keyId + "/revoke", "POST", "ALLOW",
                "Revoked API key with prefix " + key.getKeyPrefix(),
                null, Map.of("keyPrefix", key.getKeyPrefix()));
        snapshotPublisher.publishSnapshot();
        return toKeyDto(key);
    }

    private ClientDto toDto(ApiClientEntity c) {
        int activeKeys = (int) apiKeyRepository.findByClientIdOrderByCreatedAtDesc(c.getId()).stream()
                .filter(k -> "ACTIVE".equals(k.getStatus())).count();
        return new ClientDto(c.getId(), c.getTenant().getId(), c.getTenant().getName(),
                c.getTenant().getSlug(), c.getClientName(), c.getClientIdentifier(),
                c.getDescription(), c.getStatus(), activeKeys, c.getCreatedAt(), c.getUpdatedAt());
    }

    private ApiKeyMetadataDto toKeyDto(ApiKeyEntity k) {
        return new ApiKeyMetadataDto(k.getId(), k.getClient().getId(), k.getKeyPrefix(),
                k.getLabel(), k.getStatus(), k.getExpiresAt(), k.getLastUsedAt(), k.getCreatedAt());
    }
}
