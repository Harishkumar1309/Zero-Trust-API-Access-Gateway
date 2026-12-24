package com.zerogate.management.threat.controller;

import com.zerogate.common.ZeroGateConstants;
import com.zerogate.management.audit.entity.SecurityEventEntity;
import com.zerogate.management.audit.repository.SecurityEventRepository;
import com.zerogate.management.audit.service.AuditService;
import com.zerogate.management.common.ApiException;
import com.zerogate.management.gateway.SnapshotPublisherService;
import com.zerogate.management.security.SecurityContextHelper;
import com.zerogate.management.threat.entity.BlockedIpEntity;
import com.zerogate.management.threat.entity.ThreatAlertEntity;
import com.zerogate.management.threat.repository.BlockedIpRepository;
import com.zerogate.management.threat.repository.ThreatAlertRepository;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.persistence.criteria.Predicate;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;

import java.time.Instant;
import java.util.*;

@RestController
@RequestMapping("/api/v1/security")
@Tag(name = "Security Events, Threats & Blocked IPs")
public class SecurityController {

    private final SecurityEventRepository eventRepository;
    private final ThreatAlertRepository threatRepository;
    private final BlockedIpRepository blockedIpRepository;
    private final SecurityContextHelper security;
    private final AuditService auditService;
    private final SnapshotPublisherService snapshotPublisher;

    public SecurityController(
            SecurityEventRepository eventRepository,
            ThreatAlertRepository threatRepository,
            BlockedIpRepository blockedIpRepository,
            SecurityContextHelper security,
            AuditService auditService,
            SnapshotPublisherService snapshotPublisher
    ) {
        this.eventRepository = eventRepository;
        this.threatRepository = threatRepository;
        this.blockedIpRepository = blockedIpRepository;
        this.security = security;
        this.auditService = auditService;
        this.snapshotPublisher = snapshotPublisher;
    }

    public record BlockIpRequest(
            UUID tenantId,
            @NotBlank String ipAddress,
            @NotBlank String reason,
            Integer durationMinutes
    ) {}

    public record UpdateThreatStatusRequest(
            @NotBlank @Pattern(regexp = "OPEN|ACKNOWLEDGED|RESOLVED|FALSE_POSITIVE") String status
    ) {}

    @GetMapping("/events")
    @Transactional(readOnly = true)
    public Page<SecurityEventEntity> searchEvents(
            @RequestParam(required = false) UUID tenantId,
            @RequestParam(required = false) UUID clientId,
            @RequestParam(required = false) String eventType,
            @RequestParam(required = false) String decision,
            @RequestParam(required = false) String q,
            @RequestParam(required = false) Instant since,
            @RequestParam(required = false) Instant until,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "25") int size
    ) {
        var user = security.currentUser();
        int safeSize = Math.min(Math.max(size, 1), 100);
        Specification<SecurityEventEntity> spec = buildEventSpec(user, tenantId, clientId, eventType, decision, q, since, until);
        return eventRepository.findAll(spec, PageRequest.of(Math.max(page, 0), safeSize, Sort.by(Sort.Direction.DESC, "createdAt")));
    }

    @GetMapping(value = "/events/export", produces = "text/csv")
    @Transactional(readOnly = true)
    public ResponseEntity<String> exportEvents(
            @RequestParam(required = false) UUID tenantId,
            @RequestParam(required = false) String decision,
            @RequestParam(required = false) String eventType
    ) {
        var user = security.currentUser();
        Specification<SecurityEventEntity> spec = buildEventSpec(user, tenantId, null, eventType, decision, null, null, null);
        List<SecurityEventEntity> events = eventRepository.findAll(
                spec, PageRequest.of(0, 500, Sort.by(Sort.Direction.DESC, "createdAt"))
        ).getContent();

        StringBuilder csv = new StringBuilder("id,createdAt,correlationId,eventType,decision,httpMethod,resource,sourceIp,reason\n");
        for (SecurityEventEntity e : events) {
            csv.append(csvEscape(e.getId())).append(',')
               .append(csvEscape(e.getCreatedAt())).append(',')
               .append(csvEscape(e.getCorrelationId())).append(',')
               .append(csvEscape(e.getEventType())).append(',')
               .append(csvEscape(e.getDecision())).append(',')
               .append(csvEscape(e.getHttpMethod())).append(',')
               .append(csvEscape(e.getResource())).append(',')
               .append(csvEscape(e.getSourceIp())).append(',')
               .append(csvEscape(e.getReason())).append('\n');
        }
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=zerogate-security-events.csv")
                .contentType(MediaType.parseMediaType("text/csv"))
                .body(csv.toString());
    }

    @GetMapping("/threats")
    @Transactional(readOnly = true)
    public List<ThreatAlertEntity> listThreats() {
        var user = security.currentUser();
        return user.isPlatformAdmin()
                ? threatRepository.findAllByOrderByCreatedAtDesc()
                : threatRepository.findByTenantIdInOrderByCreatedAtDesc(user.tenantIds());
    }

    @PatchMapping("/threats/{id}")
    @Transactional
    public ThreatAlertEntity updateThreatStatus(
            @PathVariable UUID id,
            @Valid @RequestBody UpdateThreatStatusRequest req
    ) {
        ThreatAlertEntity alert = threatRepository.findById(id)
                .orElseThrow(() -> ApiException.notFound("Threat alert not found"));
        if (alert.getTenantId() != null) {
            security.requireTenantRole(alert.getTenantId(), ZeroGateConstants.ROLE_PLATFORM_ADMIN,
                    ZeroGateConstants.ROLE_TENANT_ADMIN, ZeroGateConstants.ROLE_SECURITY_ANALYST);
        } else {
            security.requirePlatformAdmin();
        }
        alert.setStatus(req.status());
        if ("RESOLVED".equals(req.status()) || "FALSE_POSITIVE".equals(req.status())) {
            alert.setResolvedAt(Instant.now());
        }
        return threatRepository.save(alert);
    }

    @GetMapping("/blocked-ips")
    @Transactional(readOnly = true)
    public List<BlockedIpEntity> listBlockedIps() {
        var user = security.currentUser();
        return blockedIpRepository.findAllByOrderByCreatedAtDesc().stream()
                .filter(b -> user.isPlatformAdmin() || b.getTenantId() == null || user.hasTenantAccess(b.getTenantId()))
                .toList();
    }

    @PostMapping("/blocked-ips")
    @Transactional
    public ResponseEntity<BlockedIpEntity> blockIp(@Valid @RequestBody BlockIpRequest req) {
        if (req.tenantId() != null) {
            security.requireTenantRole(req.tenantId(), ZeroGateConstants.ROLE_PLATFORM_ADMIN,
                    ZeroGateConstants.ROLE_TENANT_ADMIN, ZeroGateConstants.ROLE_SECURITY_ANALYST);
        } else {
            security.requirePlatformAdmin();
        }
        BlockedIpEntity entity = new BlockedIpEntity();
        entity.setTenantId(req.tenantId());
        entity.setIpAddress(req.ipAddress().trim());
        entity.setReason(req.reason().trim());
        if (req.durationMinutes() != null && req.durationMinutes() > 0) {
            entity.setExpiresAt(Instant.now().plusSeconds(req.durationMinutes() * 60L));
        }
        entity = blockedIpRepository.save(entity);

        auditService.record(req.tenantId(), null, null, "IP_BLOCKED",
                "/api/v1/security/blocked-ips", "POST", "BLOCKED",
                "Blocked IP " + entity.getIpAddress() + ": " + entity.getReason(),
                entity.getIpAddress(), Map.of("ipAddress", entity.getIpAddress()));
        snapshotPublisher.publishSnapshot();
        return ResponseEntity.status(HttpStatus.CREATED).body(entity);
    }

    @DeleteMapping("/blocked-ips/{id}")
    @Transactional
    public ResponseEntity<Void> unblockIp(@PathVariable UUID id) {
        BlockedIpEntity entity = blockedIpRepository.findById(id)
                .orElseThrow(() -> ApiException.notFound("Blocked IP record not found"));
        if (entity.getTenantId() != null) {
            security.requireTenantRole(entity.getTenantId(), ZeroGateConstants.ROLE_PLATFORM_ADMIN,
                    ZeroGateConstants.ROLE_TENANT_ADMIN, ZeroGateConstants.ROLE_SECURITY_ANALYST);
        } else {
            security.requirePlatformAdmin();
        }
        String ip = entity.getIpAddress();
        UUID tenantId = entity.getTenantId();
        blockedIpRepository.delete(entity);

        auditService.record(tenantId, null, null, "IP_UNBLOCKED",
                "/api/v1/security/blocked-ips/" + id, "DELETE", "ALLOW",
                "Unblocked IP " + ip, ip, Map.of("ipAddress", ip));
        snapshotPublisher.publishSnapshot();
        return ResponseEntity.noContent().build();
    }

    private Specification<SecurityEventEntity> buildEventSpec(
            SecurityContextHelper.CurrentUser user,
            UUID tenantId, UUID clientId, String eventType, String decision,
            String q, Instant since, Instant until
    ) {
        if (tenantId != null) {
            security.requireTenantAccess(tenantId);
        }
        return (root, query, cb) -> {
            List<Predicate> predicates = new ArrayList<>();
            if (!user.isPlatformAdmin()) {
                if (user.tenantIds().isEmpty()) {
                    return cb.disjunction();
                }
                predicates.add(root.get("tenantId").in(user.tenantIds()));
            }
            if (tenantId != null) {
                predicates.add(cb.equal(root.get("tenantId"), tenantId));
            }
            if (clientId != null) {
                predicates.add(cb.equal(root.get("clientId"), clientId));
            }
            if (eventType != null && !eventType.isBlank()) {
                predicates.add(cb.equal(root.get("eventType"), eventType.trim()));
            }
            if (decision != null && !decision.isBlank()) {
                predicates.add(cb.equal(root.get("decision"), decision.trim().toUpperCase()));
            }
            if (since != null) {
                predicates.add(cb.greaterThanOrEqualTo(root.get("createdAt"), since));
            }
            if (until != null) {
                predicates.add(cb.lessThanOrEqualTo(root.get("createdAt"), until));
            }
            if (q != null && !q.isBlank()) {
                String pattern = "%" + q.trim().toLowerCase() + "%";
                predicates.add(cb.or(
                        cb.like(cb.lower(root.get("resource")), pattern),
                        cb.like(cb.lower(root.get("reason")), pattern),
                        cb.like(cb.lower(root.get("sourceIp")), pattern),
                        cb.like(cb.lower(root.get("correlationId")), pattern)
                ));
            }
            return cb.and(predicates.toArray(new Predicate[0]));
        };
    }

    private static String csvEscape(Object value) {
        if (value == null) return "";
        String s = String.valueOf(value).replace("\"", "\"\"");
        // Defend against CSV formula injection
        if (!s.isEmpty() && "=+-@".indexOf(s.charAt(0)) >= 0) {
            s = "'" + s;
        }
        return "\"" + s + "\"";
    }
}
