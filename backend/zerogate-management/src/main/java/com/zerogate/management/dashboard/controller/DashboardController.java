package com.zerogate.management.dashboard.controller;

import com.zerogate.management.audit.entity.SecurityEventEntity;
import com.zerogate.management.audit.repository.SecurityEventRepository;
import com.zerogate.management.client.entity.ApiClientEntity;
import com.zerogate.management.client.repository.ApiClientRepository;
import com.zerogate.management.policy.repository.PolicyRepository;
import com.zerogate.management.routing.repository.GatewayRouteRepository;
import com.zerogate.management.security.SecurityContextHelper;
import com.zerogate.management.tenant.repository.TenantRepository;
import com.zerogate.management.threat.repository.BlockedIpRepository;
import com.zerogate.management.threat.repository.ThreatAlertRepository;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.*;

@RestController
@RequestMapping("/api/v1/dashboard")
@Tag(name = "Dashboard Analytics")
public class DashboardController {

    private static final DateTimeFormatter HOUR_FMT = DateTimeFormatter.ofPattern("HH:00").withZone(ZoneOffset.UTC);

    private final SecurityEventRepository eventRepository;
    private final ApiClientRepository clientRepository;
    private final TenantRepository tenantRepository;
    private final ThreatAlertRepository threatRepository;
    private final BlockedIpRepository blockedIpRepository;
    private final PolicyRepository policyRepository;
    private final GatewayRouteRepository routeRepository;
    private final SecurityContextHelper security;

    public DashboardController(
            SecurityEventRepository eventRepository,
            ApiClientRepository clientRepository,
            TenantRepository tenantRepository,
            ThreatAlertRepository threatRepository,
            BlockedIpRepository blockedIpRepository,
            PolicyRepository policyRepository,
            GatewayRouteRepository routeRepository,
            SecurityContextHelper security
    ) {
        this.eventRepository = eventRepository;
        this.clientRepository = clientRepository;
        this.tenantRepository = tenantRepository;
        this.threatRepository = threatRepository;
        this.blockedIpRepository = blockedIpRepository;
        this.policyRepository = policyRepository;
        this.routeRepository = routeRepository;
        this.security = security;
    }

    @GetMapping("/overview")
    @Transactional(readOnly = true)
    public Map<String, Object> overview(@RequestParam(defaultValue = "24") int hours) {
        var user = security.currentUser();
        Instant since = Instant.now().minus(Math.max(1, Math.min(hours, 720)), ChronoUnit.HOURS);

        long totalRequests;
        long allowed;
        long denied;
        long rateLimited;
        long blocked;
        long activeClients;
        long activeTenants;
        long openThreats;

        long activePolicies;
        long activeRoutes;
        long activeBlockedIps;
        List<SecurityEventEntity> recent;
        Instant now = Instant.now();

        if (user.isPlatformAdmin()) {
            totalRequests = eventRepository.countByCreatedAtAfter(since);
            allowed = eventRepository.countByDecisionAndCreatedAtAfter("ALLOW", since);
            denied = eventRepository.countByDecisionAndCreatedAtAfter("DENY", since);
            rateLimited = eventRepository.countByDecisionAndCreatedAtAfter("RATE_LIMITED", since);
            blocked = eventRepository.countByDecisionAndCreatedAtAfter("BLOCKED", since);
            activeClients = clientRepository.countByStatus("ACTIVE");
            activeTenants = tenantRepository.countByStatus("ACTIVE");
            openThreats = threatRepository.countByStatus("OPEN");
            activePolicies = policyRepository.findAll().stream().filter(p -> p.isEnabled()).count();
            activeRoutes = routeRepository.findAll().stream().filter(r -> r.isEnabled()).count();
            activeBlockedIps = blockedIpRepository.findActive(now).size();
            recent = eventRepository
                    .findAll(PageRequest.of(0, 8, Sort.by(Sort.Direction.DESC, "createdAt")))
                    .getContent();
        } else {
            var tids = user.tenantIds();
            totalRequests = tids.isEmpty() ? 0 : eventRepository.countByTenantIdInAndCreatedAtAfter(tids, since);
            allowed = tids.isEmpty() ? 0 : eventRepository.countByTenantIdInAndDecisionAndCreatedAtAfter(tids, "ALLOW", since);
            denied = tids.isEmpty() ? 0 : eventRepository.countByTenantIdInAndDecisionAndCreatedAtAfter(tids, "DENY", since);
            rateLimited = tids.isEmpty() ? 0 : eventRepository.countByTenantIdInAndDecisionAndCreatedAtAfter(tids, "RATE_LIMITED", since);
            blocked = tids.isEmpty() ? 0 : eventRepository.countByTenantIdInAndDecisionAndCreatedAtAfter(tids, "BLOCKED", since);
            activeClients = tids.isEmpty() ? 0 : clientRepository.countByStatusAndTenantIdIn("ACTIVE", tids);
            activeTenants = tids.size();
            openThreats = tids.isEmpty() ? 0 : threatRepository.countByStatusAndTenantIdIn("OPEN", tids);
            activePolicies = tids.isEmpty() ? 0 : policyRepository.findByTenantIds(tids).stream().filter(p -> p.isEnabled()).count();
            activeRoutes = tids.isEmpty() ? 0 : routeRepository.findByTenantIds(tids).stream().filter(r -> r.isEnabled()).count();
            activeBlockedIps = blockedIpRepository.findActive(now).stream()
                    .filter(b -> b.getTenantId() == null || tids.contains(b.getTenantId())).count();
            recent = tids.isEmpty() ? List.of() : eventRepository
                    .findAll((root, query, cb) -> root.get("tenantId").in(tids),
                            PageRequest.of(0, 8, Sort.by(Sort.Direction.DESC, "createdAt")))
                    .getContent();
        }

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("totalRequests", totalRequests);
        result.put("allowedRequests", allowed);
        result.put("deniedRequests", denied);
        result.put("rateLimitedRequests", rateLimited);
        result.put("blockedRequests", blocked);
        result.put("activeClients", activeClients);
        result.put("activeTenants", activeTenants);
        result.put("openThreats", openThreats);
        result.put("blockedIpCount", activeBlockedIps);
        result.put("activePolicies", activePolicies);
        result.put("activeRoutes", activeRoutes);
        result.put("recentEvents", recent);
        return result;
    }

    @GetMapping("/traffic")
    @Transactional(readOnly = true)
    public Map<String, Object> traffic(@RequestParam(defaultValue = "24") int hours) {
        var user = security.currentUser();
        int clamped = Math.max(1, Math.min(hours, 168));
        Instant now = Instant.now().truncatedTo(ChronoUnit.HOURS);
        Instant since = now.minus(clamped - 1, ChronoUnit.HOURS);

        List<SecurityEventEntity> events = user.isPlatformAdmin()
                ? eventRepository.findByCreatedAtAfterOrderByCreatedAtAsc(since)
                : (user.tenantIds().isEmpty() ? List.of()
                : eventRepository.findByTenantIdInAndCreatedAtAfterOrderByCreatedAtAsc(user.tenantIds(), since));

        Map<Instant, long[]> buckets = new LinkedHashMap<>();
        for (int i = clamped - 1; i >= 0; i--) {
            buckets.put(now.minus(i, ChronoUnit.HOURS), new long[4]); // allow, deny, rateLimit, blocked
        }

        Map<String, Long> methodCounts = new LinkedHashMap<>();
        for (SecurityEventEntity e : events) {
            Instant bucket = e.getCreatedAt().truncatedTo(ChronoUnit.HOURS);
            long[] counts = buckets.get(bucket);
            if (counts != null) {
                switch (e.getDecision()) {
                    case "ALLOW" -> counts[0]++;
                    case "DENY" -> counts[1]++;
                    case "RATE_LIMITED" -> counts[2]++;
                    case "BLOCKED" -> counts[3]++;
                    default -> counts[1]++;
                }
            }
            if (e.getHttpMethod() != null) {
                methodCounts.merge(e.getHttpMethod(), 1L, Long::sum);
            }
        }

        List<Map<String, Object>> series = new ArrayList<>();
        buckets.forEach((ts, counts) -> {
            Map<String, Object> point = new LinkedHashMap<>();
            point.put("time", HOUR_FMT.format(ts));
            point.put("timestamp", ts.toString());
            point.put("allowed", counts[0]);
            point.put("denied", counts[1]);
            point.put("rateLimited", counts[2]);
            point.put("blocked", counts[3]);
            point.put("total", counts[0] + counts[1] + counts[2] + counts[3]);
            series.add(point);
        });

        List<Map<String, Object>> methods = methodCounts.entrySet().stream()
                .map(e -> Map.<String, Object>of("method", e.getKey(), "count", e.getValue()))
                .toList();

        return Map.of("series", series, "methods", methods);
    }

    @GetMapping("/access-decisions")
    @Transactional(readOnly = true)
    public List<Map<String, Object>> accessDecisions(@RequestParam(defaultValue = "24") int hours) {
        var user = security.currentUser();
        Instant since = Instant.now().minus(Math.max(1, Math.min(hours, 720)), ChronoUnit.HOURS);
        List<SecurityEventEntity> events = user.isPlatformAdmin()
                ? eventRepository.findByCreatedAtAfterOrderByCreatedAtAsc(since)
                : (user.tenantIds().isEmpty() ? List.of()
                : eventRepository.findByTenantIdInAndCreatedAtAfterOrderByCreatedAtAsc(user.tenantIds(), since));

        Map<String, Long> byDecision = new LinkedHashMap<>();
        byDecision.put("ALLOW", 0L);
        byDecision.put("DENY", 0L);
        byDecision.put("RATE_LIMITED", 0L);
        byDecision.put("BLOCKED", 0L);
        for (SecurityEventEntity e : events) {
            byDecision.merge(e.getDecision(), 1L, Long::sum);
        }
        return byDecision.entrySet().stream()
                .map(e -> Map.<String, Object>of("decision", e.getKey(), "count", e.getValue()))
                .toList();
    }

    @GetMapping("/threat-summary")
    @Transactional(readOnly = true)
    public Map<String, Object> threatSummary(@RequestParam(defaultValue = "168") int hours) {
        var user = security.currentUser();
        Instant since = Instant.now().minus(Math.max(1, Math.min(hours, 720)), ChronoUnit.HOURS);
        List<SecurityEventEntity> events = user.isPlatformAdmin()
                ? eventRepository.findByCreatedAtAfterOrderByCreatedAtAsc(since)
                : (user.tenantIds().isEmpty() ? List.of()
                : eventRepository.findByTenantIdInAndCreatedAtAfterOrderByCreatedAtAsc(user.tenantIds(), since));

        Map<String, Long> eventTypes = new LinkedHashMap<>();
        for (SecurityEventEntity e : events) {
            eventTypes.merge(e.getEventType(), 1L, Long::sum);
        }

        List<Map<String, Object>> distribution = eventTypes.entrySet().stream()
                .sorted(Map.Entry.<String, Long>comparingByValue().reversed())
                .limit(8)
                .map(e -> Map.<String, Object>of("eventType", e.getKey(), "count", e.getValue()))
                .toList();

        long activeBlocks = blockedIpRepository.findActive(Instant.now()).stream()
                .filter(b -> user.isPlatformAdmin() || b.getTenantId() == null || user.tenantIds().contains(b.getTenantId()))
                .count();
        return Map.of(
                "distribution", distribution,
                "openAlerts", user.isPlatformAdmin() ? threatRepository.countByStatus("OPEN")
                        : (user.tenantIds().isEmpty() ? 0 : threatRepository.countByStatusAndTenantIdIn("OPEN", user.tenantIds())),
                "activeBlocks", activeBlocks
        );
    }

    @GetMapping("/top-clients")
    @Transactional(readOnly = true)
    public List<Map<String, Object>> topClients(@RequestParam(defaultValue = "24") int hours) {
        var user = security.currentUser();
        Instant since = Instant.now().minus(Math.max(1, Math.min(hours, 720)), ChronoUnit.HOURS);
        List<SecurityEventEntity> events = user.isPlatformAdmin()
                ? eventRepository.findByCreatedAtAfterOrderByCreatedAtAsc(since)
                : (user.tenantIds().isEmpty() ? List.of()
                : eventRepository.findByTenantIdInAndCreatedAtAfterOrderByCreatedAtAsc(user.tenantIds(), since));

        Map<UUID, Long> counts = new HashMap<>();
        Map<UUID, Long> deniedCounts = new HashMap<>();
        for (SecurityEventEntity e : events) {
            if (e.getClientId() != null) {
                counts.merge(e.getClientId(), 1L, Long::sum);
                if (!"ALLOW".equals(e.getDecision())) {
                    deniedCounts.merge(e.getClientId(), 1L, Long::sum);
                }
            }
        }
        Map<UUID, ApiClientEntity> clientsById = new HashMap<>();
        clientRepository.findAllById(counts.keySet()).forEach(c -> clientsById.put(c.getId(), c));

        return counts.entrySet().stream()
                .sorted(Map.Entry.<UUID, Long>comparingByValue().reversed())
                .limit(6)
                .map(e -> {
                    ApiClientEntity c = clientsById.get(e.getKey());
                    Map<String, Object> m = new LinkedHashMap<>();
                    m.put("clientId", e.getKey());
                    m.put("clientName", c != null ? c.getClientName() : e.getKey().toString());
                    m.put("clientIdentifier", c != null ? c.getClientIdentifier() : "unknown");
                    m.put("requests", e.getValue());
                    m.put("rejected", deniedCounts.getOrDefault(e.getKey(), 0L));
                    return m;
                })
                .toList();
    }
}
