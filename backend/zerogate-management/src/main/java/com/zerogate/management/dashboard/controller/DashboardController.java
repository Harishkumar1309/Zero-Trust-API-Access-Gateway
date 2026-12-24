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

import java.sql.Timestamp;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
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

        long totalRequests = 0L;
        long allowed = 0L;
        long denied = 0L;
        long rateLimited = 0L;
        long blocked = 0L;
        long activeClients;
        long activeTenants;
        long openThreats;
        long activePolicies;
        long activeRoutes;
        long activeBlockedIps;
        List<SecurityEventEntity> recent;
        Instant now = Instant.now();

        if (user.isPlatformAdmin()) {
            List<Object[]> decisionRows = eventRepository.countByDecisionSince(since);
            for (Object[] row : decisionRows) {
                long cnt = toLong(row[1]);
                totalRequests += cnt;
                switch (String.valueOf(row[0])) {
                    case "ALLOW" -> allowed += cnt;
                    case "DENY" -> denied += cnt;
                    case "RATE_LIMITED" -> rateLimited += cnt;
                    case "BLOCKED" -> blocked += cnt;
                    default -> { /* counted in totalRequests only */ }
                }
            }
            activeClients = clientRepository.countByStatus("ACTIVE");
            activeTenants = tenantRepository.countByStatus("ACTIVE");
            openThreats = threatRepository.countByStatus("OPEN");
            activePolicies = policyRepository.countByEnabledTrue();
            activeRoutes = routeRepository.countByEnabledTrue();
            activeBlockedIps = blockedIpRepository.countActive(now);
            recent = eventRepository
                    .findAll(PageRequest.of(0, 8, Sort.by(Sort.Direction.DESC, "createdAt")))
                    .getContent();
        } else {
            var tids = user.tenantIds();
            if (!tids.isEmpty()) {
                List<Object[]> decisionRows = eventRepository.countByDecisionAndTenantIdsSince(tids, since);
                for (Object[] row : decisionRows) {
                    long cnt = toLong(row[1]);
                    totalRequests += cnt;
                    switch (String.valueOf(row[0])) {
                        case "ALLOW" -> allowed += cnt;
                        case "DENY" -> denied += cnt;
                        case "RATE_LIMITED" -> rateLimited += cnt;
                        case "BLOCKED" -> blocked += cnt;
                        default -> { /* counted in totalRequests only */ }
                    }
                }
                activeClients = clientRepository.countByStatusAndTenantIdIn("ACTIVE", tids);
                activeTenants = tids.size();
                openThreats = threatRepository.countByStatusAndTenantIdIn("OPEN", tids);
                activePolicies = policyRepository.countByTenantIdInAndEnabledTrue(tids);
                activeRoutes = routeRepository.countByTenantIdInAndEnabledTrue(tids);
                // Strictly tenant-scoped: never include global (tenantId IS NULL) blocked IPs
                activeBlockedIps = blockedIpRepository.countActiveByTenantIds(tids, now);
                recent = eventRepository
                        .findAll((root, query, cb) -> root.get("tenantId").in(tids),
                                PageRequest.of(0, 8, Sort.by(Sort.Direction.DESC, "createdAt")))
                        .getContent();
            } else {
                activeClients = 0L;
                activeTenants = 0L;
                openThreats = 0L;
                activePolicies = 0L;
                activeRoutes = 0L;
                activeBlockedIps = 0L;
                recent = List.of();
            }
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

        Map<Instant, long[]> buckets = new LinkedHashMap<>();
        for (int i = clamped - 1; i >= 0; i--) {
            buckets.put(now.minus(i, ChronoUnit.HOURS), new long[4]); // allow, deny, rateLimit, blocked
        }

        List<Object[]> hourlyRows;
        List<Object[]> methodRows;
        if (user.isPlatformAdmin()) {
            hourlyRows = eventRepository.countHourlyTrafficSince(since);
            methodRows = eventRepository.countByHttpMethodSince(since);
        } else {
            var tids = user.tenantIds();
            hourlyRows = tids.isEmpty() ? List.of() : eventRepository.countHourlyTrafficAndTenantIdsSince(tids, since);
            methodRows = tids.isEmpty() ? List.of() : eventRepository.countByHttpMethodAndTenantIdsSince(tids, since);
        }

        for (Object[] row : hourlyRows) {
            Instant bucket = toUtcHourInstant(row[0]);
            if (bucket == null) continue;
            long[] counts = buckets.get(bucket);
            if (counts != null) {
                long cnt = toLong(row[2]);
                switch (String.valueOf(row[1])) {
                    case "ALLOW" -> counts[0] += cnt;
                    case "DENY" -> counts[1] += cnt;
                    case "RATE_LIMITED" -> counts[2] += cnt;
                    case "BLOCKED" -> counts[3] += cnt;
                    default -> counts[1] += cnt;
                }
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

        List<Map<String, Object>> methods = methodRows.stream()
                .map(row -> Map.<String, Object>of(
                        "method", String.valueOf(row[0]),
                        "count", toLong(row[1])
                ))
                .toList();

        return Map.of("series", series, "methods", methods);
    }

    @GetMapping("/access-decisions")
    @Transactional(readOnly = true)
    public List<Map<String, Object>> accessDecisions(@RequestParam(defaultValue = "24") int hours) {
        var user = security.currentUser();
        Instant since = Instant.now().minus(Math.max(1, Math.min(hours, 720)), ChronoUnit.HOURS);

        List<Object[]> rows = user.isPlatformAdmin()
                ? eventRepository.countByDecisionSince(since)
                : (user.tenantIds().isEmpty() ? List.of()
                : eventRepository.countByDecisionAndTenantIdsSince(user.tenantIds(), since));

        Map<String, Long> byDecision = new LinkedHashMap<>();
        byDecision.put("ALLOW", 0L);
        byDecision.put("DENY", 0L);
        byDecision.put("RATE_LIMITED", 0L);
        byDecision.put("BLOCKED", 0L);
        for (Object[] row : rows) {
            byDecision.merge(String.valueOf(row[0]), toLong(row[1]), Long::sum);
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
        Instant now = Instant.now();

        List<Object[]> typeRows = user.isPlatformAdmin()
                ? eventRepository.countByEventTypeSince(since)
                : (user.tenantIds().isEmpty() ? List.of()
                : eventRepository.countByEventTypeAndTenantIdsSince(user.tenantIds(), since));

        List<Map<String, Object>> distribution = typeRows.stream()
                .limit(8)
                .map(row -> Map.<String, Object>of(
                        "eventType", String.valueOf(row[0]),
                        "count", toLong(row[1])
                ))
                .toList();

        long openAlerts;
        long activeBlocks;
        if (user.isPlatformAdmin()) {
            openAlerts = threatRepository.countByStatus("OPEN");
            activeBlocks = blockedIpRepository.countActive(now);
        } else {
            var tids = user.tenantIds();
            openAlerts = tids.isEmpty() ? 0L : threatRepository.countByStatusAndTenantIdIn("OPEN", tids);
            // Strictly tenant-scoped: never include global (tenantId IS NULL) blocked IPs
            activeBlocks = tids.isEmpty() ? 0L : blockedIpRepository.countActiveByTenantIds(tids, now);
        }
        return Map.of(
                "distribution", distribution,
                "openAlerts", openAlerts,
                "activeBlocks", activeBlocks
        );
    }

    @GetMapping("/top-clients")
    @Transactional(readOnly = true)
    public List<Map<String, Object>> topClients(@RequestParam(defaultValue = "24") int hours) {
        var user = security.currentUser();
        Instant since = Instant.now().minus(Math.max(1, Math.min(hours, 720)), ChronoUnit.HOURS);
        PageRequest topSix = PageRequest.of(0, 6);

        List<Object[]> rows = user.isPlatformAdmin()
                ? eventRepository.countTopClientsSince(since, topSix)
                : (user.tenantIds().isEmpty() ? List.of()
                : eventRepository.countTopClientsAndTenantIdsSince(user.tenantIds(), since, topSix));

        if (rows.isEmpty()) {
            return List.of();
        }

        List<UUID> clientIds = rows.stream()
                .map(r -> (UUID) r[0])
                .toList();
        Map<UUID, ApiClientEntity> clientsById = new HashMap<>();
        clientRepository.findAllById(clientIds).forEach(c -> clientsById.put(c.getId(), c));

        return rows.stream()
                .map(row -> {
                    UUID clientId = (UUID) row[0];
                    ApiClientEntity c = clientsById.get(clientId);
                    Map<String, Object> m = new LinkedHashMap<>();
                    m.put("clientId", clientId);
                    m.put("clientName", c != null ? c.getClientName() : clientId.toString());
                    m.put("clientIdentifier", c != null ? c.getClientIdentifier() : "unknown");
                    m.put("requests", toLong(row[1]));
                    m.put("rejected", toLong(row[2]));
                    return m;
                })
                .toList();
    }

    private static long toLong(Object val) {
        if (val == null) return 0L;
        if (val instanceof Number n) return n.longValue();
        return Long.parseLong(String.valueOf(val));
    }

    private static Instant toUtcHourInstant(Object val) {
        if (val == null) return null;
        if (val instanceof Instant i) return i.truncatedTo(ChronoUnit.HOURS);
        if (val instanceof Timestamp ts) return ts.toInstant().truncatedTo(ChronoUnit.HOURS);
        if (val instanceof OffsetDateTime odt) return odt.toInstant().truncatedTo(ChronoUnit.HOURS);
        if (val instanceof LocalDateTime ldt) return ldt.truncatedTo(ChronoUnit.HOURS).toInstant(ZoneOffset.UTC);
        return null;
    }
}
