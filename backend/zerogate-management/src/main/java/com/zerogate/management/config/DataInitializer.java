package com.zerogate.management.config;

import com.zerogate.common.ZeroGateConstants;
import com.zerogate.common.policy.PolicyDocument;
import com.zerogate.management.audit.entity.SecurityEventEntity;
import com.zerogate.management.audit.repository.SecurityEventRepository;
import com.zerogate.management.client.entity.ApiClientEntity;
import com.zerogate.management.client.repository.ApiClientRepository;
import com.zerogate.management.gateway.SnapshotPublisherService;
import com.zerogate.management.identity.entity.UserEntity;
import com.zerogate.management.identity.repository.UserRepository;
import com.zerogate.management.policy.entity.PolicyEntity;
import com.zerogate.management.policy.entity.PolicyVersionEntity;
import com.zerogate.management.policy.repository.PolicyRepository;
import com.zerogate.management.policy.repository.PolicyVersionRepository;
import com.zerogate.management.ratelimit.entity.RateLimitConfigEntity;
import com.zerogate.management.ratelimit.repository.RateLimitConfigRepository;
import com.zerogate.management.routing.entity.GatewayRouteEntity;
import com.zerogate.management.routing.repository.GatewayRouteRepository;
import com.zerogate.management.tenant.entity.TenantEntity;
import com.zerogate.management.tenant.entity.TenantMemberEntity;
import com.zerogate.management.tenant.repository.TenantMemberRepository;
import com.zerogate.management.tenant.repository.TenantRepository;
import com.zerogate.management.threat.entity.ThreatAlertEntity;
import com.zerogate.management.threat.repository.ThreatAlertRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Seeds the initial platform administrator account (only when no users exist)
 * and optional demo tenants/routes/policies for local development, then publishes
 * the initial Redis gateway snapshot.
 */
@Component
public class DataInitializer implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(DataInitializer.class);

    private final UserRepository userRepository;
    private final TenantRepository tenantRepository;
    private final TenantMemberRepository memberRepository;
    private final ApiClientRepository clientRepository;
    private final PolicyRepository policyRepository;
    private final PolicyVersionRepository policyVersionRepository;
    private final GatewayRouteRepository routeRepository;
    private final RateLimitConfigRepository rateLimitRepository;
    private final SecurityEventRepository eventRepository;
    private final ThreatAlertRepository threatRepository;
    private final PasswordEncoder passwordEncoder;
    private final SnapshotPublisherService snapshotPublisher;

    @Value("${zerogate.bootstrap.admin-email}")
    private String adminEmail;
    @Value("${zerogate.bootstrap.admin-password}")
    private String adminPassword;
    @Value("${zerogate.bootstrap.admin-name}")
    private String adminName;
    @Value("${zerogate.bootstrap.seed-demo-data:false}")
    private boolean seedDemoData;
    @Value("${zerogate.bootstrap.demo-users-uri:http://demo-users:8091}")
    private String demoUsersUri;
    @Value("${zerogate.bootstrap.demo-orders-uri:http://demo-orders:8092}")
    private String demoOrdersUri;

    public DataInitializer(
            UserRepository userRepository,
            TenantRepository tenantRepository,
            TenantMemberRepository memberRepository,
            ApiClientRepository clientRepository,
            PolicyRepository policyRepository,
            PolicyVersionRepository policyVersionRepository,
            GatewayRouteRepository routeRepository,
            RateLimitConfigRepository rateLimitRepository,
            SecurityEventRepository eventRepository,
            ThreatAlertRepository threatRepository,
            PasswordEncoder passwordEncoder,
            SnapshotPublisherService snapshotPublisher
    ) {
        this.userRepository = userRepository;
        this.tenantRepository = tenantRepository;
        this.memberRepository = memberRepository;
        this.clientRepository = clientRepository;
        this.policyRepository = policyRepository;
        this.policyVersionRepository = policyVersionRepository;
        this.routeRepository = routeRepository;
        this.rateLimitRepository = rateLimitRepository;
        this.eventRepository = eventRepository;
        this.threatRepository = threatRepository;
        this.passwordEncoder = passwordEncoder;
        this.snapshotPublisher = snapshotPublisher;
    }

    @Override
    @Transactional
    public void run(ApplicationArguments args) {
        if (userRepository.count() == 0) {
            if (adminPassword == null || adminPassword.isBlank() || adminPassword.startsWith("CHANGE_ME")) {
                throw new IllegalStateException(
                        "ZEROGATE_BOOTSTRAP_ADMIN_PASSWORD must be set to a strong non-placeholder value before initial startup"
                );
            }
            UserEntity admin = new UserEntity();
            admin.setEmail(adminEmail.trim().toLowerCase());
            admin.setPasswordHash(passwordEncoder.encode(adminPassword));
            admin.setFullName(adminName);
            admin.setStatus("ACTIVE");
            admin = userRepository.save(admin);

            TenantEntity acme = createTenant("Acme Enterprise", "acme-corp");
            assignMember(acme, admin, ZeroGateConstants.ROLE_PLATFORM_ADMIN);

            if (seedDemoData) {
                TenantEntity globex = createTenant("Globex Financial", "globex-fin");
                assignMember(globex, admin, ZeroGateConstants.ROLE_PLATFORM_ADMIN);

                ApiClientEntity webPortal = createClient(acme, "Acme Web Portal", "acme-web-portal",
                        "Customer-facing web application consuming protected APIs");
                ApiClientEntity mobileApp = createClient(acme, "Acme Mobile iOS", "acme-mobile-ios",
                        "Mobile client with strict read-oriented policy access");
                ApiClientEntity partnerClient = createClient(globex, "Globex Settlement Bot", "globex-settlement",
                        "Automated treasury service client");

                GatewayRouteEntity usersRoute = createRoute(acme, "Demo Users Service",
                        "/gateway/users/**", demoUsersUri, List.of("GET", "POST", "PUT"));
                GatewayRouteEntity ordersRoute = createRoute(acme, "Demo Orders Service",
                        "/gateway/orders/**", demoOrdersUri, List.of("GET", "POST"));

                createPolicy(acme, "Allow Authenticated Users Read",
                        "Permits active API clients and admin roles to read users service endpoints",
                        200, "ALLOW",
                        new PolicyDocument(
                                new PolicyDocument.Conditions("/gateway/users/**", List.of("GET", "POST"),
                                        List.of(), List.of(), false, null, Map.of()),
                                new PolicyDocument.RateLimitSpec(60, 60, 80)
                        ), admin.getId());

                createPolicy(acme, "Allow Orders Read & Create",
                        "Permits authorized roles and registered clients to interact with orders API",
                        150, "ALLOW",
                        new PolicyDocument(
                                new PolicyDocument.Conditions("/gateway/orders/**", List.of("GET", "POST"),
                                        List.of(), List.of(), false, null, Map.of()),
                                new PolicyDocument.RateLimitSpec(40, 60, 50)
                        ), admin.getId());

                createPolicy(acme, "Block Legacy Admin Endpoint",
                        "Explicit high-priority DENY overriding lower ALLOW rules for legacy admin paths",
                        500, "DENY",
                        new PolicyDocument(
                                new PolicyDocument.Conditions("/gateway/users/**/admin/**", List.of("*"),
                                        List.of(), List.of(), false, null, Map.of()),
                                null
                        ), admin.getId());

                createPolicy(acme, "Require Trusted Device for DELETE",
                        "Requires verified trusted device context for destructive HTTP methods",
                        300, "DENY",
                        new PolicyDocument(
                                new PolicyDocument.Conditions("/gateway/**", List.of("DELETE"),
                                        List.of(), List.of(), false, null, Map.of()),
                                null
                        ), admin.getId());

                createRateLimit(acme, null, null, 120, 60, 150);
                createRateLimit(acme, webPortal, usersRoute, 60, 60, 80);
                createRateLimit(acme, mobileApp, ordersRoute, 30, 60, 40);
                createRateLimit(globex, partnerClient, null, 90, 60, 100);

                seedInitialAuditSamples(acme.getId(), webPortal.getId(), mobileApp.getId(), globex.getId(), partnerClient.getId());
                log.info("Seeded ZeroGate demo tenants, routes, policies, and rate limits.");
            }
        }

        snapshotPublisher.publishSnapshot();
    }

    private TenantEntity createTenant(String name, String slug) {
        return tenantRepository.findBySlug(slug).orElseGet(() -> {
            TenantEntity t = new TenantEntity();
            t.setName(name);
            t.setSlug(slug);
            t.setStatus("ACTIVE");
            return tenantRepository.save(t);
        });
    }

    private void assignMember(TenantEntity tenant, UserEntity user, String role) {
        TenantMemberEntity m = new TenantMemberEntity();
        m.setTenant(tenant);
        m.setUser(user);
        m.setRole(role);
        memberRepository.save(m);
    }

    private ApiClientEntity createClient(TenantEntity tenant, String name, String identifier, String desc) {
        ApiClientEntity c = new ApiClientEntity();
        c.setTenant(tenant);
        c.setClientName(name);
        c.setClientIdentifier(identifier);
        c.setDescription(desc);
        c.setStatus("ACTIVE");
        return clientRepository.save(c);
    }

    private GatewayRouteEntity createRoute(TenantEntity tenant, String name, String path, String target, List<String> methods) {
        GatewayRouteEntity r = new GatewayRouteEntity();
        r.setTenant(tenant);
        r.setRouteName(name);
        r.setPathPattern(path);
        r.setTargetUri(target);
        r.setAllowedMethods(methods);
        r.setEnabled(true);
        return routeRepository.save(r);
    }

    private void createPolicy(TenantEntity tenant, String name, String desc, int priority,
                              String effect, PolicyDocument rules, UUID createdBy) {
        PolicyEntity p = new PolicyEntity();
        p.setTenant(tenant);
        p.setName(name);
        p.setDescription(desc);
        p.setPriority(priority);
        p.setEffect(effect);
        p.setRules(rules);
        p.setVersion(1);
        p.setEnabled(true);
        p = policyRepository.save(p);

        PolicyVersionEntity v = new PolicyVersionEntity();
        v.setPolicyId(p.getId());
        v.setTenantId(tenant.getId());
        v.setVersion(1);
        v.setName(p.getName());
        v.setDescription(p.getDescription());
        v.setPriority(p.getPriority());
        v.setEffect(p.getEffect());
        v.setRules(p.getRules());
        v.setEnabled(p.isEnabled());
        v.setCreatedBy(createdBy);
        policyVersionRepository.save(v);
    }

    private void createRateLimit(TenantEntity tenant, ApiClientEntity client, GatewayRouteEntity route,
                                 int reqs, int windowSec, int burst) {
        RateLimitConfigEntity rl = new RateLimitConfigEntity();
        rl.setTenant(tenant);
        rl.setClient(client);
        rl.setRoute(route);
        rl.setRequestsPerWindow(reqs);
        rl.setWindowSeconds(windowSec);
        rl.setBurstCapacity(burst);
        rl.setEnabled(true);
        rateLimitRepository.save(rl);
    }

    private void seedInitialAuditSamples(UUID acmeId, UUID webId, UUID mobileId, UUID globexId, UUID partnerId) {
        Instant now = Instant.now();
        String[][] samples = {
                {"AUTHZ_ALLOW", "ALLOW", "GET", "/gateway/users/api/v1/users", "203.0.113.10", "Allowed by policy 'Allow Authenticated Users Read'"},
                {"AUTHZ_ALLOW", "ALLOW", "GET", "/gateway/orders/api/v1/orders", "203.0.113.10", "Allowed by policy 'Allow Orders Read & Create'"},
                {"AUTHZ_ALLOW", "ALLOW", "POST", "/gateway/orders/api/v1/orders", "203.0.113.15", "Allowed by policy 'Allow Orders Read & Create'"},
                {"AUTHZ_DENY", "DENY", "DELETE", "/gateway/orders/api/v1/orders/ord-101", "198.51.100.42", "Denied by explicit DENY policy 'Require Trusted Device for DELETE'"},
                {"RATE_LIMIT_EXCEEDED", "RATE_LIMITED", "GET", "/gateway/users/api/v1/users", "198.51.100.88", "Token bucket depleted (60 req/60s)"},
                {"AUTH_FAILURE", "DENY", "GET", "/gateway/orders/api/v1/orders", "192.0.2.55", "Invalid or expired JWT signature"}
        };
        for (int i = 0; i < 18; i++) {
            String[] s = samples[i % samples.length];
            SecurityEventEntity e = new SecurityEventEntity();
            e.setTenantId(i % 5 == 0 ? globexId : acmeId);
            e.setClientId(i % 5 == 0 ? partnerId : (i % 2 == 0 ? webId : mobileId));
            e.setCorrelationId("seed-" + UUID.randomUUID().toString().substring(0, 8));
            e.setEventType(s[0]);
            e.setDecision(s[1]);
            e.setHttpMethod(s[2]);
            e.setResource(s[3]);
            e.setSourceIp(s[4]);
            e.setReason(s[5]);
            e.setMetadata(Map.of("source", "bootstrap-seed"));
            e.setCreatedAt(now.minus(i * 42L, ChronoUnit.MINUTES));
            eventRepository.save(e);
        }

        ThreatAlertEntity alert = new ThreatAlertEntity();
        alert.setTenantId(acmeId);
        alert.setSourceIp("192.0.2.55");
        alert.setThreatType("THREAT_REPEATED_AUTH_FAILURE");
        alert.setSeverity("HIGH");
        alert.setResponseAction("ALERT");
        alert.setReason("5 consecutive authentication failures within 60 seconds");
        alert.setOccurrenceCount(5);
        alert.setStatus("OPEN");
        threatRepository.save(alert);
    }
}
