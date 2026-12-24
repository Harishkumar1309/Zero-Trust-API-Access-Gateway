package com.zerogate.management.monitoring;

import com.zerogate.common.ZeroGateConstants;
import com.zerogate.management.gateway.SnapshotPublisherService;
import com.zerogate.management.security.SecurityContextHelper;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import javax.sql.DataSource;
import java.lang.management.ManagementFactory;
import java.sql.Connection;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/system")
@Tag(name = "System & Monitoring")
public class SystemHealthController {

    private final DataSource dataSource;
    private final StringRedisTemplate redisTemplate;
    private final SnapshotPublisherService snapshotPublisher;
    private final SecurityContextHelper security;

    public SystemHealthController(
            DataSource dataSource,
            StringRedisTemplate redisTemplate,
            SnapshotPublisherService snapshotPublisher,
            SecurityContextHelper security
    ) {
        this.dataSource = dataSource;
        this.redisTemplate = redisTemplate;
        this.snapshotPublisher = snapshotPublisher;
        this.security = security;
    }

    @GetMapping("/health")
    public Map<String, Object> systemHealth() {
        security.currentUser();
        String dbStatus = "DOWN";
        try (Connection conn = dataSource.getConnection()) {
            if (conn.isValid(2)) {
                dbStatus = "UP";
            }
        } catch (Exception ignored) {}

        String redisStatus = "DOWN";
        boolean snapshotPresent = false;
        try {
            String pong = redisTemplate.getConnectionFactory().getConnection().ping();
            if ("PONG".equalsIgnoreCase(pong)) {
                redisStatus = "UP";
            }
            snapshotPresent = Boolean.TRUE.equals(redisTemplate.hasKey(ZeroGateConstants.REDIS_SNAPSHOT_KEY));
        } catch (Exception ignored) {}

        Runtime rt = Runtime.getRuntime();
        Map<String, Object> memory = Map.of(
                "usedMb", (rt.totalMemory() - rt.freeMemory()) / (1024 * 1024),
                "totalMb", rt.totalMemory() / (1024 * 1024),
                "maxMb", rt.maxMemory() / (1024 * 1024)
        );

        Map<String, Object> res = new LinkedHashMap<>();
        res.put("status", ("UP".equals(dbStatus) && "UP".equals(redisStatus)) ? "UP" : "DEGRADED");
        res.put("timestamp", Instant.now().toString());
        res.put("database", dbStatus);
        res.put("redis", redisStatus);
        res.put("gatewaySnapshotSynced", snapshotPresent);
        res.put("uptimeSeconds", ManagementFactory.getRuntimeMXBean().getUptime() / 1000);
        res.put("javaVersion", System.getProperty("java.version"));
        res.put("memory", memory);
        return res;
    }

    @PostMapping("/sync-snapshot")
    public Map<String, Object> forceSync() {
        security.requireAnyRole(ZeroGateConstants.ROLE_PLATFORM_ADMIN, ZeroGateConstants.ROLE_TENANT_ADMIN);
        snapshotPublisher.publishSnapshot();
        return Map.of("synced", true, "timestamp", Instant.now().toString());
    }
}
