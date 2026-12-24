package com.zerogate.demo.users;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.time.Instant;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

@SpringBootApplication
@RestController
@RequestMapping("/api/v1/users")
public class DemoUsersApplication {

    public record DemoUser(String id, String name, String email, String department, String status, Instant createdAt) {}

    public record CreateDemoUser(String name, String email, String department) {}

    private final Map<String, DemoUser> users = new ConcurrentHashMap<>();

    public DemoUsersApplication() {
        users.put("usr-101", new DemoUser("usr-101", "Elena Rostova", "elena@acme.example", "Security Engineering", "ACTIVE", Instant.now()));
        users.put("usr-102", new DemoUser("usr-102", "Marcus Chen", "marcus@acme.example", "Platform Architecture", "ACTIVE", Instant.now()));
        users.put("usr-103", new DemoUser("usr-103", "Priya Nair", "priya@acme.example", "Cloud Operations", "ACTIVE", Instant.now()));
    }

    public static void main(String[] args) {
        SpringApplication.run(DemoUsersApplication.class, args);
    }

    @GetMapping
    public Map<String, Object> listUsers(
            @RequestHeader(value = "X-Correlation-Id", required = false) String correlationId,
            @RequestHeader(value = "X-ZeroGate-Tenant-Id", required = false) String tenantId,
            @RequestHeader(value = "X-ZeroGate-Client-Id", required = false) String clientId
    ) {
        return Map.of(
                "service", "demo-users",
                "correlationId", correlationId != null ? correlationId : "direct",
                "tenantId", tenantId != null ? tenantId : "none",
                "clientId", clientId != null ? clientId : "none",
                "items", users.values().stream().sorted(Comparator.comparing(DemoUser::id)).toList()
        );
    }

    @GetMapping("/{id}")
    public ResponseEntity<?> getUser(@PathVariable String id) {
        DemoUser user = users.get(id);
        if (user == null) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(Map.of("error", "User not found", "id", id));
        }
        return ResponseEntity.ok(user);
    }

    @PostMapping
    public ResponseEntity<DemoUser> createUser(@RequestBody CreateDemoUser req) {
        String id = "usr-" + (200 + users.size());
        DemoUser created = new DemoUser(id, req.name(), req.email(), req.department(), "ACTIVE", Instant.now());
        users.put(id, created);
        return ResponseEntity.status(HttpStatus.CREATED).body(created);
    }
}
