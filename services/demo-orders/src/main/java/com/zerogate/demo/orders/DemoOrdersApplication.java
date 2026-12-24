package com.zerogate.demo.orders;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

@SpringBootApplication
@RestController
@RequestMapping("/api/v1/orders")
public class DemoOrdersApplication {

    public record DemoOrder(String id, String customer, String item, BigDecimal amount, String currency, String status, Instant createdAt) {}

    public record CreateOrderRequest(String customer, String item, BigDecimal amount, String currency) {}

    private final Map<String, DemoOrder> orders = new ConcurrentHashMap<>();

    public DemoOrdersApplication() {
        orders.put("ord-101", new DemoOrder("ord-101", "Acme Corp", "Enterprise Security Gateway License", new BigDecimal("12500.00"), "USD", "FULFILLED", Instant.now()));
        orders.put("ord-102", new DemoOrder("ord-102", "Globex Financial", "Dedicated Policy Engine Cluster", new BigDecimal("8400.00"), "USD", "PROCESSING", Instant.now()));
    }

    public static void main(String[] args) {
        SpringApplication.run(DemoOrdersApplication.class, args);
    }

    @GetMapping
    public Map<String, Object> listOrders(
            @RequestHeader(value = "X-Correlation-Id", required = false) String correlationId,
            @RequestHeader(value = "X-ZeroGate-Tenant-Id", required = false) String tenantId,
            @RequestHeader(value = "X-ZeroGate-Client-Id", required = false) String clientId
    ) {
        return Map.of(
                "service", "demo-orders",
                "correlationId", correlationId != null ? correlationId : "direct",
                "tenantId", tenantId != null ? tenantId : "none",
                "clientId", clientId != null ? clientId : "none",
                "items", orders.values().stream().sorted(Comparator.comparing(DemoOrder::id)).toList()
        );
    }

    @GetMapping("/{id}")
    public ResponseEntity<?> getOrder(@PathVariable String id) {
        DemoOrder order = orders.get(id);
        if (order == null) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(Map.of("error", "Order not found", "id", id));
        }
        return ResponseEntity.ok(order);
    }

    @PostMapping
    public ResponseEntity<DemoOrder> createOrder(@RequestBody CreateOrderRequest req) {
        String id = "ord-" + (200 + orders.size());
        DemoOrder created = new DemoOrder(id, req.customer(), req.item(),
                req.amount() != null ? req.amount() : BigDecimal.ZERO,
                req.currency() != null ? req.currency() : "USD",
                "CREATED", Instant.now());
        orders.put(id, created);
        return ResponseEntity.status(HttpStatus.CREATED).body(created);
    }
}
