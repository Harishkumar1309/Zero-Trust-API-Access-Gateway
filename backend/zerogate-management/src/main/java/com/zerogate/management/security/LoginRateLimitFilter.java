package com.zerogate.management.security;

import com.zerogate.common.ClientIpResolver;
import com.zerogate.common.CryptoUtils;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ReadListener;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletInputStream;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Protects /api/v1/auth/login against credential stuffing and brute-force attacks:
 * 1. Atomic Redis Lua script (INCR + TTL assignment/repair) prevents unbounded keys.
 * 2. Trusted-proxy CIDR-checked client IP extraction prevents proxy-IP collapse
 *    and blocks spoofed X-Forwarded-For headers from untrusted peers.
 * 3. Additional per-account (SHA-256 hashed email) throttling prevents distributed
 *    credential stuffing against one account without enumerating account existence.
 * 4. Bounded per-node fallback keeps limits enforced (fail-closed) when Redis is down.
 * 5. Never logs client IPs or email addresses.
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 20)
public class LoginRateLimitFilter extends OncePerRequestFilter {

    private static final int DEFAULT_MAX_FALLBACK_ENTRIES = 10_000;
    private static final int MAX_CACHED_BODY_BYTES = 64 * 1024;
    private static final JsonMapper JSON_MAPPER = JsonMapper.builder().build();

    // Atomic increment + TTL assignment / repair
    public static final String ATOMIC_INCR_EXPIRE_LUA = """
            local count = redis.call('INCR', KEYS[1])
            local ttl = redis.call('TTL', KEYS[1])
            if count == 1 or ttl < 0 then
                redis.call('EXPIRE', KEYS[1], tonumber(ARGV[1]))
            end
            return count
            """;

    private final StringRedisTemplate redisTemplate;
    private final DefaultRedisScript<Long> incrExpireScript;
    private final int maxAttempts;
    private final int maxAccountAttempts;
    private final Duration window;
    private final int maxFallbackEntries;
    private final ClientIpResolver clientIpResolver;
    private final Map<String, WindowCounter> fallbackCounters = new ConcurrentHashMap<>();

    private record WindowCounter(long windowStartMs, AtomicLong count) {}

    public LoginRateLimitFilter(StringRedisTemplate redisTemplate, int maxAttempts, int windowSeconds) {
        this(redisTemplate, maxAttempts, Math.max(maxAttempts / 2, 1), windowSeconds,
                "127.0.0.1/32,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16",
                DEFAULT_MAX_FALLBACK_ENTRIES);
    }

    public LoginRateLimitFilter(StringRedisTemplate redisTemplate, int maxAttempts, int windowSeconds, int maxFallbackEntries) {
        this(redisTemplate, maxAttempts, Math.max(maxAttempts / 2, 1), windowSeconds,
                "127.0.0.1/32,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16",
                maxFallbackEntries);
    }

    @Autowired
    public LoginRateLimitFilter(
            StringRedisTemplate redisTemplate,
            @Value("${zerogate.auth.login-rate-limit-max:20}") int maxAttempts,
            @Value("${zerogate.auth.login-account-rate-limit-max:10}") int maxAccountAttempts,
            @Value("${zerogate.auth.login-rate-limit-window-seconds:60}") int windowSeconds,
            @Value("${zerogate.security.trusted-proxy-cidrs:127.0.0.1/32,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16}") String trustedProxyCidrs
    ) {
        this(redisTemplate, maxAttempts, maxAccountAttempts, windowSeconds, trustedProxyCidrs, DEFAULT_MAX_FALLBACK_ENTRIES);
    }

    LoginRateLimitFilter(
            StringRedisTemplate redisTemplate,
            int maxAttempts,
            int maxAccountAttempts,
            int windowSeconds,
            String trustedProxyCidrs,
            int maxFallbackEntries
    ) {
        this.redisTemplate = redisTemplate;
        this.maxAttempts = maxAttempts;
        this.maxAccountAttempts = Math.max(maxAccountAttempts, 1);
        this.window = Duration.ofSeconds(Math.max(windowSeconds, 1));
        this.maxFallbackEntries = Math.max(maxFallbackEntries, 1);
        this.clientIpResolver = new ClientIpResolver(trustedProxyCidrs);
        this.incrExpireScript = new DefaultRedisScript<>();
        this.incrExpireScript.setScriptText(ATOMIC_INCR_EXPIRE_LUA);
        this.incrExpireScript.setResultType(Long.class);
    }

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
            throws ServletException, IOException {
        if ("POST".equalsIgnoreCase(req.getMethod()) && "/api/v1/auth/login".equals(req.getRequestURI())) {
            String ip = clientIpResolver.resolve(
                    req.getRemoteAddr(),
                    Collections.list(req.getHeaders("X-Forwarded-For")),
                    req.getHeader("X-Real-IP")
            );
            if (!allowKey("zerogate:loginrl:" + ip, maxAttempts)) {
                writeRateLimited(res);
                return;
            }

            // Reject oversized login payloads BEFORE authentication processing (never skip per-account throttling)
            if (req.getContentLengthLong() > MAX_CACHED_BODY_BYTES) {
                writePayloadTooLarge(res);
                return;
            }
            byte[] body = req.getInputStream().readNBytes(MAX_CACHED_BODY_BYTES + 1);
            if (body.length > MAX_CACHED_BODY_BYTES) {
                writePayloadTooLarge(res);
                return;
            }
            String emailHash = extractNormalizedEmailHash(body);
            if (emailHash != null && !allowKey("zerogate:loginrl:acct:" + emailHash, maxAccountAttempts)) {
                writeRateLimited(res);
                return;
            }
            chain.doFilter(new CachedBodyRequestWrapper(req, body), res);
            return;
        }
        chain.doFilter(req, res);
    }

    private void writePayloadTooLarge(HttpServletResponse res) throws IOException {
        res.setStatus(413);
        res.setContentType(MediaType.APPLICATION_JSON_VALUE);
        res.getWriter().write("{\"status\":413,\"code\":\"PAYLOAD_TOO_LARGE\",\"message\":\"Login request body exceeds maximum allowed size.\"}");
    }

    private void writeRateLimited(HttpServletResponse res) throws IOException {
        res.setStatus(429);
        res.setHeader("Retry-After", String.valueOf(window.toSeconds()));
        res.setContentType(MediaType.APPLICATION_JSON_VALUE);
        res.getWriter().write("{\"status\":429,\"code\":\"RATE_LIMITED\",\"message\":\"Too many login attempts. Please try again later.\"}");
    }

    private String extractNormalizedEmailHash(byte[] body) {
        if (body == null || body.length == 0) return null;
        try {
            JsonNode node = JSON_MAPPER.readTree(body);
            if (node != null && node.has("email") && node.get("email").isString()) {
                String email = node.get("email").asString().trim().toLowerCase(Locale.ROOT);
                if (!email.isEmpty()) {
                    return CryptoUtils.sha256Hex(email);
                }
            }
        } catch (Exception ignored) {
            // Malformed JSON proceeds to controller validation (400)
        }
        return null;
    }

    private boolean allowKey(String key, int limit) {
        try {
            Long count = redisTemplate.execute(
                    incrExpireScript,
                    List.of(key),
                    String.valueOf(window.toSeconds())
            );
            return count != null && count <= limit;
        } catch (Exception ignored) {
            return allowKeyFallback(key, limit);
        }
    }

    private boolean allowKeyFallback(String key, int limit) {
        long now = System.currentTimeMillis();
        long windowMs = window.toMillis();

        // Purge ONLY expired entries before evaluating capacity for unseen keys.
        // Active unexpired counters are never evicted (preventing attacker counter resets).
        if (!fallbackCounters.containsKey(key) && fallbackCounters.size() >= maxFallbackEntries) {
            fallbackCounters.entrySet().removeIf(e -> now - e.getValue().windowStartMs() >= windowMs);
        }

        AtomicLong observedCount = new AtomicLong(-1);
        WindowCounter result = fallbackCounters.compute(key, (k, existing) -> {
            if (existing == null) {
                if (fallbackCounters.size() >= maxFallbackEntries) {
                    // Fail closed when map is full of active unexpired entries.
                    return null;
                }
                observedCount.set(1);
                return new WindowCounter(now, new AtomicLong(1));
            }
            if (now - existing.windowStartMs() >= windowMs) {
                observedCount.set(1);
                return new WindowCounter(now, new AtomicLong(1));
            }
            observedCount.set(existing.count().incrementAndGet());
            return existing;
        });

        if (result == null) {
            return false;
        }
        return observedCount.get() <= limit;
    }

    int fallbackSize() {
        return fallbackCounters.size();
    }

    private static class CachedBodyRequestWrapper extends HttpServletRequestWrapper {
        private final byte[] body;

        CachedBodyRequestWrapper(HttpServletRequest request, byte[] body) {
            super(request);
            this.body = body;
        }

        @Override
        public ServletInputStream getInputStream() {
            ByteArrayInputStream bais = new ByteArrayInputStream(body);
            return new ServletInputStream() {
                @Override public boolean isFinished() { return bais.available() == 0; }
                @Override public boolean isReady() { return true; }
                @Override public void setReadListener(ReadListener listener) {}
                @Override public int read() { return bais.read(); }
            };
        }

        @Override
        public BufferedReader getReader() {
            return new BufferedReader(new InputStreamReader(getInputStream(), StandardCharsets.UTF_8));
        }
    }
}
