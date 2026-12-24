package com.zerogate.management;

import com.zerogate.management.security.LoginRateLimitFilter;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.RedisScript;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.Mockito.*;

class LoginRateLimitFilterTest {

    @Test
    void enforcesBruteForceLimitViaBoundedFallbackWhenRedisUnavailable() throws Exception {
        StringRedisTemplate redis = mock(StringRedisTemplate.class);
        when(redis.execute(any(RedisScript.class), anyList(), any())).thenThrow(new RuntimeException("Redis down"));

        LoginRateLimitFilter filter = new LoginRateLimitFilter(redis, 3, 60);

        for (int i = 0; i < 3; i++) {
            var req = new MockHttpServletRequest("POST", "/api/v1/auth/login");
            req.setRemoteAddr("198.51.100.77");
            var res = new MockHttpServletResponse();
            filter.doFilter(req, res, new MockFilterChain());
            assertThat(res.getStatus()).isEqualTo(200);
        }

        // 4th attempt must be blocked with 429 + Retry-After (never fail-open)
        var blockedReq = new MockHttpServletRequest("POST", "/api/v1/auth/login");
        blockedReq.setRemoteAddr("198.51.100.77");
        var blockedRes = new MockHttpServletResponse();
        filter.doFilter(blockedReq, blockedRes, new MockFilterChain());
        assertThat(blockedRes.getStatus()).isEqualTo(429);
        assertThat(blockedRes.getHeader("Retry-After")).isEqualTo("60");
    }

    @Test
    @SuppressWarnings("unchecked")
    void usesAtomicLuaScriptForIncrementAndExpiryAndRecoversAfterOutage() throws Exception {
        StringRedisTemplate redis = mock(StringRedisTemplate.class);

        // Initial call hits Redis outage -> fallback allows attempt 1
        when(redis.execute(any(RedisScript.class), anyList(), any()))
                .thenThrow(new RuntimeException("Redis temporarily unavailable"));
        LoginRateLimitFilter filter = new LoginRateLimitFilter(redis, 2, 60);

        var r1 = new MockHttpServletRequest("POST", "/api/v1/auth/login");
        r1.setRemoteAddr("203.0.113.55");
        var res1 = new MockHttpServletResponse();
        filter.doFilter(r1, res1, new MockFilterChain());
        assertThat(res1.getStatus()).isEqualTo(200);

        // Redis recovers -> atomic Lua script executes INCR+TTL in a single round trip
        reset(redis);
        when(redis.execute(any(RedisScript.class), anyList(), eq("60"))).thenReturn(1L, 2L, 3L);

        var r2 = new MockHttpServletRequest("POST", "/api/v1/auth/login");
        r2.setRemoteAddr("203.0.113.55");
        var res2 = new MockHttpServletResponse();
        filter.doFilter(r2, res2, new MockFilterChain());
        assertThat(res2.getStatus()).isEqualTo(200);

        var r3 = new MockHttpServletRequest("POST", "/api/v1/auth/login");
        r3.setRemoteAddr("203.0.113.55");
        var res3 = new MockHttpServletResponse();
        filter.doFilter(r3, res3, new MockFilterChain());
        assertThat(res3.getStatus()).isEqualTo(200);

        var r4 = new MockHttpServletRequest("POST", "/api/v1/auth/login");
        r4.setRemoteAddr("203.0.113.55");
        var res4 = new MockHttpServletResponse();
        filter.doFilter(r4, res4, new MockFilterChain());
        assertThat(res4.getStatus()).isEqualTo(429);

        // Verify script atomically combines INCR, TTL check, and EXPIRE
        assertThat(LoginRateLimitFilter.ATOMIC_INCR_EXPIRE_LUA)
                .contains("INCR")
                .contains("TTL")
                .contains("EXPIRE");
        verify(redis, times(3)).execute(any(RedisScript.class), eq(List.of("zerogate:loginrl:203.0.113.55")), eq("60"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void separatesClientsBehindTrustedProxyAndIgnoresSpoofedUntrustedHeaders() throws Exception {
        StringRedisTemplate redis = mock(StringRedisTemplate.class);
        when(redis.execute(any(RedisScript.class), anyList(), eq("60"))).thenReturn(1L);

        LoginRateLimitFilter filter = new LoginRateLimitFilter(
                redis, 20, 10, 60, "127.0.0.1/32,172.16.0.0/12"
        );

        // Two different clients behind trusted Docker proxy 172.18.0.5 get distinct Redis keys
        var reqA = new MockHttpServletRequest("POST", "/api/v1/auth/login");
        reqA.setRemoteAddr("172.18.0.5");
        reqA.addHeader("X-Forwarded-For", "203.0.113.10");
        filter.doFilter(reqA, new MockHttpServletResponse(), new MockFilterChain());

        var reqB = new MockHttpServletRequest("POST", "/api/v1/auth/login");
        reqB.setRemoteAddr("172.18.0.5");
        reqB.addHeader("X-Forwarded-For", "203.0.113.20");
        filter.doFilter(reqB, new MockHttpServletResponse(), new MockFilterChain());

        // Untrusted direct sender spoofing X-Forwarded-For must be keyed by its real peer IP
        var spoofed = new MockHttpServletRequest("POST", "/api/v1/auth/login");
        spoofed.setRemoteAddr("198.51.100.88");
        spoofed.addHeader("X-Forwarded-For", "10.0.0.1");
        filter.doFilter(spoofed, new MockHttpServletResponse(), new MockFilterChain());

        verify(redis).execute(any(RedisScript.class), eq(List.of("zerogate:loginrl:203.0.113.10")), eq("60"));
        verify(redis).execute(any(RedisScript.class), eq(List.of("zerogate:loginrl:203.0.113.20")), eq("60"));
        verify(redis).execute(any(RedisScript.class), eq(List.of("zerogate:loginrl:198.51.100.88")), eq("60"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void enforcesPerAccountThrottleAcrossDifferentIpsUsingHashedEmailKey() throws Exception {
        StringRedisTemplate redis = mock(StringRedisTemplate.class);
        String emailHash = com.zerogate.common.CryptoUtils.sha256Hex("victim@example.com");
        // IP limits always pass (1L), account limit blocks on 3rd attempt (3L)
        when(redis.execute(any(RedisScript.class), argThat(list -> list.get(0).startsWith("zerogate:loginrl:acct:")), eq("60")))
                .thenReturn(1L, 2L, 3L);
        when(redis.execute(any(RedisScript.class), argThat(list -> !list.get(0).startsWith("zerogate:loginrl:acct:")), eq("60")))
                .thenReturn(1L);

        LoginRateLimitFilter filter = new LoginRateLimitFilter(redis, 20, 2, 60, "127.0.0.1/32,172.16.0.0/12");

        for (int i = 1; i <= 3; i++) {
            var req = new MockHttpServletRequest("POST", "/api/v1/auth/login");
            req.setRemoteAddr("172.18.0.5");
            req.addHeader("X-Forwarded-For", "203.0.113." + i);
            req.setContentType("application/json");
            req.setContent("{\"email\":\"Victim@Example.com\",\"password\":\"guess\"}".getBytes(java.nio.charset.StandardCharsets.UTF_8));
            var res = new MockHttpServletResponse();
            filter.doFilter(req, res, new MockFilterChain());
            assertThat(res.getStatus()).isEqualTo(i <= 2 ? 200 : 429);
        }

        verify(redis, times(3)).execute(any(RedisScript.class), eq(List.of("zerogate:loginrl:acct:" + emailHash)), eq("60"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void rejectsOversizedChunkedAndFalsifiedContentLengthLoginRequestsWith413() throws Exception {
        StringRedisTemplate redis = mock(StringRedisTemplate.class);
        when(redis.execute(any(RedisScript.class), anyList(), eq("60"))).thenReturn(1L);
        LoginRateLimitFilter filter = new LoginRateLimitFilter(redis, 20, 10, 60, "127.0.0.1/32");

        byte[] oversized = ("{\"email\":\"a@b.com\",\"password\":\"" + "x".repeat(70_000) + "\"}")
                .getBytes(java.nio.charset.StandardCharsets.UTF_8);

        // 1. Declared Content-Length > 64 KB
        var bigDeclared = new MockHttpServletRequest("POST", "/api/v1/auth/login");
        bigDeclared.setContentType("application/json");
        bigDeclared.setContent(oversized);
        var resDeclared = new MockHttpServletResponse();
        var chainDeclared = new MockFilterChain();
        filter.doFilter(bigDeclared, resDeclared, chainDeclared);
        assertThat(resDeclared.getStatus()).isEqualTo(413);
        assertThat(chainDeclared.getRequest()).isNull();

        // 2. Chunked / unknown Content-Length (-1) with actual body > 64 KB
        var chunked = new MockHttpServletRequest("POST", "/api/v1/auth/login") {
            @Override public long getContentLengthLong() { return -1L; }
            @Override public int getContentLength() { return -1; }
        };
        chunked.setContentType("application/json");
        chunked.setContent(oversized);
        var resChunked = new MockHttpServletResponse();
        var chainChunked = new MockFilterChain();
        filter.doFilter(chunked, resChunked, chainChunked);
        assertThat(resChunked.getStatus()).isEqualTo(413);
        assertThat(chainChunked.getRequest()).isNull();

        // 3. Falsified small Content-Length (100) with actual body > 64 KB
        var falsified = new MockHttpServletRequest("POST", "/api/v1/auth/login") {
            @Override public long getContentLengthLong() { return 100L; }
            @Override public int getContentLength() { return 100; }
        };
        falsified.setContentType("application/json");
        falsified.setContent(oversized);
        var resFalsified = new MockHttpServletResponse();
        var chainFalsified = new MockFilterChain();
        filter.doFilter(falsified, resFalsified, chainFalsified);
        assertThat(resFalsified.getStatus()).isEqualTo(413);
        assertThat(chainFalsified.getRequest()).isNull();
    }
}
