package com.zerogate.management;

import com.zerogate.management.security.MetricsScrapeFilter;
import jakarta.servlet.http.HttpServletRequest;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.util.Collections;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;

class MetricsScrapeFilterTest {

    @Test
    void rejectsMissingAndInvalidTokenAndStripsOpaqueAuthorizationHeaderOnValidToken() throws Exception {
        MetricsScrapeFilter filter = new MetricsScrapeFilter("secret-scrape-token-value");

        // Missing token -> 401
        var missing = new MockHttpServletRequest("GET", "/actuator/prometheus");
        var missingRes = new MockHttpServletResponse();
        var missingChain = new MockFilterChain();
        filter.doFilter(missing, missingRes, missingChain);
        assertThat(missingRes.getStatus()).isEqualTo(401);
        assertThat(missingChain.getRequest()).isNull();

        // Invalid token -> 401
        var invalid = new MockHttpServletRequest("GET", "/actuator/prometheus");
        invalid.addHeader("Authorization", "Bearer wrong-token");
        var invalidRes = new MockHttpServletResponse();
        var invalidChain = new MockFilterChain();
        filter.doFilter(invalid, invalidRes, invalidChain);
        assertThat(invalidRes.getStatus()).isEqualTo(401);
        assertThat(invalidChain.getRequest()).isNull();

        // Valid token -> passes downstream with Authorization header stripped (prevents JWT parser 401)
        var valid = new MockHttpServletRequest("GET", "/actuator/prometheus");
        valid.addHeader("Authorization", "Bearer secret-scrape-token-value");
        valid.addHeader("X-Keep", "yes");
        var validRes = new MockHttpServletResponse();
        AtomicReference<HttpServletRequest> seen = new AtomicReference<>();
        filter.doFilter(valid, validRes, (req, res) -> seen.set((HttpServletRequest) req));
        assertThat(validRes.getStatus()).isEqualTo(200);
        assertThat(seen.get()).isNotNull();
        assertThat(seen.get().getHeader("Authorization")).isNull();
        assertThat(Collections.list(seen.get().getHeaders("Authorization"))).isEmpty();
        assertThat(Collections.list(seen.get().getHeaderNames())).doesNotContain("Authorization", "authorization");
        assertThat(seen.get().getHeader("X-Keep")).isEqualTo("yes");
    }
}
