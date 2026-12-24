package com.zerogate.management.security;

import com.zerogate.common.CryptoUtils;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.Collections;
import java.util.Enumeration;

/**
 * Optionally requires a bearer scrape token for /actuator/prometheus when
 * METRICS_SCRAPE_TOKEN is configured. After constant-time verification, strips
 * the opaque Authorization header from the wrapped request so Spring Security's
 * OAuth2 JWT resource server filter does not try to parse it as a JWT.
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 10)
public class MetricsScrapeFilter extends OncePerRequestFilter {

    private final String expectedToken;

    public MetricsScrapeFilter(@Value("${zerogate.security.metrics-scrape-token:}") String expectedToken) {
        this.expectedToken = expectedToken;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
            throws ServletException, IOException {
        if ("/actuator/prometheus".equals(req.getRequestURI())
                && expectedToken != null && !expectedToken.isBlank()) {
            String auth = req.getHeader("Authorization");
            String provided = (auth != null && auth.startsWith("Bearer ")) ? auth.substring(7) : null;
            if (!CryptoUtils.constantTimeEquals(expectedToken, provided)) {
                res.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
                return;
            }
            HttpServletRequest withoutOpaqueAuth = new HttpServletRequestWrapper(req) {
                @Override
                public String getHeader(String name) {
                    return "authorization".equalsIgnoreCase(name) ? null : super.getHeader(name);
                }

                @Override
                public Enumeration<String> getHeaders(String name) {
                    return "authorization".equalsIgnoreCase(name)
                            ? Collections.emptyEnumeration()
                            : super.getHeaders(name);
                }

                @Override
                public Enumeration<String> getHeaderNames() {
                    return Collections.enumeration(
                            Collections.list(super.getHeaderNames()).stream()
                                    .filter(n -> !"authorization".equalsIgnoreCase(n))
                                    .toList()
                    );
                }
            };
            chain.doFilter(withoutOpaqueAuth, res);
            return;
        }
        chain.doFilter(req, res);
    }
}
