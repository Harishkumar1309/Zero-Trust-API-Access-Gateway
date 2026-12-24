package com.zerogate.management.security;

import com.zerogate.common.CorrelationIdUtils;
import com.zerogate.common.ZeroGateConstants;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.MDC;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/**
 * Validates or generates X-Correlation-Id on every management API request,
 * mirrors it on the response, and exposes it to structured logs via MDC.
 * Never adds correlation IDs to Micrometer metric labels.
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 5)
public class CorrelationIdFilter extends OncePerRequestFilter {

    public static final String MDC_KEY = "correlationId";

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
            throws ServletException, IOException {
        String correlationId = CorrelationIdUtils.resolveOrGenerate(
                req.getHeader(ZeroGateConstants.HEADER_CORRELATION_ID)
        );
        req.setAttribute(ZeroGateConstants.HEADER_CORRELATION_ID, correlationId);
        res.setHeader(ZeroGateConstants.HEADER_CORRELATION_ID, correlationId);
        MDC.put(MDC_KEY, correlationId);
        try {
            chain.doFilter(req, res);
        } finally {
            MDC.remove(MDC_KEY);
        }
    }
}
