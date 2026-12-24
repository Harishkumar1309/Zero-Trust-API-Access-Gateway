package com.zerogate.gateway.filter;

import com.zerogate.common.CryptoUtils;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;

/**
 * Optionally protects /actuator/prometheus on the reactive gateway when
 * METRICS_SCRAPE_TOKEN is configured.
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE)
public class ReactiveMetricsScrapeWebFilter implements WebFilter {

    private final String expectedToken;

    public ReactiveMetricsScrapeWebFilter(@Value("${zerogate.security.metrics-scrape-token:}") String expectedToken) {
        this.expectedToken = expectedToken;
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        if ("/actuator/prometheus".equals(exchange.getRequest().getURI().getPath())
                && expectedToken != null && !expectedToken.isBlank()) {
            String auth = exchange.getRequest().getHeaders().getFirst(HttpHeaders.AUTHORIZATION);
            String provided = (auth != null && auth.startsWith("Bearer ")) ? auth.substring(7) : null;
            if (!CryptoUtils.constantTimeEquals(expectedToken, provided)) {
                exchange.getResponse().setStatusCode(HttpStatus.UNAUTHORIZED);
                return exchange.getResponse().setComplete();
            }
        }
        return chain.filter(exchange);
    }
}
