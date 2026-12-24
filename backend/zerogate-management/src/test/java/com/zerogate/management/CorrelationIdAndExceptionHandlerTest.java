package com.zerogate.management;

import com.zerogate.common.ZeroGateConstants;
import com.zerogate.management.common.GlobalExceptionHandler;
import com.zerogate.management.security.CorrelationIdFilter;
import jakarta.servlet.ServletException;
import org.junit.jupiter.api.Test;
import org.slf4j.MDC;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class CorrelationIdAndExceptionHandlerTest {

    @Test
    void propagatesValidCorrelationIdToResponseAndMdcAndCleansUp() throws Exception {
        CorrelationIdFilter filter = new CorrelationIdFilter();
        MockHttpServletRequest req = new MockHttpServletRequest("GET", "/api/v1/tenants");
        req.addHeader(ZeroGateConstants.HEADER_CORRELATION_ID, "trace-valid-1234");
        MockHttpServletResponse res = new MockHttpServletResponse();

        AtomicReference<String> insideMdc = new AtomicReference<>();
        filter.doFilter(req, res, (r, s) -> insideMdc.set(MDC.get(CorrelationIdFilter.MDC_KEY)));

        assertThat(insideMdc.get()).isEqualTo("trace-valid-1234");
        assertThat(res.getHeader(ZeroGateConstants.HEADER_CORRELATION_ID)).isEqualTo("trace-valid-1234");
        assertThat(req.getAttribute(ZeroGateConstants.HEADER_CORRELATION_ID)).isEqualTo("trace-valid-1234");
        assertThat(MDC.get(CorrelationIdFilter.MDC_KEY)).isNull();
    }

    @Test
    void replacesMaliciousCorrelationIdAndClearsMdcEvenOnException() {
        CorrelationIdFilter filter = new CorrelationIdFilter();
        MockHttpServletRequest req = new MockHttpServletRequest("GET", "/api/v1/tenants");
        req.addHeader(ZeroGateConstants.HEADER_CORRELATION_ID, "evil\r\nforged");
        MockHttpServletResponse res = new MockHttpServletResponse();

        assertThatThrownBy(() -> filter.doFilter(req, res, (r, s) -> {
            assertThat(UUID.fromString(MDC.get(CorrelationIdFilter.MDC_KEY))).isNotNull();
            throw new ServletException("boom");
        })).isInstanceOf(ServletException.class);

        assertThat(UUID.fromString(res.getHeader(ZeroGateConstants.HEADER_CORRELATION_ID))).isNotNull();
        assertThat(MDC.get(CorrelationIdFilter.MDC_KEY)).isNull();
    }

    @Test
    void exceptionHandlerNeverExposesSqlDetailsOrStackTracesToClients() {
        GlobalExceptionHandler handler = new GlobalExceptionHandler();
        MockHttpServletRequest req = new MockHttpServletRequest("POST", "/api/v1/tenants");
        req.setAttribute(ZeroGateConstants.HEADER_CORRELATION_ID, "corr-err-123");

        var integrityRes = handler.handleIntegrity(
                new DataIntegrityViolationException("Key (email)=(secret@corp.com) already exists"), req);
        assertThat(integrityRes.getStatusCode()).isEqualTo(HttpStatus.CONFLICT);
        assertThat(integrityRes.getBody().message()).doesNotContain("secret@corp.com").doesNotContain("Key (email)");

        var unexpectedRes = handler.handleUnexpected(
                new RuntimeException("jdbc:postgresql://internal:5432/db password=leak"), req);
        assertThat(unexpectedRes.getStatusCode()).isEqualTo(HttpStatus.INTERNAL_SERVER_ERROR);
        assertThat(unexpectedRes.getBody().message())
                .isEqualTo("An unexpected error occurred")
                .doesNotContain("jdbc:")
                .doesNotContain("password")
                .doesNotContain("RuntimeException");
    }
}
