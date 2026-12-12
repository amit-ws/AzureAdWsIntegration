package com.ws.wsAgenticSecurityGateway.intent.run;

import com.ws.wsAgenticSecurityGateway.config.RunFilterConfig;
import com.ws.wsAgenticSecurityGateway.security.GatewayOAuth2Filter;
import com.ws.wsAgenticSecurityGateway.security.StsJwtDecoder;
import jakarta.servlet.FilterChain;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.slf4j.MDC;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * The door's run tag (M0b): a verified token the gateway issued that carries a run puts that run in the log context
 * for the rest of the request, so the door's own records (a refused call, a rejected connection) name it. Any other
 * token, or a malformed run, tags nothing. The tag is gone when the request is done, and the filter has no store to
 * write to: it starts no run.
 */
class RunTagFilterTest {

    private static final String STS = "https://gateway.local/sts/acme";
    private static final String IDP = "http://localhost:8180/realms/ws-gateway";

    private RunTagFilter filter;

    @BeforeEach
    void setUp() {
        StsJwtDecoder sts = mock(StsJwtDecoder.class);
        when(sts.handles(anyString())).thenAnswer(inv -> String.valueOf((Object) inv.getArgument(0))
                .startsWith("https://gateway.local/sts/"));
        filter = new RunTagFilter(sts);
        MDC.clear();
    }

    @AfterEach
    void tearDown() {
        MDC.clear();
    }

    private static MockHttpServletRequest request(String issuer, Object runId) {
        MockHttpServletRequest req = new MockHttpServletRequest("POST", "/mcp");
        if (issuer != null) {
            req.setAttribute(GatewayOAuth2Filter.ATTR_ISSUER, issuer);
        }
        Map<String, Object> claims = new HashMap<>();
        claims.put("sub", "person");
        if (runId != null) {
            claims.put("run_id", runId);
        }
        req.setAttribute(GatewayOAuth2Filter.ATTR_RAW_CLAIMS, claims);
        return req;
    }

    /** The run in the log context while the rest of the request ran. */
    private String tagSeen(MockHttpServletRequest req) throws Exception {
        AtomicReference<String> seen = new AtomicReference<>();
        FilterChain chain = (rq, rs) -> seen.set(MDC.get("wsRunId"));
        filter.doFilter(req, new MockHttpServletResponse(), chain);
        return seen.get();
    }

    @Test
    @DisplayName("the gateway's token with a run: tagged while the request runs, gone after")
    void tagged() throws Exception {
        UUID run = UUID.randomUUID();
        assertThat(tagSeen(request(STS, run.toString()))).isEqualTo(run.toString());
        assertThat(MDC.get("wsRunId")).isNull();
    }

    @Test
    @DisplayName("a tag already on the thread is put back after the request")
    void outerTagKept() throws Exception {
        MDC.put("wsRunId", "outer");
        UUID run = UUID.randomUUID();
        assertThat(tagSeen(request(STS, run.toString()))).isEqualTo(run.toString());
        assertThat(MDC.get("wsRunId")).isEqualTo("outer");
    }

    @Test
    @DisplayName("not tagged: a sign-in token naming a run, a gateway token without one, a malformed run, no token")
    void notTagged() throws Exception {
        assertThat(tagSeen(request(IDP, UUID.randomUUID().toString()))).isNull();
        assertThat(tagSeen(request(STS, null))).isNull();
        assertThat(tagSeen(request(STS, "not-a-run"))).isNull();
        assertThat(tagSeen(request(STS, 42))).isNull();
        assertThat(tagSeen(request(STS, UUID.randomUUID() + "x"))).isNull();
        assertThat(tagSeen(request(null, UUID.randomUUID().toString()))).isNull();
        assertThat(tagSeen(new MockHttpServletRequest("POST", "/mcp"))).isNull();
    }

    @Test
    @DisplayName("registered right after the token check and before the MCP door's own checks, on every data-plane "
            + "route")
    void registration() {
        FilterRegistrationBean<RunTagFilter> reg = new RunFilterConfig()
                .runTagFilterRegistration(mock(StsJwtDecoder.class));
        assertThat(reg.getOrder()).isEqualTo(2);
        assertThat(reg.getUrlPatterns()).containsExactlyInAnyOrder("/mcp/*", "/stateless/mcp/*", "/a2a");
    }
}
