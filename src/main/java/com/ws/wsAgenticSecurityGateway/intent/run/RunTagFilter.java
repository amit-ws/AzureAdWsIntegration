package com.ws.wsAgenticSecurityGateway.intent.run;

import com.ws.wsAgenticSecurityGateway.security.GatewayOAuth2Filter;
import com.ws.wsAgenticSecurityGateway.security.StsJwtDecoder;
import com.ws.wsAgenticSecurityGateway.sts.service.StsService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.MDC;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.Map;
import java.util.UUID;

/**
 * Tags a data-plane request with the run carried in its token (M0b), so the records the door itself writes (a refused
 * call, a rejected connection) say which person's request they belong to. Runs right after the token was verified
 * (GatewayOAuth2Filter, order 1), and only for a token the gateway issued that carries a well-formed {@code run_id}.
 * It reads and writes no stored data and starts no run; the step itself finds its run when it starts. The tag is
 * removed when the request is done.
 */
public class RunTagFilter extends OncePerRequestFilter {

    static final String MDC_RUN_ID = "wsRunId";

    private final StsJwtDecoder sts;

    public RunTagFilter(StsJwtDecoder sts) {
        this.sts = sts;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String runId = carriedRun(request);
        if (runId == null) {
            chain.doFilter(request, response);
            return;
        }
        String outer = MDC.get(MDC_RUN_ID);
        MDC.put(MDC_RUN_ID, runId);
        try {
            chain.doFilter(request, response);
        } finally {
            if (outer != null) {
                MDC.put(MDC_RUN_ID, outer);
            } else {
                MDC.remove(MDC_RUN_ID);
            }
        }
    }

    /** The run in a verified token the gateway issued, or null. */
    String carriedRun(HttpServletRequest request) {
        Object iss = request.getAttribute(GatewayOAuth2Filter.ATTR_ISSUER);
        if (!(iss instanceof String issuer) || sts == null || !sts.handles(issuer)) {
            return null;
        }
        if (!(request.getAttribute(GatewayOAuth2Filter.ATTR_RAW_CLAIMS) instanceof Map<?, ?> claims)) {
            return null;
        }
        Object value = claims.get(StsService.RUN_ID_CLAIM);
        if (!(value instanceof String s) || s.length() != 36) {
            return null;
        }
        try {
            return UUID.fromString(s).toString();
        } catch (IllegalArgumentException e) {
            return null;
        }
    }
}
