package com.ws.wsAgenticSecurityGateway.common.interceptor;

import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import com.ws.wsAgenticSecurityGateway.security.TenantResolver;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.HandlerInterceptor;

/**
 * Puts the request's tenant on the request thread for the admin and MCP-management APIs. A tenant a filter already
 * decided from the sign-in is kept (M0b, step 4): the admin sign-in's ({@link #ADMIN_TENANT_ATTR}, set by the admin
 * chain), else the data plane's ({@link TenantResolver#ATTR_TENANT}). Otherwise the {@value #TENANT_HEADER} header
 * names it, as before.
 */
@Component
public class TenantInterceptor implements HandlerInterceptor {

    private static final Logger log = LoggerFactory.getLogger(TenantInterceptor.class);
    public static final String TENANT_HEADER = "X-WS-Tenant";
    /** The request attribute holding the tenant the admin sign-in decided. */
    public static final String ADMIN_TENANT_ATTR = "ws.gateway.admin.tenant";

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler)
            throws Exception {
        if ("OPTIONS".equalsIgnoreCase(request.getMethod())) {
            return true;
        }

        String decided = decidedTenant(request);
        if (decided != null) {
            TenantContext.set(decided);
            return true;
        }

        String tenant = request.getHeader(TENANT_HEADER);
        if (tenant == null || tenant.isBlank()) {
            log.warn("Missing {} header on {}", TENANT_HEADER, request.getRequestURI());
            response.setStatus(HttpServletResponse.SC_BAD_REQUEST);
            response.setContentType("application/json");
            response.getWriter().write(
                    "{\"error\":\"Missing required header: " + TENANT_HEADER + "\"}");
            return false;
        }

        TenantContext.set(tenant.trim());
        return true;
    }

    private static String decidedTenant(HttpServletRequest request) {
        for (String attr : new String[] {ADMIN_TENANT_ATTR, TenantResolver.ATTR_TENANT}) {
            if (request.getAttribute(attr) instanceof String tenant && !tenant.isBlank()) {
                return tenant;
            }
        }
        return null;
    }

    @Override
    public void afterCompletion(HttpServletRequest request, HttpServletResponse response,
                                Object handler, Exception ex) {
        TenantContext.clear();
    }
}
