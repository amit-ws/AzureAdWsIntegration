package com.ws.wsAgenticSecurityGateway.protocol.a2a.inbound;

import com.ws.wsAgenticSecurityGateway.orchestration.model.RequestAttributeKeys;
import com.ws.wsAgenticSecurityGateway.orchestration.model.RequestContext;
import com.ws.wsAgenticSecurityGateway.security.ClientAddress;
import com.ws.wsAgenticSecurityGateway.security.TenantResolver;
import com.ws.wsAgenticSecurityGateway.security.workload.WorkloadIdentity;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The tenant the A2A door decided from the sign-in reaches the step (M0b, step 4): the request context carries it, and
 * the step reads it first. A tenant header is never copied as the tenant.
 */
class A2aRequestContextFactoryTenantTest {

    @Test
    @DisplayName("the decided tenant is in the request context")
    void decidedTenantCarried() {
        MockHttpServletRequest req = new MockHttpServletRequest("POST", "/a2a");
        req.setAttribute(TenantResolver.ATTR_TENANT, "amitdev.local");
        RequestContext rc = A2aRequestContextFactory.from(req, ClientAddress.loopbackOnly(), null, WorkloadIdentity.ANONYMOUS);
        assertThat(rc.attributes().get(RequestAttributeKeys.TENANT)).isEqualTo("amitdev.local");
    }

    @Test
    @DisplayName("no decision on the request, no tenant in the context; a header alone never becomes it")
    void noDecisionNoTenant() {
        MockHttpServletRequest req = new MockHttpServletRequest("POST", "/a2a");
        req.addHeader("X-WS-Tenant", "named.by.header");
        RequestContext rc = A2aRequestContextFactory.from(req, ClientAddress.loopbackOnly(), null, WorkloadIdentity.ANONYMOUS);
        assertThat(rc.attributes().get(RequestAttributeKeys.TENANT)).isNull();
    }
}
