package com.ws.wsAgenticSecurityGateway.protocol.a2a.inbound;

import com.ws.wsAgenticSecurityGateway.intent.model.TurnWords;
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
    @DisplayName("build order step 87: the calling agent's identity the door checked rides in the context; a header "
            + "naming one never does")
    void checkedPresenterCarried() {
        MockHttpServletRequest req = new MockHttpServletRequest("POST", "/a2a");
        req.addHeader("X-Agent-Workload", "spiffe://demo/attacker");
        assertThat(A2aRequestContextFactory.from(req, ClientAddress.loopbackOnly(), null, WorkloadIdentity.ANONYMOUS)
                .attributes().get(RequestAttributeKeys.PRESENTER_WORKLOAD)).isNull();
        req.setAttribute(A2aRequestContextFactory.PRESENTER_ATTR, "spiffe://demo/billing");
        assertThat(A2aRequestContextFactory.from(req, ClientAddress.loopbackOnly(), null, WorkloadIdentity.ANONYMOUS)
                .attributes().get(RequestAttributeKeys.PRESENTER_WORKLOAD)).isEqualTo("spiffe://demo/billing");
    }

    @Test
    @DisplayName("no decision on the request, no tenant in the context; a header alone never becomes it")
    void noDecisionNoTenant() {
        MockHttpServletRequest req = new MockHttpServletRequest("POST", "/a2a");
        req.addHeader("X-WS-Tenant", "named.by.header");
        RequestContext rc = A2aRequestContextFactory.from(req, ClientAddress.loopbackOnly(), null, WorkloadIdentity.ANONYMOUS);
        assertThat(rc.attributes().get(RequestAttributeKeys.TENANT)).isNull();
    }

    @Test
    @DisplayName("build order step 74: the marks of what the person typed ride beside their words, as sent; without "
            + "words they aren't kept")
    void marksWithWords() {
        MockHttpServletRequest req = new MockHttpServletRequest("POST", "/a2a");
        String turn = "1b9d6bcd-bbfd-4b2d-9b5d-ab8dfbbd4bed";
        TurnWords words = TurnWords.fromValues("share me tesla news", turn);
        RequestContext rc = A2aRequestContextFactory.from(req, ClientAddress.loopbackOnly(), null,
                WorkloadIdentity.ANONYMOUS, words, turn, null, null, null, "v1:t19");
        assertThat(rc.attributes().get(RequestAttributeKeys.UTTERANCE_MARKS)).isEqualTo("v1:t19");
        assertThat(rc.attributes().get(RequestAttributeKeys.TURN_WORDS)).isEqualTo(words);

        RequestContext unmarked = A2aRequestContextFactory.from(req, ClientAddress.loopbackOnly(), null,
                WorkloadIdentity.ANONYMOUS, words, turn, null, null, null, null);
        assertThat(unmarked.attributes().get(RequestAttributeKeys.UTTERANCE_MARKS)).isNull();

        RequestContext noWords = A2aRequestContextFactory.from(req, ClientAddress.loopbackOnly(), null,
                WorkloadIdentity.ANONYMOUS, null, turn, null, null, null, "v1:t19");
        assertThat(noWords.attributes().get(RequestAttributeKeys.UTTERANCE_MARKS)).isNull();
    }
}
