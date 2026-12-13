package com.ws.wsAgenticSecurityGateway.protocol.mcp.transport;

import com.ws.wsAgenticSecurityGateway.orchestration.model.RequestAttributeKeys;
import com.ws.wsAgenticSecurityGateway.security.ClientAddress;
import com.ws.wsAgenticSecurityGateway.security.TenantResolver;
import io.modelcontextprotocol.common.McpTransportContext;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The tenant the MCP door decided from the sign-in reaches the step (M0b, step 4): the extractor copies it into the
 * request context, which the step reads first. A tenant header is never copied as the tenant.
 */
class McpGatewayContextExtractorTenantTest {

    private final McpGatewayContextExtractor extractor = new McpGatewayContextExtractor(ClientAddress.loopbackOnly());

    @Test
    @DisplayName("the decided tenant is copied into the request context")
    void decidedTenantCopied() {
        MockHttpServletRequest req = new MockHttpServletRequest("POST", "/mcp");
        req.setAttribute(TenantResolver.ATTR_TENANT, "amitdev.local");
        McpTransportContext ctx = extractor.extract(req);
        assertThat(ctx.get(RequestAttributeKeys.TENANT)).isEqualTo("amitdev.local");
    }

    @Test
    @DisplayName("no decision on the request, no tenant in the context; a header alone never becomes it")
    void noDecisionNoTenant() {
        MockHttpServletRequest req = new MockHttpServletRequest("POST", "/mcp");
        req.addHeader("X-WS-Tenant", "named.by.header");
        McpTransportContext ctx = extractor.extract(req);
        assertThat(ctx.get(RequestAttributeKeys.TENANT)).isNull();
    }
}
