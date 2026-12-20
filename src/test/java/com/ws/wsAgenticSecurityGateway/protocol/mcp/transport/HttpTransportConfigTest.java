package com.ws.wsAgenticSecurityGateway.protocol.mcp.transport;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.security.AgentAssertionVerifier;
import com.ws.wsAgenticSecurityGateway.intent.service.DoorRefusalSteps;
import com.fasterxml.jackson.databind.exc.UnrecognizedPropertyException;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentCapabilityFilterService;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.authConfig.service.AuthConfigService;
import com.ws.wsAgenticSecurityGateway.intent.service.DoorChecks;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.session.SessionLifecycleProperties;
import com.ws.wsAgenticSecurityGateway.security.ClientAddress;
import com.ws.wsAgenticSecurityGateway.security.GatewayOAuth2Filter;
import com.ws.wsAgenticSecurityGateway.security.ProtocolRouteRegistry;
import com.ws.wsAgenticSecurityGateway.security.TenantResolver;
import com.ws.wsAgenticSecurityGateway.security.TokenClassificationService;
import com.ws.wsAgenticSecurityGateway.sts.service.StsRevocationService;
import io.modelcontextprotocol.server.transport.HttpServletStreamableServerTransportProvider;
import io.modelcontextprotocol.spec.McpSchema;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.web.servlet.FilterRegistrationBean;

import java.lang.reflect.Field;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class HttpTransportConfigTest {

    @Test
    void transportMapper_acceptsUnknownInitializeCapabilityFields() throws Exception {
        HttpTransportConfig config = new HttpTransportConfig(new ProtocolRouteRegistry());
        ObjectMapper appMapper = new ObjectMapper();
        HttpServletStreamableServerTransportProvider transport = config.mcpStreamableTransport(
                appMapper,
                new McpGatewayContextExtractor(ClientAddress.loopbackOnly()), noKeepAlive());

        String initializeParams = """
                {
                  "protocolVersion":"2025-06-18",
                  "capabilities":{
                    "elicitation":{"Form":{},"URL":{}},
                    "roots":{"listChanged":true}
                  },
                  "clientInfo":{
                    "name":"antigravity-client (via mcp-remote 0.1.37)",
                    "version":"v1.0.0"
                  }
                }
                """;

        assertThrows(
                UnrecognizedPropertyException.class,
                () -> appMapper.readValue(initializeParams, McpSchema.InitializeRequest.class));

        ObjectMapper transportMapper = extractTransportMapper(transport);
        assertDoesNotThrow(
                () -> transportMapper.readValue(initializeParams, McpSchema.InitializeRequest.class));
    }

    /**
     * The one switch that turns the stateless door's list filtering on (M1): every request to that door, after the
     * token step (1) and the run tag (2), as the session door's filter runs on its own door. A wrong address or order
     * would show the whole catalogue again with every other test passing (found by the M1 review).
     */
    @Test
    @DisplayName("the stateless list filter runs on every stateless request, after the token step, as on the session "
            + "door")
    @SuppressWarnings("unchecked")
    void statelessListFilterIsSwitchedOnForTheStatelessDoor() {
        HttpTransportConfig config = new HttpTransportConfig(new ProtocolRouteRegistry());

        FilterRegistrationBean<StatelessListFilter> lists = config.statelessListFilterRegistration(
                mock(AgentRegistryService.class), mock(AgentCapabilityFilterService.class),
                mock(GatewayAuditService.class), new ObjectMapper(), mock(TenantResolver.class),
                mock(StsRevocationService.class), mock(ObjectProvider.class));
        FilterRegistrationBean<GatewayOAuth2Filter> token = config.mcpOAuth2FilterRegistration(
                mock(GatewayAuditService.class), mock(TokenClassificationService.class), mock(AuthConfigService.class),
                mock(TenantResolver.class), ClientAddress.loopbackOnly());

        assertThat(lists.getFilter()).isInstanceOf(StatelessListFilter.class);
        assertThat(lists.getUrlPatterns()).containsExactly("/stateless/mcp/*");
        assertThat(lists.getOrder()).isEqualTo(3);
        assertThat(token.getUrlPatterns()).containsExactlyInAnyOrder("/mcp/*", "/stateless/mcp/*");
        assertThat(token.getOrder()).as("the token step runs first").isLessThan(lists.getOrder());
    }

    /** Both transports read requests with the mapper the doors read them with (M1 review). */
    @Test
    void bothTransportsReadWithTheDoorsMapper() throws Exception {
        HttpTransportConfig config = new HttpTransportConfig(new ProtocolRouteRegistry());
        ObjectMapper appMapper = new ObjectMapper();
        ObjectMapper doors = McpRequestReading.libraryMapper(appMapper);

        ObjectMapper session = extractTransportMapper(config.mcpStreamableTransport(appMapper,
                new McpGatewayContextExtractor(ClientAddress.loopbackOnly()), noKeepAlive()));
        Field statelessField = io.modelcontextprotocol.server.transport.HttpServletStatelessServerTransport.class
                .getDeclaredField("objectMapper");
        statelessField.setAccessible(true);
        ObjectMapper stateless = (ObjectMapper) statelessField.get(config.mcpStatelessTransport(appMapper,
                new McpGatewayContextExtractor(ClientAddress.loopbackOnly())));

        for (ObjectMapper transport : new ObjectMapper[] {session, stateless}) {
            assertThat(transport.getDeserializationConfig().getDeserializationFeatures())
                    .isEqualTo(doors.getDeserializationConfig().getDeserializationFeatures());
            assertThat(transport.getFactory().streamReadConstraints().getMaxNameLength())
                    .isEqualTo(doors.getFactory().streamReadConstraints().getMaxNameLength());
        }
    }

    /**
     * The session door pings every session down its event stream at the configured interval (engine plan section 19,
     * Step 49), so a quiet stream isn't cut by an idle limit along the way; 0 turns it off.
     */
    @Test
    @DisplayName("the session door's library pings its sessions at the configured interval, and not at all at 0")
    void keepAliveFollowsTheSetting() throws Exception {
        HttpTransportConfig config = new HttpTransportConfig(new ProtocolRouteRegistry());
        Field scheduler = HttpServletStreamableServerTransportProvider.class.getDeclaredField("keepAliveScheduler");
        scheduler.setAccessible(true);
        Field interval = io.modelcontextprotocol.util.KeepAliveScheduler.class.getDeclaredField("interval");
        interval.setAccessible(true);

        SessionLifecycleProperties every30 = new SessionLifecycleProperties();
        assertThat(every30.getKeepAliveSeconds()).as("on by default").isEqualTo(30);
        HttpServletStreamableServerTransportProvider pinging = config.mcpStreamableTransport(new ObjectMapper(),
                new McpGatewayContextExtractor(ClientAddress.loopbackOnly()), every30);
        try {
            assertThat(scheduler.get(pinging)).isNotNull();
            assertThat(interval.get(scheduler.get(pinging))).isEqualTo(java.time.Duration.ofSeconds(30));
        } finally {
            pinging.closeGracefully().block();
        }

        HttpServletStreamableServerTransportProvider quiet = config.mcpStreamableTransport(new ObjectMapper(),
                new McpGatewayContextExtractor(ClientAddress.loopbackOnly()), noKeepAlive());
        assertThat(scheduler.get(quiet)).isNull();
    }

    /**
     * The tool door files a call it refused for who was asking on the person's own request (engine plan section 19,
     * Step 48): the door isn't a bean, so the configuration must hand it the filer, or the person's screens would never
     * show such a refusal with every other test passing.
     */
    @Test
    @DisplayName("the tool door is handed the filer that shows its refusals on the person's request")
    @SuppressWarnings("unchecked")
    void theToolDoorIsHandedTheRefusedStepFiler() throws Exception {
        HttpTransportConfig config = new HttpTransportConfig(new ProtocolRouteRegistry());
        DoorRefusalSteps steps = mock(DoorRefusalSteps.class);
        ObjectProvider<DoorRefusalSteps> provider = mock(ObjectProvider.class);
        when(provider.getIfAvailable()).thenReturn(steps);
        HttpServletStreamableServerTransportProvider transport = config.mcpStreamableTransport(new ObjectMapper(),
                new McpGatewayContextExtractor(ClientAddress.loopbackOnly()), noKeepAlive());

        FilterRegistrationBean<HttpMcpAuditFilter> door = config.mcpAuditFilterRegistration(
                mock(AgentRegistryService.class), mock(AgentCapabilityFilterService.class),
                mock(GatewayAuditService.class), new ObjectMapper(), mock(TokenClassificationService.class),
                mock(StsRevocationService.class), mock(TenantResolver.class), mock(AgentAssertionVerifier.class),
                ClientAddress.loopbackOnly(), transport, new SessionLifecycleProperties(), provider);

        Field filer = HttpMcpAuditFilter.class.getDeclaredField("doorSteps");
        filer.setAccessible(true);
        assertThat(filer.get(door.getFilter())).isSameAs(steps);
    }

    private static SessionLifecycleProperties noKeepAlive() {
        SessionLifecycleProperties sessions = new SessionLifecycleProperties();
        sessions.setKeepAliveSeconds(0);
        return sessions;
    }

    private static ObjectMapper extractTransportMapper(HttpServletStreamableServerTransportProvider transport)
            throws NoSuchFieldException, IllegalAccessException {
        Field mapperField = HttpServletStreamableServerTransportProvider.class.getDeclaredField("objectMapper");
        mapperField.setAccessible(true);
        return (ObjectMapper) mapperField.get(transport);
    }
}
