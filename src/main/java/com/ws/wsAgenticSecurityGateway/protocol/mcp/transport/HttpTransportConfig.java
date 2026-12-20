package com.ws.wsAgenticSecurityGateway.protocol.mcp.transport;
import com.ws.wsAgenticSecurityGateway.security.GatewayOAuth2Filter;
import com.ws.wsAgenticSecurityGateway.security.SignInRecord;
import com.ws.wsAgenticSecurityGateway.security.ProtocolRouteRegistry;
import com.ws.wsAgenticSecurityGateway.security.TokenClassificationService;
import com.ws.wsAgenticSecurityGateway.sts.service.StsRevocationService;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentCapabilityFilterService;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.security.TenantResolver;
import com.ws.wsAgenticSecurityGateway.security.AgentAssertionVerifier;
import com.ws.wsAgenticSecurityGateway.security.ClientAddress;
import com.ws.wsAgenticSecurityGateway.authConfig.service.AuthConfigService;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.intent.service.DoorChecks;
import com.ws.wsAgenticSecurityGateway.intent.service.DoorRefusalSteps;
import io.modelcontextprotocol.server.transport.HttpServletStatelessServerTransport;
import io.modelcontextprotocol.server.transport.HttpServletStreamableServerTransportProvider;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.session.SessionLifecycleProperties;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.boot.web.servlet.ServletRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.time.Duration;

@Configuration
@ConditionalOnProperty(name = "ws.gateway.transport", havingValue = "http", matchIfMissing = true)
@Slf4j
public class HttpTransportConfig {

    @Value("${ws.gateway.auth.mode:none}")
    private String authMode;

    private final ProtocolRouteRegistry protocolRoutes;

    public HttpTransportConfig(ProtocolRouteRegistry protocolRoutes) {
        this.protocolRoutes = protocolRoutes;
    }

    /**
     * Declare the MCP data-plane prefixes so the security chain authenticates them without hardcoding.
     * Runs at bean initialization — before the embedded server accepts requests — so there is no window
     * where {@code /mcp} traffic is served while the security registry is still empty.
     */
    @jakarta.annotation.PostConstruct
    void registerProtocolRoutes() {
        protocolRoutes.registerProtectedPrefix("/mcp");
        protocolRoutes.registerProtectedPrefix("/stateless/mcp");
        log.info("Registered MCP data-plane routes for authentication: /mcp, /stateless/mcp");
    }

    /**
     * The session door's library. It pings every session down its open event stream at the configured interval
     * (engine plan section 19, Step 49), so a quiet stream isn't cut by an idle limit along the way: the library ended
     * the whole session when its next notice found the stream gone (features doc, "A session can end when a notice
     * can't be delivered").
     */
    @Bean
    public HttpServletStreamableServerTransportProvider mcpStreamableTransport(
            ObjectMapper objectMapper,
            McpGatewayContextExtractor contextExtractor,
            SessionLifecycleProperties sessions) {

        ObjectMapper mcpObjectMapper = McpRequestReading.libraryMapper(objectMapper); // the doors read with the same

        HttpServletStreamableServerTransportProvider.Builder builder =
                HttpServletStreamableServerTransportProvider.builder()
                        .objectMapper(mcpObjectMapper)
                        .mcpEndpoint("/mcp")
                        .contextExtractor(contextExtractor);
        if (sessions.getKeepAliveSeconds() > 0) {
            builder.keepAliveInterval(Duration.ofSeconds(sessions.getKeepAliveSeconds()));
        }
        HttpServletStreamableServerTransportProvider transport = builder.build();

        log.info("MCP HTTP Streamable transport provider created (endpoint: /mcp, keep-alive: {})",
                sessions.getKeepAliveSeconds() > 0 ? "every " + sessions.getKeepAliveSeconds() + " s" : "off");
        return transport;
    }

    @Bean
    public ServletRegistrationBean<HttpServletStreamableServerTransportProvider> mcpServletRegistration(
            HttpServletStreamableServerTransportProvider transport) {

        ServletRegistrationBean<HttpServletStreamableServerTransportProvider> registration =
                new ServletRegistrationBean<>(transport, "/mcp/*");
        registration.setName("mcpStreamableServlet");
        registration.setLoadOnStartup(1);

        log.info("MCP servlet registered at /mcp/*");
        return registration;
    }

    // ── Stateless MCP endpoint (Delta 2: no `initialize`/session — per-request `_meta` + `server/discover`) ──

    @Bean
    public HttpServletStatelessServerTransport mcpStatelessTransport(
            ObjectMapper objectMapper,
            McpGatewayContextExtractor contextExtractor) {

        ObjectMapper mcpObjectMapper = McpRequestReading.libraryMapper(objectMapper); // the doors read with the same

        HttpServletStatelessServerTransport transport =
                HttpServletStatelessServerTransport.builder()
                        .objectMapper(mcpObjectMapper)
                        .messageEndpoint("/stateless/mcp")
                        .contextExtractor(contextExtractor)
                        .build();

        log.info("MCP HTTP Stateless transport created (endpoint: /stateless/mcp)");
        return transport;
    }

    @Bean
    public ServletRegistrationBean<HttpServletStatelessServerTransport> mcpStatelessServletRegistration(
            HttpServletStatelessServerTransport transport) {

        ServletRegistrationBean<HttpServletStatelessServerTransport> registration =
                new ServletRegistrationBean<>(transport, "/stateless/mcp/*");
        registration.setName("mcpStatelessServlet");
        registration.setLoadOnStartup(1);

        log.info("MCP stateless servlet registered at /stateless/mcp/*");
        return registration;
    }

    @Bean
    public FilterRegistrationBean<GatewayOAuth2Filter> mcpOAuth2FilterRegistration(
            GatewayAuditService auditService,
            TokenClassificationService tokenClassificationService,
            AuthConfigService authConfigService,
            TenantResolver tenantResolver,
            ClientAddress clientAddress) {
        FilterRegistrationBean<GatewayOAuth2Filter> registration = new FilterRegistrationBean<>();
        // The session door behind it writes an opening's sign-in record once the session is registered (Step 51).
        registration.setFilter(new GatewayOAuth2Filter(auditService, tokenClassificationService, authConfigService,
                tenantResolver, clientAddress, new SignInRecord.Sessions(), true));
        registration.addUrlPatterns("/mcp/*", "/stateless/mcp/*");
        registration.setOrder(1);
        registration.setName("mcpOAuth2Filter");

        log.info("MCP OAuth2 filter registered for /mcp/* (JWT claim extraction enabled)");
        return registration;
    }

    @Bean
    public FilterRegistrationBean<HttpMcpAuditFilter> mcpAuditFilterRegistration(
            AgentRegistryService agentRegistryService,
            AgentCapabilityFilterService capabilityFilterService,
            GatewayAuditService auditService,
            ObjectMapper objectMapper,
            TokenClassificationService tokenClassificationService,
            StsRevocationService revocationService,
            TenantResolver tenantResolver,
            AgentAssertionVerifier assertionVerifier,
            ClientAddress clientAddress,
            HttpServletStreamableServerTransportProvider mcpStreamableTransport,
            SessionLifecycleProperties sessionLifecycle,
            ObjectProvider<DoorRefusalSteps> doorSteps) {

        FilterRegistrationBean<HttpMcpAuditFilter> registration = new FilterRegistrationBean<>();
        HttpMcpAuditFilter door = new HttpMcpAuditFilter(
                agentRegistryService, capabilityFilterService, auditService,
                objectMapper, tokenClassificationService, revocationService, tenantResolver, assertionVerifier,
                clientAddress);
        // A session the door lets go is ended in the library behind it too (Step 49, see LibrarySessions), and one the
        // library dropped by itself is ended at the door (Step 50).
        LibrarySessions library = new LibrarySessions(mcpStreamableTransport);
        door.endLibrarySessionsWith(library::end);
        door.libraryHoldsWith(library::has);
        // One sign-in can't pile up sessions (Step 50).
        door.capSessionsPerSignIn(sessionLifecycle.getMaxPerSignIn());
        // A call refused for who was asking inside a person's request shows on that request as not run (Step 48).
        door.fileRefusedStepsWith(doorSteps.getIfAvailable());
        registration.setFilter(door);
        registration.addUrlPatterns("/mcp/*");
        registration.setOrder(3); // after the token (1) and the run tag (2, M0b)
        registration.setName("mcpAuditFilter");

        log.info("MCP audit filter registered for /mcp/*");
        return registration;
    }

    /**
     * The stateless door's lists show an agent only its own tools, prompts and resources, as the session door's do: a
     * list meets a call's rules, and shows nothing when it can't be tied to an approved agent (M1; see
     * {@link StatelessListFilter}).
     */
    @Bean
    public FilterRegistrationBean<StatelessListFilter> statelessListFilterRegistration(
            AgentRegistryService agentRegistryService,
            AgentCapabilityFilterService capabilityFilterService,
            GatewayAuditService auditService,
            ObjectMapper objectMapper,
            TenantResolver tenantResolver,
            StsRevocationService revocationService,
            ObjectProvider<DoorChecks> doorChecks) {

        FilterRegistrationBean<StatelessListFilter> registration = new FilterRegistrationBean<>();
        registration.setFilter(new StatelessListFilter(new ListReplies(objectMapper, capabilityFilterService,
                ListReplies.NOT_THIS_DOORS_ADDRESS),
                objectMapper, agentRegistryService, auditService, tenantResolver, revocationService,
                doorChecks::getIfAvailable));
        registration.addUrlPatterns("/stateless/mcp/*");
        registration.setOrder(3); // after the token (1) and the run tag (2), as on the session door
        registration.setName("statelessListFilter");

        log.info("Stateless MCP list filter registered for /stateless/mcp/*");
        return registration;
    }

    /**
     * The session door forgets a session the gateway ended on its own, and one it never registered once it's idle
     * (see {@link HttpSessionEndListener}).
     */
    @Bean
    public HttpSessionEndListener httpSessionEndListener(
            FilterRegistrationBean<HttpMcpAuditFilter> mcpAuditFilterRegistration,
            SessionLifecycleProperties sessionLifecycle) {
        return new HttpSessionEndListener(mcpAuditFilterRegistration.getFilter(), sessionLifecycle);
    }
}
