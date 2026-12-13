package com.ws.wsAgenticSecurityGateway.protocol.mcp.transport;
import com.ws.wsAgenticSecurityGateway.security.GatewayOAuth2Filter;
import com.ws.wsAgenticSecurityGateway.security.ProtocolRouteRegistry;
import com.ws.wsAgenticSecurityGateway.security.TokenClassificationService;
import com.ws.wsAgenticSecurityGateway.sts.service.StsRevocationService;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentCapabilityFilterService;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.security.TenantResolver;
import com.ws.wsAgenticSecurityGateway.security.AgentAssertionVerifier;
import com.ws.wsAgenticSecurityGateway.authConfig.service.AuthConfigService;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import io.modelcontextprotocol.server.transport.HttpServletStatelessServerTransport;
import io.modelcontextprotocol.server.transport.HttpServletStreamableServerTransportProvider;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.boot.web.servlet.ServletRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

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

    @Bean
    public HttpServletStreamableServerTransportProvider mcpStreamableTransport(
            ObjectMapper objectMapper,
            McpGatewayContextExtractor contextExtractor) {

        ObjectMapper mcpObjectMapper = objectMapper.copy()
                .configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);

        HttpServletStreamableServerTransportProvider transport =
                HttpServletStreamableServerTransportProvider.builder()
                        .objectMapper(mcpObjectMapper)
                        .mcpEndpoint("/mcp")
                        .contextExtractor(contextExtractor)
                        .build();

        log.info("MCP HTTP Streamable transport provider created (endpoint: /mcp)");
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

        ObjectMapper mcpObjectMapper = objectMapper.copy()
                .configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);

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
            AuthConfigService authConfigService) {
        FilterRegistrationBean<GatewayOAuth2Filter> registration = new FilterRegistrationBean<>();
        registration.setFilter(new GatewayOAuth2Filter(auditService, tokenClassificationService, authConfigService));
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
            AgentAssertionVerifier assertionVerifier) {

        FilterRegistrationBean<HttpMcpAuditFilter> registration = new FilterRegistrationBean<>();
        registration.setFilter(new HttpMcpAuditFilter(
                agentRegistryService, capabilityFilterService, auditService,
                objectMapper, tokenClassificationService, revocationService, tenantResolver, assertionVerifier));
        registration.addUrlPatterns("/mcp/*");
        registration.setOrder(3); // after the token (1) and the run tag (2, M0b)
        registration.setName("mcpAuditFilter");

        log.info("MCP audit filter registered for /mcp/*");
        return registration;
    }

    /** The session door forgets a session the gateway ended on its own (see {@link HttpSessionEndListener}). */
    @Bean
    public HttpSessionEndListener httpSessionEndListener(
            FilterRegistrationBean<HttpMcpAuditFilter> mcpAuditFilterRegistration) {
        return new HttpSessionEndListener(mcpAuditFilterRegistration.getFilter());
    }
}
