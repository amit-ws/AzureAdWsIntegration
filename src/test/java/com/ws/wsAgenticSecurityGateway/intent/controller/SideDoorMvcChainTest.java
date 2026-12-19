package com.ws.wsAgenticSecurityGateway.intent.controller;

import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.common.interceptor.TenantInterceptor;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.controller.McpClientController;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.service.McpClientService;
import com.ws.wsAgenticSecurityGateway.security.ClientAddress;
import com.ws.wsAgenticSecurityGateway.security.CorsConfig;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.core.env.MapPropertySource;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockServletContext;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.support.AnnotationConfigWebApplicationContext;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.head;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * The side-door guard in the real Spring MVC chain (intent-authZ MVP, piece 14), with the gateway's own CORS and tenant
 * configuration (since build order step 4 the side door follows the admin rules: only the dashboard's address, and a
 * gateway admin's sign-in, which the admin chain checks before this; see AdminChainMvcTest): the refusal keeps the
 * CORS headers (so the dashboard shows the sentence), a preflight passes, the
 * tenant check still answers first, and with intent off the guard is loaded but lets a tool run reach the controller
 * (M0b step 5: the guard loads in every state and follows the strictest one).
 */
class SideDoorMvcChainTest {

    private static final String TENANT = "amitdev.local";
    private static final String DASHBOARD = "http://localhost:8899";

    @Configuration
    @EnableWebMvc
    @Import({CorsConfig.class, TenantInterceptor.class, PlaygroundSideDoorGuard.class, SideDoorRefusals.class,
            ClientAddress.class, McpClientController.class})
    static class Chain {
        /** CorsConfig reads the dashboard's address for the admin routes (M0b, step 8). */
        @Bean
        com.ws.wsAgenticSecurityGateway.security.admin.AdminProperties adminProperties() {
            return new com.ws.wsAgenticSecurityGateway.security.admin.AdminProperties();
        }

        @Bean
        McpClientService mcpClientService() {
            return mock(McpClientService.class);
        }

        @Bean
        GatewayAuditService gatewayAuditService() {
            return mock(GatewayAuditService.class);
        }

        /** Every tenant in the state the test names ({@code test.intent.mode}: on or off). */
        @Bean
        com.ws.wsAgenticSecurityGateway.intent.mode.IntentModeSource intentModeSource(
                org.springframework.core.env.Environment env) {
            com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode mode = "off".equals(
                    env.getProperty("test.intent.mode")) ? com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode.OFF
                    : com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode.ON;
            return new com.ws.wsAgenticSecurityGateway.intent.mode.IntentModeSource() {
                @Override
                public com.ws.wsAgenticSecurityGateway.intent.mode.StepMode modeFor(String tenant) {
                    return new com.ws.wsAgenticSecurityGateway.intent.mode.StepMode(tenant, mode, 1L,
                            com.ws.wsAgenticSecurityGateway.intent.mode.StepMode.Source.STORED);
                }

                @Override
                public com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode strictest() {
                    return mode;
                }

                @Override
                public com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode startingValue() {
                    return mode;
                }
            };
        }
    }

    private AnnotationConfigWebApplicationContext ctx;

    private MockMvc mvc(boolean intentOn) {
        ctx = new AnnotationConfigWebApplicationContext();
        ctx.setServletContext(new MockServletContext());
        ctx.getEnvironment().getPropertySources().addFirst(
                new MapPropertySource("test", Map.of("test.intent.mode", intentOn ? "on" : "off")));
        ctx.register(Chain.class);
        ctx.refresh();
        return MockMvcBuilders.webAppContextSetup(ctx).build();
    }

    @AfterEach
    void close() {
        if (ctx != null) {
            ctx.close();
        }
    }

    @Test
    @DisplayName("intent on: a CORS preflight passes with its headers, and leaves no record")
    void preflight_200_withCorsHeaders_noRecord() throws Exception {
        MockMvc mvc = mvc(true);
        mvc.perform(options("/api/mcp/servers/broker/tools/place_order").header("Origin", DASHBOARD)
                        .header("Access-Control-Request-Method", "POST")
                        .header("Access-Control-Request-Headers", "content-type,x-ws-tenant"))
                .andExpect(status().isOk())
                .andExpect(header().string("Access-Control-Allow-Origin", DASHBOARD));
        verifyNoInteractions(ctx.getBean(GatewayAuditService.class), ctx.getBean(McpClientService.class));
    }

    @Test
    @DisplayName("intent on: the refusal carries the CORS headers and the plain JSON sentence")
    void refusal_carriesCorsHeaders_andPlainJson() throws Exception {
        MockMvc mvc = mvc(true);
        mvc.perform(post("/api/mcp/servers/broker/tools/place_order").header("Origin", DASHBOARD)
                        .header("X-WS-Tenant", TENANT).contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andExpect(status().isForbidden())
                .andExpect(header().string("Access-Control-Allow-Origin", DASHBOARD))
                .andExpect(jsonPath("$.error").value(PlaygroundSideDoorGuard.TOOL_RUN_OFF));
        verify(ctx.getBean(GatewayAuditService.class)).auditIntentSideDoorRefused(eq(TENANT), eq("broker"),
                eq("place_order"), eq("TOOL"), eq("tools/call"), any(), eq(DASHBOARD));
        verifyNoInteractions(ctx.getBean(McpClientService.class));
    }

    @Test
    @DisplayName("intent on: with no tenant the tenant check still answers first, and nothing is recorded")
    void missingTenant_400_beforeTheGuard() throws Exception {
        MockMvc mvc = mvc(true);
        mvc.perform(post("/api/mcp/servers/broker/tools/place_order").contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("Missing required header: X-WS-Tenant"));
        verifyNoInteractions(ctx.getBean(GatewayAuditService.class));
    }

    @Test
    @DisplayName("intent on: listing still answers")
    void listing_200() throws Exception {
        MockMvc mvc = mvc(true);
        when(ctx.getBean(McpClientService.class).listTools("broker")).thenReturn(List.of());
        mvc.perform(get("/api/mcp/servers/broker/tools").header("X-WS-Tenant", TENANT).header("Origin", DASHBOARD))
                .andExpect(status().isOk())
                .andExpect(header().string("Access-Control-Allow-Origin", DASHBOARD));
        verifyNoInteractions(ctx.getBean(GatewayAuditService.class));
    }

    @Test
    @DisplayName("a HEAD from a web page is refused by the CORS rules before the guard (as with intent off), so no record")
    void headWithOrigin_refusedByCorsFirst() throws Exception {
        for (boolean on : new boolean[]{true, false}) {
            MockMvc mvc = mvc(on);
            mvc.perform(head("/api/mcp/servers/broker/resources/read").param("uri", "demo://x")
                            .header("Origin", DASHBOARD).header("X-WS-Tenant", TENANT))
                    .andExpect(status().isForbidden());
            verifyNoInteractions(ctx.getBean(GatewayAuditService.class), ctx.getBean(McpClientService.class));
            close();
        }
        ctx = null;
    }

    @Test
    @DisplayName("intent off: the guard is loaded, lets the call through, and a tool run reaches the controller exactly "
            + "as before, with nothing recorded")
    void intentOff_toolRun_reachesTheController() throws Exception {
        MockMvc mvc = mvc(false);
        assertThat(ctx.getBeanNamesForType(PlaygroundSideDoorGuard.class)).hasSize(1);
        when(ctx.getBean(McpClientService.class).callTool(any(), eq("broker"), eq("news_sentiment"), any(), any(),
                any())).thenReturn(List.of());
        mvc.perform(post("/api/mcp/servers/broker/tools/news_sentiment").header("X-WS-Tenant", TENANT)
                        .header("Origin", DASHBOARD).contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andExpect(status().isOk())
                .andExpect(header().string("Access-Control-Allow-Origin", DASHBOARD));
        verify(ctx.getBean(McpClientService.class)).callTool(any(), eq("broker"), eq("news_sentiment"), any(), any(),
                any());
        verifyNoInteractions(ctx.getBean(GatewayAuditService.class));
    }
}
