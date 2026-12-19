package com.ws.wsAgenticSecurityGateway.intent.controller;

import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.common.interceptor.TenantInterceptor;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.controller.McpClientController;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.service.McpClientService;
import com.ws.wsAgenticSecurityGateway.security.ClientAddress;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.core.annotation.AnnotatedElementUtils;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.method.HandlerMethod;

import java.lang.reflect.Method;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.head;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * The dashboard's side doors while task checks are on (intent-authZ MVP, piece 14): a direct tool run or resource read
 * is refused with a plain 403 before anything reaches the server, and the attempt is recorded without its inputs.
 * Listing, status, session info, disconnect and health answer as before. The real controller, behind the real tenant
 * check. The guard follows the strictest state any tenant is in, read on each call (M0b step 5); with no state source,
 * as here, it acts as On.
 */
class PlaygroundSideDoorGuardTest {

    private static final String TENANT = "amitdev.local";

    private final McpClientService service = mock(McpClientService.class);
    private final GatewayAuditService audit = mock(GatewayAuditService.class);
    private final SideDoorRefusals refusals = new SideDoorRefusals(audit);
    private final PlaygroundSideDoorGuard guard = new PlaygroundSideDoorGuard(audit, ClientAddress.loopbackOnly(),
            refusals);
    private final MockMvc mvc = MockMvcBuilders.standaloneSetup(new McpClientController(service))
            .addMappedInterceptors(new String[]{"/api/mcp/**"}, new TenantInterceptor(), guard)
            .build();

    /** A state source that puts every tenant in one state; {@code null} means the state can't be read. */
    private static com.ws.wsAgenticSecurityGateway.intent.mode.IntentModeSource strictest(
            java.util.function.Supplier<com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode> mode) {
        return new com.ws.wsAgenticSecurityGateway.intent.mode.IntentModeSource() {
            @Override
            public com.ws.wsAgenticSecurityGateway.intent.mode.StepMode modeFor(String tenant) {
                return new com.ws.wsAgenticSecurityGateway.intent.mode.StepMode(tenant, strictest(), 1L,
                        com.ws.wsAgenticSecurityGateway.intent.mode.StepMode.Source.STORED);
            }

            @Override
            public com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode strictest() {
                com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode m = mode.get();
                if (m == null) {
                    throw new IllegalStateException("no state");
                }
                return m;
            }

            @Override
            public com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode startingValue() {
                return com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode.ON;
            }
        };
    }

    @Test
    @DisplayName("the guard follows the strictest state, read on each call: Off lets the dashboard's calls through as "
            + "before, On refuses them, and a state that can't be read refuses them (M0b step 5)")
    void followsTheStrictestState_readOnEachCall() throws Exception {
        java.util.concurrent.atomic.AtomicReference<com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode> now =
                new java.util.concurrent.atomic.AtomicReference<>(
                        com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode.OFF);
        guard.setIntentModeSource(strictest(now::get));

        int off = mvc.perform(post("/api/mcp/servers/broker/tools/place_order").header("X-WS-Tenant", TENANT)
                        .contentType(MediaType.APPLICATION_JSON).content("{\"symbol\":\"TSLA\"}"))
                .andReturn().getResponse().getStatus();
        assertThat(off).as("Off: the controller answers, as before").isNotEqualTo(403);
        verify(audit, org.mockito.Mockito.never()).auditIntentSideDoorRefused(any(), any(), any(), any(), any(),
                any(), any());

        now.set(com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode.ON);
        mvc.perform(post("/api/mcp/servers/broker/tools/place_order").header("X-WS-Tenant", TENANT)
                        .contentType(MediaType.APPLICATION_JSON).content("{\"symbol\":\"TSLA\"}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value(PlaygroundSideDoorGuard.TOOL_RUN_OFF));

        now.set(null);
        mvc.perform(get("/api/mcp/servers/broker/resources/read").param("uri", "demo://x")
                        .header("X-WS-Tenant", TENANT))
                .andExpect(status().isForbidden());
        verify(audit, org.mockito.Mockito.times(2)).auditIntentSideDoorRefused(any(), any(), any(), any(), any(),
                any(), any());
    }

    @Test
    @DisplayName("Watch only: the dashboard's direct calls go ahead as in Off, each recorded as one On would refuse "
            + "(server, tool and origin, never the inputs); listing records nothing; a failed record blocks nothing")
    void watchOnly_letsThrough_andRecords() throws Exception {
        guard.setIntentModeSource(strictest(() -> com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode.WATCH));

        int tool = mvc.perform(post("/api/mcp/servers/broker/tools/place_order").header("X-WS-Tenant", TENANT)
                        .header("Origin", "http://localhost:8899").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"symbol\":\"TSLA\",\"quantity\":1000}"))
                .andReturn().getResponse().getStatus();
        int read = mvc.perform(get("/api/mcp/servers/broker/resources/read").param("uri", "demo://x")
                        .header("X-WS-Tenant", TENANT))
                .andReturn().getResponse().getStatus();
        mvc.perform(get("/api/mcp/servers").header("X-WS-Tenant", TENANT));

        assertThat(tool).as("the controller answers, as in Off").isNotEqualTo(403);
        assertThat(read).isNotEqualTo(403);
        ArgumentCaptor<String> args = ArgumentCaptor.forClass(String.class);
        verify(audit, org.mockito.Mockito.times(2)).auditIntentSideDoorWatched(args.capture(), args.capture(),
                args.capture(), args.capture(), args.capture(), args.capture(), args.capture());
        assertThat(args.getAllValues().subList(0, 7)).containsExactly(TENANT, "broker", "place_order", "TOOL",
                "tools/call", "127.0.0.1", "http://localhost:8899");
        assertThat(args.getAllValues().subList(7, 14)).containsExactly(TENANT, "broker", "demo://x", "RESOURCE",
                "resources/read", "127.0.0.1", null);
        assertThat(String.join("|", args.getAllValues().stream().map(String::valueOf).toList()))
                .doesNotContain("TSLA").doesNotContain("1000");
        verify(audit, org.mockito.Mockito.never()).auditIntentSideDoorRefused(any(), any(), any(), any(), any(),
                any(), any());

        org.mockito.Mockito.doThrow(new IllegalStateException("db down")).when(audit)
                .auditIntentSideDoorWatched(any(), any(), any(), any(), any(), any(), any());
        int stillThrough = mvc.perform(post("/api/mcp/servers/broker/tools/place_order")
                        .header("X-WS-Tenant", TENANT).contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andReturn().getResponse().getStatus();
        assertThat(stillThrough).isNotEqualTo(403);
    }

    @Test
    @DisplayName("a direct tool run: 403 in plain words, as JSON, and nothing is sent to the server")
    void toolRun_refusedWithPlainJson403_nothingSent() throws Exception {
        mvc.perform(post("/api/mcp/servers/broker/tools/place_order").header("X-WS-Tenant", TENANT)
                        .contentType(MediaType.APPLICATION_JSON).content("{\"symbol\":\"TSLA\",\"quantity\":1}"))
                .andExpect(status().isForbidden())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON))
                .andExpect(jsonPath("$.error").value(PlaygroundSideDoorGuard.TOOL_RUN_OFF));
        verifyNoInteractions(service);
        verify(audit).auditIntentSideDoorRefused(TENANT, "broker", "place_order", "TOOL", "tools/call",
                "127.0.0.1", null);
    }

    @Test
    @DisplayName("a refused call is recorded with the caller's address as the gateway reads it: through a trusted proxy, "
            + "the address the proxy forwarded for; on a direct connection, never one the caller wrote (M1 final review)")
    void refusalRecordsTheCallersAddressByTheGatewaysRule() throws Exception {
        mvc.perform(post("/api/mcp/servers/broker/tools/place_order").header("X-WS-Tenant", TENANT)
                        .header("X-Forwarded-For", "203.0.113.9")
                        .contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andExpect(status().isForbidden());
        verify(audit).auditIntentSideDoorRefused(TENANT, "broker", "place_order", "TOOL", "tools/call",
                "203.0.113.9", null);

        mvc.perform(post("/api/mcp/servers/broker/tools/place_order").header("X-WS-Tenant", TENANT)
                        .header("X-Forwarded-For", "10.9.9.9").with(r -> {
                            r.setRemoteAddr("198.51.100.4");
                            return r;
                        })
                        .contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andExpect(status().isForbidden());
        verify(audit).auditIntentSideDoorRefused(TENANT, "broker", "place_order", "TOOL", "tools/call",
                "198.51.100.4", null);

        // in Watch only, the call goes ahead and its record carries the same address
        guard.setIntentModeSource(strictest(() -> com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode.WATCH));
        mvc.perform(post("/api/mcp/servers/broker/tools/place_order").header("X-WS-Tenant", TENANT)
                .header("X-Forwarded-For", "203.0.113.9")
                .contentType(MediaType.APPLICATION_JSON).content("{}"));
        verify(audit).auditIntentSideDoorWatched(TENANT, "broker", "place_order", "TOOL", "tools/call",
                "203.0.113.9", null);
    }

    @Test
    @DisplayName("a direct resource read, by GET or HEAD: 403 in plain words, nothing read")
    void resourceRead_refused_getAndHead() throws Exception {
        mvc.perform(get("/api/mcp/servers/broker/resources/read").param("uri", "demo://x")
                        .header("X-WS-Tenant", TENANT))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value(PlaygroundSideDoorGuard.RESOURCE_READ_OFF));
        mvc.perform(head("/api/mcp/servers/broker/resources/read").param("uri", "demo://x")
                        .header("X-WS-Tenant", TENANT))
                .andExpect(status().isForbidden());
        verifyNoInteractions(service);
        // The first is recorded in full; the second, the same minute from the same address, is counted (Step 51).
        verify(audit, times(1)).auditIntentSideDoorRefused(TENANT, "broker", "demo://x", "RESOURCE",
                "resources/read", "127.0.0.1", null);
        refusals.writeAll();
        verify(audit).auditIntentSideDoorRepeats(org.mockito.ArgumentMatchers.eq(TENANT),
                org.mockito.ArgumentMatchers.eq("RESOURCE"), org.mockito.ArgumentMatchers.eq("resources/read"),
                org.mockito.ArgumentMatchers.eq("127.0.0.1"), any(), org.mockito.ArgumentMatchers.eq(1),
                org.mockito.ArgumentMatchers.eq(List.of("broker/demo://x")));
    }

    @Test
    @DisplayName("refused before the body is read: a broken body still gets the plain 403, not a 400")
    void refusedBeforeTheBodyIsRead() throws Exception {
        mvc.perform(post("/api/mcp/servers/broker/tools/place_order").header("X-WS-Tenant", TENANT)
                        .contentType(MediaType.APPLICATION_JSON).content("{"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value(PlaygroundSideDoorGuard.TOOL_RUN_OFF));
        verifyNoInteractions(service);
    }

    @Test
    @DisplayName("an unknown server gets the same answer (the refusal doesn't reveal which servers exist)")
    void unknownServer_sameAnswer() throws Exception {
        mvc.perform(post("/api/mcp/servers/no-such/tools/x").header("X-WS-Tenant", TENANT)
                        .contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value(PlaygroundSideDoorGuard.TOOL_RUN_OFF));
        verifyNoInteractions(service);
    }

    @Test
    @DisplayName("listing, status, session info, disconnect and health answer as the controller does, with no record")
    void openHandlers_answerAsTheControllerDoes() throws Exception {
        when(service.listServers()).thenReturn(Map.of());
        when(service.getServerStatus("broker")).thenReturn(Map.of("status", "connected"));
        when(service.listTools("broker")).thenReturn(List.of());
        when(service.listResources("broker")).thenReturn(List.of());
        when(service.listPrompts("broker")).thenReturn(List.of());

        for (String path : new String[]{"/api/mcp/servers", "/api/mcp/servers/broker", "/api/mcp/servers/broker/tools",
                "/api/mcp/servers/broker/resources", "/api/mcp/servers/broker/prompts",
                "/api/mcp/servers/broker/info", "/api/mcp/health"}) {
            mvc.perform(get(path).header("X-WS-Tenant", TENANT)).andExpect(status().isOk());
        }
        mvc.perform(delete("/api/mcp/servers/broker").header("X-WS-Tenant", TENANT)).andExpect(status().isOk());
        mvc.perform(delete("/api/mcp/servers").header("X-WS-Tenant", TENANT)).andExpect(status().isOk());

        verify(service, times(2)).listServers(); // listServers and health
        verify(service).getServerStatus("broker");
        verify(service).listTools("broker");
        verify(service).listResources("broker");
        verify(service).listPrompts("broker");
        verify(service).printSessionInfo("broker");
        verify(service).disconnect("broker");
        verify(service).disconnectAll();
        verifyNoInteractions(audit);
    }

    @Test
    @DisplayName("every handler of the dashboard's endpoints is classified: open, or one of the two refused ones")
    void everyHandlerIsClassified() {
        Set<String> handlers = Arrays.stream(McpClientController.class.getDeclaredMethods())
                .filter(m -> AnnotatedElementUtils.hasAnnotation(m, RequestMapping.class))
                .map(Method::getName)
                .collect(Collectors.toSet());
        Set<String> known = new HashSet<>(PlaygroundSideDoorGuard.OPEN);
        known.add(PlaygroundSideDoorGuard.TOOL);
        known.add(PlaygroundSideDoorGuard.RESOURCE);
        assertThat(handlers).as("a new handler must be classified here, open or refused").isEqualTo(known);
        assertThat(handlers).contains(PlaygroundSideDoorGuard.TOOL, PlaygroundSideDoorGuard.RESOURCE);
    }

    @Test
    @DisplayName("the record names the server, the tool and where the call came from: never the call's inputs")
    void recordsTheAttempt_neverTheInputs() throws Exception {
        mvc.perform(post("/api/mcp/servers/broker/tools/place_order").header("X-WS-Tenant", TENANT)
                        .header("Origin", "http://localhost:8899")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"symbol\":\"TSLA\",\"side\":\"BUY\",\"quantity\":1000}"))
                .andExpect(status().isForbidden());
        ArgumentCaptor<String> args = ArgumentCaptor.forClass(String.class);
        verify(audit).auditIntentSideDoorRefused(args.capture(), args.capture(), args.capture(), args.capture(),
                args.capture(), args.capture(), args.capture());
        assertThat(args.getAllValues()).containsExactly(TENANT, "broker", "place_order", "TOOL", "tools/call",
                "127.0.0.1", "http://localhost:8899");
        assertThat(String.join("|", args.getAllValues())).doesNotContain("TSLA").doesNotContain("1000")
                .doesNotContain("BUY");
    }

    @Test
    @DisplayName("no tenant: still the tenant check's 400 first, and no record")
    void missingTenant_still400_noRecord() throws Exception {
        mvc.perform(post("/api/mcp/servers/broker/tools/place_order")
                        .contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("Missing required header: X-WS-Tenant"));
        verifyNoInteractions(audit, service);
    }

    /** A handler written in this application but not one of the dashboard's known endpoints. */
    static class SomeFutureController {
        public String runSomething() {
            return "ran";
        }
    }

    @Test
    @DisplayName("Spring's own handlers (CORS preflight, OPTIONS) pass; any other application handler there is refused")
    void preflightAndForeignHandlers() throws Exception {
        MockHttpServletRequest req = new MockHttpServletRequest("POST", "/api/mcp/servers/broker/tools/x");
        assertThat(guard.preHandle(req, new MockHttpServletResponse(), new Object())).isTrue();
        assertThat(guard.preHandle(req, new MockHttpServletResponse(),
                new HandlerMethod(new Object(), Object.class.getMethod("toString")))).isTrue();
        verifyNoInteractions(audit);

        MockHttpServletResponse res = new MockHttpServletResponse();
        boolean passed = guard.preHandle(req, res, new HandlerMethod(new SomeFutureController(),
                SomeFutureController.class.getMethod("runSomething")));
        assertThat(passed).isFalse();
        assertThat(res.getStatus()).isEqualTo(403);
        assertThat(res.getContentAsString()).contains(PlaygroundSideDoorGuard.ACTION_OFF);
        verify(audit).auditIntentSideDoorRefused(any(), any(), any(), any(), anyString(), any(), any());
    }

    @Test
    @DisplayName("a record that fails to write never opens the door")
    void aFailedRecord_stillRefuses() throws Exception {
        doThrow(new IllegalStateException("audit down")).when(audit).auditIntentSideDoorRefused(any(), any(), any(),
                any(), any(), any(), any());
        mvc.perform(post("/api/mcp/servers/broker/tools/place_order").header("X-WS-Tenant", TENANT)
                        .contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value(PlaygroundSideDoorGuard.TOOL_RUN_OFF));
        verifyNoInteractions(service);
    }

    @Test
    @DisplayName("the refusal texts are plain words: no internal names, settings or headers")
    void refusalTexts_arePlain() {
        for (String text : new String[]{PlaygroundSideDoorGuard.TOOL_RUN_OFF, PlaygroundSideDoorGuard.RESOURCE_READ_OFF,
                PlaygroundSideDoorGuard.ACTION_OFF}) {
            assertThat(text.toLowerCase()).doesNotContain("intent").doesNotContain("pdp").doesNotContain("policy")
                    .doesNotContain("rule").doesNotContain("x-").doesNotContain("mcpclient")
                    .doesNotContain("ws.gateway").doesNotContain("playground");
        }
    }
}
