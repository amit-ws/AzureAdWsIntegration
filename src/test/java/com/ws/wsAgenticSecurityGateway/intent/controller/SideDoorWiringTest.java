package com.ws.wsAgenticSecurityGateway.intent.controller;

import com.ws.SharedDevDatabaseTest;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayAgentEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.authConfig.repository.GatewayAuthConfigRepository;
import com.ws.wsAgenticSecurityGateway.intent.service.StatelessDoorChecks;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.inbound.StatelessIdentityService;
import com.ws.wsAgenticSecurityGateway.security.AgentAssertionVerifier;
import com.ws.wsAgenticSecurityGateway.security.StsJwtDecoder;
import com.ws.wsAgenticSecurityGateway.sts.service.StsRevocationService;
import io.modelcontextprotocol.common.McpTransportContext;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.ApplicationContext;
import org.springframework.http.MediaType;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.test.web.servlet.MockMvc;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Piece 14's wiring (intent-authZ MVP): the dashboard's side-door guard and the stateless door's checks exist only while
 * intent is on; the stateless door picks its checks up only then; and with intent off, in the running application, the
 * dashboard's endpoints and the stateless door answer exactly as before.
 */
class SideDoorWiringTest {

    private static final String GATEWAY_ISSUER = "https://gateway.local/sts/amitdev.local";

    private final StsJwtDecoder sts = mock(StsJwtDecoder.class);
    private final AgentAssertionVerifier verifier = mock(AgentAssertionVerifier.class);
    private final AgentRegistryService registry = mock(AgentRegistryService.class);

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withUserConfiguration(PlaygroundSideDoorGuard.class, StatelessDoorChecks.class,
                    StatelessIdentityService.class)
            .withBean(GatewayAuditService.class, () -> mock(GatewayAuditService.class))
            .withBean(StsJwtDecoder.class, () -> sts)
            .withBean(AgentAssertionVerifier.class, () -> verifier)
            .withBean(AgentRegistryService.class, () -> registry)
            .withBean(GatewayAuthConfigRepository.class, () -> mock(GatewayAuthConfigRepository.class))
            .withBean(StsRevocationService.class, () -> mock(StsRevocationService.class));

    @Test
    @DisplayName("both exist only while intent is on, with the switch read as the intent settings read it")
    void beansExistOnlyWithIntentOn() {
        for (String on : new String[]{"true", "on", "yes", "1", "TRUE"}) {
            runner.withPropertyValues("ws.gateway.intent.enabled=" + on).run(ctx -> assertThat(ctx).as(on)
                    .hasNotFailed().hasSingleBean(PlaygroundSideDoorGuard.class)
                    .hasSingleBean(StatelessDoorChecks.class));
        }
        for (String off : new String[]{"false", "off", "no", "0", "maybe"}) {
            runner.withPropertyValues("ws.gateway.intent.enabled=" + off).run(ctx -> assertThat(ctx).as(off)
                    .hasNotFailed().doesNotHaveBean(PlaygroundSideDoorGuard.class)
                    .doesNotHaveBean(StatelessDoorChecks.class));
        }
        runner.run(ctx -> assertThat(ctx).as("unset").hasNotFailed().doesNotHaveBean(PlaygroundSideDoorGuard.class)
                .doesNotHaveBean(StatelessDoorChecks.class));
    }

    /** What the stateless door sees for an agent's step with a token the gateway issued, bound to "news". */
    private static McpTransportContext gatewayTokenStep(boolean withOwnCredential) {
        Map<String, Object> headers = withOwnCredential
                ? Map.of("X-Agent-Assertion", "Bearer own", "Accept", "application/json")
                : Map.of("Accept", "application/json");
        return McpTransportContext.create(Map.of(
                "jwtSubject", "person-sub",
                "agentClientId", "news",
                "idpIssuer", GATEWAY_ISSUER,
                "rawJwtClaims", Map.of("ws_tenant", "amitdev.local", "cnf", Map.of("workload_id", "news")),
                "_httpHeaders", headers));
    }

    @Test
    @DisplayName("the stateless door gets its checks only while intent is on: the token's own tenant and its sender")
    void statelessService_getsTheChecks_onlyWithIntentOn() {
        when(sts.tenantOf(GATEWAY_ISSUER)).thenReturn("amitdev.local");
        when(verifier.verifyHeaderValue("Bearer own")).thenReturn(
                new AgentAssertionVerifier.VerifiedAgent("news", List.of(), List.of()));
        when(registry.discoverAgent(any(), any(), any(), any(), any(), any(), any()))
                .thenReturn(GatewayAgentEntity.builder().id(UUID.randomUUID()).build());

        runner.withPropertyValues("ws.gateway.intent.enabled=true").run(ctx -> {
            StatelessIdentityService door = ctx.getBean(StatelessIdentityService.class);
            assertThat(ReflectionTestUtils.getField(door, "doorChecks")).isNotNull();
            door.bootstrap(gatewayTokenStep(true), "stateless-on");
            door.cleanup("stateless-on");
            assertThatThrownBy(() -> door.bootstrap(gatewayTokenStep(false), "stateless-stolen"))
                    .isInstanceOf(AgentRegistryService.AgentBlockedException.class);
            door.cleanup("stateless-stolen");
        });
        ArgumentCaptor<String> tenant = ArgumentCaptor.forClass(String.class);
        verify(registry).discoverAgent(eq("news"), eq("stateless"), any(), any(), eq("news"), any(), tenant.capture());
        assertThat(tenant.getValue()).isEqualTo("amitdev.local");

        org.mockito.Mockito.clearInvocations(registry);
        runner.withPropertyValues("ws.gateway.intent.enabled=false").run(ctx -> {
            StatelessIdentityService door = ctx.getBean(StatelessIdentityService.class);
            assertThat(ReflectionTestUtils.getField(door, "doorChecks")).isNull();
            assertThatCode(() -> door.bootstrap(gatewayTokenStep(false), "stateless-off")).doesNotThrowAnyException();
            door.cleanup("stateless-off");
        });
        verify(registry).discoverAgent(eq("news"), eq("stateless"), any(), any(), eq("news"), any(), eq("default"));
    }

    // ── The running application with intent off ───────────────────────────────────────────────────────────

    @Nested
    @SharedDevDatabaseTest
    @AutoConfigureMockMvc
    class IntentOff {

        @Autowired
        private MockMvc app;

        @Autowired
        private ApplicationContext context;

        @Test
        @DisplayName("intent off, in the running application: the dashboard's tool run and resource read answer as before")
        void playground_answersAsBefore() throws Exception {
            // An unknown server: the controller's own "not found", as before (nothing is sent anywhere).
            app.perform(post("/api/mcp/servers/p14-no-such/tools/x").header("X-WS-Tenant", "p14")
                            .contentType(MediaType.APPLICATION_JSON).content("{}"))
                    .andExpect(status().isNotFound()).andExpect(content().string(""));
            app.perform(get("/api/mcp/servers/p14-no-such/resources/read").param("uri", "x")
                            .header("X-WS-Tenant", "p14"))
                    .andExpect(status().isNotFound()).andExpect(content().string(""));
        }

        @Test
        @DisplayName("intent off, in the running application: no guard, no checks, and the stateless door has none")
        void noSideDoorBeans_andNoChecksOnTheStatelessDoor() {
            assertThat(context.getBeanNamesForType(PlaygroundSideDoorGuard.class)).isEmpty();
            assertThat(context.getBeanNamesForType(StatelessDoorChecks.class)).isEmpty();
            assertThat(ReflectionTestUtils.getField(context.getBean(StatelessIdentityService.class), "doorChecks"))
                    .isNull();
        }
    }
}
