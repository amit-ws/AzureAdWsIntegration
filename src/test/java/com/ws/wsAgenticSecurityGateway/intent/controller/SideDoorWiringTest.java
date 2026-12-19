package com.ws.wsAgenticSecurityGateway.intent.controller;

import com.ws.SharedDevDatabaseTest;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayAgentEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.authConfig.service.AuthConfigService;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentModeSource;
import com.ws.wsAgenticSecurityGateway.intent.mode.StepMode;
import com.ws.wsAgenticSecurityGateway.intent.service.StatelessDoorChecks;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.inbound.StatelessIdentityService;
import com.ws.wsAgenticSecurityGateway.security.AgentAssertionVerifier;
import com.ws.wsAgenticSecurityGateway.security.ClientAddress;
import com.ws.wsAgenticSecurityGateway.security.IssuerTenants;
import com.ws.wsAgenticSecurityGateway.security.StsJwtDecoder;
import com.ws.wsAgenticSecurityGateway.security.TenantResolver;
import com.ws.wsAgenticSecurityGateway.sts.service.StsRevocationService;
import io.modelcontextprotocol.common.McpTransportContext;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.springframework.test.context.TestPropertySource;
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
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Piece 14's wiring (intent-authZ MVP), as of M0b step 5: the dashboard's side-door guard and the stateless door's
 * checks load in every state; the stateless door always has its checks; and with intent off, in the running
 * application, the guard lets the dashboard's calls through, so they answer exactly as before.
 */
class SideDoorWiringTest {

    private static final String GATEWAY_ISSUER = "https://gateway.local/sts/amitdev.local";

    private final StsJwtDecoder sts = mock(StsJwtDecoder.class);
    private final AuthConfigService signInOn = mock(AuthConfigService.class);
    private final AgentAssertionVerifier verifier = mock(AgentAssertionVerifier.class);
    private final AgentRegistryService registry = mock(AgentRegistryService.class);

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withUserConfiguration(PlaygroundSideDoorGuard.class, SideDoorRefusals.class, ClientAddress.class,
                    StatelessDoorChecks.class, StatelessIdentityService.class, TenantResolver.class)
            .withBean(GatewayAuditService.class, () -> mock(GatewayAuditService.class))
            .withBean(StsJwtDecoder.class, () -> sts)
            .withBean(AgentAssertionVerifier.class, () -> verifier)
            .withBean(AgentRegistryService.class, () -> registry)
            .withBean(AuthConfigService.class, () -> signInOn)
            .withBean(IssuerTenants.class, () -> mock(IssuerTenants.class))
            .withBean(StsRevocationService.class, () -> mock(StsRevocationService.class));

    @Test
    @DisplayName("both load in every state: a switch needs no restart (M0b step 5)")
    void beansLoadInEveryState() {
        for (String value : new String[]{"true", "false", "off", "on"}) {
            runner.withPropertyValues("ws.gateway.intent.enabled=" + value).run(ctx -> assertThat(ctx).as(value)
                    .hasNotFailed().hasSingleBean(PlaygroundSideDoorGuard.class)
                    .hasSingleBean(StatelessDoorChecks.class));
        }
        runner.run(ctx -> assertThat(ctx).as("unset").hasNotFailed().hasSingleBean(PlaygroundSideDoorGuard.class)
                .hasSingleBean(StatelessDoorChecks.class));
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
    @DisplayName("the stateless door has its checks in every state (the sender: a stolen pass is refused in both); the "
            + "token's own tenant comes from the sign-in in both states (M0b steps 4 and 5)")
    void statelessService_hasItsChecksInEveryState() {
        when(signInOn.getEffectiveMode()).thenReturn("oauth2");
        when(sts.handles(GATEWAY_ISSUER)).thenReturn(true);
        when(sts.tenantOf(GATEWAY_ISSUER)).thenReturn("amitdev.local");
        when(verifier.verifyHeaderValue("Bearer own")).thenReturn(
                new AgentAssertionVerifier.VerifiedAgent("news", List.of(), List.of()));
        when(registry.discoverAgent(any(), any(), any(), any(), any(), any(), any()))
                .thenReturn(GatewayAgentEntity.builder().id(UUID.randomUUID()).build());
        when(registry.listStanding(any(), any()))
                .thenReturn(AgentRegistryService.ListStanding.usable(UUID.randomUUID()));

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
            assertThat(ReflectionTestUtils.getField(door, "doorChecks")).isNotNull();
            assertThatCode(() -> door.bootstrap(gatewayTokenStep(true), "stateless-off")).doesNotThrowAnyException();
            door.cleanup("stateless-off");
            assertThatThrownBy(() -> door.bootstrap(gatewayTokenStep(false), "stateless-off-stolen"))
                    .isInstanceOf(AgentRegistryService.AgentBlockedException.class);
            door.cleanup("stateless-off-stolen");
        });
        verify(registry).discoverAgent(eq("news"), eq("stateless"), any(), any(), eq("news"), any(),
                eq("amitdev.local"));
    }

    // ── The running application with intent off ───────────────────────────────────────────────────────────

    @Nested
    @SharedDevDatabaseTest
    @AutoConfigureMockMvc
    @TestPropertySource(properties = "ws.gateway.intent.starting-mode=off")
    class IntentOff {

        @Autowired
        private MockMvc app;

        @Autowired
        private ApplicationContext context;

        @Test
        @DisplayName("intent off, in the running application: the guard reads the running state, and the dashboard's tool "
                + "run and resource read need a gateway admin's sign-in first (build order step 4), so nothing is sent")
        void playground_needsTheAdminFirst() throws Exception {
            // The side doors follow the strictest state any tenant is in, and this database is shared: a running
            // gateway's tenant stored as On or Watch only would make them refuse here. So for these two calls every
            // tenant is at this application's starting state (Off), then the running source is put back.
            PlaygroundSideDoorGuard guard = context.getBean(PlaygroundSideDoorGuard.class);
            IntentModeSource running = (IntentModeSource) ReflectionTestUtils.getField(guard, "modes");
            assertThat(running).as("the guard reads the running state source").isNotNull();
            assertThat(running.startingValue()).as("this application starts with intent off").isEqualTo(IntentMode.OFF);
            guard.setIntentModeSource(new IntentModeSource() {
                @Override
                public StepMode modeFor(String tenant) {
                    return running.modeFor(tenant);
                }

                @Override
                public IntentMode strictest() {
                    return running.startingValue();
                }

                @Override
                public IntentMode startingValue() {
                    return running.startingValue();
                }
            });
            try {
                // Without a sign-in the admin chain answers before the guard and the controller, whatever the state;
                // a signed-in admin reaching them is shown in AdminChainMvcTest, and the guard letting a call through
                // with intent off in SideDoorMvcChainTest.
                app.perform(post("/api/mcp/servers/p14-no-such/tools/x").header("X-WS-Tenant", "p14")
                                .contentType(MediaType.APPLICATION_JSON).content("{}"))
                        .andExpect(status().isUnauthorized())
                        .andExpect(jsonPath("$.error").value(
                                com.ws.wsAgenticSecurityGateway.security.admin.AdminRefusal.NO_TOKEN.message()));
                app.perform(get("/api/mcp/servers/p14-no-such/resources/read").param("uri", "x")
                                .header("X-WS-Tenant", "p14"))
                        .andExpect(status().isUnauthorized());
            } finally {
                guard.setIntentModeSource(running);
            }
        }

        @Test
        @DisplayName("intent off, in the running application: the guard and the checks are loaded, and the stateless "
                + "door has its checks")
        void sideDoorBeansLoaded_andTheStatelessDoorHasItsChecks() {
            assertThat(context.getBeanNamesForType(PlaygroundSideDoorGuard.class)).hasSize(1);
            assertThat(context.getBeanNamesForType(StatelessDoorChecks.class)).hasSize(1);
            assertThat(ReflectionTestUtils.getField(context.getBean(StatelessIdentityService.class), "doorChecks"))
                    .isNotNull();
        }
    }
}
