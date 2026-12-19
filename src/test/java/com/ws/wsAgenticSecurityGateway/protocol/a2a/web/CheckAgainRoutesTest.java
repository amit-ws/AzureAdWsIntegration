package com.ws.wsAgenticSecurityGateway.protocol.a2a.web;

import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayAgentEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.service.CapabilityRegistryService;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import com.ws.wsAgenticSecurityGateway.intent.setup.CapabilityChecks;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.capability.A2aAgentIngestionService;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.capability.AgentCardStates;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.capability.CardSignature;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.controller.ServerConfigController;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.service.ServerConfigService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * What the dashboard reads about Check again and the signature (engine plan Step 40): the agent's card state and its
 * last and next check on the detail and after Check again, the card state on the list, and the same for a server.
 */
class CheckAgainRoutesTest {

    private static final String TENANT = "tenant-a";
    private static final Instant LAST = Instant.parse("2026-12-20T02:30:00Z");
    private static final Instant NEXT = Instant.parse("2026-12-21T02:30:00Z");

    private final A2aAgentIngestionService ingestion = mock(A2aAgentIngestionService.class);
    private final AgentRegistryService agents = mock(AgentRegistryService.class);
    private final CapabilityChecks checks = mock(CapabilityChecks.class);
    private final ServerConfigService servers = mock(ServerConfigService.class);
    private final A2aAdminController agentRoutes = new A2aAdminController(ingestion,
            mock(CapabilityRegistryService.class), agents, checks);
    private final ServerConfigController serverRoutes = new ServerConfigController(servers, checks);

    private final CardSignature verified = new CardSignature(CardSignature.Status.VERIFIED, "Signed with key 'k1'.",
            "k1", "ES256", List.of("thumb-1"));
    private final AgentCardStates.CardState waiting = new AgentCardStates.CardState(TENANT, "news",
            AgentCardStates.State.WAITING, verified, 2, LAST, LAST.plusSeconds(60), "The agent didn't answer.", 3,
            LAST.plusSeconds(80));
    private final CapabilityChecks.CheckView view = new CapabilityChecks.CheckView(LAST, "NIGHTLY", false,
            "The agent didn't answer.", NEXT, "NIGHTLY");

    @BeforeEach
    void setUp() {
        TenantContext.set(TENANT);
        when(agents.getA2aAgent("news")).thenReturn(Optional.of(GatewayAgentEntity.builder().id(UUID.randomUUID())
                .agentName("news").a2aBaseUrl("http://news").wsTenantName(TENANT).build()));
        when(agents.getA2aAgent("nobody")).thenReturn(Optional.empty());
        when(ingestion.readCard(anyString())).thenReturn(new A2aAgentIngestionService.CardRead(Optional.empty(),
                "The agent didn't answer."));
        when(ingestion.cardState("news")).thenReturn(Optional.of(waiting));
        when(checks.agentChecks(TENANT, "news")).thenReturn(view);
    }

    @AfterEach
    void tearDown() {
        TenantContext.clear();
    }

    @Test
    @SuppressWarnings("unchecked")
    void theAgentDetailShowsTheCardStateTheSignatureAndTheChecks() {
        Map<String, Object> body = agentRoutes.detail("news").getBody();

        Map<String, Object> card = (Map<String, Object>) body.get("card");
        assertThat(card).containsEntry("state", "WAITING").containsEntry("failures", 3)
                .containsEntry("problem", "The agent didn't answer.")
                .containsEntry("lastReadAt", LAST.toString())
                .containsEntry("nextTryAt", LAST.plusSeconds(80).toString());
        assertThat((Map<String, Object>) card.get("signature")).containsEntry("status", "VERIFIED")
                .containsEntry("keyId", "k1").containsEntry("algorithm", "ES256")
                .containsEntry("signedBy", List.of("thumb-1"));
        assertThat((Map<String, Object>) body.get("checks")).containsEntry("lastCheckAt", LAST.toString())
                .containsEntry("lastCheckTrigger", "NIGHTLY").containsEntry("lastCheckOk", false)
                .containsEntry("nextCheckAt", NEXT.toString()).containsEntry("nextCheckKind", "NIGHTLY");
        assertThat(agentRoutes.detail("nobody").getStatusCode().value()).isEqualTo(404);
    }

    @Test
    @SuppressWarnings("unchecked")
    void checkAgainOnAnAgentSaysWhatCameOfItAndWhenTheNextReadIs() {
        when(checks.checkAgent("news")).thenReturn(Optional.of(new CapabilityChecks.CheckResult(false,
                "The agent didn't answer.", view)));
        when(checks.checkAgent("nobody")).thenReturn(Optional.empty());

        ResponseEntity<Map<String, Object>> r = agentRoutes.checkAgain("news");

        assertThat(r.getStatusCode().value()).isEqualTo(200);
        assertThat(r.getBody()).containsEntry("read", false).containsEntry("problem", "The agent didn't answer.");
        assertThat((Map<String, Object>) r.getBody().get("card")).containsEntry("state", "WAITING");
        assertThat((Map<String, Object>) r.getBody().get("checks")).containsEntry("nextCheckKind", "NIGHTLY");
        assertThat(agentRoutes.checkAgain("nobody").getStatusCode().value()).isEqualTo(404);
    }

    @Test
    void theAgentListSaysWhereEachCardStands() {
        when(agents.getA2aAgents()).thenReturn(List.of(
                GatewayAgentEntity.builder().agentName("news").a2aBaseUrl("http://news").build(),
                GatewayAgentEntity.builder().agentName("advisor").a2aBaseUrl("http://advisor").build()));
        when(ingestion.cardState("advisor")).thenReturn(Optional.empty());
        List<Map<String, Object>> list = agentRoutes.list().getBody();
        assertThat(list).extracting(m -> m.get("cardState")).containsExactly("WAITING", null);
    }

    @Test
    void aCardNeverCheckedHasNoSignatureView() {
        assertThat(A2aAdminController.signatureView(null)).isNull();
        assertThat(A2aAdminController.cardStateView(null)).isNull();
        assertThat(A2aAdminController.signatureView(CardSignature.unsigned())).containsEntry("status", "UNSIGNED");
    }

    @Test
    @SuppressWarnings("unchecked")
    void checkAgainOnAServerSaysWhatCameOfIt() throws Exception {
        when(checks.checkServer("broker")).thenReturn(Optional.of(new CapabilityChecks.CheckResult(true, null,
                view)));
        when(checks.checkServer("nobody")).thenReturn(Optional.empty());
        when(checks.serverChecks(TENANT, "broker")).thenReturn(view);
        when(servers.getServerConfig("nobody")).thenThrow(new NoSuchElementException("Server 'nobody' not found"));

        ResponseEntity<?> r = serverRoutes.checkAgain("broker");
        assertThat(r.getStatusCode().value()).isEqualTo(200);
        assertThat((Map<String, Object>) r.getBody()).containsEntry("read", true).containsEntry("problem", null);
        assertThat(serverRoutes.checkAgain("nobody").getStatusCode().value()).isEqualTo(404);

        assertThat((Map<String, Object>) serverRoutes.checks("broker").getBody())
                .containsEntry("lastCheckTrigger", "NIGHTLY");
        assertThat(serverRoutes.checks("nobody").getStatusCode().value()).isEqualTo(404);
        verify(checks, never()).serverChecks(TENANT, "nobody");
    }
}
