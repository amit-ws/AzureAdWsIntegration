package com.ws.wsAgenticSecurityGateway.protocol.a2a.web;

import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayAgentEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.CapabilitySyncEvent;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.ListingOutcome;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.DeclaredCapability;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.service.CapabilityRegistryService;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.capability.A2aAgentIngestionService;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.capability.A2aIngestionForTests;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.capability.A2aCapabilityRegistrar;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.capability.AgentCardFetcher;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.outbound.A2aAgentDirectory;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.context.ApplicationEventPublisher;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * An admin's import is fingerprinted as posted (engine M2, plan step 28, design O2): from the copy taken before the
 * gateway fills in defaults; each card over 256 KiB gets its own refusal while the others register; and a card in which
 * some object names a member twice registers but isn't fingerprinted, with the note.
 */
class A2aImportPinsPostedCardTest {

    private static final String MINIMAL = """
            {"name":"helpdesk","description":"Answers questions about tickets.","url":"http://127.0.0.1:9/helpdesk/",
             "skills":[
              {"id":"lookup","name":"Look up","description":"Finds a ticket.","tags":["tickets"]}]}""";

    private final A2aCapabilityRegistrar registrar = mock(A2aCapabilityRegistrar.class);
    private final AgentRegistryService agents = mock(AgentRegistryService.class);
    private final List<Object> published = new ArrayList<>();
    private final ApplicationEventPublisher events = published::add;
    private final A2aAgentIngestionService ingestion = A2aIngestionForTests.service(mock(A2aAgentDirectory.class),
            registrar, agents, mock(GatewayAuditService.class), mock(AgentCardFetcher.class), events);
    private final A2aAdminController controller =
            new A2aAdminController(ingestion, mock(CapabilityRegistryService.class), agents,
                    mock(com.ws.wsAgenticSecurityGateway.intent.setup.CapabilityChecks.class));

    @BeforeEach
    void setUp() {
        TenantContext.set("tenant-a");
        when(registrar.register(anyString(), any())).thenReturn(1);
        when(agents.getA2aAgentByUrl(anyString())).thenReturn(Optional.empty());
        when(agents.getA2aAgent(anyString())).thenReturn(Optional.empty());
        when(agents.registerA2aEndpoint(anyString(), anyString())).thenAnswer(inv ->
                GatewayAgentEntity.builder().agentName(inv.getArgument(0)).wsTenantName("tenant-a").build());
    }

    @AfterEach
    void clear() {
        TenantContext.clear();
    }

    @Test
    void pinsComeFromTheCardAsPostedNotFromTheFilledInCopy() {
        Map<String, Object> out = controller.importCards(MINIMAL).getBody();

        assertThat(out).containsEntry("registered", 1);
        CapabilitySyncEvent sync = syncs().get(0);
        assertThat(sync.trigger()).isEqualTo(CapabilitySyncEvent.Trigger.ADMIN_IMPORT);
        assertThat(sync.owner()).isEqualTo("helpdesk");
        DeclaredCapability card = sync.items().get(0);
        assertThat(card.kind()).isEqualTo("CARD");
        assertThat(card.definition().has("capabilities")).isFalse();
        assertThat(card.definition().has("defaultInputModes")).isFalse();
        assertThat(card.definition().has("preferredTransport")).isFalse();
        assertThat(card.definition().has("supportedInterfaces")).isFalse();
        assertThat(card.recorded().has("version")).isFalse();
        DeclaredCapability skill = sync.items().get(1);
        assertThat(skill.upstreamKey()).isEqualTo("lookup");
        assertThat(skill.publishedName()).isEqualTo("helpdesk.lookup");
        assertThat(skill.definition().has("inputModes")).isFalse();
    }

    @Test
    void aCardOverTheCapGetsItsOwnRefusalAndTheOthersRegister() {
        String big = "{\"name\":\"big\",\"url\":\"http://127.0.0.1:9/big/\",\"description\":\""
                + "x".repeat(AgentCardFetcher.MOST_BYTES) + "\",\"skills\":[]}";
        String second = MINIMAL.replace("helpdesk", "billing");
        String body = "[" + MINIMAL + "," + big + "," + second + "]";

        Map<String, Object> out = controller.importCards(body).getBody();

        assertThat(out).containsEntry("total", 3).containsEntry("registered", 2);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> results = (List<Map<String, Object>>) out.get("results");
        assertThat(results.get(0)).containsEntry("registered", true);
        assertThat(results.get(1)).containsEntry("registered", false)
                .containsEntry("error", "The agent's card is larger than 256 KiB.");
        assertThat(results.get(2)).containsEntry("registered", true);
        assertThat(syncs()).extracting(CapabilitySyncEvent::owner).containsExactly("helpdesk", "billing");
    }

    @Test
    void aCardThatNamesAMemberTwiceRegistersButIsNotFingerprinted() {
        String repeated = MINIMAL.replace("\"Finds a ticket.\"", "\"Finds a ticket.\",\"name\":\"Again\"")
                .replace("helpdesk", "twice");
        String body = "[" + MINIMAL + "," + repeated + "]";

        Map<String, Object> out = controller.importCards(body).getBody();

        assertThat(out).containsEntry("registered", 2);
        CapabilitySyncEvent clean = syncs().get(0);
        assertThat(clean.items()).hasSize(2);
        CapabilitySyncEvent twice = syncs().get(1);
        assertThat(twice.owner()).isEqualTo("twice");
        assertThat(twice.items()).isEmpty();
        assertThat(twice.outcomes().values()).extracting(ListingOutcome::status)
                .containsOnly(ListingOutcome.Status.SKIPPED);
        assertThat(twice.notes()).containsExactly("The card lists a name twice, so it wasn't fingerprinted.");
    }

    @Test
    void theWalkMarksOnlyEntriesWhereOneObjectRepeatsAName() {
        assertThat(A2aAdminController.namesRepeated("{\"a\":1,\"b\":{\"a\":2}}")).containsExactly(false);
        assertThat(A2aAdminController.namesRepeated("{\"a\":1,\"b\":{\"c\":2,\"c\":3}}")).containsExactly(true);
        assertThat(A2aAdminController.namesRepeated(
                "[{\"skills\":[{\"id\":\"x\"},{\"id\":\"y\"}]},{\"a\":[1,{\"k\":1,\"k\":2}]},{\"a\":1,\"a\":1},3]"))
                .containsExactly(false, true, true, false);
        assertThat(A2aAdminController.namesRepeated("")).isEmpty();
        assertThat(A2aAdminController.namesRepeated("{\"a\":1}")).containsExactly(false);
    }

    private List<CapabilitySyncEvent> syncs() {
        return published.stream().filter(CapabilitySyncEvent.class::isInstance).map(CapabilitySyncEvent.class::cast)
                .toList();
    }
}
