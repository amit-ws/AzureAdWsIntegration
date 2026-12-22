package com.ws.wsAgenticSecurityGateway.protocol.a2a.inbound;

import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentCapabilityFilterService;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.model.CapabilityDescriptor;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.service.CapabilityRegistryService;
import org.a2aproject.sdk.spec.AgentCard;
import org.a2aproject.sdk.spec.AgentSkill;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.List;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * Build order step 106: a signed-in caller reads its own card from the agent door, with only the skills its capability
 * profile lets it use, judged as the tool door's lists judge an agent. The public card shows every skill, as before,
 * and says a signed-in caller can read its own.
 */
class A2aAgentCardServiceTest {

    private static final String TENANT = "amitdev.local";
    private static final UUID CONSOLE = UUID.randomUUID();

    private final CapabilityRegistryService registry = mock(CapabilityRegistryService.class);
    private final AgentRegistryService agents = mock(AgentRegistryService.class);
    private final AgentCapabilityFilterService profiles = mock(AgentCapabilityFilterService.class);
    private final A2aAgentCardService cards = cardService(registry, agents, profiles);

    /** The card service as the gateway builds it, with the card's settings its configuration gives. */
    static A2aAgentCardService cardService(CapabilityRegistryService registry, AgentRegistryService agents,
                                           AgentCapabilityFilterService profiles) {
        A2aAgentCardService cards = new A2aAgentCardService(registry, agents, profiles);
        ReflectionTestUtils.setField(cards, "cardName", "WhiteSwan Agentic Gateway");
        ReflectionTestUtils.setField(cards, "cardDescription", "Governed A2A gateway");
        ReflectionTestUtils.setField(cards, "cardVersion", "1.0.0");
        ReflectionTestUtils.setField(cards, "cardUrl", "http://localhost:9592/a2a");
        return cards;
    }

    static CapabilityDescriptor skill(String name, String description) {
        return CapabilityDescriptor.builder().publicName(name).type(CapabilityDescriptor.CapabilityType.SKILL)
                .description(description).build();
    }

    private static List<String> ids(AgentCard card) {
        return card.skills().stream().map(AgentSkill::id).toList();
    }

    @BeforeEach
    void setUp() {
        when(registry.getByType(CapabilityDescriptor.CapabilityType.SKILL)).thenReturn(List.of(
                skill("advisor.analyze", "Ask the advisor about a stock."),
                skill("support-desk.help", "Help with a customer's support ticket."),
                skill("market-data.quote", "A stock's latest price.")));
    }

    @Test
    @DisplayName("an approved caller is shown only the skills its profile lets it use, in the gateway's order and "
            + "words")
    void approvedCaller_ownSkillsOnly() {
        when(agents.listStanding("support-console", TENANT))
                .thenReturn(AgentRegistryService.ListStanding.usable(CONSOLE));
        when(profiles.getAllowedCapabilities(CONSOLE, "SKILL"))
                .thenReturn(Set.of("support-desk.help", "a-skill-no-agent-offers"));

        A2aAgentCardService.CallerCard shown = cards.cardFor("support-console", TENANT);

        assertThat(shown.refusalCode()).isNull();
        assertThat(shown.refusal()).isNull();
        assertThat(ids(shown.card())).containsExactly("support-desk.help");
        AgentSkill help = shown.card().skills().get(0);
        assertThat(help.name()).isEqualTo("support-desk.help");
        assertThat(help.description()).isEqualTo("Help with a customer's support ticket.");
        assertThat(shown.emptyBecause()).isNull();
        assertThat(shown.card().capabilities().extendedAgentCard()).isTrue();

        when(profiles.getAllowedCapabilities(CONSOLE, "SKILL"))
                .thenReturn(Set.of("market-data.quote", "advisor.analyze"));
        assertThat(ids(cards.cardFor("support-console", TENANT).card()))
                .containsExactly("advisor.analyze", "market-data.quote");
    }

    @Test
    @DisplayName("an approved caller whose profile allows no skill is shown none, and the answer says why")
    void approvedCaller_noSkill() {
        when(agents.listStanding("support-console", TENANT))
                .thenReturn(AgentRegistryService.ListStanding.usable(CONSOLE));
        when(profiles.getAllowedCapabilities(CONSOLE, "SKILL")).thenReturn(Set.of());

        A2aAgentCardService.CallerCard shown = cards.cardFor("support-console", TENANT);

        assertThat(shown.refusalCode()).isNull();
        assertThat(shown.card().skills()).isEmpty();
        assertThat(shown.emptyBecause()).isEqualTo("Its capability profile allows no skill");
    }

    @Test
    @DisplayName("a caller that isn't known or approved yet is shown no skill, for the reason the tool door's lists "
            + "give, and its profile isn't read")
    void notApproved_noSkill() {
        when(agents.listStanding("support-console", TENANT))
                .thenReturn(AgentRegistryService.ListStanding.nothing("The agent isn't approved yet"));

        A2aAgentCardService.CallerCard shown = cards.cardFor("support-console", TENANT);

        assertThat(shown.refusalCode()).isNull();
        assertThat(shown.card().skills()).isEmpty();
        assertThat(shown.emptyBecause()).isEqualTo("The agent isn't approved yet");
        verify(profiles, never()).getAllowedCapabilities(any(), anyString());
    }

    @Test
    @DisplayName("a caller an administrator blocked or deprovisioned is refused in the door's words, with its record's "
            + "reason, and shown no card")
    void blockedOrRemoved_refused() {
        when(agents.listStanding("support-console", TENANT)).thenReturn(AgentRegistryService.ListStanding.refused(
                GatewayErrorCode.AGENT_BLOCKED,
                "Agent 'support-console' is blocked by admin. Contact your gateway administrator.",
                "Agent 'support-console' is BLOCKED"));

        A2aAgentCardService.CallerCard shown = cards.cardFor("support-console", TENANT);

        assertThat(shown.card()).isNull();
        assertThat(shown.refusalCode()).isEqualTo(GatewayErrorCode.AGENT_BLOCKED);
        assertThat(shown.refusal())
                .isEqualTo("Agent 'support-console' is blocked by admin. Contact your gateway administrator.");
        assertThat(shown.recordReason()).isEqualTo("Agent 'support-console' is BLOCKED");

        when(agents.listStanding("support-desk", TENANT)).thenReturn(AgentRegistryService.ListStanding.refused(
                GatewayErrorCode.AGENT_DEPROVISIONED, "Agent 'support-desk' has been deprovisioned.",
                "Agent 'support-desk' has been deprovisioned"));
        A2aAgentCardService.CallerCard removed = cards.cardFor("support-desk", TENANT);
        assertThat(removed.card()).isNull();
        assertThat(removed.refusalCode()).isEqualTo(GatewayErrorCode.AGENT_DEPROVISIONED);
        verify(profiles, never()).getAllowedCapabilities(any(), anyString());
    }

    @Test
    @DisplayName("a sign-in that names no agent is shown no skill, without asking who it is")
    void noCaller_noSkill() {
        for (String caller : new String[] {null, " "}) {
            A2aAgentCardService.CallerCard shown = cards.cardFor(caller, TENANT);
            assertThat(shown.refusalCode()).isNull();
            assertThat(shown.card().skills()).isEmpty();
            assertThat(shown.emptyBecause()).isEqualTo("The sign-in names no agent");
        }
        verifyNoInteractions(agents, profiles);
    }

    @Test
    @DisplayName("the public card shows every registered skill, as before, and says a signed-in caller can read its "
            + "own")
    void publicCard_everySkill() {
        AgentCard card = cards.buildCard();

        assertThat(ids(card)).containsExactly("advisor.analyze", "support-desk.help", "market-data.quote");
        assertThat(card.capabilities().extendedAgentCard()).isTrue();
        assertThat(card.capabilities().streaming()).isFalse();
        verifyNoInteractions(agents, profiles);
    }
}
