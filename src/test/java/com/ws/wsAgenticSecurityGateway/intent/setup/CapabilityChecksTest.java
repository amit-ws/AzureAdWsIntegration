package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayAgentEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.CapabilityOwnerRemovedEvent;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.CapabilitySyncEvent;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.ListingOutcome;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.capability.A2aAgentIngestionService;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.capability.AgentCardStates;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.outbound.A2aAgentDirectory;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.source.AgentSource;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.source.DiscoveredAgent;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.McpSessionManager;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.entity.GatewayServerConfigEntity;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.repository.GatewayServerConfigRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.context.ApplicationEventPublisher;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Check again, the nightly check, and when each server and agent was last and is next read (engine plan Step 40).
 */
class CapabilityChecksTest {

    private static final String TENANT = "tenant-a";

    private final A2aAgentIngestionService agents = mock(A2aAgentIngestionService.class);
    private final AgentSource source = mock(AgentSource.class);
    private final A2aAgentDirectory directory = new A2aAgentDirectory();
    private final AgentRegistryService agentRegistry = mock(AgentRegistryService.class);
    private final McpSessionManager servers = mock(McpSessionManager.class);
    private final GatewayServerConfigRepository configs = mock(GatewayServerConfigRepository.class);
    private final IntentCapabilitySnapshotRepository snapshots = mock(IntentCapabilitySnapshotRepository.class);
    private final SetupGate gate = mock(SetupGate.class);
    private final List<Object> published = new ArrayList<>();
    private final ApplicationEventPublisher events = published::add;
    private CapabilityChecks checks = new CapabilityChecks(agents, List.of(source), directory, agentRegistry, servers,
            configs, snapshots, gate, events, "0 30 2 * * *");

    @BeforeEach
    void setUp() {
        TenantContext.set(TENANT);
        when(gate.isOpen()).thenReturn(true);
        when(source.name()).thenReturn("gateway_agent");
        when(agents.refresh(anyString(), any(), anyString(), anyString(), any())).thenReturn(
                new A2aAgentIngestionService.CardOutcome(A2aAgentIngestionService.CardOutcome.Kind.READ, null, null,
                        1));
        when(servers.recheck(anyString(), any())).thenReturn(new McpSessionManager.Relisted(true, true, null));
        when(agents.cardState(anyString())).thenReturn(Optional.empty());
    }

    @AfterEach
    void tearDown() {
        TenantContext.clear();
        checks.stop();
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Check again
    // ---------------------------------------------------------------------------------------------------------------

    @Test
    void checkAgainReadsTheAgentsCardNow() {
        UUID id = UUID.randomUUID();
        when(agentRegistry.getA2aAgent("news")).thenReturn(Optional.of(GatewayAgentEntity.builder().id(id)
                .agentName("news").a2aBaseUrl("http://news").wsTenantName(TENANT).build()));

        CapabilityChecks.CheckResult r = checks.checkAgent("news").orElseThrow();

        assertThat(r.read()).isTrue();
        verify(agents).refresh(TENANT, id.toString(), "news", "http://news", CapabilitySyncEvent.Trigger.CHECK_AGAIN);
        assertThat(r.checks().nextCheckKind()).isEqualTo("NIGHTLY");
        assertThat(checks.checkAgent("nobody")).isEmpty();
    }

    @Test
    void checkAgainSaysWhyACardCouldntBeRead() {
        when(agentRegistry.getA2aAgent("news")).thenReturn(Optional.of(GatewayAgentEntity.builder()
                .id(UUID.randomUUID()).agentName("news").a2aBaseUrl("http://news").wsTenantName(TENANT).build()));
        when(agents.refresh(anyString(), any(), anyString(), anyString(), any())).thenReturn(
                new A2aAgentIngestionService.CardOutcome(A2aAgentIngestionService.CardOutcome.Kind.FAILED,
                        "The agent didn't answer.", null, 0));
        CapabilityChecks.CheckResult r = checks.checkAgent("news").orElseThrow();
        assertThat(r.read()).isFalse();
        assertThat(r.problem()).isEqualTo("The agent didn't answer.");
    }

    @Test
    void checkAgainListsTheServerAgainUnlessItsOffOrNotTheTenants() {
        when(configs.findByServerNameAndWsTenantName("broker", TENANT)).thenReturn(Optional.of(server("broker", true)));
        when(configs.findByServerNameAndWsTenantName("off", TENANT)).thenReturn(Optional.of(server("off", false)));

        assertThat(checks.checkServer("broker").orElseThrow().read()).isTrue();
        verify(servers).recheck("broker", CapabilitySyncEvent.Trigger.CHECK_AGAIN);

        CapabilityChecks.CheckResult off = checks.checkServer("off").orElseThrow();
        assertThat(off.read()).isFalse();
        assertThat(off.problem()).isEqualTo(CapabilityChecks.TURNED_OFF);
        verify(servers, never()).recheck(eq("off"), any());

        assertThat(checks.checkServer("someone-elses")).isEmpty();
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Last and next
    // ---------------------------------------------------------------------------------------------------------------

    @Test
    void everyListingIsItsOwnersLastCheck() {
        Instant at = Instant.parse("2026-12-20T09:00:00Z");
        checks.onListing(listing("MCP", "broker", CapabilitySyncEvent.Trigger.NIGHTLY, at,
                Map.of("TOOL", ListingOutcome.completed(3), "PROMPT", ListingOutcome.FAILED), List.of()));
        CapabilityChecks.CheckView v = checks.serverChecks(TENANT, "broker");
        assertThat(v.lastCheckAt()).isEqualTo(at);
        assertThat(v.lastCheckTrigger()).isEqualTo("NIGHTLY");
        assertThat(v.lastCheckOk()).isFalse();
        assertThat(v.lastProblem()).isEqualTo("These lists couldn't be read: prompts.");
        assertThat(v.nextCheckKind()).isEqualTo("NIGHTLY");
        assertThat(v.nextCheckAt()).isAfter(Instant.now());

        checks.onListing(listing("A2A", "news", CapabilitySyncEvent.Trigger.RETRY, at,
                Map.of("CARD", ListingOutcome.completed(1)), List.of()));
        assertThat(checks.agentChecks(TENANT, "news").lastCheckOk()).isTrue();
        assertThat(checks.agentChecks("tenant-b", "news").lastCheckAt()).as("kept per tenant").isNull();

        checks.onRemoved(new CapabilityOwnerRemovedEvent(TENANT, "A2A", "news", 1, at));
        assertThat(checks.agentChecks(TENANT, "news").lastCheckAt()).isNull();
    }

    @Test
    void anAgentBeingRetriedIsNextReadAtItsNextTry() {
        Instant next = Instant.parse("2026-12-20T09:00:05Z");
        when(agents.cardState("news")).thenReturn(Optional.of(new AgentCardStates.CardState(TENANT, "news",
                AgentCardStates.State.WAITING, null, 0, null, Instant.now(), "The agent didn't answer.", 2, next)));
        CapabilityChecks.CheckView v = checks.agentChecks(TENANT, "news");
        assertThat(v.nextCheckAt()).isEqualTo(next);
        assertThat(v.nextCheckKind()).isEqualTo("RETRY");
    }

    @Test
    void aNightlyCheckTurnedOffHasNoNextTime() {
        CapabilityChecks off = new CapabilityChecks(agents, List.of(source), directory, agentRegistry, servers,
                configs, snapshots, gate, events, "-");
        assertThat(off.nextNightly()).isNull();
        assertThat(off.serverChecks(TENANT, "broker").nextCheckKind()).isNull();
        off.stop();
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Nightly
    // ---------------------------------------------------------------------------------------------------------------

    @Test
    void theNightlyCheckReadsEveryListedAgentAndEveryServerThatIsOn() {
        when(source.discover()).thenReturn(List.of(agent("news"), agent("advisor")));
        when(configs.findAll()).thenReturn(List.of(server("broker", true), server("off", false)));
        when(snapshots.findTenants()).thenReturn(List.of());
        directory.register("news", "http://news");
        directory.register("advisor", "http://advisor");
        directory.register("retired", "http://retired");
        when(agents.refresh(eq(TENANT), any(), eq("advisor"), anyString(), any())).thenReturn(
                new A2aAgentIngestionService.CardOutcome(A2aAgentIngestionService.CardOutcome.Kind.FAILED, "down",
                        null, 0));

        CapabilityChecks.Nightly n = checks.runNightly();

        verify(agents).refresh(TENANT, "id-news", "news", "http://news", CapabilitySyncEvent.Trigger.NIGHTLY);
        verify(agents).refresh(TENANT, "id-advisor", "advisor", "http://advisor", CapabilitySyncEvent.Trigger.NIGHTLY);
        verify(agents).deactivate("retired");
        verify(servers).recheck("broker", CapabilitySyncEvent.Trigger.NIGHTLY);
        verify(servers, never()).recheck(eq("off"), any());
        assertThat(n).isEqualTo(new CapabilityChecks.Nightly(1, 1, 1, 1, 0, 0));
    }

    @Test
    void theNightlyCheckMarksRemovedWhatHasNoSettingsAnyMore() {
        when(source.discover()).thenReturn(List.of(agent("news")));
        when(configs.findAll()).thenReturn(List.of(server("broker", true)));
        when(snapshots.findTenants()).thenReturn(List.of(TENANT, "tenant-b"));
        when(snapshots.ownersNotRemoved(TENANT)).thenReturn(rows(
                new Object[]{"A2A", "news"}, new Object[]{"A2A", "gone-agent"},
                new Object[]{"MCP", "broker"}, new Object[]{"MCP", "gone-server"}));
        when(snapshots.ownersNotRemoved("tenant-b")).thenReturn(rows(new Object[]{"MCP", "broker"}));

        CapabilityChecks.Nightly n = checks.runNightly();

        assertThat(n.ownersMarkedRemoved()).isEqualTo(3);
        List<CapabilityOwnerRemovedEvent> removed = published.stream()
                .filter(CapabilityOwnerRemovedEvent.class::isInstance).map(CapabilityOwnerRemovedEvent.class::cast)
                .toList();
        assertThat(removed).extracting(e -> e.tenant() + "/" + e.protocol() + "/" + e.owner())
                .containsExactlyInAnyOrder(TENANT + "/A2A/gone-agent", TENANT + "/MCP/gone-server",
                        "tenant-b/MCP/broker");
        assertThat(removed).allMatch(e -> e.trigger() == CapabilitySyncEvent.Trigger.NIGHTLY_REMOVE);
    }

    @Test
    void nothingOfAKindIsMarkedRemovedWhenItsSettingsCantBeRead() {
        when(source.discover()).thenThrow(new IllegalStateException("database down"));
        when(configs.findAll()).thenThrow(new IllegalStateException("database down"));
        when(snapshots.findTenants()).thenReturn(List.of(TENANT));
        when(snapshots.ownersNotRemoved(TENANT)).thenReturn(rows(new Object[]{"A2A", "news"},
                new Object[]{"MCP", "broker"}));
        directory.register("news", "http://news");

        CapabilityChecks.Nightly n = checks.runNightly();

        assertThat(n.ownersMarkedRemoved()).isZero();
        assertThat(n.agentsLetGo()).as("no agent is let go when its source can't list").isZero();
        verify(agents, never()).deactivate(anyString());
        assertThat(published).noneMatch(CapabilityOwnerRemovedEvent.class::isInstance);
    }

    @Test
    void nothingIsMarkedRemovedWhileSetupIsOff() {
        when(gate.isOpen()).thenReturn(false);
        when(source.discover()).thenReturn(List.of());
        when(configs.findAll()).thenReturn(List.of());
        when(snapshots.findTenants()).thenReturn(List.of(TENANT));
        when(snapshots.ownersNotRemoved(TENANT)).thenReturn(rows(new Object[]{"MCP", "broker"}));
        assertThat(checks.runNightly().ownersMarkedRemoved()).isZero();
    }

    @Test
    void oneFailingAgentOrServerNeverStopsTheRest() {
        when(source.discover()).thenReturn(List.of(agent("news"), agent("advisor")));
        when(agents.refresh(eq(TENANT), any(), eq("news"), anyString(), any()))
                .thenThrow(new IllegalStateException("boom"));
        when(configs.findAll()).thenReturn(List.of(server("broker", true)));
        when(servers.recheck(eq("broker"), any())).thenReturn(new McpSessionManager.Relisted(false, false,
                McpSessionManager.NOT_CONNECTED));
        when(snapshots.findTenants()).thenReturn(List.of());
        CapabilityChecks.Nightly n = checks.runNightly();
        assertThat(n.agentsRead()).isEqualTo(1);
        assertThat(n.agentsFailed()).isEqualTo(1);
        assertThat(n.serversSkipped()).isEqualTo(1);
    }

    // ---------------------------------------------------------------------------------------------------------------

    private static DiscoveredAgent agent(String name) {
        return new DiscoveredAgent(TENANT, "id-" + name, name, "http://" + name, "gateway_agent");
    }

    private static GatewayServerConfigEntity server(String name, boolean enabled) {
        GatewayServerConfigEntity e = new GatewayServerConfigEntity();
        e.setServerName(name);
        e.setWsTenantName(TENANT);
        e.setEnabled(enabled);
        return e;
    }

    private static List<Object[]> rows(Object[]... rows) {
        return List.of(rows);
    }

    private static CapabilitySyncEvent listing(String protocol, String owner, CapabilitySyncEvent.Trigger trigger,
                                               Instant at, Map<String, ListingOutcome> outcomes, List<String> notes) {
        return new CapabilitySyncEvent(TENANT, protocol, owner, null, trigger, 1, at, new LinkedHashMap<>(outcomes),
                List.of(), List.of(), notes, null, null, null, null, null);
    }
}
