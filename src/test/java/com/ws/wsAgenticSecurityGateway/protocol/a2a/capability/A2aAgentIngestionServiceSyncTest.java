package com.ws.wsAgenticSecurityGateway.protocol.a2a.capability;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayAgentEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.AfterCommit;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.CapabilityOwnerRemovedEvent;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.CapabilityRegistryChangedEvent;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.CapabilitySyncEvent;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.ListingOutcome;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.DeclaredCapability;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.capability.pin.A2aDefinitions;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.outbound.A2aAgentDirectory;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.transaction.support.TransactionSynchronizationUtils;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * What adding, importing, activating and removing an agent publishes (engine M2, plan step 28): a listing with a
 * fingerprint per item, its tenant and agent id; the registry's own event for an admin's change only once it is saved,
 * and for a read the gateway makes by itself at once (Step 40, so agents' skill access follows a card read after a
 * retry); a failed read with its reason and no items, also for an admin's add, which saves the agent and tries again
 * (Step 40); nothing for a detail read. A listener that fails after the save, or a fingerprinting problem, never fails
 * the admin's change.
 */
class A2aAgentIngestionServiceSyncTest {

    private static final String TENANT = "tenant-a";
    private static final UUID AGENT_ID = UUID.fromString("00000000-0000-0000-0000-00000000a2a1");

    private final A2aAgentDirectory directory = mock(A2aAgentDirectory.class);
    private final A2aCapabilityRegistrar registrar = mock(A2aCapabilityRegistrar.class);
    private final AgentRegistryService agents = mock(AgentRegistryService.class);
    private final GatewayAuditService audit = mock(GatewayAuditService.class);
    private final AgentCardFetcher fetcher = mock(AgentCardFetcher.class);
    private final List<Object> published = new ArrayList<>();
    private boolean registryListenerFails;
    private final ApplicationEventPublisher events = event -> {
        if (registryListenerFails && event instanceof CapabilityRegistryChangedEvent) {
            throw new IllegalStateException("listener broke");
        }
        published.add(event);
    };
    private final A2aAgentIngestionService service =
            A2aIngestionForTests.service(directory, registrar, agents, audit, fetcher, events);

    private ListAppender<ILoggingEvent> warnings;
    private String raw;

    @BeforeEach
    void setUp() throws Exception {
        raw = AgentCardFetcherTest.fixture("card-market-data.json");
        when(registrar.register(anyString(), any())).thenReturn(1);
        when(agents.getA2aAgentByUrl(anyString())).thenReturn(Optional.empty());
        when(agents.getA2aAgent(anyString())).thenReturn(Optional.empty());
        when(agents.registerA2aEndpoint(anyString(), anyString())).thenReturn(
                GatewayAgentEntity.builder().id(AGENT_ID).agentName("market-data").wsTenantName(TENANT).build());
        TenantContext.set(TENANT);
        warnings = new ListAppender<>();
        warnings.start();
        ((Logger) LoggerFactory.getLogger(AfterCommit.class)).addAppender(warnings);
    }

    @AfterEach
    void tearDown() {
        ((Logger) LoggerFactory.getLogger(AfterCommit.class)).detachAppender(warnings);
        if (TransactionSynchronizationManager.isSynchronizationActive()) {
            TransactionSynchronizationManager.clearSynchronization();
        }
        TenantContext.clear();
    }

    @Test
    void startupPublishesTheListingWithTenantAndAgentIdAndTheRegistryEvent() {
        when(fetcher.fetch("http://md")).thenReturn(fetched(raw));

        service.activate(TENANT, AGENT_ID.toString(), "market-data", "http://md");

        CapabilitySyncEvent sync = only(CapabilitySyncEvent.class);
        assertThat(sync.trigger()).isEqualTo(CapabilitySyncEvent.Trigger.STARTUP);
        assertThat(sync.tenant()).isEqualTo(TENANT);
        assertThat(sync.agentId()).isEqualTo(AGENT_ID.toString());
        assertThat(sync.protocol()).isEqualTo("A2A");
        assertThat(sync.owner()).isEqualTo("market-data");
        assertThat(sync.outcomes()).containsEntry("CARD", ListingOutcome.completed(1))
                .containsEntry("SKILL", ListingOutcome.completed(1));
        assertThat(sync.items()).extracting(DeclaredCapability::kind).containsExactly("CARD", "SKILL");
        assertThat(sync.items()).extracting(DeclaredCapability::upstreamKey).containsExactly("card", "quote");
        assertThat(sync.declaredVersion()).isEqualTo("0.3.0");
        assertThat(sync.signatureStatus()).isEqualTo("UNSIGNED");
        assertThat(sync.endpointS256()).isNotBlank();
        assertThat(sync.endpointOrigin()).isEqualTo("http://md");
        assertThat(only(CapabilityRegistryChangedEvent.class).getReason())
                .isEqualTo(A2aAgentIngestionService.CARD_READ);
        assertThat(only(CapabilityRegistryChangedEvent.class).getServerConfigName()).isEqualTo("market-data");
    }

    @Test
    void aFailedStartupReadIsPublishedWithItsReasonAndNoItems() {
        when(fetcher.fetch("http://down")).thenThrow(new AgentCardFetcher.CardFetchException(
                AgentCardFetcher.Failure.FETCH_FAILED, AgentCardFetcher.UNREACHABLE));
        when(fetcher.fetch("http://odd")).thenThrow(new AgentCardFetcher.CardFetchException(
                AgentCardFetcher.Failure.UNREADABLE, AgentCardFetcher.UNREADABLE));

        service.activate(TENANT, "id-1", "down-agent", "http://down");
        service.activate(TENANT, "id-2", "odd-agent", "http://odd");

        List<CapabilitySyncEvent> syncs = all(CapabilitySyncEvent.class);
        assertThat(syncs).hasSize(2);
        CapabilitySyncEvent down = syncs.get(0);
        assertThat(down.trigger()).isEqualTo(CapabilitySyncEvent.Trigger.STARTUP);
        assertThat(down.outcomes().values()).extracting(ListingOutcome::status)
                .containsOnly(ListingOutcome.Status.FETCH_FAILED);
        assertThat(down.items()).isEmpty();
        assertThat(down.notes()).containsExactly("The agent's card address couldn't be reached.");
        assertThat(down.endpointS256()).isNull();
        assertThat(down.agentId()).isEqualTo("id-1");
        CapabilitySyncEvent odd = syncs.get(1);
        assertThat(odd.outcomes().values()).extracting(ListingOutcome::status)
                .containsOnly(ListingOutcome.Status.UNREADABLE);
        assertThat(odd.notes()).containsExactly("The agent's card couldn't be read.");
        assertThat(published).noneMatch(e -> e instanceof CapabilityRegistryChangedEvent);
    }

    @Test
    void aFailedAdminAddSavesTheAgentPublishesTheFailedReadAndSaysWhy() {
        when(fetcher.fetch("http://far")).thenThrow(new AgentCardFetcher.CardFetchException(
                AgentCardFetcher.Failure.FETCH_FAILED, AgentCardFetcher.REDIRECT_REFUSED));

        A2aAgentIngestionService.IngestResult result = service.ingest("far-agent", "http://far");

        assertThat(result.cardRead()).isFalse();
        assertThat(result.problem()).isEqualTo(AgentCardFetcher.REDIRECT_REFUSED);
        assertThat(result.skillsRegistered()).isZero();
        verify(agents).registerA2aEndpoint("far-agent", "http://far");
        verify(registrar, never()).register(anyString(), any());
        CapabilitySyncEvent sync = only(CapabilitySyncEvent.class);
        assertThat(sync.trigger()).isEqualTo(CapabilitySyncEvent.Trigger.ADMIN_ADD);
        assertThat(sync.items()).isEmpty();
        assertThat(sync.outcomes().get("CARD").status()).isEqualTo(ListingOutcome.Status.FETCH_FAILED);
        assertThat(sync.notes()).contains(AgentCardFetcher.REDIRECT_REFUSED);
        assertThat(service.cardState("far-agent")).get().extracting(AgentCardStates.CardState::state)
                .isEqualTo(AgentCardStates.State.WAITING);
    }

    @Test
    void addAndImportPublishTheListingAndTheRegistryEventOnlyAfterCommit() throws Exception {
        when(fetcher.fetch("http://md")).thenReturn(fetched(raw));
        TransactionSynchronizationManager.initSynchronization();

        service.ingest("market-data", "http://md");

        assertThat(only(CapabilitySyncEvent.class).trigger()).isEqualTo(CapabilitySyncEvent.Trigger.ADMIN_ADD);
        assertThat(only(CapabilitySyncEvent.class).agentId()).isEqualTo(AGENT_ID.toString());
        assertThat(all(CapabilityRegistryChangedEvent.class)).isEmpty();
        commit();
        assertThat(only(CapabilityRegistryChangedEvent.class).getReason()).isEqualTo("A2A_AGENT_ADDED");
        assertThat(only(CapabilityRegistryChangedEvent.class).getServerConfigName()).isEqualTo("market-data");

        published.clear();
        TransactionSynchronizationManager.initSynchronization();
        service.ingestFromCard("market-data", "http://md", AgentCardFetcher.parse(raw),
                new A2aAgentIngestionService.PostedCard(A2aDefinitions.read(raw), false));
        CapabilitySyncEvent imported = only(CapabilitySyncEvent.class);
        assertThat(imported.trigger()).isEqualTo(CapabilitySyncEvent.Trigger.ADMIN_IMPORT);
        assertThat(imported.tenant()).isEqualTo(TENANT);
        assertThat(imported.items()).hasSize(2);
        assertThat(all(CapabilityRegistryChangedEvent.class)).isEmpty();
        commit();
        assertThat(only(CapabilityRegistryChangedEvent.class).getReason()).isEqualTo("A2A_AGENT_IMPORTED");
    }

    @Test
    void removePublishesTheRemovalAndTheRegistryEvent() {
        when(agents.getA2aAgent("market-data")).thenReturn(Optional.of(
                GatewayAgentEntity.builder().id(AGENT_ID).agentName("market-data").speaksA2a(true).build()));
        TransactionSynchronizationManager.initSynchronization();

        service.remove("market-data");
        commit();

        CapabilityOwnerRemovedEvent removed = only(CapabilityOwnerRemovedEvent.class);
        assertThat(removed.tenant()).isEqualTo(TENANT);
        assertThat(removed.protocol()).isEqualTo("A2A");
        assertThat(removed.owner()).isEqualTo("market-data");
        assertThat(only(CapabilityRegistryChangedEvent.class).getReason()).isEqualTo("A2A_AGENT_REMOVED");
    }

    @Test
    void removingAnAgentTheTenantDoesNotHaveMarksNothingRemoved() {
        service.remove("never-added");

        assertThat(all(CapabilityOwnerRemovedEvent.class)).isEmpty();
        assertThat(only(CapabilityRegistryChangedEvent.class).getReason()).isEqualTo("A2A_AGENT_REMOVED");
    }

    @Test
    void aListenerThatFailsAfterCommitLeavesTheChangeSuccessfulWithOneWarning() throws Exception {
        registryListenerFails = true;
        when(fetcher.fetch("http://md")).thenReturn(fetched(raw));
        when(agents.getA2aAgent("market-data")).thenReturn(Optional.empty());

        TransactionSynchronizationManager.initSynchronization();
        A2aAgentIngestionService.IngestResult added = service.ingest("market-data", "http://md");
        commit();
        TransactionSynchronizationManager.initSynchronization();
        A2aAgentIngestionService.IngestResult imported = service.ingestFromCard("market-data", "http://md",
                AgentCardFetcher.parse(raw), new A2aAgentIngestionService.PostedCard(A2aDefinitions.read(raw), false));
        commit();
        TransactionSynchronizationManager.initSynchronization();
        service.remove("market-data");
        commit();

        assertThat(added.skillsRegistered()).isEqualTo(1);
        assertThat(imported.skillsRegistered()).isEqualTo(1);
        assertThat(all(CapabilitySyncEvent.class)).extracting(CapabilitySyncEvent::trigger)
                .containsExactly(CapabilitySyncEvent.Trigger.ADMIN_ADD, CapabilitySyncEvent.Trigger.ADMIN_IMPORT);
        assertThat(warnings.list).filteredOn(e -> e.getLevel() == Level.WARN).hasSize(3)
                .allMatch(e -> e.getFormattedMessage().contains("CapabilityRegistryChangedEvent"));
    }

    @Test
    void readingACardForTheDetailViewPublishesNothing() {
        when(fetcher.fetch("http://md")).thenReturn(fetched(raw));
        when(fetcher.fetch("http://down")).thenThrow(new AgentCardFetcher.CardFetchException(
                AgentCardFetcher.Failure.FETCH_FAILED, AgentCardFetcher.TIMED_OUT));

        assertThat(service.tryFetchCard("http://md")).isPresent();
        A2aAgentIngestionService.CardRead down = service.readCard("http://down");
        assertThat(down.card()).isEmpty();
        assertThat(down.problem()).isEqualTo("The agent's card didn't arrive in time.");
        assertThat(published).isEmpty();
    }

    @Test
    void aFingerprintingProblemNeverFailsARegistration() throws Exception {
        String repeated = raw.replaceFirst("\"name\"", "\"name\": \"twice\", \"name\"");
        when(fetcher.fetch("http://md")).thenReturn(new AgentCardFetcher.Fetched(repeated, AgentCardFetcher.parse(raw)));
        when(agents.getAllA2aEndpoints()).thenThrow(new IllegalStateException("database away"));

        A2aAgentIngestionService.IngestResult added = service.ingest("market-data", "http://md");

        assertThat(added.skillsRegistered()).isEqualTo(1);
        CapabilitySyncEvent sync = only(CapabilitySyncEvent.class);
        assertThat(sync.items()).isEmpty();
        assertThat(sync.outcomes().values()).extracting(ListingOutcome::status)
                .containsOnly(ListingOutcome.Status.SKIPPED);
        assertThat(sync.notes()).containsExactly("The card lists a name twice, so it wasn't fingerprinted.");

        published.clear();
        ApplicationEventPublisher broken = event -> {
            throw new IllegalStateException("queue away");
        };
        A2aAgentIngestionService fragile =
                A2aIngestionForTests.service(directory, registrar, agents, audit, fetcher, broken);
        when(fetcher.fetch("http://md")).thenReturn(fetched(raw));
        assertThat(fragile.ingest("market-data", "http://md").skillsRegistered()).isEqualTo(1);
        fragile.activate(TENANT, "id", "market-data", "http://md");
    }

    @Test
    void anotherTenantWithTheSameAgentNameIsNoted() {
        when(fetcher.fetch("http://md")).thenReturn(fetched(raw));
        when(agents.getAllA2aEndpoints()).thenReturn(List.of(
                GatewayAgentEntity.builder().agentName("market-data").wsTenantName(TENANT).build(),
                GatewayAgentEntity.builder().agentName("market-data").wsTenantName("tenant-b").build()));

        service.activate(TENANT, "id", "market-data", "http://md");

        assertThat(only(CapabilitySyncEvent.class).notes()).containsExactly(
                "Another tenant has an agent with the same name. The gateway serves the skills of whichever was "
                        + "registered last, so the two may not stay apart.");
    }

    @Test
    void thePostedCardIsWhatIsFingerprinted() throws Exception {
        ObjectNode posted = A2aDefinitions.read(raw);
        posted.remove("defaultInputModes");
        posted.remove("defaultOutputModes");

        service.ingestFromCard("market-data", "http://md", AgentCardFetcher.parse(raw),
                new A2aAgentIngestionService.PostedCard(posted, false));

        DeclaredCapability skill = only(CapabilitySyncEvent.class).items().get(1);
        assertThat(skill.definition().has("inputModes")).isFalse();
        assertThat(skill.definition().has("outputModes")).isFalse();
    }

    private static AgentCardFetcher.Fetched fetched(String raw) {
        return new AgentCardFetcher.Fetched(raw, AgentCardFetcher.parse(raw));
    }

    private static void commit() {
        TransactionSynchronizationUtils.triggerAfterCommit();
        TransactionSynchronizationManager.clearSynchronization();
    }

    private <T> List<T> all(Class<T> type) {
        return published.stream().filter(type::isInstance).map(type::cast).toList();
    }

    private <T> T only(Class<T> type) {
        List<T> found = all(type);
        assertThat(found).hasSize(1);
        return found.get(0);
    }
}
