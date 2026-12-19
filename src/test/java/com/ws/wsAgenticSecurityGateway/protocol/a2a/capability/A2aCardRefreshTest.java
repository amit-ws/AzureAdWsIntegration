package com.ws.wsAgenticSecurityGateway.protocol.a2a.capability;

import com.fasterxml.jackson.databind.node.ObjectNode;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayAgentEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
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
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.transaction.support.TransactionSynchronizationUtils;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Reading an agent's card again (engine plan Step 40): a read that fails is tried again by itself with growing waits
 * until it works or the agent is removed, keeping any skills an earlier read gave; a card whose signature is bad is
 * not taken and its skills are blocked; a verified card's signers are pinned in its skills; an admin's add of an agent
 * that can't be read yet is saved and tried again; reads of one agent never overlap and run under its tenant.
 */
class A2aCardRefreshTest {

    private static final String TENANT = "tenant-a";
    private static final UUID AGENT_ID = UUID.fromString("00000000-0000-0000-0000-00000000a2a1");
    private static final String URL = "http://md";

    private final A2aAgentDirectory directory = new A2aAgentDirectory();
    private final A2aCapabilityRegistrar registrar = mock(A2aCapabilityRegistrar.class);
    private final AgentRegistryService agents = mock(AgentRegistryService.class);
    private final GatewayAuditService audit = mock(GatewayAuditService.class);
    private final AgentCardFetcher fetcher = mock(AgentCardFetcher.class);
    private final AgentCardSignatureVerifier verifier = mock(AgentCardSignatureVerifier.class);
    private final AgentCardStates states = new AgentCardStates();
    private final ManualScheduler scheduler = new ManualScheduler();
    private final List<Object> published = new ArrayList<>();
    private final ApplicationEventPublisher events = published::add;
    private final A2aAgentIngestionService service = A2aIngestionForTests.service(directory, registrar, agents, audit,
            fetcher, events, verifier, states, scheduler);
    private String raw;

    @BeforeEach
    void setUp() throws Exception {
        raw = AgentCardFetcherTest.fixture("card-market-data.json");
        when(registrar.register(anyString(), any())).thenReturn(1);
        when(agents.getA2aAgentByUrl(anyString())).thenReturn(Optional.empty());
        when(agents.getA2aAgent(anyString())).thenReturn(Optional.empty());
        when(agents.registerA2aEndpoint(anyString(), anyString())).thenReturn(
                GatewayAgentEntity.builder().id(AGENT_ID).agentName("market-data").wsTenantName(TENANT).build());
        when(verifier.verify(anyString())).thenReturn(CardSignature.unsigned());
        when(verifier.verify(any(ObjectNode.class), any(Boolean.class))).thenReturn(CardSignature.unsigned());
    }

    @AfterEach
    void tearDown() {
        if (TransactionSynchronizationManager.isSynchronizationActive()) {
            TransactionSynchronizationManager.clearSynchronization();
        }
        TenantContext.clear();
    }

    @Test
    void aFailedStartupReadIsTriedAgainWithGrowingWaitsUntilItWorks() {
        when(fetcher.fetch(URL)).thenThrow(down()).thenThrow(down()).thenReturn(fetched(raw));

        service.activate(TENANT, AGENT_ID.toString(), "market-data", URL);

        AgentCardStates.CardState waiting = states.of("market-data").orElseThrow();
        assertThat(waiting.state()).isEqualTo(AgentCardStates.State.WAITING);
        assertThat(waiting.failures()).isEqualTo(1);
        assertThat(waiting.nextTryAt()).isNotNull();
        assertThat(waiting.problem()).isEqualTo(AgentCardFetcher.UNREACHABLE);
        assertThat(scheduler.waiting()).singleElement().extracting(t -> t.delayMs).isEqualTo(5_000L);
        assertThat(directory.resolve("market-data")).contains(URL);
        verify(registrar, never()).register(anyString(), any());

        assertThat(scheduler.runNext()).isTrue();
        assertThat(states.of("market-data").orElseThrow().failures()).isEqualTo(2);
        assertThat(scheduler.waiting()).singleElement().extracting(t -> t.delayMs).isEqualTo(10_000L);

        assertThat(scheduler.runNext()).isTrue();
        AgentCardStates.CardState read = states.of("market-data").orElseThrow();
        assertThat(read.state()).isEqualTo(AgentCardStates.State.READ);
        assertThat(read.skills()).isEqualTo(1);
        assertThat(read.nextTryAt()).isNull();
        assertThat(scheduler.waiting()).isEmpty();
        verify(registrar).register(eq("market-data"), any());

        assertThat(all(CapabilitySyncEvent.class)).extracting(CapabilitySyncEvent::trigger).containsExactly(
                CapabilitySyncEvent.Trigger.STARTUP, CapabilitySyncEvent.Trigger.RETRY,
                CapabilitySyncEvent.Trigger.RETRY);
        assertThat(all(CapabilitySyncEvent.class).get(2).outcomes().get("SKILL"))
                .isEqualTo(ListingOutcome.completed(1));
        assertThat(all(CapabilitySyncEvent.class)).allMatch(e -> TENANT.equals(e.tenant()));
        assertThat(all(CapabilityRegistryChangedEvent.class)).singleElement()
                .extracting(CapabilityRegistryChangedEvent::getReason).isEqualTo(A2aAgentIngestionService.CARD_READ);
        assertThat(TenantContext.get()).as("the retry put back the thread's tenant").isNull();
    }

    @Test
    void aRetryForAnAgentRemovedOrMovedMeanwhileIsDropped() {
        when(fetcher.fetch(anyString())).thenThrow(down());
        service.activate(TENANT, AGENT_ID.toString(), "market-data", URL);
        directory.remove("market-data");
        assertThat(scheduler.runNext()).isTrue();
        verify(fetcher, times(1)).fetch(anyString());

        service.activate(TENANT, AGENT_ID.toString(), "market-data", URL);
        directory.register("market-data", "http://elsewhere");
        assertThat(scheduler.runNext()).isTrue();
        verify(fetcher, times(2)).fetch(anyString());
    }

    @Test
    void removingAnAgentStopsItsRetriesAndForgetsItsCard() {
        TenantContext.set(TENANT);
        when(fetcher.fetch(URL)).thenThrow(down());
        when(agents.getA2aAgent("market-data")).thenReturn(Optional.of(
                GatewayAgentEntity.builder().id(AGENT_ID).agentName("market-data").wsTenantName(TENANT).build()));
        service.activate(TENANT, AGENT_ID.toString(), "market-data", URL);
        assertThat(scheduler.waiting()).hasSize(1);

        service.remove("market-data");

        assertThat(scheduler.waiting()).isEmpty();
        assertThat(states.of("market-data")).isEmpty();
        assertThat(all(CapabilityOwnerRemovedEvent.class)).singleElement()
                .extracting(CapabilityOwnerRemovedEvent::trigger).isEqualTo(CapabilitySyncEvent.Trigger.ADMIN_REMOVE);
    }

    @Test
    void aFailedReReadKeepsTheSkillsOfTheLastGoodRead() {
        when(fetcher.fetch(URL)).thenReturn(fetched(raw)).thenThrow(down());
        assertThat(service.refresh(TENANT, "id", "market-data", URL, CapabilitySyncEvent.Trigger.STARTUP).kind())
                .isEqualTo(A2aAgentIngestionService.CardOutcome.Kind.READ);

        A2aAgentIngestionService.CardOutcome again = service.refresh(TENANT, "id", "market-data", URL,
                CapabilitySyncEvent.Trigger.CHECK_AGAIN);

        assertThat(again.kind()).isEqualTo(A2aAgentIngestionService.CardOutcome.Kind.FAILED);
        assertThat(again.problem()).isEqualTo(AgentCardFetcher.UNREACHABLE);
        verify(registrar, never()).deregister(anyString());
        AgentCardStates.CardState state = states.of("market-data").orElseThrow();
        assertThat(state.state()).isEqualTo(AgentCardStates.State.WAITING);
        assertThat(state.lastReadAt()).as("the last good read is kept").isNotNull();
        assertThat(all(CapabilitySyncEvent.class).get(1).trigger()).isEqualTo(CapabilitySyncEvent.Trigger.CHECK_AGAIN);
        assertThat(all(CapabilitySyncEvent.class).get(1).items()).isEmpty();
        assertThat(scheduler.waiting()).hasSize(1);
    }

    @Test
    void aBadSignatureBlocksTheSkillsAndKeepsWhatWasKept() {
        CardSignature bad = new CardSignature(CardSignature.Status.BAD, "The card doesn't match its signature.",
                "k1", "ES256", List.of());
        when(fetcher.fetch(URL)).thenReturn(fetched(raw));
        when(verifier.verify(raw)).thenReturn(CardSignature.unsigned()).thenReturn(bad);
        service.refresh(TENANT, "id", "market-data", URL, CapabilitySyncEvent.Trigger.STARTUP);
        published.clear();

        A2aAgentIngestionService.CardOutcome outcome = service.refresh(TENANT, "id", "market-data", URL,
                CapabilitySyncEvent.Trigger.NIGHTLY);

        assertThat(outcome.kind()).isEqualTo(A2aAgentIngestionService.CardOutcome.Kind.REJECTED);
        verify(registrar).deregister("market-data");
        verify(registrar, times(1)).register(anyString(), any());
        CapabilitySyncEvent sync = only(CapabilitySyncEvent.class);
        assertThat(sync.trigger()).isEqualTo(CapabilitySyncEvent.Trigger.NIGHTLY);
        assertThat(sync.outcomes().values()).allMatch(o -> o.status() == ListingOutcome.Status.REJECTED);
        assertThat(sync.outcomes().values()).noneMatch(ListingOutcome::isComplete);
        assertThat(sync.items()).isEmpty();
        assertThat(sync.signatureStatus()).isEqualTo("BAD");
        assertThat(sync.notes()).contains("The card doesn't match its signature.");
        assertThat(sync.declaredVersion()).isEqualTo("0.3.0");
        assertThat(states.of("market-data").orElseThrow().state()).isEqualTo(AgentCardStates.State.REJECTED);
        assertThat(only(CapabilityRegistryChangedEvent.class).getReason())
                .isEqualTo(A2aAgentIngestionService.CARD_REJECTED);
        assertThat(scheduler.waiting()).as("a bad card isn't retried; the nightly check reads it again").isEmpty();
    }

    @Test
    void aVerifiedCardPinsItsSignersInEachSkill() throws Exception {
        CardSignature verified = new CardSignature(CardSignature.Status.VERIFIED, "Signed with key 'k1'.", "k1",
                "ES256", List.of("thumb-1"));
        when(fetcher.fetch(URL)).thenReturn(fetched(raw));
        when(verifier.verify(raw)).thenReturn(verified);

        service.refresh(TENANT, "id", "market-data", URL, CapabilitySyncEvent.Trigger.STARTUP);

        CapabilitySyncEvent sync = only(CapabilitySyncEvent.class);
        assertThat(sync.signatureStatus()).isEqualTo("VERIFIED");
        DeclaredCapability card = sync.items().get(0);
        assertThat(card.recorded().get("signatureStatus").asText()).isEqualTo("VERIFIED");
        assertThat(card.recorded().get("signedBy").get(0).asText()).isEqualTo("thumb-1");
        DeclaredCapability skill = sync.items().get(1);
        assertThat(skill.definition().get("signedBy").get(0).asText()).isEqualTo("thumb-1");

        DeclaredCapability unsignedSkill = A2aDefinitions.of("market-data", A2aDefinitions.read(raw)).items().get(1);
        assertThat(unsignedSkill.definition().has("signedBy")).isFalse();
        assertThat(skill.pin()).as("a signer changes the skill's version").isNotEqualTo(unsignedSkill.pin());
        assertThat(A2aDefinitions.of("market-data", A2aDefinitions.read(raw), CardSignature.unsigned()).items().get(1)
                .pin()).as("an unsigned card's pins are as before").isEqualTo(unsignedSkill.pin());
    }

    @Test
    void anAdminAddOfAnAgentThatCantBeReadYetIsSavedAndTriedAgainOnceSaved() {
        TenantContext.set(TENANT);
        when(fetcher.fetch(URL)).thenThrow(down()).thenReturn(fetched(raw));
        TransactionSynchronizationManager.initSynchronization();

        A2aAgentIngestionService.IngestResult result = service.ingest("market-data", URL);

        assertThat(result.cardRead()).isFalse();
        assertThat(result.problem()).isEqualTo(AgentCardFetcher.UNREACHABLE);
        verify(agents).registerA2aEndpoint("market-data", URL);
        verify(registrar, never()).deregister(anyString());
        assertThat(scheduler.waiting()).as("nothing is tried before the add is saved").isEmpty();
        commit();
        assertThat(scheduler.waiting()).hasSize(1);
        assertThat(states.of("market-data").orElseThrow().nextTryAt()).isNotNull();

        assertThat(scheduler.runNext()).isTrue();
        assertThat(states.of("market-data").orElseThrow().state()).isEqualTo(AgentCardStates.State.READ);
        assertThat(all(CapabilitySyncEvent.class)).extracting(CapabilitySyncEvent::trigger).containsExactly(
                CapabilitySyncEvent.Trigger.ADMIN_ADD, CapabilitySyncEvent.Trigger.RETRY);
        assertThat(all(CapabilitySyncEvent.class).get(1).tenant()).isEqualTo(TENANT);
    }

    @Test
    void aFailedAdminReAddKeepsTheSkillsOfTheLastGoodRead() {
        TenantContext.set(TENANT);
        when(fetcher.fetch(URL)).thenReturn(fetched(raw)).thenThrow(down());
        assertThat(service.ingest("market-data", URL).skillsRegistered()).isEqualTo(1);

        A2aAgentIngestionService.IngestResult again = service.ingest("market-data", URL);

        assertThat(again.cardRead()).isFalse();
        verify(registrar, never()).deregister(anyString());
        assertThat(states.of("market-data").orElseThrow().lastReadAt()).isNotNull();
        assertThat(states.of("market-data").orElseThrow().skills()).isEqualTo(1);
    }

    @Test
    void anAdminAddOrImportOfABadlySignedCardIsSavedWithItsSkillsBlocked() throws Exception {
        TenantContext.set(TENANT);
        CardSignature bad = new CardSignature(CardSignature.Status.BAD, "Bad.", "k1", "ES256", List.of());
        when(fetcher.fetch(URL)).thenReturn(fetched(raw));
        when(verifier.verify(raw)).thenReturn(bad);

        A2aAgentIngestionService.IngestResult added = service.ingest("market-data", URL);

        assertThat(added.skillsRegistered()).isZero();
        assertThat(added.problem()).isEqualTo("Bad.");
        assertThat(added.signature().status()).isEqualTo(CardSignature.Status.BAD);
        verify(registrar, never()).register(anyString(), any());
        verify(registrar).deregister("market-data");
        verify(agents).registerA2aEndpoint("market-data", URL);
        assertThat(states.of("market-data").orElseThrow().state()).isEqualTo(AgentCardStates.State.REJECTED);

        ObjectNode posted = A2aDefinitions.read(raw);
        when(verifier.verify(any(ObjectNode.class), eq(false))).thenReturn(bad);
        A2aAgentIngestionService.IngestResult imported = service.ingestFromCard("market-data", URL,
                AgentCardFetcher.parse(raw), new A2aAgentIngestionService.PostedCard(posted, false));
        assertThat(imported.skillsRegistered()).isZero();
        assertThat(imported.signature().status()).isEqualTo(CardSignature.Status.BAD);
        assertThat(all(CapabilitySyncEvent.class)).extracting(CapabilitySyncEvent::trigger).containsExactly(
                CapabilitySyncEvent.Trigger.ADMIN_ADD, CapabilitySyncEvent.Trigger.ADMIN_IMPORT);
        assertThat(all(CapabilitySyncEvent.class)).allMatch(e -> "BAD".equals(e.signatureStatus()));
    }

    @Test
    void anImportedCardIsCheckedAsPosted() throws Exception {
        TenantContext.set(TENANT);
        ObjectNode posted = A2aDefinitions.read(raw);
        CardSignature unverifiable = CardSignature.unverifiable("Older form.", "k1", "ES256");
        when(verifier.verify(posted, false)).thenReturn(unverifiable);

        A2aAgentIngestionService.IngestResult result = service.ingestFromCard("market-data", URL,
                AgentCardFetcher.parse(raw), new A2aAgentIngestionService.PostedCard(posted, false));

        assertThat(result.skillsRegistered()).isEqualTo(1);
        assertThat(result.signature()).isEqualTo(unverifiable);
        CapabilitySyncEvent sync = only(CapabilitySyncEvent.class);
        assertThat(sync.signatureStatus()).isEqualTo("UNVERIFIABLE");
        assertThat(sync.notes()).contains("Older form.");
    }

    @Test
    void readsOfOneAgentNeverOverlap() throws Exception {
        CountDownLatch inFirst = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        AtomicInteger inside = new AtomicInteger();
        AtomicInteger most = new AtomicInteger();
        when(fetcher.fetch(URL)).thenAnswer(inv -> {
            int now = inside.incrementAndGet();
            most.accumulateAndGet(now, Math::max);
            inFirst.countDown();
            release.await(5, TimeUnit.SECONDS);
            inside.decrementAndGet();
            return fetched(raw);
        });
        Thread a = new Thread(() -> service.refresh(TENANT, "id", "market-data", URL,
                CapabilitySyncEvent.Trigger.CHECK_AGAIN));
        Thread b = new Thread(() -> service.refresh(TENANT, "id", "market-data", URL,
                CapabilitySyncEvent.Trigger.NIGHTLY));
        a.start();
        assertThat(inFirst.await(5, TimeUnit.SECONDS)).isTrue();
        b.start();
        Thread.sleep(200);
        release.countDown();
        a.join(5000);
        b.join(5000);
        assertThat(most).hasValue(1);
        verify(fetcher, times(2)).fetch(URL);
    }

    @Test
    void aReadRunsUnderItsAgentsTenantAndPutsTheThreadBack() {
        AtomicReference<String> during = new AtomicReference<>();
        when(fetcher.fetch(URL)).thenReturn(fetched(raw));
        doAnswer(inv -> {
            during.set(TenantContext.get());
            return 1;
        }).when(registrar).register(anyString(), any());
        TenantContext.set("someone-else");

        service.refresh(TENANT, "id", "market-data", URL, CapabilitySyncEvent.Trigger.RETRY);

        assertThat(during.get()).isEqualTo(TENANT);
        assertThat(TenantContext.get()).isEqualTo("someone-else");
    }

    @Test
    void aCardThatCantBeRegisteredIsTriedAgain() {
        when(fetcher.fetch(URL)).thenReturn(fetched(raw));
        when(registrar.register(anyString(), any())).thenThrow(new IllegalStateException("registry busy"));

        A2aAgentIngestionService.CardOutcome outcome = service.refresh(TENANT, "id", "market-data", URL,
                CapabilitySyncEvent.Trigger.STARTUP);

        assertThat(outcome.kind()).isEqualTo(A2aAgentIngestionService.CardOutcome.Kind.FAILED);
        assertThat(outcome.problem()).isEqualTo(A2aAgentIngestionService.NOT_REGISTERED);
        assertThat(scheduler.waiting()).hasSize(1);
        assertThat(all(CapabilitySyncEvent.class)).isEmpty();
    }

    @Test
    void aListenerThatFailsNeverFailsTheRead() {
        ApplicationEventPublisher fragile = event -> {
            throw new IllegalStateException("listener broke");
        };
        A2aAgentIngestionService s = A2aIngestionForTests.service(directory, registrar, agents, audit, fetcher,
                fragile, verifier, states, scheduler);
        when(fetcher.fetch(URL)).thenReturn(fetched(raw));
        assertThat(s.refresh(TENANT, "id", "market-data", URL, CapabilitySyncEvent.Trigger.STARTUP).kind())
                .isEqualTo(A2aAgentIngestionService.CardOutcome.Kind.READ);
    }

    // ---------------------------------------------------------------------------------------------------------------

    private static AgentCardFetcher.CardFetchException down() {
        return new AgentCardFetcher.CardFetchException(AgentCardFetcher.Failure.FETCH_FAILED,
                AgentCardFetcher.UNREACHABLE);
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
        List<T> list = all(type);
        assertThat(list).hasSize(1);
        return list.get(0);
    }
}
