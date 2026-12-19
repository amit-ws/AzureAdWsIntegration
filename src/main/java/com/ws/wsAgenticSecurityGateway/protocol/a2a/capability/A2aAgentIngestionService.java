package com.ws.wsAgenticSecurityGateway.protocol.a2a.capability;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayAgentEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.AfterCommit;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.CapabilityOwnerRemovedEvent;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.CapabilityRegistryChangedEvent;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.CapabilitySyncEvent;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.ListingOutcome;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.ListingSequence;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.DeclaredCapability;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.EndpointFingerprint;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.Projection;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.capability.pin.A2aDefinitions;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.outbound.A2aAgentDirectory;
import jakarta.annotation.PreDestroy;
import lombok.extern.slf4j.Slf4j;
import org.a2aproject.sdk.spec.AgentCard;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Ingests downstream A2A agents into the gateway. After the Unified Agent Model (#2) an A2A agent IS a
 * canonical {@code gateway_agent} (flagged {@code speaks_a2a} with its base URL) — there is no separate A2A
 * table — so ingestion registers the agent's skills + endpoint and records the A2A facet on the canonical
 * agent via {@link AgentRegistryService}.
 *
 * <p>Entry points:
 * <ul>
 *   <li>{@link #ingest} — the admin path: fetch the card, register skills + endpoint, and record the canonical
 *       A2A facet so the gateway remembers it. An agent whose card can't be read yet is still added, and its card is
 *       read again by itself until it arrives (engine plan Step 40).</li>
 *   <li>{@link #activate} — the reconcile path an {@code AgentSource} drives at startup: register skills +
 *       endpoint from the agent's <em>current</em> card without persisting (the source owns the inventory).</li>
 *   <li>{@link #refresh} — reads a known agent's card again (at startup, by itself after a failed read, in the nightly
 *       check, and when an admin asks to check again) and takes what it says.</li>
 * </ul>
 *
 * <p><b>Signatures (Step 40).</b> Every card read or posted is checked by {@link AgentCardSignatureVerifier}. A card
 * whose signature is bad isn't taken: its skills are blocked (taken out of the registry) and its listing is kept as
 * rejected, so what was last kept stays as it was. Any other outcome registers the skills; a verified card's skills
 * carry its signers in their versions.
 *
 * <p><b>Reading again (Step 40).</b> A read that fails, at startup, on an admin's add, in the nightly check or on Check
 * again, is tried again by itself with growing waits ({@link AgentCardRetrier}) until a read works or the agent is
 * removed. Skills from an earlier good read stay meanwhile. Where each card stands is kept in {@link AgentCardStates}.
 * Reads of one agent never overlap.
 *
 * <p>Cards are read by {@link AgentCardFetcher}, within its bounds. After a card is registered, what it declares is
 * published with a fingerprint per item (engine M2, plan step 28), in a try of its own, so a fingerprinting problem
 * never changes or fails a registration. A read that fails is published too, with the reason and no items, so nothing
 * is marked as gone. Each read that changes the registry tells its listeners, so agents' skill access follows at once.
 */
@Service
@Slf4j
public class A2aAgentIngestionService {

    static final String PROTOCOL = "A2A";
    static final String CARD = "CARD";
    static final String SKILL = "SKILL";
    public static final String ADDED = "A2A_AGENT_ADDED";
    public static final String IMPORTED = "A2A_AGENT_IMPORTED";
    public static final String REMOVED = "A2A_AGENT_REMOVED";
    public static final String CARD_READ = "A2A_AGENT_CARD_READ";
    public static final String CARD_REJECTED = "A2A_AGENT_CARD_REJECTED";
    static final String NAMES_REPEATED = "The card lists a name twice, so it wasn't fingerprinted.";
    static final String SAME_NAME_ELSEWHERE = "Another tenant has an agent with the same name. The gateway serves the "
            + "skills of whichever was registered last, so the two may not stay apart.";
    static final String NOT_REGISTERED = "The card was read, but its skills couldn't be taken.";

    private final A2aAgentDirectory directory;
    private final A2aCapabilityRegistrar registrar;
    private final AgentRegistryService agentRegistryService;
    private final GatewayAuditService auditService;
    private final AgentCardFetcher fetcher;
    private final ApplicationEventPublisher events;
    private final AgentCardSignatureVerifier verifier;
    private final AgentCardStates states;
    private final AgentCardRetrier retrier;
    private final Map<String, ReentrantLock> locks = new ConcurrentHashMap<>();

    @Autowired
    public A2aAgentIngestionService(A2aAgentDirectory directory,
                                    A2aCapabilityRegistrar registrar,
                                    AgentRegistryService agentRegistryService,
                                    GatewayAuditService auditService,
                                    AgentCardFetcher fetcher,
                                    ApplicationEventPublisher events,
                                    AgentCardSignatureVerifier verifier,
                                    AgentCardStates states,
                                    @Value("${ws.gateway.a2a.card-retry.first-wait-seconds:5}") long firstWaitSeconds,
                                    @Value("${ws.gateway.a2a.card-retry.most-wait-seconds:300}") long mostWaitSeconds) {
        this(directory, registrar, agentRegistryService, auditService, fetcher, events, verifier, states,
                AgentCardRetrier.onOwnThread(Duration.ofSeconds(firstWaitSeconds),
                        Duration.ofSeconds(mostWaitSeconds)));
    }

    A2aAgentIngestionService(A2aAgentDirectory directory, A2aCapabilityRegistrar registrar,
                             AgentRegistryService agentRegistryService, GatewayAuditService auditService,
                             AgentCardFetcher fetcher, ApplicationEventPublisher events,
                             AgentCardSignatureVerifier verifier, AgentCardStates states, AgentCardRetrier retrier) {
        this.directory = directory;
        this.registrar = registrar;
        this.agentRegistryService = agentRegistryService;
        this.auditService = auditService;
        this.fetcher = fetcher;
        this.events = events;
        this.verifier = verifier;
        this.states = states;
        this.retrier = retrier;
        retrier.reader(this::retry);
    }

    @PreDestroy
    void stop() {
        retrier.shutdown();
    }

    /**
     * Ingest (or refresh) a downstream agent: fetch its Agent Card, register its skills + endpoint, record it. An agent
     * whose card can't be read yet is added all the same (its endpoint recorded, no skills) and read again by itself
     * until its card arrives; one whose card has a bad signature is added with its skills blocked. The result says so.
     */
    @Transactional
    public IngestResult ingest(String agentName, String baseUrl) {
        if (agentName == null || agentName.isBlank() || baseUrl == null || baseUrl.isBlank()) {
            throw new IllegalArgumentException("agentName and baseUrl are required");
        }
        String tenant = TenantContext.get();
        rejectUrlOfAnother(agentName, baseUrl);
        ReentrantLock lock = lockFor(agentName);
        lock.lock();
        try {
            AgentCardFetcher.Fetched fetched;
            try {
                fetched = fetcher.fetch(baseUrl);
            } catch (AgentCardFetcher.CardFetchException e) {
                long sequence = ListingSequence.next();
                Instant now = Instant.now();
                Registered saved = save(agentName, baseUrl, null, false);
                log.warn("A2A agent '{}' added, but its card at {} couldn't be read yet: {} (the gateway keeps trying)",
                        agentName, baseUrl, e.getMessage());
                publishFailed(tenant, saved.agentId(), agentName, CapabilitySyncEvent.Trigger.ADMIN_ADD, sequence, e);
                states.failed(tenant, agentName, e.getMessage(), now, null);
                afterCommit(() -> scheduleRetry(tenant, saved.agentId(), agentName, baseUrl));
                AfterCommit.publish(events, new CapabilityRegistryChangedEvent(ADDED, agentName));
                return new IngestResult(agentName, null, 0, false, e.getMessage(), null);
            }
            long sequence = ListingSequence.next();
            Instant listedAt = Instant.now();
            CardSignature signature = verifier.verify(fetched.raw());
            if (signature.blocks()) {
                Registered saved = save(agentName, baseUrl, null, true);
                rejected(tenant, saved.agentId(), agentName, CapabilitySyncEvent.Trigger.ADMIN_ADD, sequence,
                        listedAt, signature, declaredVersionOf(fetched.raw()));
                AfterCommit.publish(events, new CapabilityRegistryChangedEvent(ADDED, agentName));
                return new IngestResult(agentName, fetched.card().name(), 0, true, signature.reason(), signature);
            }
            Registered registered = register(agentName, baseUrl, fetched.card());
            retrier.stop(agentName);
            states.read(tenant, agentName, signature, registered.result().skillsRegistered(), listedAt);
            publishFetched(tenant, registered.agentId(), agentName, baseUrl, CapabilitySyncEvent.Trigger.ADMIN_ADD,
                    sequence, listedAt, fetched.raw(), signature);
            AfterCommit.publish(events, new CapabilityRegistryChangedEvent(ADDED, agentName));
            return registered.result().withSignature(signature);
        } finally {
            lock.unlock();
        }
    }

    /**
     * Register a downstream agent from an Agent Card supplied directly (admin JSON upload) rather than fetched
     * from the agent's URL — the card's skills are registered as-is. Used by the bulk/single import endpoint.
     * What it declares is fingerprinted from the card as posted, before any default was filled in, and its signature
     * is checked over the card as posted: a bad one adds the agent with its skills blocked.
     */
    @Transactional
    public IngestResult ingestFromCard(String agentName, String baseUrl, AgentCard card, PostedCard posted) {
        if (agentName == null || agentName.isBlank() || baseUrl == null || baseUrl.isBlank()) {
            throw new IllegalArgumentException("agentName and baseUrl are required");
        }
        if (card == null) {
            throw new IllegalArgumentException("agent card is required");
        }
        String tenant = TenantContext.get();
        rejectUrlOfAnother(agentName, baseUrl);
        ReentrantLock lock = lockFor(agentName);
        lock.lock();
        try {
            long sequence = ListingSequence.next();
            Instant listedAt = Instant.now();
            CardSignature signature = posted == null || posted.asPosted() == null ? CardSignature.unsigned()
                    : verifier.verify(posted.asPosted(), posted.namesRepeated());
            if (signature.blocks()) {
                Registered saved = save(agentName, baseUrl, null, true);
                rejected(tenant, saved.agentId(), agentName, CapabilitySyncEvent.Trigger.ADMIN_IMPORT, sequence,
                        listedAt, signature, posted.asPosted() == null ? null : declaredVersion(posted.asPosted()));
                AfterCommit.publish(events, new CapabilityRegistryChangedEvent(IMPORTED, agentName));
                return new IngestResult(agentName, card.name(), 0, true, signature.reason(), signature);
            }
            Registered registered = register(agentName, baseUrl, card);
            retrier.stop(agentName);
            states.read(tenant, agentName, signature, registered.result().skillsRegistered(), listedAt);
            if (posted != null) {
                publishCard(tenant, registered.agentId(), agentName, baseUrl, CapabilitySyncEvent.Trigger.ADMIN_IMPORT,
                        sequence, listedAt, posted.namesRepeated() ? null : posted.asPosted(), signature);
            }
            AfterCommit.publish(events, new CapabilityRegistryChangedEvent(IMPORTED, agentName));
            return registered.result().withSignature(signature);
        } finally {
            lock.unlock();
        }
    }

    /** A base URL already registered to a <em>different</em> agent is refused. */
    private void rejectUrlOfAnother(String agentName, String baseUrl) {
        agentRegistryService.getA2aAgentByUrl(baseUrl).ifPresent(existing -> {
            if (!existing.getAgentName().equals(agentName)) {
                throw new IllegalArgumentException("Base URL '" + baseUrl + "' is already registered to agent '"
                        + existing.getAgentName() + "'.");
            }
        });
    }

    /**
     * Shared registration path: register the card's skills + the A2A endpoint on the canonical agent, and audit the
     * agent registration (distinct from the per-skill capability events) noting whether the agent was newly onboarded
     * or re-ingested.
     */
    private Registered register(String agentName, String baseUrl, AgentCard card) {
        return save(agentName, baseUrl, card, false);
    }

    /**
     * Records the agent and its endpoint. With a card, registers its skills; without one, takes them away when
     * {@code takeSkillsAway} (a bad signature) and otherwise leaves any an earlier read gave (a failed read).
     */
    private Registered save(String agentName, String baseUrl, AgentCard card, boolean takeSkillsAway) {
        boolean newlyRegistered = agentRegistryService.getA2aAgent(agentName).isEmpty();
        directory.register(agentName, baseUrl);
        int skills = 0;
        if (card != null) {
            skills = registrar.register(agentName, card);
        } else if (takeSkillsAway) {
            registrar.deregister(agentName);
        }
        // Record the A2A facet on the canonical agent (gateway_agent) — the single source of truth (#2).
        GatewayAgentEntity agent = agentRegistryService.registerA2aEndpoint(agentName, baseUrl);
        String cardName = card == null ? null : card.name();
        auditService.auditAgentRegistered(agentName, baseUrl, cardName, skills, newlyRegistered);

        log.info("A2A agent {}: name='{}', card='{}', skills={}, url={}",
                newlyRegistered ? "registered" : "re-ingested", agentName, cardName, skills, baseUrl);
        String agentId = agent == null || agent.getId() == null ? null : agent.getId().toString();
        return new Registered(new IngestResult(agentName, cardName, skills), agentId);
    }

    /**
     * Remove a downstream agent: drop its skills, endpoint, and canonical A2A facet, and stop reading its card again.
     * What the agent declared is marked removed once the removal is saved; an agent the tenant didn't have marks
     * nothing.
     */
    @Transactional
    public void remove(String agentName) {
        String tenant = TenantContext.get();
        boolean known = agentRegistryService.getA2aAgent(agentName).isPresent();
        ReentrantLock lock = lockFor(agentName);
        lock.lock();
        try {
            retrier.stop(agentName);
            states.forget(agentName);
            directory.remove(agentName);
            registrar.deregister(agentName);
            agentRegistryService.clearA2aEndpoint(agentName);
        } finally {
            lock.unlock();
        }
        if (known) {
            try {
                events.publishEvent(new CapabilityOwnerRemovedEvent(tenant, PROTOCOL, agentName,
                        ListingSequence.next(), Instant.now()));
            } catch (RuntimeException e) {
                log.warn("Agent '{}' was removed, but what it declared couldn't be marked removed: {}", agentName,
                        e.getMessage());
            }
        }
        AfterCommit.publish(events, new CapabilityRegistryChangedEvent(REMOVED, agentName));
        log.info("A2A agent removed: '{}'", agentName);
    }

    /**
     * Takes an agent out of this gateway's directory and registry, and stops reading its card, without touching what
     * is saved: for an agent whose settings are already gone (the nightly check). Its records are marked removed by
     * the caller.
     */
    public void deactivate(String agentName) {
        ReentrantLock lock = lockFor(agentName);
        lock.lock();
        try {
            retrier.stop(agentName);
            states.forget(agentName);
            directory.remove(agentName);
            registrar.deregister(agentName);
        } finally {
            lock.unlock();
        }
        publishRegistryChanged(REMOVED, agentName);
    }

    /**
     * Best-effort fetch of an agent's current Agent Card — empty if the agent is unreachable or the card
     * cannot be parsed. Used by the admin detail/health reads, where a down agent is a reported state.
     * Publishes nothing.
     */
    public Optional<AgentCard> tryFetchCard(String baseUrl) {
        return readCard(baseUrl).card();
    }

    /** Like {@link #tryFetchCard}, with the plain reason when the card couldn't be had. Publishes nothing. */
    public CardRead readCard(String baseUrl) {
        try {
            return new CardRead(Optional.of(fetcher.fetch(baseUrl).card()), null);
        } catch (AgentCardFetcher.CardFetchException e) {
            log.debug("A2A card fetch failed for {}: {}", baseUrl, e.getMessage());
            return new CardRead(Optional.empty(), e.getMessage());
        } catch (Exception e) {
            log.debug("A2A card fetch failed for {}: {}", baseUrl, e.getMessage());
            return new CardRead(Optional.empty(), AgentCardFetcher.UNREADABLE);
        }
    }

    /** Where the agent's card stands in this gateway, if it was ever read or tried. */
    public Optional<AgentCardStates.CardState> cardState(String agentName) {
        return states.of(agentName);
    }

    /**
     * Activate a downstream agent <em>without persisting</em> it: register its endpoint in the directory and
     * its skills as capabilities from its <em>current</em> Agent Card. This is the reconcile path an
     * {@code AgentSource} drives — the source owns the inventory. A card that cannot be fetched (agent
     * temporarily down) does not fail activation: the endpoint stays registered, the failed read is published with its
     * reason (which marks nothing as gone), and the card is read again by itself until it arrives.
     */
    public void activate(String tenant, String agentId, String agentName, String baseUrl) {
        refresh(tenant, agentId, agentName, baseUrl, CapabilitySyncEvent.Trigger.STARTUP);
    }

    /**
     * Reads a known agent's card now and takes what it says: its skills when the card is good (verified, unsigned or
     * unverifiable), none when its signature is bad. A read that fails keeps any skills an earlier read gave and is
     * tried again by itself with growing waits. Published under {@code trigger}. Reads of one agent never overlap.
     * Never throws for a card problem.
     */
    public CardOutcome refresh(String tenant, String agentId, String agentName, String baseUrl,
                               CapabilitySyncEvent.Trigger trigger) {
        if (agentName == null || agentName.isBlank() || baseUrl == null || baseUrl.isBlank()) {
            throw new IllegalArgumentException("agentName and baseUrl are required");
        }
        ReentrantLock lock = lockFor(agentName);
        lock.lock();
        try (OnThread ignored = OnThread.tenant(tenant)) {
            return refreshLocked(tenant, agentId, agentName, baseUrl, trigger);
        } finally {
            lock.unlock();
        }
    }

    private CardOutcome refreshLocked(String tenant, String agentId, String agentName, String baseUrl,
                                      CapabilitySyncEvent.Trigger trigger) {
        directory.register(agentName, baseUrl);
        AgentCardFetcher.Fetched fetched;
        try {
            fetched = fetcher.fetch(baseUrl);
        } catch (AgentCardFetcher.CardFetchException e) {
            long sequence = ListingSequence.next();
            log.warn("A2A agent '{}': could not read its card at {} — {} (endpoint kept registered; the gateway "
                    + "tries again)", agentName, baseUrl, e.getMessage());
            publishFailed(tenant, agentId, agentName, trigger, sequence, e);
            failedAndRetry(tenant, agentId, agentName, baseUrl, e.getMessage());
            return new CardOutcome(CardOutcome.Kind.FAILED, e.getMessage(), null, 0);
        }
        long sequence = ListingSequence.next();
        Instant listedAt = Instant.now();
        CardSignature signature = verifier.verify(fetched.raw());
        if (signature.blocks()) {
            registrar.deregister(agentName);
            rejected(tenant, agentId, agentName, trigger, sequence, listedAt, signature,
                    declaredVersionOf(fetched.raw()));
            publishRegistryChanged(CARD_REJECTED, agentName);
            return new CardOutcome(CardOutcome.Kind.REJECTED, signature.reason(), signature, 0);
        }
        int skills;
        try {
            skills = registrar.register(agentName, fetched.card());
        } catch (Exception e) {
            log.warn("A2A agent '{}': its card at {} was read, but its skills couldn't be registered — {} (endpoint "
                    + "kept registered; the gateway tries again)", agentName, baseUrl, e.getMessage());
            failedAndRetry(tenant, agentId, agentName, baseUrl, NOT_REGISTERED);
            return new CardOutcome(CardOutcome.Kind.FAILED, NOT_REGISTERED, signature, 0);
        }
        retrier.stop(agentName);
        states.read(tenant, agentName, signature, skills, listedAt);
        log.info("A2A agent card read ({}): name='{}', card='{}', skills={}, signature={}", trigger, agentName,
                fetched.card().name(), skills, signature.status());
        publishFetched(tenant, agentId, agentName, baseUrl, trigger, sequence, listedAt, fetched.raw(), signature);
        publishRegistryChanged(CARD_READ, agentName);
        return new CardOutcome(CardOutcome.Kind.READ, null, signature, skills);
    }

    /** One try the retrier scheduled: skipped when the agent was removed or moved meanwhile. */
    void retry(AgentCardRetrier.Target target) {
        Optional<String> now = directory.resolve(target.agentName());
        if (now.isEmpty() || !now.get().equals(target.baseUrl())) {
            log.debug("A2A agent '{}' was removed or moved; its scheduled read is dropped", target.agentName());
            return;
        }
        refresh(target.tenant(), target.agentId(), target.agentName(), target.baseUrl(),
                CapabilitySyncEvent.Trigger.RETRY);
    }

    private void failedAndRetry(String tenant, String agentId, String agentName, String baseUrl, String problem) {
        states.failed(tenant, agentName, problem, Instant.now(), null);
        scheduleRetry(tenant, agentId, agentName, baseUrl);
    }

    private void scheduleRetry(String tenant, String agentId, String agentName, String baseUrl) {
        AgentCardStates.CardState state = states.of(agentName).orElse(null);
        if (state == null || state.state() != AgentCardStates.State.WAITING) {
            return; // read or removed meanwhile
        }
        Instant next = retrier.schedule(new AgentCardRetrier.Target(tenant, agentId, agentName, baseUrl),
                Math.max(1, state.failures()), Instant.now());
        states.nextTry(agentName, next);
    }

    /** The card failed its signature check: its skills are blocked and its listing kept as rejected. */
    private void rejected(String tenant, String agentId, String agentName, CapabilitySyncEvent.Trigger trigger,
                          long sequence, Instant listedAt, CardSignature signature, String declaredVersion) {
        retrier.stop(agentName);
        states.rejected(tenant, agentName, signature, listedAt);
        log.warn("A2A agent '{}': its card failed its signature check, so its skills are blocked — {}", agentName,
                signature.reason());
        try {
            Map<String, ListingOutcome> outcomes = new LinkedHashMap<>();
            outcomes.put(CARD, new ListingOutcome(ListingOutcome.Status.REJECTED, 0));
            outcomes.put(SKILL, new ListingOutcome(ListingOutcome.Status.REJECTED, 0));
            List<String> notes = new ArrayList<>();
            notes.add(signature.reason());
            sameNameElsewhere(tenant, agentName, notes);
            events.publishEvent(new CapabilitySyncEvent(tenant, PROTOCOL, agentName, agentId, trigger, sequence,
                    listedAt, outcomes, List.of(), List.of(), notes, null, null, null, declaredVersion,
                    signature.status().name()));
        } catch (Exception e) {
            log.warn("The rejected card of agent '{}' couldn't be recorded: {}", agentName, e.getMessage());
        }
    }

    /** A fetched card's text, read strictly: a card that names a member twice is published unfingerprinted. */
    private void publishFetched(String tenant, String agentId, String agentName, String baseUrl,
                                CapabilitySyncEvent.Trigger trigger, long sequence, Instant listedAt, String raw,
                                CardSignature signature) {
        ObjectNode card;
        try {
            card = A2aDefinitions.read(raw);
        } catch (A2aDefinitions.NamesRepeated e) {
            card = null;
        } catch (RuntimeException e) {
            log.warn("What agent '{}' declares couldn't be fingerprinted this time: {}", agentName, e.getMessage());
            return;
        }
        publishCard(tenant, agentId, agentName, baseUrl, trigger, sequence, listedAt, card, signature);
    }

    /**
     * Publishes what the card declares, a fingerprint per item: the card itself and one per skill. With no card (it
     * names a member twice) nothing is fingerprinted and the listing says so. Its own try: nothing here can change or
     * fail the registration it follows.
     */
    private void publishCard(String tenant, String agentId, String agentName, String baseUrl,
                             CapabilitySyncEvent.Trigger trigger, long sequence, Instant listedAt, ObjectNode card,
                             CardSignature signature) {
        try {
            Map<String, ListingOutcome> outcomes = new LinkedHashMap<>();
            List<DeclaredCapability> items = new ArrayList<>();
            List<CapabilitySyncEvent.Skipped> skipped = new ArrayList<>();
            List<String> notes = new ArrayList<>();
            String declaredVersion = null;
            String signatureStatus = signature == null ? null : signature.status().name();
            if (card == null) {
                outcomes.put(CARD, new ListingOutcome(ListingOutcome.Status.SKIPPED, 0));
                outcomes.put(SKILL, new ListingOutcome(ListingOutcome.Status.SKIPPED, 0));
                notes.add(NAMES_REPEATED);
            } else {
                Projection projection = A2aDefinitions.of(agentName, card, signature);
                items.addAll(projection.items());
                boolean cardKept = false;
                int skills = 0;
                for (DeclaredCapability item : projection.items()) {
                    if (CARD.equals(item.kind())) {
                        cardKept = true;
                        JsonNode status = item.recorded() == null ? null : item.recorded().get("signatureStatus");
                        signatureStatus = status == null ? signatureStatus : status.asText(null);
                    } else {
                        skills++;
                    }
                }
                for (String key : projection.skipped()) {
                    boolean isCard = A2aDefinitions.CARD_KEY.equals(key) && !cardKept;
                    skipped.add(new CapabilitySyncEvent.Skipped(isCard ? CARD : SKILL, key));
                }
                notes.addAll(projection.notes());
                outcomes.put(CARD, ListingOutcome.completed(cardKept ? 1 : 0));
                outcomes.put(SKILL, ListingOutcome.completed(skills));
                declaredVersion = declaredVersion(card);
            }
            if (signature != null && signature.status() == CardSignature.Status.UNVERIFIABLE
                    && signature.reason() != null) {
                notes.add(signature.reason());
            }
            sameNameElsewhere(tenant, agentName, notes);
            EndpointFingerprint endpoint = endpoint(baseUrl);
            events.publishEvent(new CapabilitySyncEvent(tenant, PROTOCOL, agentName, agentId, trigger, sequence,
                    listedAt, outcomes, items, skipped, notes, endpoint.s256(), endpoint.origin(), null,
                    declaredVersion, signatureStatus));
        } catch (Exception e) {
            log.warn("What agent '{}' declares couldn't be fingerprinted this time: {}", agentName, e.getMessage());
        }
    }

    /**
     * A read that failed: the outcome and the reason, with no items, so nothing completes and nothing is marked as
     * gone. No address goes with it, so it can't record a move either.
     */
    private void publishFailed(String tenant, String agentId, String agentName, CapabilitySyncEvent.Trigger trigger,
                               long sequence, AgentCardFetcher.CardFetchException failure) {
        try {
            ListingOutcome.Status status = failure.failure() == AgentCardFetcher.Failure.UNREADABLE
                    ? ListingOutcome.Status.UNREADABLE : ListingOutcome.Status.FETCH_FAILED;
            Map<String, ListingOutcome> outcomes = new LinkedHashMap<>();
            outcomes.put(CARD, new ListingOutcome(status, 0));
            outcomes.put(SKILL, new ListingOutcome(status, 0));
            List<String> notes = new ArrayList<>();
            notes.add(failure.getMessage());
            sameNameElsewhere(tenant, agentName, notes);
            events.publishEvent(new CapabilitySyncEvent(tenant, PROTOCOL, agentName, agentId, trigger, sequence,
                    Instant.now(), outcomes, List.of(), List.of(), notes, null, null, null, null, null));
        } catch (Exception e) {
            log.warn("The failed read of agent '{}' couldn't be recorded: {}", agentName, e.getMessage());
        }
    }

    private void publishRegistryChanged(String reason, String agentName) {
        try {
            events.publishEvent(new CapabilityRegistryChangedEvent(reason, agentName));
        } catch (RuntimeException e) {
            log.warn("Agent '{}''s skills changed, but a listener failed: {}", agentName, e.getMessage());
        }
    }

    /** Notes when another tenant has an agent of the same name: the registry is shared, so the two can collide. */
    private void sameNameElsewhere(String tenant, String agentName, List<String> notes) {
        try {
            boolean clash = agentRegistryService.getAllA2aEndpoints().stream()
                    .anyMatch(a -> agentName.equals(a.getAgentName()) && !Objects.equals(tenant, a.getWsTenantName()));
            if (clash) {
                notes.add(SAME_NAME_ELSEWHERE);
            }
        } catch (RuntimeException e) {
            log.debug("Couldn't check other tenants for agent name '{}': {}", agentName, e.getMessage());
        }
    }

    private static String declaredVersionOf(String raw) {
        try {
            return declaredVersion(A2aDefinitions.read(raw));
        } catch (RuntimeException e) {
            return null;
        }
    }

    /** The A2A protocol version the card declares: its protocolVersion, else its first interface's. */
    static String declaredVersion(ObjectNode card) {
        JsonNode version = card.get("protocolVersion");
        if (version != null && version.isTextual() && !version.textValue().isBlank()) {
            return cut(version.textValue());
        }
        JsonNode interfaces = card.get("supportedInterfaces");
        if (interfaces != null && interfaces.isArray()) {
            for (JsonNode i : interfaces) {
                JsonNode v = i == null ? null : i.get("protocolVersion");
                if (v != null && v.isTextual() && !v.textValue().isBlank()) {
                    return cut(v.textValue());
                }
            }
        }
        return null;
    }

    private static String cut(String s) {
        return s.length() > 64 ? s.substring(0, 64) : s;
    }

    private static EndpointFingerprint endpoint(String baseUrl) {
        try {
            return EndpointFingerprint.of(baseUrl);
        } catch (RuntimeException e) {
            return new EndpointFingerprint(null, EndpointFingerprint.UNREADABLE);
        }
    }

    private ReentrantLock lockFor(String agentName) {
        return locks.computeIfAbsent(agentName, k -> new ReentrantLock());
    }

    /** Runs once the current transaction has committed, or at once when there is none. */
    private static void afterCommit(Runnable work) {
        if (TransactionSynchronizationManager.isSynchronizationActive()) {
            TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
                @Override
                public void afterCommit() {
                    work.run();
                }
            });
        } else {
            work.run();
        }
    }

    /** Outcome of an ingest: the gateway agent name, the card's advertised name, and the skill count. */
    public record IngestResult(String agentName, String cardName, int skillsRegistered, boolean cardRead,
                               String problem, CardSignature signature) {

        public IngestResult(String agentName, String cardName, int skillsRegistered) {
            this(agentName, cardName, skillsRegistered, true, null, null);
        }

        IngestResult withSignature(CardSignature s) {
            return new IngestResult(agentName, cardName, skillsRegistered, cardRead, problem, s);
        }
    }

    /**
     * What one read of an agent's card came to: READ (its skills were taken), FAILED (it couldn't be read; the gateway
     * tries again) or REJECTED (its signature is bad; its skills are blocked), with the plain reason for the last two.
     */
    public record CardOutcome(Kind kind, String problem, CardSignature signature, int skills) {
        public enum Kind { READ, FAILED, REJECTED }
    }

    /**
     * A card as an admin posted it, before any default was filled in, and whether some object in it names a member
     * twice (then it isn't fingerprinted, and registration goes on).
     */
    public record PostedCard(ObjectNode asPosted, boolean namesRepeated) {
    }

    /** A card read for the detail and health views: the card, or the plain reason it couldn't be had. */
    public record CardRead(Optional<AgentCard> card, String problem) {
    }

    private record Registered(IngestResult result, String agentId) {
    }

    /** Puts a tenant on the thread for one read, so its records file under that tenant; closing restores it. */
    private static final class OnThread implements AutoCloseable {
        private final String previous;
        private final boolean changed;

        private OnThread(String tenant) {
            previous = TenantContext.get();
            changed = tenant != null && !tenant.isBlank() && !tenant.equals(previous);
            if (changed) {
                TenantContext.set(tenant);
            }
        }

        static OnThread tenant(String tenant) {
            return new OnThread(tenant);
        }

        @Override
        public void close() {
            if (!changed) {
                return;
            }
            if (previous == null) {
                TenantContext.clear();
            } else {
                TenantContext.set(previous);
            }
        }
    }
}
