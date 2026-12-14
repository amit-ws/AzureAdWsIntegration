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
import lombok.extern.slf4j.Slf4j;
import org.a2aproject.sdk.spec.AgentCard;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Ingests downstream A2A agents into the gateway. After the Unified Agent Model (#2) an A2A agent IS a
 * canonical {@code gateway_agent} (flagged {@code speaks_a2a} with its base URL) — there is no separate A2A
 * table — so ingestion registers the agent's skills + endpoint and records the A2A facet on the canonical
 * agent via {@link AgentRegistryService}.
 *
 * <p>Two entry points serve the {@code AgentSource} seam:
 * <ul>
 *   <li>{@link #ingest} — the admin path: fetch the card, register skills + endpoint, and record the canonical
 *       A2A facet so the gateway remembers it.</li>
 *   <li>{@link #activate} — the reconcile path an {@code AgentSource} drives at startup: register skills +
 *       endpoint from the agent's <em>current</em> card without persisting (the source owns the inventory).</li>
 * </ul>
 *
 * <p>Cards are read by {@link AgentCardFetcher}, within its bounds. After a card is registered, what it declares is
 * published with a fingerprint per item (engine M2, plan step 28), in a try of its own, so a fingerprinting problem
 * never changes or fails a registration. A startup read that fails is published too, with the reason and no items, so
 * nothing is marked as gone. An admin's add, import or removal also tells the registry's listeners once it has been
 * saved, so agents' skill access follows at once.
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
    static final String NAMES_REPEATED = "The card lists a name twice, so it wasn't fingerprinted.";
    static final String SAME_NAME_ELSEWHERE = "Another tenant has an agent with the same name. The gateway serves the "
            + "skills of whichever was registered last, so the two may not stay apart.";

    private final A2aAgentDirectory directory;
    private final A2aCapabilityRegistrar registrar;
    private final AgentRegistryService agentRegistryService;
    private final GatewayAuditService auditService;
    private final AgentCardFetcher fetcher;
    private final ApplicationEventPublisher events;

    public A2aAgentIngestionService(A2aAgentDirectory directory,
                                    A2aCapabilityRegistrar registrar,
                                    AgentRegistryService agentRegistryService,
                                    GatewayAuditService auditService,
                                    AgentCardFetcher fetcher,
                                    ApplicationEventPublisher events) {
        this.directory = directory;
        this.registrar = registrar;
        this.agentRegistryService = agentRegistryService;
        this.auditService = auditService;
        this.fetcher = fetcher;
        this.events = events;
    }

    /** Ingest (or refresh) a downstream agent: fetch its Agent Card, register its skills + endpoint, record it. */
    @Transactional
    public IngestResult ingest(String agentName, String baseUrl) {
        if (agentName == null || agentName.isBlank() || baseUrl == null || baseUrl.isBlank()) {
            throw new IllegalArgumentException("agentName and baseUrl are required");
        }
        String tenant = TenantContext.get();
        AgentCardFetcher.Fetched fetched = fetcher.fetch(baseUrl);
        long sequence = ListingSequence.next();
        Instant listedAt = Instant.now();
        Registered registered = register(agentName, baseUrl, fetched.card());
        publishFetched(tenant, registered.agentId(), agentName, baseUrl, CapabilitySyncEvent.Trigger.ADMIN_ADD,
                sequence, listedAt, fetched.raw());
        AfterCommit.publish(events, new CapabilityRegistryChangedEvent(ADDED, agentName));
        return registered.result();
    }

    /**
     * Register a downstream agent from an Agent Card supplied directly (admin JSON upload) rather than fetched
     * from the agent's URL — the card's skills are registered as-is. Used by the bulk/single import endpoint.
     * What it declares is fingerprinted from the card as posted, before any default was filled in.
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
        long sequence = ListingSequence.next();
        Instant listedAt = Instant.now();
        Registered registered = register(agentName, baseUrl, card);
        if (posted != null) {
            publishCard(tenant, registered.agentId(), agentName, baseUrl, CapabilitySyncEvent.Trigger.ADMIN_IMPORT,
                    sequence, listedAt, posted.namesRepeated() ? null : posted.asPosted());
        }
        AfterCommit.publish(events, new CapabilityRegistryChangedEvent(IMPORTED, agentName));
        return registered.result();
    }

    /**
     * Shared registration path: reject a base URL already registered to a <em>different</em> agent, register the
     * card's skills + the A2A endpoint on the canonical agent, and audit the agent registration (distinct from the
     * per-skill capability events) noting whether the agent was newly onboarded or re-ingested.
     */
    private Registered register(String agentName, String baseUrl, AgentCard card) {
        agentRegistryService.getA2aAgentByUrl(baseUrl).ifPresent(existing -> {
            if (!existing.getAgentName().equals(agentName)) {
                throw new IllegalArgumentException("Base URL '" + baseUrl + "' is already registered to agent '"
                        + existing.getAgentName() + "'.");
            }
        });
        boolean newlyRegistered = agentRegistryService.getA2aAgent(agentName).isEmpty();

        directory.register(agentName, baseUrl);
        int skills = registrar.register(agentName, card);
        // Record the A2A facet on the canonical agent (gateway_agent) — the single source of truth (#2).
        GatewayAgentEntity agent = agentRegistryService.registerA2aEndpoint(agentName, baseUrl);
        auditService.auditAgentRegistered(agentName, baseUrl, card.name(), skills, newlyRegistered);

        log.info("A2A agent {}: name='{}', card='{}', skills={}, url={}",
                newlyRegistered ? "registered" : "re-ingested", agentName, card.name(), skills, baseUrl);
        String agentId = agent == null || agent.getId() == null ? null : agent.getId().toString();
        return new Registered(new IngestResult(agentName, card.name(), skills), agentId);
    }

    /**
     * Remove a downstream agent: drop its skills, endpoint, and canonical A2A facet. What the agent declared is
     * marked removed once the removal is saved; an agent the tenant didn't have marks nothing.
     */
    @Transactional
    public void remove(String agentName) {
        String tenant = TenantContext.get();
        boolean known = agentRegistryService.getA2aAgent(agentName).isPresent();
        directory.remove(agentName);
        registrar.deregister(agentName);
        agentRegistryService.clearA2aEndpoint(agentName);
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

    /**
     * Activate a downstream agent <em>without persisting</em> it: register its endpoint in the directory and
     * its skills as capabilities from its <em>current</em> Agent Card. This is the reconcile path an
     * {@code AgentSource} drives — the source owns the inventory. A card that cannot be fetched (agent
     * temporarily down) does not fail activation: the endpoint stays registered for a later re-fetch, and the
     * failed read is published with its reason, which marks nothing as gone.
     */
    public void activate(String tenant, String agentId, String agentName, String baseUrl) {
        if (agentName == null || agentName.isBlank() || baseUrl == null || baseUrl.isBlank()) {
            throw new IllegalArgumentException("agentName and baseUrl are required");
        }
        directory.register(agentName, baseUrl);
        AgentCardFetcher.Fetched fetched;
        try {
            fetched = fetcher.fetch(baseUrl);
        } catch (AgentCardFetcher.CardFetchException e) {
            long sequence = ListingSequence.next();
            log.warn("A2A activate: could not fetch card for agent '{}' at {} — {} (endpoint kept registered)",
                    agentName, baseUrl, e.getMessage());
            publishFailed(tenant, agentId, agentName, sequence, e);
            return;
        }
        long sequence = ListingSequence.next();
        Instant listedAt = Instant.now();
        try {
            int skills = registrar.register(agentName, fetched.card());
            log.info("A2A agent activated: name='{}', card='{}', skills={}", agentName, fetched.card().name(), skills);
        } catch (Exception e) {
            log.warn("A2A activate: could not register agent '{}' at {} — {} (endpoint kept registered)",
                    agentName, baseUrl, e.getMessage());
            return;
        }
        publishFetched(tenant, agentId, agentName, baseUrl, CapabilitySyncEvent.Trigger.STARTUP, sequence, listedAt,
                fetched.raw());
    }

    /** A fetched card's text, read strictly: a card that names a member twice is published unfingerprinted. */
    private void publishFetched(String tenant, String agentId, String agentName, String baseUrl,
                                CapabilitySyncEvent.Trigger trigger, long sequence, Instant listedAt, String raw) {
        ObjectNode card;
        try {
            card = A2aDefinitions.read(raw);
        } catch (A2aDefinitions.NamesRepeated e) {
            card = null;
        } catch (RuntimeException e) {
            log.warn("What agent '{}' declares couldn't be fingerprinted this time: {}", agentName, e.getMessage());
            return;
        }
        publishCard(tenant, agentId, agentName, baseUrl, trigger, sequence, listedAt, card);
    }

    /**
     * Publishes what the card declares, a fingerprint per item: the card itself and one per skill. With no card (it
     * names a member twice) nothing is fingerprinted and the listing says so. Its own try: nothing here can change or
     * fail the registration it follows.
     */
    private void publishCard(String tenant, String agentId, String agentName, String baseUrl,
                             CapabilitySyncEvent.Trigger trigger, long sequence, Instant listedAt, ObjectNode card) {
        try {
            Map<String, ListingOutcome> outcomes = new LinkedHashMap<>();
            List<DeclaredCapability> items = new ArrayList<>();
            List<CapabilitySyncEvent.Skipped> skipped = new ArrayList<>();
            List<String> notes = new ArrayList<>();
            String declaredVersion = null;
            String signatureStatus = null;
            if (card == null) {
                outcomes.put(CARD, new ListingOutcome(ListingOutcome.Status.SKIPPED, 0));
                outcomes.put(SKILL, new ListingOutcome(ListingOutcome.Status.SKIPPED, 0));
                notes.add(NAMES_REPEATED);
            } else {
                Projection projection = A2aDefinitions.of(agentName, card);
                items.addAll(projection.items());
                boolean cardKept = false;
                int skills = 0;
                for (DeclaredCapability item : projection.items()) {
                    if (CARD.equals(item.kind())) {
                        cardKept = true;
                        JsonNode status = item.recorded() == null ? null : item.recorded().get("signatureStatus");
                        signatureStatus = status == null ? null : status.asText(null);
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
     * A startup read that failed: the outcome and the reason, with no items, so nothing completes and nothing is
     * marked as gone. No address goes with it, so it can't record a move either.
     */
    private void publishFailed(String tenant, String agentId, String agentName, long sequence,
                               AgentCardFetcher.CardFetchException failure) {
        try {
            ListingOutcome.Status status = failure.failure() == AgentCardFetcher.Failure.UNREADABLE
                    ? ListingOutcome.Status.UNREADABLE : ListingOutcome.Status.FETCH_FAILED;
            Map<String, ListingOutcome> outcomes = new LinkedHashMap<>();
            outcomes.put(CARD, new ListingOutcome(status, 0));
            outcomes.put(SKILL, new ListingOutcome(status, 0));
            List<String> notes = new ArrayList<>();
            notes.add(failure.getMessage());
            sameNameElsewhere(tenant, agentName, notes);
            events.publishEvent(new CapabilitySyncEvent(tenant, PROTOCOL, agentName, agentId,
                    CapabilitySyncEvent.Trigger.STARTUP, sequence, Instant.now(), outcomes, List.of(), List.of(),
                    notes, null, null, null, null, null));
        } catch (Exception e) {
            log.warn("The failed read of agent '{}' couldn't be recorded: {}", agentName, e.getMessage());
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

    /** Outcome of an ingest: the gateway agent name, the card's advertised name, and the skill count. */
    public record IngestResult(String agentName, String cardName, int skillsRegistered) {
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
}
