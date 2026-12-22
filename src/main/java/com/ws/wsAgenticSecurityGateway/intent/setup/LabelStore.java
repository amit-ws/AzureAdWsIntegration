package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.CapabilitySnapshotChangedEvent;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.Pins;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.service.CanonicalJson;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelRiskTier;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelRole;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelStatus;
import com.ws.wsAgenticSecurityGateway.intent.model.ScopeSet;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredLabel;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolEffect;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolLabel;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import lombok.extern.slf4j.Slf4j;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.context.event.EventListener;
import org.springframework.core.annotation.Order;
import org.springframework.dao.OptimisticLockingFailureException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Each tenant's labels (engine M3): what decides a tenant's steps is that tenant's approved labels, read from the
 * gateway's database, never another tenant's and never a file.
 *
 * <p><b>Reading.</b> A tenant's labels that decide steps (APPROVED and STALE) are kept in memory and read again at
 * most every {@code ws.gateway.intent.labels.refresh-ms}, and at once after a change made on this gateway copy, so an
 * approval made on another copy applies within that time. A read that fails keeps serving the copy read before; with
 * no copy yet it throws, and callers treat the step as having no label.
 *
 * <p><b>Addresses and versions (build order step 35).</b> A label is bound to the address its server or agent was
 * reviewed at and to the tool version it was written for. The store keeps, beside the labels, where each server and
 * agent was last kept; which address a step goes to is for the reader to say. A tool at its label's address that now
 * declares another version flags the label Stale (it still decides), and Approved again when the tool is back.
 *
 * <p><b>Writing.</b> Each change runs in its own transaction, checks the label's state and version first, and adds
 * one entry per change to the label's history, which is only ever added to. Two changes to one label never both
 * apply (optimistic lock); the loser changes nothing and reports false.
 */
@Slf4j
@Service
public class LabelStore {

    /** Who wrote or approved a label: the gateway itself (a reference pack, the development setup) or an admin. */
    public static final String SYSTEM = "SYSTEM";
    public static final String ADMIN = "ADMIN";

    /** History entries. */
    public static final String DRAFTED = "DRAFTED";
    public static final String APPROVED = "APPROVED";
    public static final String EDITED = "EDITED";
    public static final String RETIRED = "RETIRED";
    /** The tool at the label's address declares another version than the one the label was approved for. */
    public static final String WENT_STALE = "WENT_STALE";
    /** The tool is back to the version a stale label was approved for. */
    public static final String MATCHES_AGAIN = "MATCHES_AGAIN";
    /**
     * The gateway keeps the tool in a newer format, and nothing the approved version's format kept changed: the
     * approval carries over to the version in the new format (build order step 41).
     */
    public static final String FORMAT_UPGRADED = "FORMAT_UPGRADED";

    /** The unique keys the labels rely on (the label's registration key and each history entry's place). */
    static final int LABEL_KEYS = 2;

    private static final List<String> DECIDING = List.of(LabelStatus.APPROVED.name(), LabelStatus.STALE.name());

    private final IntentLabelRepository labels;
    private final IntentReviewEventRepository events;
    private final IntentCapabilitySnapshotRepository snapshots;
    private final TransactionTemplate tx;
    private final long refreshNanos;

    private final Map<String, TenantLabels> cache = new ConcurrentHashMap<>();
    private final Map<String, AtomicLong> generations = new ConcurrentHashMap<>();
    private final Set<String> readWarned = ConcurrentHashMap.newKeySet();

    public LabelStore(IntentLabelRepository labels, IntentReviewEventRepository events,
                      IntentCapabilitySnapshotRepository snapshots, PlatformTransactionManager transactions,
                      IntentProperties properties) {
        this.labels = labels;
        this.events = events;
        this.snapshots = snapshots;
        this.tx = transactions == null ? null : new TransactionTemplate(transactions);
        IntentProperties.Labels l = properties == null ? null : properties.getLabels();
        long ms = l == null ? 5000 : Math.max(0, l.getRefreshMs());
        this.refreshNanos = ms * 1_000_000L;
    }

    /**
     * Refuses to go on writing labels unless both unique keys exist (Hibernate only logs a warning when it can't create
     * them). Called before the first write.
     */
    public void checkKeys() {
        long found = labels.countLabelKeys();
        if (found != LABEL_KEYS) {
            throw new IllegalStateException("The label tables are missing their unique keys (found " + found + " of "
                    + LABEL_KEYS + ": uk_intent_label_key with the server's address, uk_intent_review_event_seq), so "
                    + "labels can't be kept safely. Recreate the intent_label and intent_review_event tables");
        }
    }

    // ── Reading ──────────────────────────────────────────────────────────────────────────────────────

    /**
     * The tenant's labels that decide steps. Empty for a blank tenant.
     *
     * @throws RuntimeException when they can't be read and no earlier copy is held
     */
    public TenantLabels deciding(String tenant) {
        if (tenant == null || tenant.isBlank()) {
            return TenantLabels.EMPTY;
        }
        TenantLabels held = cache.get(tenant);
        long now = System.nanoTime();
        if (held != null && now - held.loadedAt < refreshNanos) {
            return held;
        }
        AtomicLong generation = generations.computeIfAbsent(tenant, t -> new AtomicLong());
        long seen = generation.get();
        TenantLabels fresh;
        try {
            fresh = load(tenant, now);
        } catch (RuntimeException e) {
            if (held != null) {
                if (readWarned.add(tenant)) {
                    log.warn("Labels of tenant '{}' couldn't be read again ({}); the copy read before is used until "
                            + "they can", tenant, e.getClass().getSimpleName());
                }
                return held;
            }
            throw e;
        }
        readWarned.remove(tenant);
        // A copy read while a change was being made is not kept: forget() counts the change before it clears the
        // cache, and this check runs atomically with that clear, so the next read sees the change.
        cache.compute(tenant, (t, old) -> generation.get() == seen ? fresh : old);
        return fresh;
    }

    /** Forgets the tenant's copy, so the next read sees every change committed so far. */
    public void forget(String tenant) {
        if (tenant == null) {
            return;
        }
        generations.computeIfAbsent(tenant, t -> new AtomicLong()).incrementAndGet();
        cache.remove(tenant);
        ListingRefresh r = listingRefresh;
        if (r != null) {
            r.changed("labels changed"); // agents may be shown other wording now (build order step 41)
        }
    }

    /** Tells the doors when labels change (build order step 41); none in tests that build the store directly. */
    private volatile ListingRefresh listingRefresh;

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setListingRefresh(ListingRefresh listingRefresh) {
        this.listingRefresh = listingRefresh;
    }

    private TenantLabels load(String tenant, long now) {
        List<StoredLabel> list = new ArrayList<>();
        List<StoredLabel> changed = new ArrayList<>();
        for (IntentLabelEntity e : labels.findByWsTenantNameAndStatusIn(tenant, DECIDING)) {
            StoredLabel s = stored(e);
            if (s == null) {
                continue;
            }
            if (s.decides()) {
                list.add(s);
            } else if (s.changedSinceApproval()) {
                // Its tool changed beyond wording since it was approved (build order step 41): it decides nothing, so
                // the tool counts as unknown until someone approves it again, and a step through it is told why.
                changed.add(s);
            }
        }
        return new TenantLabels(list, changed, keptAddresses(tenant), now);
    }

    /**
     * Where each of the tenant's servers and agents was when the gateway last kept what it declares, by protocol and
     * name. An owner whose kept items disagree about the address gets none (it can't be told where it is).
     */
    private Map<String, String> keptAddresses(String tenant) {
        if (snapshots == null) {
            return Map.of();
        }
        Map<String, String> out = new HashMap<>();
        Set<String> unclear = new HashSet<>();
        for (Object[] r : snapshots.ownerAddresses(tenant)) {
            String owner = TenantLabels.ownerKey((String) r[0], (String) r[1]);
            String address = (String) r[2];
            if (address == null || unclear.contains(owner)) {
                unclear.add(owner);
                out.remove(owner);
                continue;
            }
            String before = out.putIfAbsent(owner, address);
            if (before != null && !before.equals(address)) {
                unclear.add(owner);
                out.remove(owner);
            }
        }
        return out;
    }

    /** A server or agent moved, or what it declares changed: the next read sees where it is now. */
    @EventListener(CapabilitySnapshotChangedEvent.class)
    @Order(5)
    public void onDeclarationsChanged(CapabilitySnapshotChangedEvent event) {
        if (event != null) {
            forget(event.tenant());
        }
    }

    /** Every label of the tenant in any state, by kind, server or agent, and name. */
    public List<StoredLabel> all(String tenant) {
        List<StoredLabel> out = new ArrayList<>();
        for (IntentLabelEntity e : labels.findByWsTenantName(tenant)) {
            StoredLabel s = stored(e);
            if (s != null) {
                out.add(s);
            }
        }
        out.sort(SORTING);
        return out;
    }

    /** Every label row of the tenant in any state (for setting them up). */
    public List<IntentLabelEntity> rows(String tenant) {
        return labels.findByWsTenantName(tenant);
    }

    /** One label of the tenant, in any state. */
    public Optional<StoredLabel> find(String tenant, UUID id) {
        if (tenant == null || id == null) {
            return Optional.empty();
        }
        return labels.findByIdAndWsTenantName(id, tenant).map(LabelStore::stored);
    }

    /** A label's history, oldest first; empty when the tenant has no such label. */
    public List<IntentReviewEventEntity> history(String tenant, UUID id) {
        if (tenant == null || id == null) {
            return List.of();
        }
        return events.findByWsTenantNameAndLabelIdOrderBySeqAsc(tenant, id);
    }

    /** The kinds that get labels: tools and skills, and prompts, resources and templates (build order step 85). */
    public static final java.util.Set<CapabilityType> LABELLED = java.util.Collections.unmodifiableSet(
            java.util.EnumSet.of(CapabilityType.TOOL, CapabilityType.SKILL, CapabilityType.PROMPT,
                    CapabilityType.RESOURCE, CapabilityType.RESOURCE_TEMPLATE));

    /** The same kinds as a snapshot row names them. */
    public static final List<String> LABELLED_KINDS = List.of("TOOL", "SKILL", "PROMPT", "RESOURCE",
            "RESOURCE_TEMPLATE");

    static final Comparator<StoredLabel> SORTING = Comparator
            .comparing((StoredLabel s) -> s.label().type() == CapabilityType.SKILL ? 1 : 0)
            .thenComparing(s -> Objects.toString(s.owner(), ""))
            .thenComparing(s -> Objects.toString(s.key(), ""));

    /** The stored row as the checks read it; null (with a warning) for a row that can't be read as a label. */
    static StoredLabel stored(IntentLabelEntity e) {
        try {
            CapabilityType type = CapabilityType.valueOf(e.getKind());
            if (!LABELLED.contains(type)) {
                throw new IllegalArgumentException("kind");
            }
            ToolLabel label = withStoredInputs(new ToolLabel(type, e.getPublishedName(),
                    ToolEffect.valueOf(e.getEffect()), e.getTargetArg(), e.isTargetIsList(), e.getSideArg(),
                    e.getQuantityArg(), e.getRecipientArg(), e.isOutsideContent(), e.getNote()), e.getInputRoles());
            LabelStatus status = LabelStatus.of(e.getStatus());
            if (status == null) {
                throw new IllegalArgumentException("status");
            }
            return new StoredLabel(e.getId(), e.getWsTenantName(), e.getProtocol(), e.getOwnerName(),
                    e.getUpstreamKey(), e.getVersion(), status, LabelRiskTier.valueOf(e.getRiskTier()), label,
                    e.getPinFormat(), e.getPin(), e.getSource(), e.getApprovedBy(), instant(e.getApprovedAt()),
                    e.getReason(), e.getEndpointS256(), e.getEndpointOrigin(),
                    status == LabelStatus.STALE ? e.getChangeKind() : null,
                    status == LabelStatus.STALE ? e.getChangedParts() : null);
        } catch (RuntimeException ex) {
            log.warn("Label {} of tenant '{}' can't be read as a label ({}); it decides nothing", e.getId(),
                    e.getWsTenantName(), ex.getMessage());
            return null;
        }
    }

    // ── Writing ──────────────────────────────────────────────────────────────────────────────────────

    /**
     * Writes a new draft for one tool or skill the tenant's gateway has seen: version 1, with one DRAFTED entry.
     *
     * @param seen the kept declaration of the tool or skill it is written for (its key, address and current version)
     * @throws org.springframework.dao.DataIntegrityViolationException when the tool or skill already has a label
     *         at that address
     * @throws IllegalArgumentException when no kept declaration with an address is named: a label is always
     *         written for one address (build order step 35)
     */
    public StoredLabel draft(String tenant, LabelPack.PackLabel p, String source,
                             IntentCapabilitySnapshotEntity seen, String actor, String reason, Instant now) {
        if (seen == null || seen.getEndpointS256() == null) {
            throw new IllegalArgumentException("A label is written for one server or agent address: name the kept "
                    + "tool or skill it is for.");
        }
        StoredLabel out = inTx(() -> {
            LocalDateTime at = utc(now);
            IntentLabelEntity e = IntentLabelEntity.builder()
                    .id(UUID.randomUUID())
                    .wsTenantName(tenant)
                    .protocol(p.protocol())
                    .ownerName(p.owner())
                    .kind(p.type().name())
                    .upstreamKey(p.key())
                    .upstreamKeyS256(Pins.s256(p.key()))
                    .publishedName(p.label().name())
                    .version(1)
                    .status(LabelStatus.DRAFT.name())
                    .source(source)
                    .reason(reason)
                    .createdAt(at)
                    .updatedAt(at)
                    .statusChangedAt(at)
                    .build();
            content(e, p);
            e.setEndpointS256(seen.getEndpointS256());
            e.setEndpointOrigin(seen.getEndpointOrigin());
            record(e, DRAFTED, null, actor, SYSTEM, reason, seen.getPin(), at);
            return stored(labels.saveAndFlush(e));
        });
        forget(tenant);
        return out;
    }

    /**
     * Approves a draft. False, changing nothing, when the label isn't a draft of this version any more.
     *
     * @param seenPin the fingerprint of the tool version the gateway sees now, kept in the history (null if none)
     */
    public boolean approve(String tenant, UUID id, int version, String actor, String actorKind, String reason,
                           String seenPin, Instant now) {
        boolean done = change(tenant, id, version, e -> {
            if (!LabelStatus.DRAFT.name().equals(e.getStatus())) {
                return false;
            }
            LocalDateTime at = utc(now);
            String from = e.getStatus();
            e.setStatus(LabelStatus.APPROVED.name());
            e.setChangeKind(null);
            e.setChangedParts(null);
            e.setApprovedBy(actor);
            e.setApprovedByKind(actorKind);
            e.setApprovedAt(at);
            e.setRequestedBy(null);
            e.setReason(reason);
            e.setUpdatedAt(at);
            e.setStatusChangedAt(at);
            record(e, APPROVED, from, actor, actorKind, reason, seenPin, at);
            return true;
        });
        if (done) {
            forget(tenant);
        }
        return done;
    }

    /**
     * Writes a new version of a label with a pack's content and version fingerprint: an EDITED entry, then, when
     * {@code approveNow}, an APPROVED entry for the same version in the same transaction (so the label never stops
     * deciding in between). Otherwise the new version is a draft. False, changing nothing, when the label isn't at
     * this version any more, or is retired.
     */
    public boolean revise(String tenant, UUID id, int version, LabelPack.PackLabel p, String source,
                          IntentCapabilitySnapshotEntity seen, boolean approveNow, String actor, String reason,
                          Instant now) {
        boolean done = change(tenant, id, version, e -> {
            if (LabelStatus.RETIRED.name().equals(e.getStatus())) {
                return false;
            }
            if (seen != null && !e.getEndpointS256().equals(seen.getEndpointS256())) {
                // A label stays at the address it was reviewed for (build order step 35): what a server declares at
                // another address is reviewed as a label of its own there, never by moving this one.
                return false;
            }
            LocalDateTime at = utc(now);
            String from = e.getStatus();
            String seenPin = seen == null ? null : seen.getPin();
            e.setVersion(e.getVersion() + 1);
            content(e, p);
            e.setSource(source);
            e.setStatus(LabelStatus.DRAFT.name());
            e.setChangeKind(null);
            e.setChangedParts(null);
            e.setApprovedBy(null);
            e.setApprovedByKind(null);
            e.setApprovedAt(null);
            e.setRequestedBy(null);
            e.setReason(reason);
            e.setUpdatedAt(at);
            if (!LabelStatus.DRAFT.name().equals(from)) {
                e.setStatusChangedAt(at);
            }
            record(e, EDITED, from, actor, SYSTEM, reason, seenPin, at);
            if (approveNow) {
                e.setStatus(LabelStatus.APPROVED.name());
                e.setChangeKind(null);
                e.setChangedParts(null);
                e.setApprovedBy(actor);
                e.setApprovedByKind(SYSTEM);
                e.setApprovedAt(at);
                e.setStatusChangedAt(at);
                record(e, APPROVED, LabelStatus.DRAFT.name(), actor, SYSTEM, reason, seenPin, at);
            }
            return true;
        });
        if (done) {
            forget(tenant);
        }
        return done;
    }

    /**
     * Writes the label an admin approved on the Intent setup page (build order step 37). With no label at the
     * draft's address, a new label: DRAFTED by whoever wrote its content (the gateway's drafter, or the admin who
     * edited it), then APPROVED by the admin. Otherwise a new version of the label there, whatever its state: EDITED
     * with the approved content and version, then APPROVED, in one transaction, so the label never stops deciding in
     * between. Runs in the caller's transaction when there is one, so the caller's own writes stand or fall with it.
     *
     * @param p               the approved content, bound to the draft's tool, address and version
     * @param source          where it came from: "draft:{draft id}"
     * @param seen            the kept tool or skill, at the version approved
     * @param expectedId      the label at the address the admin saw, or null when they saw none
     * @param expectedVersion its version as they saw it (required with expectedId)
     * @param wroteContent    who wrote the content: the drafter's name (as SYSTEM) when approved as drafted, else null
     *                        for the admin
     * @return the approved label; empty, changing nothing, when the label at the address isn't the one the admin saw
     */
    public Optional<StoredLabel> review(String tenant, LabelPack.PackLabel p, String source,
                                       IntentCapabilitySnapshotEntity seen, UUID expectedId, Integer expectedVersion,
                                       String wroteContent, String actor, String reason, Instant now) {
        return review(tenant, p, source, seen, expectedId, expectedVersion, wroteContent, actor, null, reason, now);
    }

    /**
     * As {@link #review(String, LabelPack.PackLabel, String, IntentCapabilitySnapshotEntity, UUID, Integer, String,
     * String, String, Instant)}, approved by a second admin (build order step 38): {@code actor} approved what
     * {@code requester} asked for, with the asker's reason; both are in the label and its history.
     */
    public Optional<StoredLabel> review(String tenant, LabelPack.PackLabel p, String source,
                                       IntentCapabilitySnapshotEntity seen, UUID expectedId, Integer expectedVersion,
                                       String wroteContent, String actor, String requester, String reason,
                                       Instant now) {
        if (seen == null || seen.getEndpointS256() == null || seen.getPublishedName() == null) {
            throw new IllegalArgumentException("A label is written for one published tool or skill at one server or "
                    + "agent address: name the kept tool or skill it is for.");
        }
        if (expectedId != null && expectedVersion == null) {
            throw new IllegalArgumentException("Name the version of the label the admin saw.");
        }
        Optional<StoredLabel> out = inTx(() -> {
            LocalDateTime at = utc(now);
            // As drafted, the drafter wrote it; changed, the admin who changed it: the asker when a second admin approves.
            String writer = wroteContent != null ? wroteContent : requester != null ? requester : actor;
            String writerKind = wroteContent == null ? ADMIN : SYSTEM;
            if (expectedId == null) {
                if (labels.findFirstByWsTenantNameAndProtocolAndOwnerNameAndKindAndUpstreamKeyS256AndEndpointS256(
                        tenant, seen.getProtocol(), seen.getOwnerName(), seen.getKind(), keyS256(seen),
                        seen.getEndpointS256()).isPresent()) {
                    return Optional.<StoredLabel>empty(); // a label was written there since the admin looked
                }
                IntentLabelEntity e = IntentLabelEntity.builder()
                        .id(UUID.randomUUID())
                        .wsTenantName(tenant)
                        .protocol(seen.getProtocol())
                        .ownerName(seen.getOwnerName())
                        .kind(seen.getKind())
                        .upstreamKey(seen.getUpstreamKey())
                        .upstreamKeyS256(keyS256(seen))
                        .publishedName(seen.getPublishedName())
                        .version(1)
                        .status(LabelStatus.DRAFT.name())
                        .source(source)
                        .reason(reason)
                        .createdAt(at)
                        .updatedAt(at)
                        .statusChangedAt(at)
                        .endpointS256(seen.getEndpointS256())
                        .endpointOrigin(seen.getEndpointOrigin())
                        .build();
                content(e, p);
                record(e, DRAFTED, null, writer, writerKind, reason, seen.getPin(), at);
                approveRow(e, actor, requester, reason, seen.getPin(), at);
                return Optional.ofNullable(stored(labels.saveAndFlush(e)));
            }
            Optional<IntentLabelEntity> found = labels.lockForChange(expectedId, tenant);
            if (found.isEmpty()) {
                return Optional.<StoredLabel>empty();
            }
            IntentLabelEntity e = found.get();
            if (e.getVersion() != expectedVersion
                    || !e.getEndpointS256().equals(seen.getEndpointS256())
                    || !e.getProtocol().equals(seen.getProtocol()) || !e.getOwnerName().equals(seen.getOwnerName())
                    || !e.getKind().equals(seen.getKind()) || !e.getUpstreamKeyS256().equals(keyS256(seen))) {
                return Optional.<StoredLabel>empty();
            }
            String from = e.getStatus();
            e.setVersion(e.getVersion() + 1);
            content(e, p);
            e.setPublishedName(seen.getPublishedName());
            e.setSource(source);
            e.setStatus(LabelStatus.DRAFT.name());
            e.setChangeKind(null);
            e.setChangedParts(null);
            e.setApprovedBy(null);
            e.setApprovedByKind(null);
            e.setApprovedAt(null);
            e.setRequestedBy(null);
            e.setReason(reason);
            e.setUpdatedAt(at);
            e.setStatusChangedAt(at);
            record(e, EDITED, from, writer, writerKind, reason, seen.getPin(), at);
            approveRow(e, actor, requester, reason, seen.getPin(), at);
            return Optional.ofNullable(stored(labels.saveAndFlush(e)));
        });
        forget(tenant);
        return out;
    }

    /** Marks a draft row approved by an admin and records it. */
    private void approveRow(IntentLabelEntity e, String actor, String requester, String reason, String seenPin,
                            LocalDateTime at) {
        e.setStatus(LabelStatus.APPROVED.name());
        e.setChangeKind(null);
        e.setChangedParts(null);
        e.setApprovedBy(actor);
        e.setApprovedByKind(ADMIN);
        e.setApprovedAt(at);
        e.setRequestedBy(requester);
        e.setReason(reason);
        e.setStatusChangedAt(at);
        record(e, APPROVED, LabelStatus.DRAFT.name(), actor, ADMIN, requester, reason, seenPin, at);
    }

    private static String keyS256(IntentCapabilitySnapshotEntity seen) {
        return seen.getUpstreamKeyS256() != null ? seen.getUpstreamKeyS256() : Pins.s256(seen.getUpstreamKey());
    }

    /** Retires a label: it decides nothing from then on. False, changing nothing, when it is retired already. */
    public boolean retire(String tenant, UUID id, int version, String actor, String actorKind, String reason,
                          String seenPin, Instant now) {
        boolean done = change(tenant, id, version, e -> {
            if (LabelStatus.RETIRED.name().equals(e.getStatus())) {
                return false;
            }
            LocalDateTime at = utc(now);
            String from = e.getStatus();
            e.setStatus(LabelStatus.RETIRED.name());
            e.setChangeKind(null);
            e.setChangedParts(null);
            e.setReason(reason);
            e.setUpdatedAt(at);
            e.setStatusChangedAt(at);
            record(e, RETIRED, from, actor, actorKind, reason, seenPin, at);
            return true;
        });
        if (done) {
            forget(tenant);
        }
        return done;
    }

    /**
     * Flags an approved label Stale (build order step 35): the tool at the label's address now declares another
     * version than the one the label was approved for. A stale label still decides; it is only flagged until someone
     * reviews it again. False, changing nothing, when the label isn't approved at this version any more.
     *
     * @param seenPin the fingerprint of the tool version the gateway sees now
     */
    public boolean markStale(String tenant, UUID id, int version, String actor, String reason, String seenPin,
                             Instant now) {
        return markStale(tenant, id, version, actor, reason, seenPin, now, StoredLabel.WORDING, null);
    }

    /**
     * {@link #markStale}, saying how the tool differs from the approved version (build order step 41): WORDING (the
     * label still decides), CHANGED or UNCLEAR (it decides nothing until someone approves it again), and which parts.
     */
    public boolean markStale(String tenant, UUID id, int version, String actor, String reason, String seenPin,
                             Instant now, String changeKind, String changedParts) {
        return flip(tenant, id, version, LabelStatus.APPROVED, LabelStatus.STALE, WENT_STALE, actor, reason, seenPin,
                now, changeKind, changedParts);
    }

    /**
     * Records that a Stale label's tool changed again and now differs from the approved version in another way (only
     * its wording, beyond wording, or it can't be told), or in other parts (build order step 41). False, changing
     * nothing, when the label isn't Stale at this version or already says so.
     */
    public boolean markChange(String tenant, UUID id, int version, String changeKind, String changedParts,
                              String actor, String reason, String seenPin, Instant now) {
        boolean done = change(tenant, id, version, e -> {
            if (!LabelStatus.STALE.name().equals(e.getStatus())
                    || (Objects.equals(e.getChangeKind(), changeKind)
                    && Objects.equals(e.getChangedParts(), changedParts))) {
                return false;
            }
            LocalDateTime at = utc(now);
            e.setChangeKind(changeKind);
            e.setChangedParts(changedParts);
            e.setUpdatedAt(at);
            record(e, WENT_STALE, LabelStatus.STALE.name(), actor, SYSTEM, reason, seenPin, at);
            return true;
        });
        if (done) {
            forget(tenant);
        }
        return done;
    }

    /**
     * Moves an Approved or Stale label to the version its tool is kept as now in a newer format, where nothing the
     * approved version's format kept changed (build order step 41): the approval carries over, the label is Approved
     * at the new version, and the history says what the new format keeps besides. False, changing nothing, when the
     * label isn't Approved or Stale at this version, or is already at that version.
     */
    public boolean markRepinned(String tenant, UUID id, int version, String pinFormat, String pin, String actor,
                                String reason, Instant now) {
        boolean done = change(tenant, id, version, e -> {
            boolean approved = LabelStatus.APPROVED.name().equals(e.getStatus());
            boolean stale = LabelStatus.STALE.name().equals(e.getStatus());
            if ((!approved && !stale) || pin == null || pinFormat == null
                    || (pin.equals(e.getPin()) && pinFormat.equals(e.getPinFormat()))) {
                return false;
            }
            LocalDateTime at = utc(now);
            String from = e.getStatus();
            e.setPinFormat(pinFormat);
            e.setPin(pin);
            e.setStatus(LabelStatus.APPROVED.name());
            e.setChangeKind(null);
            e.setChangedParts(null);
            e.setUpdatedAt(at);
            if (stale) {
                e.setStatusChangedAt(at);
            }
            record(e, FORMAT_UPGRADED, from, actor, SYSTEM, reason, pin, at);
            return true;
        });
        if (done) {
            forget(tenant);
        }
        return done;
    }

    /**
     * Marks a stale label Approved again: the tool at its address is back to the version the label was approved for,
     * so the approval holds as given. False, changing nothing, when the label isn't stale at this version any more.
     */
    public boolean markCurrent(String tenant, UUID id, int version, String actor, String reason, String seenPin,
                               Instant now) {
        return flip(tenant, id, version, LabelStatus.STALE, LabelStatus.APPROVED, MATCHES_AGAIN, actor, reason,
                seenPin, now, null, null);
    }

    /** A change of state only: the label's content, version and approver stay as they are. */
    private boolean flip(String tenant, UUID id, int version, LabelStatus from, LabelStatus to, String type,
                         String actor, String reason, String seenPin, Instant now, String changeKind,
                         String changedParts) {
        boolean done = change(tenant, id, version, e -> {
            if (!from.name().equals(e.getStatus())) {
                return false;
            }
            LocalDateTime at = utc(now);
            e.setStatus(to.name());
            e.setChangeKind(to == LabelStatus.STALE ? changeKind : null);
            e.setChangedParts(to == LabelStatus.STALE ? changedParts : null);
            // The label keeps the reason it was approved with: a flag is not a decision, and its reason is kept in
            // the history entry.
            e.setUpdatedAt(at);
            e.setStatusChangedAt(at);
            record(e, type, from.name(), actor, SYSTEM, reason, seenPin, at);
            return true;
        });
        if (done) {
            forget(tenant);
        }
        return done;
    }

    /**
     * Writes a draft for a tool or skill of a renamed server or agent, with the content of a label written for the
     * same tool version at the same address (build order step 35): version 1, one DRAFTED entry. A copy is never
     * approved here; a person reviews it.
     *
     * @param from the label it copies
     * @param seen the kept declaration of the tool or skill it is written for (its key, name, address and version)
     * @param source where it came from, as "copy:{label id}"
     * @throws org.springframework.dao.DataIntegrityViolationException when the tool or skill already has a label there
     */
    public StoredLabel copy(String tenant, StoredLabel from, IntentCapabilitySnapshotEntity seen, String source,
                            String actor, String reason, Instant now) {
        // The same content, pin and risk as the reviewed label; only the name it is published under is the new one.
        LabelPack.PackLabel same = new LabelPack.PackLabel(from.protocol(), from.owner(), from.key(), from.pinFormat(),
                from.pin(), from.riskTier(), from.label());
        StoredLabel out = inTx(() -> {
            LocalDateTime at = utc(now);
            IntentLabelEntity e = IntentLabelEntity.builder()
                    .id(UUID.randomUUID())
                    .wsTenantName(tenant)
                    .protocol(seen.getProtocol())
                    .ownerName(seen.getOwnerName())
                    .kind(seen.getKind())
                    .upstreamKey(seen.getUpstreamKey())
                    .upstreamKeyS256(seen.getUpstreamKeyS256())
                    .publishedName(seen.getPublishedName())
                    .version(1)
                    .status(LabelStatus.DRAFT.name())
                    .source(source)
                    .reason(reason)
                    .createdAt(at)
                    .updatedAt(at)
                    .statusChangedAt(at)
                    .endpointS256(seen.getEndpointS256())
                    .endpointOrigin(seen.getEndpointOrigin())
                    .build();
            content(e, same);
            StoredLabel renamed = stored(e);
            if (renamed == null) {
                throw new IllegalStateException("the copied label can't be read as a label");
            }
            e.setLabelS256(CanonicalJson.s256(LabelPack.contentJson(renamed.label(), renamed.riskTier())));
            record(e, DRAFTED, null, actor, SYSTEM, reason, seen.getPin(), at);
            return stored(labels.saveAndFlush(e));
        });
        forget(tenant);
        return out;
    }

    private interface Change {
        boolean apply(IntentLabelEntity e);
    }

    /**
     * Reads the label locked, checks its version, applies the change and saves it, in one transaction. A change made
     * at the same time by another gateway or thread runs first or second, never both halfway: the second reads the
     * first's result and its own check decides.
     */
    private boolean change(String tenant, UUID id, int version, Change change) {
        try {
            Boolean done = inTx(() -> {
                Optional<IntentLabelEntity> found = labels.lockForChange(id, tenant);
                if (found.isEmpty() || found.get().getVersion() != version) {
                    return false;
                }
                IntentLabelEntity e = found.get();
                if (!change.apply(e)) {
                    return false;
                }
                labels.saveAndFlush(e);
                return true;
            });
            return Boolean.TRUE.equals(done);
        } catch (OptimisticLockingFailureException e) {
            return false; // changed by someone else at the same time: theirs stands
        } catch (DataIntegrityViolationException e) {
            if (historyNumberTaken(e)) {
                return false; // a writer that didn't wait for the lock got there first: theirs stands
            }
            throw e;
        }
    }

    /** Whether the failure is the history's one-entry-per-number key, and nothing else. */
    static boolean historyNumberTaken(Throwable e) {
        for (Throwable t = e; t != null; t = t.getCause() == t ? null : t.getCause()) {
            if (t instanceof org.hibernate.exception.ConstraintViolationException c
                    && "uk_intent_review_event_seq".equalsIgnoreCase(c.getConstraintName())) {
                return true;
            }
        }
        return false;
    }

    private static final ObjectMapper ROLES = new ObjectMapper();

    /**
     * Build order step 83: what a label's other inputs are for, as stored beside it (canonical JSON), with no roles
     * written as none: a label stored without this was written before inputs had roles, and its tool is drafted for
     * them (SetupService.INPUTS). Build order step 84: the values approved for its scope inputs, written even when
     * there are none, so a label stored without them was approved before scopes had sets (see {@link
     * #withStoredInputs}).
     */
    static String inputRolesJson(ToolLabel l) {
        // Written even with no roles (build order step 83): a label without them was written before inputs had roles.
        Map<String, Object> m = new LinkedHashMap<>();
        Map<String, Object> roles = new LinkedHashMap<>();
        l.inputs().forEach((input, role) -> roles.put(input, role.name()));
        m.put("inputs", roles);
        if (!l.pinned().isEmpty()) {
            m.put("pinned", new LinkedHashMap<>(l.pinned()));
        }
        m.put(SCOPES, scopesJson(l.scopes()));
        return new String(CanonicalJson.bytes(m), java.nio.charset.StandardCharsets.UTF_8);
    }

    /** Where a label's approved scope values are kept beside its roles (build order step 84). */
    static final String SCOPES = "scopes";

    /** Approved scope values as stored and as files carry them: {"any":true} or {"values":[...]} per input. */
    static Map<String, Object> scopesJson(Map<String, ScopeSet> sets) {
        Map<String, Object> out = new LinkedHashMap<>();
        sets.forEach((input, set) -> out.put(input, set.any() ? Map.of("any", true) : Map.of("values", set.values())));
        return out;
    }

    /**
     * The label with the roles stored beside it. Roles that can't be read make the whole row unreadable (it then
     * decides nothing, the stricter answer), never a label that understands less or more than was approved.
     *
     * <p>Build order step 84: a label stored before scope inputs had sets of approved values was approved when a scope
     * took any value (build order step 83), so its scope inputs keep taking any value, as approved; its next review
     * shows them. A label stored since keeps exactly the sets stored with it.
     */
    static ToolLabel withStoredInputs(ToolLabel label, String json) {
        if (json == null || json.isBlank()) {
            return label;
        }
        JsonNode n;
        try {
            n = ROLES.readTree(json);
        } catch (Exception ex) {
            throw new IllegalArgumentException("input roles");
        }
        if (n == null || !n.isObject() || !n.path("inputs").isObject()) {
            throw new IllegalArgumentException("input roles");
        }
        Map<String, LabelRole> roles = new LinkedHashMap<>();
        for (Iterator<Map.Entry<String, JsonNode>> it = n.path("inputs").fields(); it.hasNext(); ) {
            Map.Entry<String, JsonNode> f = it.next();
            if (!f.getValue().isTextual()) {
                throw new IllegalArgumentException("input roles");
            }
            roles.put(f.getKey(), LabelRole.valueOf(f.getValue().asText()));
        }
        Map<String, String> pinned = new LinkedHashMap<>();
        JsonNode p = n.path("pinned");
        if (!p.isMissingNode()) {
            if (!p.isObject()) {
                throw new IllegalArgumentException("input roles");
            }
            for (Iterator<Map.Entry<String, JsonNode>> it = p.fields(); it.hasNext(); ) {
                Map.Entry<String, JsonNode> f = it.next();
                if (!f.getValue().isTextual()) {
                    throw new IllegalArgumentException("input roles");
                }
                pinned.put(f.getKey(), f.getValue().asText());
            }
        }
        for (Map.Entry<String, LabelRole> r : roles.entrySet()) {
            if (r.getValue() == LabelRole.PINNED && !pinned.containsKey(r.getKey())) {
                throw new IllegalArgumentException("input roles"); // a pinned input with no value would allow none
            }
        }
        Map<String, ScopeSet> sets = new LinkedHashMap<>();
        JsonNode sc = n.path(SCOPES);
        if (sc.isMissingNode()) {
            roles.forEach((input, role) -> {
                if (role == LabelRole.SCOPE) {
                    sets.put(input, ScopeSet.ANY); // approved before scopes had sets, when any value was understood
                }
            });
        } else {
            sets.putAll(scopeSets(sc));
        }
        return label.withInputs(roles, pinned, sets);
    }

    /** Approved scope values as {@link #scopesJson} writes them; anything else can't be read. */
    static Map<String, ScopeSet> scopeSets(JsonNode sc) {
        if (!sc.isObject()) {
            throw new IllegalArgumentException("input roles");
        }
        Map<String, ScopeSet> sets = new LinkedHashMap<>();
        for (Iterator<Map.Entry<String, JsonNode>> it = sc.fields(); it.hasNext(); ) {
            Map.Entry<String, JsonNode> f = it.next();
            JsonNode set = f.getValue();
            if (!set.isObject()) {
                throw new IllegalArgumentException("input roles");
            }
            if (set.path("any").asBoolean(false) && set.path("any").isBoolean()) {
                sets.put(f.getKey(), ScopeSet.ANY);
                continue;
            }
            JsonNode values = set.path("values");
            if (!values.isArray()) {
                throw new IllegalArgumentException("input roles");
            }
            List<String> kept = new ArrayList<>();
            for (JsonNode v : values) {
                if (!v.isTextual()) {
                    throw new IllegalArgumentException("input roles");
                }
                kept.add(v.asText());
            }
            sets.put(f.getKey(), ScopeSet.of(kept));
        }
        return sets;
    }

    /** Sets the label's content from a pack label: what the checks read, its risk tier, note and version written for. */
    private static void content(IntentLabelEntity e, LabelPack.PackLabel p) {
        ToolLabel l = p.label();
        e.setEffect(l.effect().name());
        e.setTargetArg(l.targetArg());
        e.setTargetIsList(l.targetIsList());
        e.setSideArg(l.sideArg());
        e.setQuantityArg(l.quantityArg());
        e.setRecipientArg(l.recipientArg());
        e.setInputRoles(inputRolesJson(l));
        e.setOutsideContent(l.outsideContent());
        e.setRiskTier(p.riskTier().name());
        e.setNote(l.note());
        e.setLabelS256(p.contentS256());
        e.setPinFormat(p.pinFormat());
        e.setPin(p.pin());
    }

    /** Adds one entry to the label's history, with its content at its current version. */
    private void record(IntentLabelEntity e, String type, String from, String actor, String actorKind, String reason,
                        String seenPin, LocalDateTime at) {
        record(e, type, from, actor, actorKind, null, reason, seenPin, at);
    }

    /** As above, for a change one admin asked for and {@code actor}, a second admin, approved. */
    private void record(IntentLabelEntity e, String type, String from, String actor, String actorKind,
                        String requester, String reason, String seenPin, LocalDateTime at) {
        StoredLabel now = stored(e);
        String json = now == null ? "{}" : LabelPack.contentJson(now.label(), now.riskTier());
        int seq = e.getHistoryCount() + 1;
        e.setHistoryCount(seq);
        events.save(IntentReviewEventEntity.builder()
                .id(UUID.randomUUID())
                .wsTenantName(e.getWsTenantName())
                .labelId(e.getId())
                .seq(seq)
                .labelVersion(e.getVersion())
                .eventType(type)
                .fromStatus(from)
                .toStatus(e.getStatus())
                .actor(actor)
                .actorKind(actorKind)
                .requestedBy(requester)
                .reason(reason)
                .labelJson(json)
                .labelS256(e.getLabelS256())
                .seenPin(seenPin)
                .at(at)
                .build());
    }

    private <T> T inTx(java.util.function.Supplier<T> work) {
        return tx == null ? work.get() : tx.execute(status -> work.get());
    }

    private static LocalDateTime utc(Instant now) {
        return LocalDateTime.ofInstant(now == null ? Instant.now() : now, ZoneOffset.UTC);
    }

    private static Instant instant(LocalDateTime at) {
        return at == null ? null : at.toInstant(ZoneOffset.UTC);
    }

    /**
     * One tenant's labels that decide steps, as read at one time, with where each of its servers and agents was last
     * kept. Labels are found by registration key (the server or agent and the tool's own name there), one per address
     * the tool was reviewed at, or by published name. A published name two registrations share (a server named "a"
     * with a tool "b_c" and one named "a_b" with a tool "c") finds nothing by name; only its registration key finds it.
     * Which address applies is the caller's to say: the label store doesn't know where a step is sent.
     */
    public static final class TenantLabels {

        static final TenantLabels EMPTY = new TenantLabels(List.of(), List.of(), Map.of(), 0);

        private final Map<String, List<StoredLabel>> byKey = new HashMap<>();
        /** Labels that decide nothing because their tool changed beyond wording since approval (build order step 41). */
        private final Map<String, List<StoredLabel>> changedByKey = new HashMap<>();
        private final Map<String, String> changedByName = new HashMap<>();
        private final Set<String> changedSharedNames = new HashSet<>();
        private final Map<String, String> byName = new HashMap<>();
        private final Set<String> sharedNames = new HashSet<>();
        private final Map<String, String> keptAddresses;
        private final List<StoredLabel> all;
        final long loadedAt;

        TenantLabels(List<StoredLabel> labels, Map<String, String> keptAddresses, long loadedAt) {
            this(labels, List.of(), keptAddresses, loadedAt);
        }

        TenantLabels(List<StoredLabel> labels, List<StoredLabel> changed, Map<String, String> keptAddresses,
                     long loadedAt) {
            this.loadedAt = loadedAt;
            for (StoredLabel s : changed == null ? List.<StoredLabel>of() : changed) {
                if (s == null || s.label() == null) {
                    continue;
                }
                CapabilityType type = s.label().type();
                String reg = regKey(type, s.owner(), s.key());
                changedByKey.computeIfAbsent(reg, k -> new ArrayList<>()).add(s);
                String name = nameKey(type, s.publicName());
                if (changedSharedNames.contains(name)) {
                    continue;
                }
                String before = changedByName.putIfAbsent(name, reg);
                if (before != null && !before.equals(reg)) {
                    changedByName.remove(name);
                    changedSharedNames.add(name);
                }
            }
            this.keptAddresses = keptAddresses == null ? Map.of() : Map.copyOf(keptAddresses);
            List<StoredLabel> sorted = new ArrayList<>(labels);
            sorted.sort(SORTING);
            this.all = Collections.unmodifiableList(sorted);
            for (StoredLabel s : sorted) {
                CapabilityType type = s.label().type();
                String reg = regKey(type, s.owner(), s.key());
                byKey.computeIfAbsent(reg, k -> new ArrayList<>()).add(s);
                String name = nameKey(type, s.publicName());
                if (sharedNames.contains(name)) {
                    continue;
                }
                String before = byName.putIfAbsent(name, reg);
                if (before != null && !before.equals(reg)) {
                    byName.remove(name);
                    sharedNames.add(name);
                }
            }
        }

        /**
         * Every label of the tool or skill with this registration key that decides nothing because its tool changed
         * beyond wording since it was approved (build order step 41), one per address it was reviewed at.
         */
        public List<StoredLabel> changedByKey(CapabilityType type, String owner, String key) {
            if (type == null || owner == null || key == null) {
                return List.of();
            }
            return List.copyOf(changedByKey.getOrDefault(regKey(type, owner, key), List.of()));
        }

        /** {@link #changedByKey} by published name: empty when none, or when two registrations share the name. */
        public List<StoredLabel> changedByName(CapabilityType type, String publicName) {
            if (type == null || publicName == null || changedSharedNames.contains(nameKey(type, publicName))) {
                return List.of();
            }
            String reg = changedByName.get(nameKey(type, publicName));
            return reg == null ? List.of() : List.copyOf(changedByKey.getOrDefault(reg, List.of()));
        }

        /** Every deciding label of the tool or skill with this registration key, one per address it was reviewed at. */
        public List<StoredLabel> byKey(CapabilityType type, String owner, String key) {
            if (type == null || owner == null || key == null) {
                return List.of();
            }
            return List.copyOf(byKey.getOrDefault(regKey(type, owner, key), List.of()));
        }

        /** The label of the tool or skill with this registration key that was reviewed at this address, if one decides. */
        public Optional<StoredLabel> byKey(CapabilityType type, String owner, String key, String address) {
            for (StoredLabel s : byKey(type, owner, key)) {
                if (s.boundTo(address)) {
                    return Optional.of(s);
                }
            }
            return Optional.empty();
        }

        /**
         * Every deciding label of the one registration published under this name (one per address it was reviewed at);
         * empty when none is, or when two registrations share the name.
         */
        public List<StoredLabel> byName(CapabilityType type, String publicName) {
            if (type == null || publicName == null) {
                return List.of();
            }
            String reg = byName.get(nameKey(type, publicName));
            return reg == null ? List.of() : List.copyOf(byKey.getOrDefault(reg, List.of()));
        }

        /** Whether two of the tenant's registrations share this published name (then only a registration key finds one). */
        public boolean sharedName(CapabilityType type, String publicName) {
            return type != null && publicName != null && sharedNames.contains(nameKey(type, publicName));
        }

        /**
         * Where the server or agent was when the gateway last kept what it declares, as an address fingerprint; empty
         * when it was never kept or its kept items disagree.
         */
        public Optional<String> keptAddress(String protocol, String owner) {
            if (protocol == null || owner == null) {
                return Optional.empty();
            }
            return Optional.ofNullable(keptAddresses.get(ownerKey(protocol, owner)));
        }

        /** Every label that decides somewhere, by kind, server or agent, and name. */
        public Collection<StoredLabel> all() {
            return all;
        }

        public int size() {
            return all.size();
        }

        static String ownerKey(String protocol, String owner) {
            return protocol + "\u0000" + owner;
        }

        private static String regKey(CapabilityType type, String owner, String key) {
            return type.name() + "\u0000" + owner + "\u0000" + key;
        }

        private static String nameKey(CapabilityType type, String name) {
            return type.name() + "\u0000" + name;
        }
    }
}
