package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.Pins;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelRiskTier;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelStatus;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredLabel;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolEffect;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolLabel;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import lombok.extern.slf4j.Slf4j;
import org.springframework.dao.DataIntegrityViolationException;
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

    /** The unique keys the labels rely on (the label's registration key and each history entry's place). */
    static final int LABEL_KEYS = 2;

    private static final List<String> DECIDING = List.of(LabelStatus.APPROVED.name(), LabelStatus.STALE.name());

    private final IntentLabelRepository labels;
    private final IntentReviewEventRepository events;
    private final TransactionTemplate tx;
    private final long refreshNanos;

    private final Map<String, TenantLabels> cache = new ConcurrentHashMap<>();
    private final Map<String, AtomicLong> generations = new ConcurrentHashMap<>();
    private final Set<String> readWarned = ConcurrentHashMap.newKeySet();

    public LabelStore(IntentLabelRepository labels, IntentReviewEventRepository events,
                      PlatformTransactionManager transactions, IntentProperties properties) {
        this.labels = labels;
        this.events = events;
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
                    + LABEL_KEYS + ": uk_intent_label_key, uk_intent_review_event_seq), so labels can't be kept "
                    + "safely. Recreate the intent_label and intent_review_event tables");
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
    }

    private TenantLabels load(String tenant, long now) {
        List<StoredLabel> list = new ArrayList<>();
        for (IntentLabelEntity e : labels.findByWsTenantNameAndStatusIn(tenant, DECIDING)) {
            StoredLabel s = stored(e);
            if (s != null) {
                list.add(s);
            }
        }
        return new TenantLabels(list, now);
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

    static final Comparator<StoredLabel> SORTING = Comparator
            .comparing((StoredLabel s) -> s.label().type() == CapabilityType.SKILL ? 1 : 0)
            .thenComparing(s -> Objects.toString(s.owner(), ""))
            .thenComparing(s -> Objects.toString(s.key(), ""));

    /** The stored row as the checks read it; null (with a warning) for a row that can't be read as a label. */
    static StoredLabel stored(IntentLabelEntity e) {
        try {
            CapabilityType type = CapabilityType.valueOf(e.getKind());
            if (type != CapabilityType.TOOL && type != CapabilityType.SKILL) {
                throw new IllegalArgumentException("kind");
            }
            ToolLabel label = new ToolLabel(type, e.getPublishedName(), ToolEffect.valueOf(e.getEffect()),
                    e.getTargetArg(), e.isTargetIsList(), e.getSideArg(), e.getQuantityArg(), e.getRecipientArg(),
                    e.isOutsideContent(), e.getNote());
            LabelStatus status = LabelStatus.of(e.getStatus());
            if (status == null) {
                throw new IllegalArgumentException("status");
            }
            return new StoredLabel(e.getId(), e.getWsTenantName(), e.getProtocol(), e.getOwnerName(),
                    e.getUpstreamKey(), e.getVersion(), status, LabelRiskTier.valueOf(e.getRiskTier()), label,
                    e.getPinFormat(), e.getPin(), e.getSource(), e.getApprovedBy(), instant(e.getApprovedAt()),
                    e.getReason());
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
     */
    public StoredLabel draft(String tenant, LabelPack.PackLabel p, String source,
                             IntentCapabilitySnapshotEntity seen, String actor, String reason, Instant now) {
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
            e.setEndpointS256(seen == null ? null : seen.getEndpointS256());
            e.setEndpointOrigin(seen == null ? null : seen.getEndpointOrigin());
            record(e, DRAFTED, null, actor, SYSTEM, reason, seen == null ? null : seen.getPin(), at);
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
            e.setApprovedBy(actor);
            e.setApprovedByKind(actorKind);
            e.setApprovedAt(at);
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
            LocalDateTime at = utc(now);
            String from = e.getStatus();
            String seenPin = seen == null ? null : seen.getPin();
            e.setVersion(e.getVersion() + 1);
            content(e, p);
            e.setSource(source);
            e.setEndpointS256(seen == null ? e.getEndpointS256() : seen.getEndpointS256());
            e.setEndpointOrigin(seen == null ? e.getEndpointOrigin() : seen.getEndpointOrigin());
            e.setStatus(LabelStatus.DRAFT.name());
            e.setApprovedBy(null);
            e.setApprovedByKind(null);
            e.setApprovedAt(null);
            e.setReason(reason);
            e.setUpdatedAt(at);
            if (!LabelStatus.DRAFT.name().equals(from)) {
                e.setStatusChangedAt(at);
            }
            record(e, EDITED, from, actor, SYSTEM, reason, seenPin, at);
            if (approveNow) {
                e.setStatus(LabelStatus.APPROVED.name());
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

    /** Sets the label's content from a pack label: what the checks read, its risk tier, note and version written for. */
    private static void content(IntentLabelEntity e, LabelPack.PackLabel p) {
        ToolLabel l = p.label();
        e.setEffect(l.effect().name());
        e.setTargetArg(l.targetArg());
        e.setTargetIsList(l.targetIsList());
        e.setSideArg(l.sideArg());
        e.setQuantityArg(l.quantityArg());
        e.setRecipientArg(l.recipientArg());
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
     * One tenant's labels that decide steps, as read at one time: by registration key (the server or agent and the
     * tool's own name there) and by published name. A published name two labels share (a server named "a" with a tool
     * "b_c" and one named "a_b" with a tool "c") gives no label by name; only its registration key finds it.
     */
    public static final class TenantLabels {

        static final TenantLabels EMPTY = new TenantLabels(List.of(), 0);

        private final Map<String, StoredLabel> byKey = new HashMap<>();
        private final Map<String, StoredLabel> byName = new HashMap<>();
        private final Set<String> sharedNames = new HashSet<>();
        private final List<StoredLabel> all;
        final long loadedAt;

        TenantLabels(List<StoredLabel> labels, long loadedAt) {
            this.loadedAt = loadedAt;
            List<StoredLabel> sorted = new ArrayList<>(labels);
            sorted.sort(SORTING);
            this.all = Collections.unmodifiableList(sorted);
            for (StoredLabel s : sorted) {
                CapabilityType type = s.label().type();
                byKey.put(regKey(type, s.owner(), s.key()), s);
                String name = nameKey(type, s.publicName());
                if (sharedNames.contains(name)) {
                    continue;
                }
                if (byName.putIfAbsent(name, s) != null) {
                    byName.remove(name);
                    sharedNames.add(name);
                }
            }
        }

        /** The label of the tool or skill with this registration key, if one decides. */
        public Optional<StoredLabel> byKey(CapabilityType type, String owner, String key) {
            if (type == null || owner == null || key == null) {
                return Optional.empty();
            }
            return Optional.ofNullable(byKey.get(regKey(type, owner, key)));
        }

        /** The label of the tool or skill published under this name, if exactly one decides. */
        public Optional<StoredLabel> byName(CapabilityType type, String publicName) {
            if (type == null || publicName == null) {
                return Optional.empty();
            }
            return Optional.ofNullable(byName.get(nameKey(type, publicName)));
        }

        /** Whether two of the tenant's labels share this published name (then only a registration key finds one). */
        public boolean sharedName(CapabilityType type, String publicName) {
            return type != null && publicName != null && sharedNames.contains(nameKey(type, publicName));
        }

        /** Every label that decides, by kind, server or agent, and name. */
        public Collection<StoredLabel> all() {
            return all;
        }

        public int size() {
            return all.size();
        }

        private static String regKey(CapabilityType type, String owner, String key) {
            return type.name() + "\u0000" + owner + "\u0000" + key;
        }

        private static String nameKey(CapabilityType type, String name) {
            return type.name() + "\u0000" + name;
        }
    }
}
