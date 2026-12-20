package com.ws.wsAgenticSecurityGateway.intent.pack;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelStatus;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredLabel;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolLabel;
import com.ws.wsAgenticSecurityGateway.intent.service.CanonicalJson;
import com.ws.wsAgenticSecurityGateway.intent.setup.LabelStore;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.domain.PageRequest;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionOperations;
import org.springframework.transaction.support.TransactionTemplate;

import java.lang.reflect.RecordComponent;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Function;

/**
 * The tenants' config packs, per door (build order step 45). A pack is installed on a door from a shipped pack file;
 * each of its items is a draft until an admin approves it. Approving binds the item to each label it relies on as
 * that label decides then (its tool version and what the label says). An approved item is in force only while every
 * one of those labels still decides as it did:
 * <ul>
 *   <li>a label whose tool changed beyond its wording since approval (Stale, build order step 41) suspends it;</li>
 *   <li>a label that isn't approved any more suspends it;</li>
 *   <li>a label approved again with other content suspends it until an admin approves the item again;</li>
 *   <li>a label whose tool's wording alone changed still decides (step 41), so the item stays in force, flagged.</li>
 * </ul>
 * A suspended item decides nothing: what the gateway reads from a pack only ever narrows when an item stops.
 *
 * <p>Changes to one tenant's packs run one at a time ({@code pg_advisory_xact_lock}); an admin's change names the
 * item version the page showed, and a change made from an older page is refused. Every change is written to the
 * item's history and mirrored into the audit trail. The upkeep records when items stop and start deciding.
 *
 * <p>What the gateway reads from a door's pack today is its request forms ({@link #forms}); the other sections are
 * stored and approved, and used by the checks as the engine plan moves each of them onto the pack.
 */
@Slf4j
@Service
public class PackStore implements org.springframework.beans.factory.SmartInitializingSingleton {

    /** How long one change may take before it is given up. */
    static final int CHANGE_TIMEOUT_SECONDS = 10;
    /** How long a tenant's items read once are used before they are read again. */
    static final long REFRESH_NANOS = 5_000_000_000L;

    // Why an approved item decides nothing: stable codes, stored and shown in plain words.
    public static final String LABEL_CHANGED = "label-changed";
    public static final String LABEL_NOT_APPROVED = "label-not-approved";
    public static final String LABEL_DIFFERENT = "label-different";

    static final String SYSTEM = "system";
    static final String DEV_ACTOR = "Automatic development setup";

    static final String NO_PACK = "There's no shipped config pack by that name.";
    static final String OTHER_PACK = "This door has the %s config pack. Remove it before installing another one.";
    static final String OTHER_VERSION = "This door has version %d of the %s config pack. A pack can't be updated in "
            + "place yet: remove it, then install version %d.";
    static final String NOT_DRAFT = "This item is already approved and in force.";
    static final String RETIRED_ITEM = "This item was removed with its pack.";
    static final String NEEDS_LABELS = "Approve the label of %s on the Intent setup page first: %s.";
    static final String NOTHING_TO_REMOVE = "This door has no config pack.";
    static final String NOTHING_TO_APPROVE = "There's nothing to approve on this door.";
    static final String BAD_REASON = "Give a reason of 10 to 500 characters.";

    /** An admin's reason: 10 to 500 characters once trimmed. */
    static boolean validReason(String reason) {
        if (reason == null) {
            return false;
        }
        int n = reason.strip().length();
        return n >= 10 && n <= 500;
    }

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final TypeReference<List<PackFile.Need>> NEEDS = new TypeReference<>() {
    };
    private static final TypeReference<List<Bound>> BOUNDS = new TypeReference<>() {
    };

    /**
     * One label an approved item is bound to: the tool, its public name, the tool version the label decided for, and
     * the fingerprint of what the label says (its content without the note), which must stay the same.
     */
    public record Bound(String protocol, String owner, String key, String name, String pinFormat, String pin,
                        String meaning) {
    }

    /** Where an item stands. */
    public enum State { DRAFT, IN_FORCE, SUSPENDED }

    /**
     * One label an item relies on, as it stands now.
     *
     * @param name      the tool's or skill's public name
     * @param state     plain words for where its label stands
     * @param decides   whether its label decides now
     * @param wordingChanged its label is Stale with only its tool's wording changed (still decides)
     */
    public record NeedView(String name, String state, boolean decides, boolean wordingChanged) {
    }

    /**
     * One item as an admin sees it.
     *
     * @param cause      why a suspended item decides nothing (a code), or null
     * @param causeText  the same, in plain words
     * @param canApprove whether the labels it needs decide now, so an admin can approve it (drafts, and suspended
     *                   items an admin can approve again)
     * @param flagged    plain words for an item in force whose label's tool changed only in wording, or null
     */
    public record ItemView(IntentPackItemEntity row, PackSection section, State state, String cause, String causeText,
                           boolean canApprove, String flagged, List<NeedView> needs) {
    }

    /** A door's pack: its name and version (null when it has none) and its items, drafts and approved. */
    public record DoorPack(String door, String pack, Integer packVersion, List<ItemView> items) {

        public long count(State s) {
            return items.stream().filter(i -> i.state() == s).count();
        }
    }

    /**
     * The request forms a door's pack has in force: the parts of a request the gateway may read there.
     *
     * @param parts the parts ("read", "change", "send") with a form in force
     * @param pack  the pack's name, or null when the door has none
     */
    public record DoorForms(Set<String> parts, String pack) {

        public static final DoorForms NONE = new DoorForms(Set.of(), null);

        public boolean has(String part) {
            return parts.contains(part);
        }

        public boolean any() {
            return !parts.isEmpty();
        }
    }

    /** The outcome of an admin's change. */
    public sealed interface Result permits Done, Unchanged, Conflict, NotFound, Refused, Invalid, Unavailable {
    }

    /** What the admin sent can't be used, with a plain message. */
    public record Invalid(String message) implements Result {
    }

    /** It was made: these items changed (and these were skipped, with why, when approving several). */
    public record Done(List<IntentPackItemEntity> changed, Map<String, String> skipped) implements Result {
    }

    /** Nothing needed changing. */
    public record Unchanged() implements Result {
    }

    /** The item changed since the admin's page read it. */
    public record Conflict(long currentVersion) implements Result {
    }

    public record NotFound() implements Result {
    }

    /** Refused, with a plain message. */
    public record Refused(String message) implements Result {
    }

    /** The store couldn't be written. */
    public record Unavailable() implements Result {
    }

    private record Cached(List<IntentPackItemEntity> rows, long loadedAt) {
    }

    private final IntentPackItemRepository items;
    private final IntentPackEventRepository events;
    private final PackFiles files;
    private final LabelStore labels;
    private final GatewayAuditService audit;
    private final TransactionOperations transactions;
    private final Clock clock;
    private final boolean backgroundJobs;
    private final Map<String, Cached> cache = new ConcurrentHashMap<>();
    private volatile Instant lastReadWarn = Instant.EPOCH;

    @Autowired
    public PackStore(IntentPackItemRepository items, IntentPackEventRepository events, PackFiles files,
                     LabelStore labels, GatewayAuditService audit, PlatformTransactionManager transactionManager,
                     IntentProperties properties) {
        this(items, events, files, labels, audit, changeTransactions(transactionManager), Clock.systemUTC(),
                properties.isBackgroundJobs());
    }

    PackStore(IntentPackItemRepository items, IntentPackEventRepository events, PackFiles files, LabelStore labels,
              GatewayAuditService audit, TransactionOperations transactions, Clock clock, boolean backgroundJobs) {
        this.items = items;
        this.events = events;
        this.files = files;
        this.labels = labels;
        this.audit = audit;
        this.transactions = transactions;
        this.clock = clock;
        this.backgroundJobs = backgroundJobs;
    }

    private static TransactionOperations changeTransactions(PlatformTransactionManager transactionManager) {
        TransactionTemplate template = new TransactionTemplate(transactionManager);
        template.setTimeout(CHANGE_TIMEOUT_SECONDS);
        return template;
    }

    /** The pack table's key must exist: checked once before the gateway takes requests. */
    @Override
    public void afterSingletonsInstantiated() {
        long keys;
        try {
            keys = items.countPackKeys();
        } catch (RuntimeException e) {
            throw new IllegalStateException("The config pack store couldn't be read at startup", e);
        }
        if (keys != 1) {
            throw new IllegalStateException("The config pack table is missing its key uk_intent_pack_item_door_key");
        }
    }

    // ── Reading ─────────────────────────────────────────────────────────────────────────────────────────────

    /** The shipped packs an admin can install. */
    public List<PackFile> shipped() {
        return files.all();
    }

    /**
     * The request forms a door's pack has in force, for the request reader. Never throws: when the items can't be
     * read and none were read before, the door has none (the reader then reads nothing there).
     */
    public DoorForms forms(String tenant, String door) {
        if (tenant == null || tenant.isBlank() || door == null || door.isBlank()) {
            return DoorForms.NONE;
        }
        try {
            DoorPack p = view(tenant, door, rows(tenant));
            Set<String> parts = new LinkedHashSet<>();
            for (ItemView i : p.items()) {
                if (i.section() == PackSection.FORM && i.state() == State.IN_FORCE) {
                    String part = MAPPER.readTree(i.row().getBody()).path("part").asText(null);
                    if (part != null && PackFile.PARTS.contains(part)) {
                        parts.add(part);
                    }
                }
            }
            return new DoorForms(Set.copyOf(parts), p.pack());
        } catch (Exception e) {
            warnRead(tenant, e);
            return DoorForms.NONE;
        }
    }

    /** A door's pack as an admin sees it: drafts and approved items, with where each stands now. */
    public DoorPack door(String tenant, String door) {
        return view(tenant, door, readRows(tenant));
    }

    /** One item's history, newest first. */
    public List<IntentPackEventEntity> history(String tenant, UUID item, int limit) {
        return events.history(tenant, item, PageRequest.of(0, Math.max(1, Math.min(limit, 100))));
    }

    /** One item of a tenant, in any state. */
    public Optional<IntentPackItemEntity> item(String tenant, UUID id) {
        return id == null ? Optional.empty() : items.findById(id).filter(r -> r.getWsTenantName().equals(tenant));
    }

    private List<IntentPackItemEntity> rows(String tenant) {
        Cached held = cache.get(tenant);
        long now = System.nanoTime();
        if (held != null && now - held.loadedAt() < REFRESH_NANOS) {
            return held.rows();
        }
        try {
            return readRows(tenant);
        } catch (RuntimeException e) {
            if (held != null) {
                warnRead(tenant, e);
                return held.rows();
            }
            throw e;
        }
    }

    private List<IntentPackItemEntity> readRows(String tenant) {
        List<IntentPackItemEntity> read = List.copyOf(items.findByTenant(tenant));
        cache.put(tenant, new Cached(read, System.nanoTime()));
        return read;
    }

    /** Forgets the tenant's copy, so the next read sees every change committed so far. */
    public void forget(String tenant) {
        if (tenant != null) {
            cache.remove(tenant);
        }
    }

    private void warnRead(String tenant, Exception e) {
        Instant now = clock.instant();
        if (now.isAfter(lastReadWarn.plusSeconds(60))) {
            lastReadWarn = now;
            log.warn("Config packs of tenant '{}' couldn't be read ({}); the request forms read before are used, or "
                    + "none", tenant, e.getClass().getSimpleName());
        }
    }

    DoorPack view(String tenant, String door, List<IntentPackItemEntity> all) {
        LabelStore.TenantLabels deciding = labels.deciding(tenant);
        List<ItemView> out = new ArrayList<>();
        String pack = null;
        Integer version = null;
        for (IntentPackItemEntity r : all) {
            if (!door.equals(r.getDoorClientId()) || IntentPackItemEntity.RETIRED.equals(r.getStatus())) {
                continue;
            }
            pack = r.getPackName();
            version = r.getPackVersion();
            out.add(itemView(r, deciding));
        }
        out.sort(Comparator.comparing((ItemView i) -> i.section().ordinal())
                .thenComparing(i -> i.row().getItemKey()));
        return new DoorPack(door, pack, version, List.copyOf(out));
    }

    ItemView itemView(IntentPackItemEntity r, LabelStore.TenantLabels deciding) {
        PackSection section = PackSection.of(r.getSection());
        List<PackFile.Need> needs = needsOf(r);
        List<NeedView> needViews = new ArrayList<>();
        String blocked = null;
        for (PackFile.Need n : needs) {
            NeedView v = needView(n, deciding);
            needViews.add(v);
            if (!v.decides() && blocked == null) {
                blocked = v.name() + " (" + v.state() + ")";
            }
        }
        boolean labelsDecide = blocked == null;
        if (!IntentPackItemEntity.APPROVED.equals(r.getStatus())) {
            return new ItemView(r, section, State.DRAFT, null, null, labelsDecide, null, List.copyOf(needViews));
        }
        Check c = check(boundOf(r), deciding);
        if (c.cause() == null) {
            return new ItemView(r, section, State.IN_FORCE, null, null, false, c.flagged(), List.copyOf(needViews));
        }
        return new ItemView(r, section, State.SUSPENDED, c.cause(), c.text(), labelsDecide, null,
                List.copyOf(needViews));
    }

    private NeedView needView(PackFile.Need n, LabelStore.TenantLabels deciding) {
        CapabilityType type = typeOf(n.protocol());
        String name = publicName(n.protocol(), n.owner(), n.key());
        List<StoredLabel> changed = deciding.changedByKey(type, n.owner(), n.key());
        if (!changed.isEmpty()) {
            return new NeedView(name, "its tool changed since its label was approved", false, false);
        }
        List<StoredLabel> now = deciding.byKey(type, n.owner(), n.key());
        if (now.isEmpty()) {
            return new NeedView(name, "its label isn't approved", false, false);
        }
        boolean wording = now.stream().anyMatch(s -> s.status() == LabelStatus.STALE);
        String shown = now.get(0).publicName();
        return new NeedView(shown != null ? shown : name, wording ? "approved; its tool's wording changed"
                : "approved", true, wording);
    }

    /** Where an approved item stands against its labels now. */
    record Check(String cause, String text, String flagged) {
    }

    static Check check(List<Bound> bound, LabelStore.TenantLabels deciding) {
        String flagged = null;
        for (Bound b : bound) {
            CapabilityType type = typeOf(b.protocol());
            String name = b.name() != null ? b.name() : publicName(b.protocol(), b.owner(), b.key());
            if (!deciding.changedByKey(type, b.owner(), b.key()).isEmpty()) {
                return new Check(LABEL_CHANGED, "The tool " + name + " changed since its label was approved; its "
                        + "label waits for review.", null);
            }
            List<StoredLabel> now = deciding.byKey(type, b.owner(), b.key());
            if (now.isEmpty()) {
                return new Check(LABEL_NOT_APPROVED, "The label of " + name + " isn't approved.", null);
            }
            StoredLabel same = now.stream().filter(s -> b.meaning().equals(meaning(s))).findFirst().orElse(null);
            if (same == null) {
                return new Check(LABEL_DIFFERENT, "The label of " + name + " was approved again and now says "
                        + "something else: approve this item again.", null);
            }
            if (same.status() == LabelStatus.STALE && flagged == null) {
                flagged = "The tool " + name + " changed its wording only; its label still decides.";
            }
        }
        return new Check(null, null, flagged);
    }

    // ── Admins' changes ─────────────────────────────────────────────────────────────────────────────────────

    /** Installs a shipped pack on a door: every item becomes a draft. */
    public Result install(String tenant, String door, String packName, String reason, String adminSub,
                          String adminName, String requestId) {
        if (!validReason(reason)) {
            return new Invalid(BAD_REASON);
        }
        Optional<PackFile> file = packName == null ? Optional.empty() : files.find(packName.strip());
        if (file.isEmpty()) {
            return new Invalid(NO_PACK);
        }
        PackFile p = file.get();
        String why = reason.strip();
        return write(tenant, (at) -> {
            List<IntentPackItemEntity> rows = items.findByDoor(tenant, door);
            for (IntentPackItemEntity r : rows) {
                if (IntentPackItemEntity.RETIRED.equals(r.getStatus())) {
                    continue;
                }
                if (!r.getPackName().equals(p.name())) {
                    return new Refused(String.format(OTHER_PACK, r.getPackName()));
                }
                if (r.getPackVersion() != p.packVersion()) {
                    return new Refused(String.format(OTHER_VERSION, r.getPackVersion(), r.getPackName(),
                            p.packVersion()));
                }
            }
            Map<String, IntentPackItemEntity> byKey = new LinkedHashMap<>();
            rows.forEach(r -> byKey.put(r.getSection() + "/" + r.getItemKey(), r));
            List<IntentPackItemEntity> changed = new ArrayList<>();
            for (PackFile.Item i : p.items()) {
                IntentPackItemEntity r = byKey.get(i.section().name() + "/" + i.key());
                if (r != null && !IntentPackItemEntity.RETIRED.equals(r.getStatus())) {
                    continue; // installed already
                }
                if (r == null) {
                    r = IntentPackItemEntity.builder().id(UUID.randomUUID()).wsTenantName(tenant).doorClientId(door)
                            .section(i.section().name()).itemKey(i.key()).version(0L).build();
                }
                r.setPackName(p.name());
                r.setPackVersion(p.packVersion());
                r.setTitle(i.title());
                r.setBody(i.bodyJson());
                r.setBodyS256(i.bodyS256());
                r.setNeeds(json(i.needs()));
                r.setBound(null);
                r.setStatus(IntentPackItemEntity.DRAFT);
                r.setVersion(r.getVersion() + 1);
                r.setSource(p.source());
                stamp(r, at, adminSub, adminName, why);
                r.setApprovedAt(null);
                r.setApprovedBy(null);
                r.setApprovedByName(null);
                clearSuspension(r);
                items.save(r);
                event(r, IntentPackEventEntity.INSTALLED, at, adminSub, adminName, why, null, null);
                changed.add(r);
            }
            if (changed.isEmpty()) {
                return new Unchanged();
            }
            return new Done(changed, Map.of());
        }, done -> audit(tenant, door, "INSTALLED", done, p.name(), p.packVersion(), adminSub, adminName, why,
                requestId));
    }

    /** An admin approves one item: a draft, or a suspended item whose labels decide again. */
    public Result approve(String tenant, String door, UUID id, long expectedVersion, String reason, String adminSub,
                          String adminName, String requestId) {
        if (!validReason(reason)) {
            return new Invalid(BAD_REASON);
        }
        if (id == null) {
            return new NotFound();
        }
        String why = reason.strip();
        return write(tenant, (at) -> {
            IntentPackItemEntity r = items.findById(id).orElse(null);
            if (r == null || !tenant.equals(r.getWsTenantName()) || !door.equals(r.getDoorClientId())) {
                return new NotFound();
            }
            if (r.getVersion() != expectedVersion) {
                return new Conflict(r.getVersion());
            }
            if (IntentPackItemEntity.RETIRED.equals(r.getStatus())) {
                return new Refused(RETIRED_ITEM);
            }
            LabelStore.TenantLabels deciding = labels.deciding(tenant);
            ItemView v = itemView(r, deciding);
            if (v.state() == State.IN_FORCE) {
                return new Unchanged();
            }
            String refused = approveOne(r, deciding, at, adminSub, adminName, why);
            if (refused != null) {
                return new Refused(refused);
            }
            return new Done(List.of(r), Map.of());
        }, done -> audit(tenant, door, "APPROVED", done, null, null, adminSub, adminName, why, requestId));
    }

    /**
     * An admin approves every draft and suspended item of a door that the page showed at these versions and whose
     * labels decide; the others are skipped, with why.
     */
    public Result approveAll(String tenant, String door, Map<UUID, Long> seen, String reason, String adminSub,
                             String adminName, String requestId) {
        if (!validReason(reason)) {
            return new Invalid(BAD_REASON);
        }
        if (seen == null || seen.isEmpty()) {
            return new Refused(NOTHING_TO_APPROVE);
        }
        String why = reason.strip();
        return write(tenant, (at) -> {
            LabelStore.TenantLabels deciding = labels.deciding(tenant);
            List<IntentPackItemEntity> changed = new ArrayList<>();
            Map<String, String> skipped = new LinkedHashMap<>();
            for (IntentPackItemEntity r : items.findByDoor(tenant, door)) {
                if (IntentPackItemEntity.RETIRED.equals(r.getStatus()) || !seen.containsKey(r.getId())) {
                    continue;
                }
                ItemView v = itemView(r, deciding);
                if (v.state() == State.IN_FORCE) {
                    continue;
                }
                if (!Objects.equals(seen.get(r.getId()), r.getVersion())) {
                    skipped.put(r.getTitle(), "it changed since the page was read");
                    continue;
                }
                String refused = approveOne(r, deciding, at, adminSub, adminName, why);
                if (refused != null) {
                    skipped.put(r.getTitle(), refused);
                    continue;
                }
                changed.add(r);
            }
            if (changed.isEmpty()) {
                return skipped.isEmpty() ? new Refused(NOTHING_TO_APPROVE) : new Done(List.of(), skipped);
            }
            return new Done(changed, skipped);
        }, done -> audit(tenant, door, "APPROVED", done, null, null, adminSub, adminName, why, requestId));
    }

    /** An admin removes a door's pack: every item is retired, with its history kept. */
    public Result remove(String tenant, String door, String reason, String adminSub, String adminName,
                         String requestId) {
        if (!validReason(reason)) {
            return new Invalid(BAD_REASON);
        }
        String why = reason.strip();
        String[] pack = new String[1];
        Integer[] version = new Integer[1];
        return write(tenant, (at) -> {
            List<IntentPackItemEntity> changed = new ArrayList<>();
            for (IntentPackItemEntity r : items.findByDoor(tenant, door)) {
                if (IntentPackItemEntity.RETIRED.equals(r.getStatus())) {
                    continue;
                }
                pack[0] = r.getPackName();
                version[0] = r.getPackVersion();
                r.setStatus(IntentPackItemEntity.RETIRED);
                r.setVersion(r.getVersion() + 1);
                stamp(r, at, adminSub, adminName, why);
                clearSuspension(r);
                items.save(r);
                event(r, IntentPackEventEntity.REMOVED, at, adminSub, adminName, why, null, null);
                changed.add(r);
            }
            if (changed.isEmpty()) {
                return new Refused(NOTHING_TO_REMOVE);
            }
            return new Done(changed, Map.of());
        }, done -> audit(tenant, door, "REMOVED", done, pack[0], version[0], adminSub, adminName, why, requestId));
    }

    /** Approves one item in the open transaction: null when done, else why it can't be. */
    private String approveOne(IntentPackItemEntity r, LabelStore.TenantLabels deciding, LocalDateTime at,
                              String adminSub, String adminName, String reason) {
        List<Bound> bound = new ArrayList<>();
        List<String> missing = new ArrayList<>();
        String why = null;
        for (PackFile.Need n : needsOf(r)) {
            CapabilityType type = typeOf(n.protocol());
            String name = publicName(n.protocol(), n.owner(), n.key());
            List<StoredLabel> now = deciding.changedByKey(type, n.owner(), n.key()).isEmpty()
                    ? deciding.byKey(type, n.owner(), n.key()) : List.of();
            if (now.isEmpty()) {
                missing.add(name);
                why = why != null ? why : (deciding.changedByKey(type, n.owner(), n.key()).isEmpty()
                        ? "its label isn't approved" : "its tool changed since its label was approved");
                continue;
            }
            StoredLabel pick = now.stream().filter(s -> n.pin().equals(s.pin())).findFirst().orElse(now.get(0));
            bound.add(new Bound(n.protocol(), n.owner(), n.key(), pick.publicName() != null ? pick.publicName() : name,
                    pick.pinFormat(), pick.pin(), meaning(pick)));
        }
        if (!missing.isEmpty()) {
            return String.format(NEEDS_LABELS, String.join(", ", missing), why);
        }
        r.setBound(json(bound));
        r.setStatus(IntentPackItemEntity.APPROVED);
        r.setVersion(r.getVersion() + 1);
        stamp(r, at, adminSub, adminName, reason);
        r.setApprovedAt(at);
        r.setApprovedBy(adminSub);
        r.setApprovedByName(adminName);
        clearSuspension(r);
        items.save(r);
        event(r, IntentPackEventEntity.APPROVED, at, adminSub, adminName, reason, r.getBound(), null);
        return null;
    }

    // ── The development setup ───────────────────────────────────────────────────────────────────────────────

    /**
     * Development only: installs the named shipped pack on the default door unless the door has ever had a pack, and
     * approves every item the setup installed whose labels decide, recorded as the development setup. A pack an
     * admin removed is never installed again, and an item an admin approved or installed is never touched.
     *
     * @return how many items were installed and approved
     */
    public int[] devSeed(String tenant, String door, String packName) {
        Optional<PackFile> file = files.find(packName);
        if (file.isEmpty() || tenant == null || door == null) {
            return new int[]{0, 0};
        }
        String reasonInstall = "Installed by the development setup from the shipped " + packName + " pack.";
        String reasonApprove = "Its labels decide; approved automatically by the development setup.";
        List<IntentPackItemEntity> before = items.findByDoor(tenant, door);
        int installed = 0;
        if (before.isEmpty()) {
            Result r = install(tenant, door, packName, reasonInstall, SYSTEM, DEV_ACTOR, null);
            if (r instanceof Done d) {
                installed = d.changed().size();
            }
        }
        int approved = 0;
        LabelStore.TenantLabels deciding = labels.deciding(tenant);
        Map<UUID, Long> mine = new LinkedHashMap<>();
        for (IntentPackItemEntity r : items.findByDoor(tenant, door)) {
            if (!packName.equals(r.getPackName()) || IntentPackItemEntity.RETIRED.equals(r.getStatus())
                    || !SYSTEM.equals(r.getChangedBy())) {
                continue;
            }
            ItemView v = itemView(r, deciding);
            if (v.state() != State.IN_FORCE && v.canApprove()) {
                mine.put(r.getId(), r.getVersion());
            }
        }
        if (!mine.isEmpty()) {
            Result r = approveAll(tenant, door, mine, reasonApprove, SYSTEM, DEV_ACTOR, null);
            if (r instanceof Done d) {
                approved = d.changed().size();
            }
        }
        return new int[]{installed, approved};
    }

    // ── Upkeep: when items stop and start deciding ──────────────────────────────────────────────────────────

    /** Records which approved items stopped or started deciding since the last look. Never throws. */
    @Scheduled(fixedDelayString = "${ws.gateway.intent.packs.upkeep-ms:10000}",
            initialDelayString = "${ws.gateway.intent.packs.upkeep-ms:10000}")
    public void upkeep() {
        if (!backgroundJobs) {
            return;
        }
        List<String> tenants;
        try {
            tenants = items.tenantsWithApproved();
        } catch (RuntimeException e) {
            log.warn("Config pack upkeep couldn't list the tenants ({})", e.getClass().getSimpleName());
            return;
        }
        for (String tenant : tenants) {
            try {
                upkeep(tenant);
            } catch (RuntimeException e) {
                log.warn("Config pack upkeep for tenant '{}' couldn't finish ({}); it runs again shortly", tenant,
                        e.getClass().getSimpleName());
            }
        }
    }

    /** One tenant's upkeep: how many items stopped and how many started deciding. */
    public int[] upkeep(String tenant) {
        int[] counts = new int[2];
        Map<String, List<String[]>> notes = new LinkedHashMap<>();
        Result r = write(tenant, (at) -> {
            LabelStore.TenantLabels deciding = labels.deciding(tenant);
            List<IntentPackItemEntity> changed = new ArrayList<>();
            for (IntentPackItemEntity row : items.findByTenant(tenant)) {
                if (!IntentPackItemEntity.APPROVED.equals(row.getStatus())) {
                    continue;
                }
                Check c = check(boundOf(row), deciding);
                String was = row.getSuspendedCause();
                if (Objects.equals(was, c.cause())) {
                    continue;
                }
                if (c.cause() != null) {
                    row.setSuspendedCause(c.cause());
                    row.setSuspendedSince(at);
                    row.setSuspendedDetail(cut(c.text(), 300));
                    // The gateway's sentence is the entry's reason; the cause code says which kind of stop it was.
                    event(row, IntentPackEventEntity.SUSPENDED, at, SYSTEM, null, cut(c.text(), 500), null,
                            c.cause());
                    if (was == null) {
                        counts[0]++;
                        notes.computeIfAbsent(row.getDoorClientId(), d -> new ArrayList<>())
                                .add(new String[]{"SUSPENDED", row.getTitle(), c.text()});
                    }
                } else {
                    clearSuspension(row);
                    event(row, IntentPackEventEntity.RESUMED, at, SYSTEM, null,
                            "Every label it relies on decides as when it was approved.", null, null);
                    counts[1]++;
                    notes.computeIfAbsent(row.getDoorClientId(), d -> new ArrayList<>())
                            .add(new String[]{"RESUMED", row.getTitle(), null});
                }
                items.save(row);
                changed.add(row);
            }
            return changed.isEmpty() ? new Unchanged() : new Done(changed, Map.of());
        }, done -> notes.forEach((door, list) -> {
            List<GatewayAuditService.PackItemNote> stopped = list.stream().filter(n -> n[0].equals("SUSPENDED"))
                    .map(n -> new GatewayAuditService.PackItemNote(n[1], n[2])).toList();
            List<GatewayAuditService.PackItemNote> back = list.stream().filter(n -> n[0].equals("RESUMED"))
                    .map(n -> new GatewayAuditService.PackItemNote(n[1], null)).toList();
            if (!stopped.isEmpty()) {
                safeAudit(() -> audit.auditIntentPackItemsState(tenant, door, true, stopped));
            }
            if (!back.isEmpty()) {
                safeAudit(() -> audit.auditIntentPackItemsState(tenant, door, false, back));
            }
        }));
        if (r instanceof Unavailable) {
            throw new IllegalStateException("the config pack store couldn't be written");
        }
        return counts;
    }

    // ── Helpers ─────────────────────────────────────────────────────────────────────────────────────────────

    /** Runs one change in its own transaction, under the tenant's pack lock; then forgets the cache and audits. */
    private Result write(String tenant, Function<LocalDateTime, Result> change, java.util.function.Consumer<Done> after) {
        LocalDateTime at = LocalDateTime.ofInstant(clock.instant(), ZoneOffset.UTC);
        Result result;
        try {
            result = transactions.execute(status -> {
                items.holdTenantChanges("intent-pack:" + tenant);
                Result r = change.apply(at);
                if (!(r instanceof Done d) || d.changed().isEmpty()) {
                    status.setRollbackOnly();
                }
                return r;
            });
        } catch (RuntimeException e) {
            log.warn("A config pack change for tenant '{}' couldn't be saved ({})", tenant,
                    e.getClass().getSimpleName());
            forget(tenant);
            return new Unavailable();
        }
        forget(tenant);
        if (result instanceof Done d && !d.changed().isEmpty() && after != null) {
            after.accept(d);
        }
        return result == null ? new Unavailable() : result;
    }

    private void audit(String tenant, String door, String kind, Done done, String pack, Integer version,
                       String adminSub, String adminName, String reason, String requestId) {
        IntentPackItemEntity first = done.changed().get(0);
        String packName = pack != null ? pack : first.getPackName();
        int packVersion = version != null ? version : first.getPackVersion();
        List<String> titles = done.changed().stream().map(IntentPackItemEntity::getTitle).toList();
        safeAudit(() -> audit.auditIntentPackChanged(tenant, door, packName, packVersion, kind, titles,
                done.skipped(), adminSub, adminName, reason, requestId));
    }

    private static void safeAudit(Runnable r) {
        try {
            r.run();
        } catch (RuntimeException e) {
            log.warn("A config pack change couldn't be written to the audit trail ({})", e.getClass().getSimpleName());
        }
    }

    private void event(IntentPackItemEntity r, String kind, LocalDateTime at, String actor, String actorName,
                       String reason, String bound, String cause) {
        events.save(IntentPackEventEntity.builder()
                .id(UUID.randomUUID())
                .itemId(r.getId())
                .wsTenantName(r.getWsTenantName())
                .doorClientId(r.getDoorClientId())
                .packName(r.getPackName())
                .packVersion(r.getPackVersion())
                .kind(kind)
                .itemVersion(r.getVersion())
                .bodyS256(r.getBodyS256())
                .bound(bound)
                .cause(cause)
                .actor(cut(actor, 255))
                .actorName(cut(actorName, 255))
                .actorKind(SYSTEM.equals(actor) ? IntentPackEventEntity.SYSTEM : IntentPackEventEntity.ADMIN)
                .reason(cut(reason == null ? "" : reason, 500))
                .at(at)
                .build());
    }

    private static void stamp(IntentPackItemEntity r, LocalDateTime at, String sub, String name, String reason) {
        r.setChangedAt(at);
        r.setChangedBy(cut(sub, 255));
        r.setChangedByName(cut(name, 255));
        r.setReason(cut(reason == null ? "" : reason, 500));
    }

    private static void clearSuspension(IntentPackItemEntity r) {
        r.setSuspendedCause(null);
        r.setSuspendedSince(null);
        r.setSuspendedDetail(null);
    }

    static List<PackFile.Need> needsOf(IntentPackItemEntity r) {
        try {
            return r.getNeeds() == null ? List.of() : MAPPER.readValue(r.getNeeds(), NEEDS);
        } catch (Exception e) {
            throw new IllegalStateException("A stored config pack item's labels can't be read", e);
        }
    }

    static List<Bound> boundOf(IntentPackItemEntity r) {
        try {
            return r.getBound() == null ? List.of() : MAPPER.readValue(r.getBound(), BOUNDS);
        } catch (Exception e) {
            throw new IllegalStateException("A stored config pack item's approval can't be read", e);
        }
    }

    private static String json(Object value) {
        return new String(CanonicalJson.bytes(value), java.nio.charset.StandardCharsets.UTF_8);
    }

    static CapabilityType typeOf(String protocol) {
        return "A2A".equals(protocol) ? CapabilityType.SKILL : CapabilityType.TOOL;
    }

    /** The name the gateway publishes a tool or skill under: {@code <server>_<tool>}, or {@code <agent>.<skill>}. */
    static String publicName(String protocol, String owner, String key) {
        return "A2A".equals(protocol) ? owner + "." + key : owner + "_" + key;
    }

    /**
     * The fingerprint of what a label says: every part of its content except the note people read, with its risk tier
     * and the tool it belongs to. Its tool version is left out, so a tool whose wording alone changed keeps it.
     */
    public static String meaning(StoredLabel s) {
        Map<String, Object> m = new LinkedHashMap<>();
        ToolLabel l = s.label();
        if (l != null) {
            for (RecordComponent c : ToolLabel.class.getRecordComponents()) {
                if (c.getName().equals("note")) {
                    continue;
                }
                try {
                    Object v = c.getAccessor().invoke(l);
                    m.put(c.getName(), v == null ? null : v instanceof Enum<?> e ? e.name() : v);
                } catch (ReflectiveOperationException e) {
                    throw new IllegalStateException("A label's content can't be read", e);
                }
            }
        }
        m.put("riskTier", s.riskTier() == null ? null : s.riskTier().name());
        m.put("protocol", s.protocol());
        m.put("owner", s.owner());
        m.put("key", s.key());
        return CanonicalJson.s256(CanonicalJson.bytes(m));
    }

    static String cut(String s, int max) {
        return s == null || s.length() <= max ? s : s.substring(0, max);
    }
}
