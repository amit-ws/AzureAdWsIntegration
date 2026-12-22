package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.CapabilitySnapshotChangedEvent;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.Pins;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.door.DoorRegistry;
import com.ws.wsAgenticSecurityGateway.intent.pack.PackStore;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelStatus;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolEffect;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import jakarta.annotation.PostConstruct;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.core.annotation.Order;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;

/**
 * The automatic development setup for labels (engine M3), on only where {@code ws.gateway.intent.labels.dev-seed} is
 * on and the gateway keeps what servers and agents declare. For each tenant, it installs the finance reference pack
 * as drafts, for the tools and skills the gateway has seen under the same server or agent and name, and approves
 * every draft written for the exact tool version the gateway sees, recorded as approved by the automatic development
 * setup. A draft written for another version stays a draft: it is never approved this way.
 *
 * <p>It runs when the gateway is ready (for every tenant with kept declarations) and whenever what a server or agent
 * declares changes. Running it again changes nothing. It also brings labels it installed in line with the pack when
 * the pack changes: a new version of a label (approved at once when it is for the exact version seen), and a label the
 * pack no longer has is retired. A label it didn't install is never touched.
 *
 * <p>Labels are bound to the address their server was reviewed at (build order step 35): it installs at the address
 * each tool is kept at now, and leaves labels at an older address as they are. So on a development gateway a server
 * moved to another address gets the pack's labels again there, approved the same way when the version is exact; where
 * a person approves each label, a moved server's tools wait for review. A tool whose address can't be read gets none.
 *
 * <p>Handovers (build order step 39): the agent of each skill the pack labels a handover is marked as acting only
 * through the gateway, at the address it is kept at now, so work handed to it runs on a development gateway as it
 * would once two admins marked it. It is marked once per address: a mark a person took away stays taken away. Where a
 * person approves each label, two admins mark each agent.
 *
 * <p>The pack is always loaded and checked at startup, whether or not this setup is on, so a broken pack never ships.
 */
@Slf4j
@Component
public class DevSeed {

    /** Who approves in development. */
    public static final String ACTOR = "Automatic development setup";

    static final String DRAFT_EXACT = "Installed from the %s, written for the version of this %s the gateway sees.";
    static final String DRAFT_OTHER = "Installed from the %s, written for another version of this %s than the one "
            + "the gateway sees, so it needs a person's review before it can decide anything.";
    static final String APPROVE_REASON = "Written in the %s for the exact version of this %s the gateway sees; "
            + "approved automatically by the development setup.";
    static final String REVISE_REASON = "The %s has a newer label for this %s, written for the exact version the "
            + "gateway sees; approved automatically by the development setup.";
    static final String REVISE_DRAFT_REASON = "The %s has a newer label for this %s, written for another version "
            + "than the one the gateway sees, so it needs a person's review.";
    static final String RETIRE_REASON = "No longer in the %s.";
    static final String MARK_REASON = "The %s hands work to this agent; marked automatically by the development "
            + "setup.";

    private final LabelStore store;
    private final IntentCapabilitySnapshotRepository snapshots;
    private final LabelPack pack;
    private final boolean on;
    private final Map<String, ReentrantLock> locks = new ConcurrentHashMap<>();
    private TrustMarks marks;

    @Autowired
    public DevSeed(LabelStore store, IntentCapabilitySnapshotRepository snapshots, IntentProperties properties,
                   SetupGate gate) {
        this(store, snapshots, LabelPack.load(LabelPack.FINANCE),
                properties.getLabels() != null && properties.getLabels().isDevSeed() && gate.isOpen());
        if (properties.getLabels() != null && properties.getLabels().isDevSeed() && !gate.isOpen()) {
            log.info("The automatic development setup for labels is on but stays idle: the gateway doesn't keep what "
                    + "servers and agents declare here (ws.gateway.intent.setup.enabled or background-jobs is off), "
                    + "so no tool version can be matched");
        }
    }

    DevSeed(LabelStore store, IntentCapabilitySnapshotRepository snapshots, LabelPack pack, boolean on) {
        this.store = store;
        this.snapshots = snapshots;
        this.pack = pack;
        this.on = on;
    }

    /** The marks on agents, set for the pack's handovers (build order step 39). */
    @Autowired(required = false)
    void setMarks(TrustMarks marks) {
        this.marks = marks;
    }

    /** The config pack installed on each tenant's default door (build order step 45); none in tests that leave it out. */
    private volatile PackStore packs;
    private volatile DoorRegistry doors;
    private volatile String devPack = "";

    @Autowired(required = false)
    void setPacks(PackStore packs, DoorRegistry doors, IntentProperties properties) {
        this.packs = packs;
        this.doors = doors;
        String name = properties.getLabels() == null ? null : properties.getLabels().getDevSeedPack();
        this.devPack = name == null ? "" : name.strip();
    }

    @PostConstruct
    void announce() {
        long skills = pack.labels().stream().filter(l -> "SKILL".equals(l.type().name())).count();
        log.info("Label pack '{}' version {} checked: {} tools, {} skills", pack.id(), pack.packVersion(),
                pack.labels().size() - skills, skills);
        if (on) {
            store.checkKeys();
            log.warn("The automatic development setup for labels is on: the {} is installed for every tenant and "
                    + "labels written for the exact tool version seen are approved automatically. Turn it off "
                    + "(WS_INTENT_LABEL_DEV_SEED=false) wherever a person must approve each label", pack.displayName());
        }
    }

    /** Whether this setup runs. */
    public boolean isOn() {
        return on;
    }

    // After the capability filter's warm-up (@Order(100)), before the coverage report (@Order(200)) reads the labels.
    @EventListener(ApplicationReadyEvent.class)
    @Order(150)
    public void onReady() {
        if (!on) {
            return;
        }
        List<String> tenants;
        try {
            tenants = snapshots.findTenants();
        } catch (RuntimeException e) {
            log.warn("The automatic development setup couldn't read which tenants have kept declarations ({}); "
                    + "it runs again when a server or agent changes", e.getClass().getSimpleName());
            return;
        }
        for (String tenant : tenants) {
            seed(tenant);
        }
    }

    // After the label store forgets its copy (@Order(5)), before the automatic version check (@Order(160)).
    @EventListener(CapabilitySnapshotChangedEvent.class)
    @Order(150)
    public void onChanged(CapabilitySnapshotChangedEvent event) {
        if (on && event != null) {
            seed(event.tenant());
        }
    }

    /** What one run did, for the log line and tests. */
    record Result(int drafted, int approved, int revised, int retired, int waiting, int marked) {
        Result(int drafted, int approved, int revised, int retired, int waiting) {
            this(drafted, approved, revised, retired, waiting, 0);
        }

        boolean changed() {
            return drafted + approved + revised + retired + marked > 0;
        }
    }

    /**
     * Installs the development config pack on the tenant's default door and approves its items whose labels decide
     * (build order step 45). Never throws.
     */
    void seedPack(String tenant) {
        PackStore p = packs;
        DoorRegistry d = doors;
        String name = devPack;
        if (p == null || d == null || name.isEmpty() || d.defaultClient() == null) {
            return;
        }
        try {
            int[] done = p.devSeed(tenant, d.defaultClient(), name);
            if (done[0] + done[1] > 0) {
                log.info("Config pack '{}' on tenant '{}''s default door: {} item(s) installed, {} approved "
                        + "automatically by the development setup", name, tenant, done[0], done[1]);
            }
        } catch (RuntimeException e) {
            log.warn("The development setup couldn't install the config pack for tenant '{}' ({}); it runs again when a "
                    + "server or agent changes", tenant, e.getClass().getSimpleName());
        }
    }

    /** Installs and approves for one tenant. Never throws; a failure is logged and the next run tries again. */
    Result seed(String tenant) {
        if (!on || tenant == null || tenant.isBlank()) {
            return new Result(0, 0, 0, 0, 0);
        }
        ReentrantLock lock = locks.computeIfAbsent(tenant, t -> new ReentrantLock());
        lock.lock();
        try {
            Result r = seedLocked(tenant, Instant.now());
            if (r.changed()) {
                log.info("Labels for tenant '{}' from the {}: {} drafted, {} approved automatically, {} updated, {} "
                                + "retired; {} wait for a person's review; {} agent(s) marked as acting only through "
                                + "the gateway", tenant, pack.displayName(), r.drafted(), r.approved(), r.revised(),
                        r.retired(), r.waiting(), r.marked());
            }
            seedPack(tenant);
            return r;
        } catch (RuntimeException e) {
            log.warn("The automatic development setup couldn't finish for tenant '{}' ({}); it runs again when a "
                    + "server or agent changes", tenant, e.getClass().getSimpleName());
            return new Result(0, 0, 0, 0, 0);
        } finally {
            lock.unlock();
        }
    }

    private Result seedLocked(String tenant, Instant now) {
        Map<String, IntentCapabilitySnapshotEntity> seen = new HashMap<>();
        for (IntentCapabilitySnapshotEntity row : snapshots.findByWsTenantNameAndKindInAndStatus(tenant,
                LabelStore.LABELLED_KINDS, "ACTIVE")) {
            seen.put(key(row.getProtocol(), row.getOwnerName(), row.getKind(), row.getUpstreamKeyS256()), row);
        }
        // A label is bound to the address its server was reviewed at (build order step 35): the one for a tool is the
        // one at the address the tool is kept at now; labels at an old address stay as they are.
        Map<String, IntentLabelEntity> existing = new HashMap<>();
        for (IntentLabelEntity row : store.rows(tenant)) {
            String k = key(row.getProtocol(), row.getOwnerName(), row.getKind(), row.getUpstreamKeyS256());
            existing.put(k + "\u0000" + row.getEndpointS256(), row);
        }
        String packName = pack.displayName();
        int drafted = 0;
        int approved = 0;
        int revised = 0;
        int retired = 0;
        int waiting = 0;
        Set<String> inPack = new HashSet<>();
        for (LabelPack.PackLabel p : pack.labels()) {
            String k = key(p.protocol(), p.owner(), p.type().name(), Pins.s256(p.key()));
            inPack.add(k);
            IntentCapabilitySnapshotEntity row = seen.get(k);
            if (row == null) {
                continue; // not seen here under this server or agent and name: nothing to label yet
            }
            if (row.getEndpointS256() == null) {
                continue; // a server whose address can't be read gets no label: it couldn't be bound anywhere
            }
            String what = what(p);
            boolean exact = p.pin().equals(row.getPin());
            IntentLabelEntity label = existing.get(k + "\u0000" + row.getEndpointS256());
            if (label == null) {
                StoredLabelRef created = draft(tenant, p, row, exact, packName, what, now);
                if (created == null) {
                    continue;
                }
                drafted++;
                if (exact && store.approve(tenant, created.id(), created.version(), ACTOR, LabelStore.SYSTEM,
                        String.format(APPROVE_REASON, packName, what), row.getPin(), now)) {
                    approved++;
                } else {
                    waiting++;
                }
                continue;
            }
            if (!pack.isSourceOf(label.getSource())) {
                continue; // someone else's label: never touched
            }
            boolean sameContent = p.contentS256().equals(label.getLabelS256()) && p.pin().equals(label.getPin());
            if (LabelStatus.RETIRED.name().equals(label.getStatus())) {
                continue; // retired stays retired
            }
            if (!sameContent) {
                LabelStatus status = LabelStatus.of(label.getStatus());
                if (!exact && status != null && status.applies()) {
                    // The pack's newer label is for another version of the tool than the one the gateway sees: the
                    // label in force keeps deciding until the tool reaches that version, then it's updated.
                    continue;
                }
                String reason = String.format(exact ? REVISE_REASON : REVISE_DRAFT_REASON, packName, what);
                if (store.revise(tenant, label.getId(), label.getVersion(), p, pack.source(), row, exact, ACTOR,
                        reason, now)) {
                    revised++;
                    if (!exact) {
                        waiting++;
                    }
                }
                continue;
            }
            if (LabelStatus.DRAFT.name().equals(label.getStatus())) {
                if (exact && p.pin().equals(label.getPin()) && store.approve(tenant, label.getId(),
                        label.getVersion(), ACTOR, LabelStore.SYSTEM, String.format(APPROVE_REASON, packName, what),
                        row.getPin(), now)) {
                    approved++;
                } else {
                    waiting++;
                }
            }
        }
        for (IntentLabelEntity label : existing.values()) {
            String k = key(label.getProtocol(), label.getOwnerName(), label.getKind(), label.getUpstreamKeyS256());
            if (inPack.contains(k) || !pack.isSourceOf(label.getSource())
                    || LabelStatus.RETIRED.name().equals(label.getStatus())) {
                continue;
            }
            IntentCapabilitySnapshotEntity row = seen.get(k);
            if (store.retire(tenant, label.getId(), label.getVersion(), ACTOR, LabelStore.SYSTEM,
                    String.format(RETIRE_REASON, packName), row == null ? null : row.getPin(), now)) {
                retired++;
            }
        }
        int marked = markHandovers(tenant, seen, now);
        return new Result(drafted, approved, revised, retired, waiting, marked);
    }

    /**
     * Marks the agent of each skill the pack labels a handover as acting only through the gateway, at the address the
     * skill is kept at now, unless it was ever marked there. Returns how many it marked.
     */
    private int markHandovers(String tenant, Map<String, IntentCapabilitySnapshotEntity> seen, Instant now) {
        if (marks == null) {
            return 0;
        }
        Map<String, String> agents = new java.util.TreeMap<>(); // protocol and agent -> address, once each
        for (LabelPack.PackLabel p : pack.labels()) {
            if (p.type() != CapabilityType.SKILL || p.label().effect() != ToolEffect.HANDOVER) {
                continue;
            }
            IntentCapabilitySnapshotEntity row = seen.get(key(p.protocol(), p.owner(), p.type().name(),
                    Pins.s256(p.key())));
            if (row != null && row.getEndpointS256() != null) {
                agents.putIfAbsent(p.protocol() + "\u0000" + p.owner(), row.getEndpointS256());
            }
        }
        int marked = 0;
        for (Map.Entry<String, String> e : agents.entrySet()) {
            int cut = e.getKey().indexOf('\u0000');
            if (marks.seed(tenant, IntentTrustMarkEntity.GATEWAY_ONLY, e.getKey().substring(0, cut),
                    e.getKey().substring(cut + 1), e.getValue(), ACTOR,
                    String.format(MARK_REASON, pack.displayName()), now)) {
                marked++;
            }
        }
        return marked;
    }

    private record StoredLabelRef(java.util.UUID id, int version) {
    }

    /** Writes one draft; null when another copy wrote one first (the next run takes it from there). */
    private StoredLabelRef draft(String tenant, LabelPack.PackLabel p, IntentCapabilitySnapshotEntity row,
                                 boolean exact, String packName, String what, Instant now) {
        try {
            var created = store.draft(tenant, p, pack.source(), row, ACTOR,
                    String.format(exact ? DRAFT_EXACT : DRAFT_OTHER, packName, what), now);
            return created == null ? null : new StoredLabelRef(created.id(), created.version());
        } catch (DataIntegrityViolationException e) {
            return null;
        }
    }

    private static String what(LabelPack.PackLabel p) {
        return "SKILL".equals(p.type().name()) ? "skill" : "tool";
    }

    private static String key(String protocol, String owner, String kind, String keyS256) {
        return protocol + "\u0000" + owner + "\u0000" + kind + "\u0000" + keyS256;
    }
}
