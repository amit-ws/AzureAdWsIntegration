package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.CapabilitySnapshotChangedEvent;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelStatus;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredLabel;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.core.annotation.Order;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Keeps each tenant's labels in step with the tools the gateway sees (build order step 35), wherever labels are kept:
 *
 * <ul>
 *   <li><b>Stale.</b> An approved label whose tool, at the label's address, now declares another version than the one
 *       the label was approved for is flagged Stale. It still decides; the flag asks a person to review it again.</li>
 *   <li><b>Approved again.</b> A stale label whose tool is back to the version it was approved for is Approved again:
 *       the approval given holds.</li>
 *   <li><b>Renamed server.</b> A tool of a server or agent that was renamed (same address, same tool, same version,
 *       another name) and has no label yet gets a draft with the content of the earlier name's reviewed label. A
 *       draft decides nothing until a person approves it. A server at another address gets nothing this way.</li>
 * </ul>
 *
 * <p>Each change is one entry in the label's history, written by the automatic version check, with what the gateway
 * sees now. It runs when the gateway is ready (after the development setup) and whenever what a server or agent
 * declares changes. Running it again changes nothing. It never throws: a failure is logged and the next run tries again.
 */
@Slf4j
@Component
public class LabelUpkeep {

    public static final String ACTOR = "Automatic version check";

    static final String STALE_REASON = "This %s changed after its label was approved: what it declares now is not "
            + "the version the label was written for. The label still applies until someone reviews it again.";
    static final String CURRENT_REASON = "This %s is back to the version its label was approved for, so that "
            + "approval holds again.";
    static final String COPY_REASON = "Pre-filled from the reviewed label of the same %s under the earlier name "
            + "'%s' (same address, same version). It applies only once someone approves it.";

    private final LabelStore store;
    private final IntentCapabilitySnapshotRepository snapshots;
    private final boolean on;
    private final Map<String, ReentrantLock> locks = new ConcurrentHashMap<>();

    @Autowired
    public LabelUpkeep(LabelStore store, IntentCapabilitySnapshotRepository snapshots, SetupGate gate) {
        this(store, snapshots, gate.isOpen());
    }

    LabelUpkeep(LabelStore store, IntentCapabilitySnapshotRepository snapshots, boolean on) {
        this.store = store;
        this.snapshots = snapshots;
        this.on = on;
    }

    // After the development setup (@Order(150)), before the coverage report (@Order(200)) reads the labels.
    @EventListener(ApplicationReadyEvent.class)
    @Order(160)
    public void onReady() {
        if (!on) {
            return;
        }
        List<String> tenants;
        try {
            tenants = snapshots.findTenants();
        } catch (RuntimeException e) {
            log.warn("The automatic version check couldn't read which tenants have kept declarations ({}); it runs "
                    + "again when a server or agent changes", e.getClass().getSimpleName());
            return;
        }
        for (String tenant : tenants) {
            upkeep(tenant);
        }
    }

    // After the label store forgets its copy (@Order(5)) and the development setup (@Order(150)).
    @EventListener(CapabilitySnapshotChangedEvent.class)
    @Order(160)
    public void onChanged(CapabilitySnapshotChangedEvent event) {
        if (on && event != null) {
            upkeep(event.tenant());
        }
    }

    /** What one run did, for the log line and tests. */
    record Result(int stale, int current, int copied) {
        boolean changed() {
            return stale + current + copied > 0;
        }
    }

    /** Checks one tenant's labels. Never throws. */
    Result upkeep(String tenant) {
        if (!on || tenant == null || tenant.isBlank()) {
            return new Result(0, 0, 0);
        }
        ReentrantLock lock = locks.computeIfAbsent(tenant, t -> new ReentrantLock());
        lock.lock();
        try {
            Result r = upkeepLocked(tenant, Instant.now());
            if (r.changed()) {
                log.info("Labels of tenant '{}' checked against the tools the gateway sees: {} flagged stale, {} "
                        + "approved again, {} pre-filled for a renamed server", tenant, r.stale(), r.current(),
                        r.copied());
            }
            return r;
        } catch (RuntimeException e) {
            log.warn("The automatic version check couldn't finish for tenant '{}' ({}); it runs again when a server "
                    + "or agent changes", tenant, e.getClass().getSimpleName());
            return new Result(0, 0, 0);
        } finally {
            lock.unlock();
        }
    }

    private Result upkeepLocked(String tenant, Instant now) {
        Map<String, IntentCapabilitySnapshotEntity> seen = new HashMap<>();
        List<IntentCapabilitySnapshotEntity> active = snapshots.findByWsTenantNameAndKindInAndStatus(tenant,
                List.of("TOOL", "SKILL"), "ACTIVE");
        for (IntentCapabilitySnapshotEntity row : active) {
            if (row.getEndpointS256() != null) {
                seen.put(at(row.getProtocol(), row.getOwnerName(), row.getKind(), row.getUpstreamKeyS256(),
                        row.getEndpointS256()), row);
            }
        }
        List<IntentLabelEntity> labels = store.rows(tenant);
        int stale = 0;
        int current = 0;
        Set<String> labelled = new HashSet<>();
        for (IntentLabelEntity l : labels) {
            String k = at(l.getProtocol(), l.getOwnerName(), l.getKind(), l.getUpstreamKeyS256(), l.getEndpointS256());
            labelled.add(k);
            IntentCapabilitySnapshotEntity row = seen.get(k);
            if (row == null || row.getPin() == null) {
                continue; // not listed at the label's address now: it decides nothing there, nothing to flag
            }
            String what = what(l.getKind());
            boolean matches = row.getPin().equals(l.getPin());
            if (LabelStatus.APPROVED.name().equals(l.getStatus()) && !matches) {
                if (store.markStale(tenant, l.getId(), l.getVersion(), ACTOR, String.format(STALE_REASON, what),
                        row.getPin(), now)) {
                    stale++;
                }
            } else if (LabelStatus.STALE.name().equals(l.getStatus()) && matches) {
                if (store.markCurrent(tenant, l.getId(), l.getVersion(), ACTOR, String.format(CURRENT_REASON, what),
                        row.getPin(), now)) {
                    current++;
                }
            }
        }
        int copied = 0;
        for (IntentCapabilitySnapshotEntity row : active) {
            if (row.getEndpointS256() == null || row.getPin() == null) {
                continue;
            }
            String k = at(row.getProtocol(), row.getOwnerName(), row.getKind(), row.getUpstreamKeyS256(),
                    row.getEndpointS256());
            if (labelled.contains(k)) {
                continue;
            }
            Optional<StoredLabel> from = earlierName(labels, row);
            if (from.isEmpty()) {
                continue;
            }
            try {
                if (store.copy(tenant, from.get(), row, "copy:" + from.get().id(), ACTOR,
                        String.format(COPY_REASON, what(row.getKind()), from.get().owner()), now) != null) {
                    copied++;
                    labelled.add(k);
                }
            } catch (DataIntegrityViolationException e) {
                labelled.add(k); // another copy of the gateway wrote a label there first: theirs stands
            }
        }
        return new Result(stale, current, copied);
    }

    /**
     * The reviewed label (Approved or Stale) of the same tool at the same address and version under another server or
     * agent name, if one exists: the most recently approved one when there are several.
     */
    private static Optional<StoredLabel> earlierName(List<IntentLabelEntity> labels, IntentCapabilitySnapshotEntity row) {
        List<IntentLabelEntity> candidates = new ArrayList<>();
        for (IntentLabelEntity l : labels) {
            LabelStatus status = LabelStatus.of(l.getStatus());
            if (status == null || !status.applies()) {
                continue;
            }
            if (Objects.equals(l.getProtocol(), row.getProtocol()) && Objects.equals(l.getKind(), row.getKind())
                    && Objects.equals(l.getUpstreamKeyS256(), row.getUpstreamKeyS256())
                    && Objects.equals(l.getEndpointS256(), row.getEndpointS256())
                    && Objects.equals(l.getPin(), row.getPin())
                    && !Objects.equals(l.getOwnerName(), row.getOwnerName())) {
                candidates.add(l);
            }
        }
        candidates.sort(Comparator.comparing(IntentLabelEntity::getApprovedAt,
                        Comparator.nullsFirst(Comparator.<LocalDateTime>naturalOrder())).reversed()
                .thenComparing(l -> l.getId().toString()));
        for (IntentLabelEntity l : candidates) {
            StoredLabel s = LabelStore.stored(l);
            if (s != null) {
                return Optional.of(s);
            }
        }
        return Optional.empty();
    }

    private static String what(String kind) {
        return "SKILL".equals(kind) ? "skill" : "tool";
    }

    private static String at(String protocol, String owner, String kind, String keyS256, String endpointS256) {
        return protocol + "\u0000" + owner + "\u0000" + kind + "\u0000" + keyS256 + "\u0000" + endpointS256;
    }
}
