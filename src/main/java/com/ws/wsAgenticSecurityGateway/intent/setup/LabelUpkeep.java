package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.CapabilitySnapshotChangedEvent;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelStatus;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredLabel;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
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
 *       the label was approved for is flagged Stale, with how it differs ({@link DefinitionChange}, build order step
 *       41). Only its wording: the label still decides, and agents get the approved wording until someone approves the
 *       new text. Anything else (inputs, output shape, hints, modes, security, signers), or when that can't be told:
 *       the label decides nothing, and the tool counts as unknown, a change and a send, until someone approves it
 *       again. A Stale label's tool that changes again is compared again.</li>
 *   <li><b>Newer format.</b> When the gateway keeps the tool in a newer format and nothing the approved version's
 *       format kept changed, the approval carries over to the version in the new format.</li>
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

    static final String WORDING_REASON = "Only the wording of this %s changed after its label was approved (%s). "
            + "The label still applies, and agents get the approved wording until someone approves the new text.";
    /** Build order step 83: a tool that only gained optional inputs. */
    static final String INPUT_ADDED_REASON = "This %s gained inputs after its label was approved (%s), which a call "
            + "may leave out. The label still applies to calls that leave them out; a call that uses one asks the "
            + "person until someone approves the %s again.";
    static final String CHANGED_REASON = "This %s changed after its label was approved (%s): the label no longer "
            + "applies, so the %s counts as unknown, a change and a send, and is blocked or asks until someone "
            + "approves it again.";
    static final String UNCLEAR_REASON = "This %s changed after its label was approved, and the gateway can't tell "
            + "how: the label no longer applies, so the %s counts as unknown, a change and a send, and is blocked or "
            + "asks until someone approves it again.";
    /**
     * Build order step 85: the same for a prompt, resource or address template, which only reads, so a change never
     * makes it a change or a send. Since build order step 88 a step it can't be relied on for waits for the person, as
     * a prompt or resource nobody reviewed does (before, it was refused).
     */
    static final String READ_INPUT_ADDED_REASON = "This %s gained inputs after its label was approved (%s), which a "
            + "request may leave out. The label still applies to requests that leave them out; one that uses them asks "
            + "the person until someone approves the %s again.";
    static final String READ_CHANGED_REASON = "This %s changed after its label was approved (%s): the label no longer "
            + "applies, so it counts as not reviewed and asks the person until someone approves it again.";
    static final String READ_UNCLEAR_REASON = "This %s changed after its label was approved, and the gateway can't "
            + "tell how: the label no longer applies, so it counts as not reviewed and asks the person until someone "
            + "approves it again.";
    /** The words of the kinds that only read (build order step 85). */
    private static final java.util.Set<String> READ_WORDS = java.util.Set.of("prompt", "resource",
            "address template");
    static final String FORMAT_REASON = "The gateway now keeps this %s in a newer format (%s, before %s), and "
            + "nothing it declared before changed, so its approval carries over.%s";
    static final String NEWLY_KEPT = " The newer format also keeps: %s.";

    static final String CURRENT_REASON = "This %s is back to the version its label was approved for, so that "
            + "approval holds again.";
    static final String COPY_REASON = "Pre-filled from the reviewed label of the same %s under the earlier name "
            + "'%s' (same address, same version). It applies only once someone approves it.";

    private final LabelStore store;
    private final IntentCapabilitySnapshotRepository snapshots;
    private final IntentCapabilityDefinitionRepository definitions;
    private final boolean on;
    private final Map<String, ReentrantLock> locks = new ConcurrentHashMap<>();

    @Autowired
    public LabelUpkeep(LabelStore store, IntentCapabilitySnapshotRepository snapshots,
                       IntentCapabilityDefinitionRepository definitions, SetupGate gate) {
        this(store, snapshots, definitions, gate.isOpen());
    }

    LabelUpkeep(LabelStore store, IntentCapabilitySnapshotRepository snapshots,
                IntentCapabilityDefinitionRepository definitions, boolean on) {
        this.store = store;
        this.snapshots = snapshots;
        this.definitions = definitions;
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
    record Result(int stale, int current, int copied, int carried) {
        Result(int stale, int current, int copied) {
            this(stale, current, copied, 0);
        }

        boolean changed() {
            return stale + current + copied + carried > 0;
        }
    }

    /** Checks one tenant's labels. Never throws. */
    Result upkeep(String tenant) {
        if (!on || tenant == null || tenant.isBlank()) {
            return new Result(0, 0, 0, 0);
        }
        ReentrantLock lock = locks.computeIfAbsent(tenant, t -> new ReentrantLock());
        lock.lock();
        try {
            Result r = upkeepLocked(tenant, Instant.now());
            if (r.changed()) {
                log.info("Labels of tenant '{}' checked against the tools the gateway sees: {} flagged stale, {} "
                        + "approved again, {} pre-filled for a renamed server, {} carried over to a newer format",
                        tenant, r.stale(), r.current(), r.copied(), r.carried());
            }
            return r;
        } catch (RuntimeException e) {
            log.warn("The automatic version check couldn't finish for tenant '{}' ({}); it runs again when a server "
                    + "or agent changes", tenant, e.getClass().getSimpleName());
            return new Result(0, 0, 0, 0);
        } finally {
            lock.unlock();
        }
    }

    private Result upkeepLocked(String tenant, Instant now) {
        Map<String, IntentCapabilitySnapshotEntity> seen = new HashMap<>();
        List<IntentCapabilitySnapshotEntity> active = snapshots.findByWsTenantNameAndKindInAndStatus(tenant,
                LabelStore.LABELLED_KINDS, "ACTIVE");
        for (IntentCapabilitySnapshotEntity row : active) {
            if (row.getEndpointS256() != null) {
                seen.put(at(row.getProtocol(), row.getOwnerName(), row.getKind(), row.getUpstreamKeyS256(),
                        row.getEndpointS256()), row);
            }
        }
        List<IntentLabelEntity> labels = store.rows(tenant);
        int stale = 0;
        int current = 0;
        int carried = 0;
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
            boolean approved = LabelStatus.APPROVED.name().equals(l.getStatus());
            boolean isStale = LabelStatus.STALE.name().equals(l.getStatus());
            if ((approved || isStale) && !matches) {
                DefinitionChange.Result c = change(l, row);
                if (c.kind() == DefinitionChange.Kind.FORMAT || c.kind() == DefinitionChange.Kind.SAME) {
                    if (store.markRepinned(tenant, l.getId(), l.getVersion(), row.getPinFormat(), row.getPin(),
                            ACTOR, formatReason(what, l.getPinFormat(), row.getPinFormat(), c), now)) {
                        carried++;
                    }
                } else if (approved) {
                    if (store.markStale(tenant, l.getId(), l.getVersion(), ACTOR, staleReason(c, what),
                            row.getPin(), now, stored(c), c.partsText())) {
                        stale++;
                    }
                } else if (!Objects.equals(l.getChangeKind(), stored(c))
                        || !Objects.equals(l.getChangedParts(), c.partsText())) {
                    if (store.markChange(tenant, l.getId(), l.getVersion(), stored(c), c.partsText(), ACTOR,
                            staleReason(c, what), row.getPin(), now)) {
                        stale++;
                    }
                }
            } else if (isStale && matches) {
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
        return new Result(stale, current, copied, carried);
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

    /**
     * How the version listed now differs from the version the label was approved for, from the definitions the gateway
     * keeps of each (build order step 41). When either can't be read: UNCLEAR, the stricter answer.
     */
    DefinitionChange.Result change(IntentLabelEntity label, IntentCapabilitySnapshotEntity row) {
        if (definitions == null) {
            return new DefinitionChange.Result(DefinitionChange.Kind.UNCLEAR, null, null);
        }
        try {
            IntentCapabilityDefinitionEntity approved = null;
            IntentCapabilityDefinitionEntity now = null;
            for (IntentCapabilityDefinitionEntity d : definitions.findBySnapshotIdOrderByFirstSeenAtAsc(row.getId())) {
                if (d.getPin() == null || d.getDefinitionText() == null) {
                    continue;
                }
                if (d.getPin().equals(label.getPin())) {
                    approved = d;
                }
                if (d.getPin().equals(row.getPin())) {
                    now = d;
                }
            }
            if (approved == null || now == null) {
                return new DefinitionChange.Result(DefinitionChange.Kind.UNCLEAR, null, null);
            }
            return DefinitionChange.classify(label.getKind(), approved.getPinFormat(), approved.getDefinitionText(),
                    now.getPinFormat(), now.getDefinitionText());
        } catch (RuntimeException e) {
            log.warn("Couldn't compare '{}' with the version its label was approved for ({}); it counts as unknown "
                    + "until approved again", label.getPublishedName(), e.getClass().getSimpleName());
            return new DefinitionChange.Result(DefinitionChange.Kind.UNCLEAR, null, null);
        }
    }

    /** The kind stored beside a Stale label: WORDING, INPUT_ADDED, CHANGED or UNCLEAR. */
    private static String stored(DefinitionChange.Result c) {
        return switch (c.kind()) {
            case WORDING -> StoredLabel.WORDING;
            case INPUT_ADDED -> StoredLabel.INPUT_ADDED;
            case CHANGED -> StoredLabel.CHANGED;
            default -> StoredLabel.UNCLEAR;
        };
    }

    static String staleReason(DefinitionChange.Result c, String what) {
        if (READ_WORDS.contains(what)) {
            return switch (c.kind()) {
                case WORDING -> String.format(WORDING_REASON, what, words(c.parts()));
                case INPUT_ADDED -> String.format(READ_INPUT_ADDED_REASON, what, String.join(", ", c.addedInputs()),
                        what);
                case CHANGED -> String.format(READ_CHANGED_REASON, what, words(c.parts()));
                default -> String.format(READ_UNCLEAR_REASON, what);
            };
        }
        return switch (c.kind()) {
            case WORDING -> String.format(WORDING_REASON, what, words(c.parts()));
            case INPUT_ADDED -> String.format(INPUT_ADDED_REASON, what, String.join(", ", c.addedInputs()), what);
            case CHANGED -> String.format(CHANGED_REASON, what, words(c.parts()), what);
            default -> String.format(UNCLEAR_REASON, what, what);
        };
    }

    static String formatReason(String what, String before, String now, DefinitionChange.Result c) {
        List<String> kept = DefinitionChange.keptWords(c.newlyKept());
        String also = kept.isEmpty() ? "" : String.format(NEWLY_KEPT, String.join(", ", kept));
        return String.format(FORMAT_REASON, what, now, before, also);
    }

    /** The parts in plain words, comma-separated; "what it declares" when none are named. */
    static String words(List<String> parts) {
        List<String> out = DefinitionChange.words(parts);
        return out.isEmpty() ? "what it declares" : String.join(", ", out);
    }

    private static String what(String kind) {
        try {
            return kind == null ? "tool" : ReviewRules.kindWord(CapabilityType.valueOf(kind));
        } catch (IllegalArgumentException e) {
            return "tool";
        }
    }

    private static String at(String protocol, String owner, String kind, String keyS256, String endpointS256) {
        return protocol + "\u0000" + owner + "\u0000" + kind + "\u0000" + keyS256 + "\u0000" + endpointS256;
    }
}
