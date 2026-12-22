package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.Pins;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelStatus;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredLabel;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Predicate;
import java.util.function.Supplier;
import java.util.stream.Collectors;

/**
 * Keeps each tenant's drafted labels in step with what its servers and agents declare (build order step 36). For every
 * tool and skill listed now at a known address:
 *
 * <ul>
 *   <li>reviewed for this version (an approved or stale label written for it) gets no draft, and an open draft for it
 *       closes as reviewed;</li>
 *   <li>otherwise (no label there, a label approved for another version, or a label nobody approved) it gets one open
 *       draft for this version, written by {@link LabelDrafter}; a draft for an older version, or by an older drafter
 *       or config pack, closes as drafted again.</li>
 * </ul>
 * An open draft for a tool no longer listed at its address closes as not listed. A version an admin rejected the draft
 * for gets no new draft until an admin puts it back for review or the tool changes (build order step 37). An admin can
 * also ask for a server's or agent's tools and skills to be drafted again, those reviewed for their version included
 * ({@link #draftAgain}, build order step 43). The drafter reads no config pack shipped with the gateway: every setup,
 * finance included, is drafted from what its tools declare and the gateway's own setup, and reviewed the same way
 * (build order step 43; the finance reference pack is only shipped, for the development setup and for import). Nothing here
 * changes a label: a draft decides nothing until an admin approves it (build order step 37). Running it again changes
 * nothing. One small transaction per tool, so one failure stops nothing else; a draft another gateway copy wrote first
 * stands, and a draft an admin closed while this ran is left for the next run to look at again.
 */
@Slf4j
@Service
public class SetupService {

    static final String NEW = "NEW";
    static final String CHANGED = "CHANGED";
    static final String NOT_REVIEWED = "NOT_REVIEWED";
    /** Drafted again on an admin's request while a label approved for this version decides (build order step 43). */
    public static final String AGAIN = "AGAIN";
    /**
     * Drafted for its inputs (build order step 83): the label approved for this version was written before the gateway
     * asked what each input is for, and the tool declares an input none of its checks reads. That label keeps deciding,
     * and a step that gives such an input a value asks the person, until an admin approves the roles.
     */
    public static final String INPUTS = "INPUTS";

    static final String REVIEWED = "REVIEWED";
    static final String REDRAFTED = "REDRAFTED";
    static final String NOT_LISTED = "NOT_LISTED";

    /** An admin's review on the Intent setup page (build order step 37): approved as drafted, with changes, or not. */
    public static final String APPROVED = "APPROVED";
    public static final String EDITED = "EDITED";
    public static final String REJECTED = "REJECTED";

    /** A draft written from a label in an imported setup file (build order step 38): its reference source's start. */
    public static final String IMPORT_SOURCE = "import:";

    /** A draft written again with the label in force as its reference (build order step 43): its reference source's start. */
    public static final String IN_FORCE_SOURCE = "label:";

    /** What importing one label did (build order step 38). */
    public static final String DRAFTED = "drafted";
    public static final String DRAFTED_ALREADY = "already-drafted";
    public static final String IN_FORCE = "in-force";
    public static final String NOT_HERE = "not-here";
    public static final String OTHER_VERSION = "other-version";
    public static final String NOT_READY = "not-ready";
    public static final String WAITING = "waiting";
    public static final String UNREADABLE = "unreadable";

    /** The unique keys the drafts rely on: one open draft per tool or skill per address. */
    static final int DRAFT_KEYS = 1;

    /** The kinds drafted: tools and skills, and prompts, resources and address templates (build order step 85). */
    private static final List<String> KINDS = LabelStore.LABELLED_KINDS;
    private static final ObjectMapper JSON = new ObjectMapper();

    private final IntentCapabilitySnapshotRepository snapshots;
    private final IntentCapabilityDefinitionRepository definitions;
    private final IntentLabelDraftRepository drafts;
    private final LabelStore labels;
    private final LabelDrafter drafter;
    private final TransactionTemplate tx;
    private volatile boolean keysChecked;
    private OwnerFacts owners;
    /** One "Draft again" at a time per server or agent (build order step 43). */
    private final Map<String, ReentrantLock> againLocks = new ConcurrentHashMap<>();

    /**
     * What the gateway's own setup says about a server or agent, for drafting (build order step 39): never what the
     * server or agent says about itself.
     */
    public interface OwnerFacts {

        /** Whether this agent has a gateway profile, so it acts through the gateway: its skills hand work to it. */
        boolean handsOver(String tenant, String agent);

        /** Whether two admins marked this server trusted at this address. */
        boolean trusted(String tenant, String server, String endpointS256);
    }

    @Autowired
    public SetupService(IntentCapabilitySnapshotRepository snapshots, IntentCapabilityDefinitionRepository definitions,
                        IntentLabelDraftRepository drafts, LabelStore labels, PlatformTransactionManager transactions) {
        this(snapshots, definitions, drafts, labels,
                new LabelDrafter(Lexicon.english(), List.of()), transactions);
    }

    SetupService(IntentCapabilitySnapshotRepository snapshots, IntentCapabilityDefinitionRepository definitions,
                 IntentLabelDraftRepository drafts, LabelStore labels, LabelDrafter drafter,
                 PlatformTransactionManager transactions) {
        this.snapshots = snapshots;
        this.definitions = definitions;
        this.drafts = drafts;
        this.labels = labels;
        this.drafter = drafter;
        this.tx = transactions == null ? null : new TransactionTemplate(transactions);
    }

    /** What the gateway's own setup says about servers and agents (build order step 39); none means neither. */
    @Autowired(required = false)
    void setOwnerFacts(OwnerFacts owners) {
        this.owners = owners;
    }

    /** Labels in preview (build order step 42): a draft closed here takes its preview with it. */
    private volatile LabelPreviews previews;

    @Autowired(required = false)
    void setLabelPreviews(LabelPreviews previews) {
        this.previews = previews;
    }

    /**
     * Builds what one kept tool or skill declares with what the gateway's own setup says about its agent or server,
     * read once per agent or server and address per run. A fact that can't be read counts as no (the stricter draft:
     * no handover, no trusted server).
     */
    private LabelDrafter.Declared declared(String tenant, IntentCapabilitySnapshotEntity s, String definitionText,
                                           Map<String, Boolean> facts) {
        CapabilityType type = CapabilityType.valueOf(s.getKind());
        boolean handsOver = false;
        boolean trusted = false;
        if (owners != null) {
            if (type == CapabilityType.SKILL && "A2A".equals(s.getProtocol())) {
                handsOver = facts.computeIfAbsent("H\u0000" + s.getOwnerName(), k -> fact(
                        () -> owners.handsOver(tenant, s.getOwnerName()), s.getOwnerName()));
            } else if (type == CapabilityType.TOOL && "MCP".equals(s.getProtocol()) && s.getEndpointS256() != null) {
                trusted = facts.computeIfAbsent("T\u0000" + s.getOwnerName() + '\u0000' + s.getEndpointS256(),
                        k -> fact(() -> owners.trusted(tenant, s.getOwnerName(), s.getEndpointS256()),
                                s.getOwnerName()));
            }
        }
        return new LabelDrafter.Declared(s.getProtocol(), s.getOwnerName(), type, s.getUpstreamKey(),
                s.getPinFormat(), s.getPin(), definitionText, handsOver, trusted);
    }

    private static boolean fact(Supplier<Boolean> read, String owner) {
        try {
            return Boolean.TRUE.equals(read.get());
        } catch (RuntimeException e) {
            log.warn("What the gateway's setup says about '{}' couldn't be read ({}); it is drafted without it",
                    owner, e.getClass().getSimpleName());
            return false;
        }
    }

    /**
     * What one run did: drafts written, kept as they were, and closed; tools and skills not drafted because their
     * address isn't known yet, because their kept version isn't readable yet, or because an admin rejected the draft
     * for the version they declare now.
     */
    public record Result(int drafted, int kept, int closed, int addressUnknown, int unreadable, int rejected) {
        public boolean changed() {
            return drafted + closed > 0;
        }
    }

    /**
     * Refuses to write drafts unless the key allowing one open draft per tool per address exists (Hibernate only logs
     * a warning when it can't create it). Checked before the first write.
     */
    public void checkKeys() {
        long found = drafts.countDraftKeys();
        if (found != DRAFT_KEYS) {
            throw new IllegalStateException("The label drafts table is missing its unique key (found " + found + " of "
                    + DRAFT_KEYS + ": uk_intent_label_draft_open with the open place), so drafts can't be kept "
                    + "safely. Recreate the intent_label_draft table");
        }
    }

    /** The tenants with kept declarations. */
    public List<String> tenants() {
        return snapshots.findTenants();
    }

    /**
     * Drafts what is new or changed for one tenant, or for one server or agent of it (protocol and owner both given).
     */
    public Result reconcile(String tenant, String protocol, String owner, Instant now) {
        if (!keysChecked) {
            checkKeys();
            keysChecked = true;
        }
        boolean one = protocol != null && owner != null;
        List<IntentCapabilitySnapshotEntity> active = snapshots.findByWsTenantNameAndKindInAndStatus(tenant, KINDS,
                "ACTIVE");
        if (one) {
            active = active.stream().filter(s -> protocol.equals(s.getProtocol()) && owner.equals(s.getOwnerName()))
                    .toList();
        }
        Map<UUID, IntentCapabilityDefinitionEntity> defs = new HashMap<>();
        Set<String> owners = active.stream().map(s -> s.getProtocol() + '\u0000' + s.getOwnerName())
                .collect(Collectors.toSet());
        for (String o : owners) {
            int cut = o.indexOf('\u0000');
            for (IntentCapabilityDefinitionEntity d : definitions.findCurrentForOwner(tenant, o.substring(0, cut),
                    o.substring(cut + 1))) {
                defs.put(d.getSnapshotId(), d);
            }
        }
        Map<String, IntentLabelEntity> labelAt = new HashMap<>();
        for (IntentLabelEntity l : labels.rows(tenant)) {
            labelAt.put(at(l.getProtocol(), l.getOwnerName(), l.getKind(), l.getUpstreamKeyS256(),
                    l.getEndpointS256()), l);
        }
        List<IntentLabelDraftEntity> open = one
                ? drafts.findByWsTenantNameAndStatusAndProtocolAndOwnerName(tenant, IntentLabelDraftEntity.OPEN,
                protocol, owner)
                : drafts.findByWsTenantNameAndStatus(tenant, IntentLabelDraftEntity.OPEN);
        Map<String, IntentLabelDraftEntity> openAt = new HashMap<>();
        for (IntentLabelDraftEntity d : open) {
            openAt.put(at(d.getProtocol(), d.getOwnerName(), d.getKind(), d.getUpstreamKeyS256(), d.getEndpointS256()),
                    d);
        }
        int drafted = 0;
        int kept = 0;
        int closed = 0;
        int addressUnknown = 0;
        int unreadable = 0;
        int rejected = 0;
        Map<String, Set<String>> heldBack = rejectedPins(tenant, one ? protocol : null, one ? owner : null);
        Set<String> listed = new HashSet<>();
        Map<String, Boolean> facts = new HashMap<>();
        for (IntentCapabilitySnapshotEntity s : active) {
            if (s.getEndpointS256() == null) {
                addressUnknown++; // a label is written for one address; this one is drafted once its address is known
                continue;
            }
            String k = at(s.getProtocol(), s.getOwnerName(), s.getKind(), s.getUpstreamKeyS256(), s.getEndpointS256());
            listed.add(k);
            IntentLabelEntity label = labelAt.get(k);
            IntentLabelDraftEntity current = openAt.get(k);
            boolean inputs = false;
            if (reviewedFor(label, s.getPin())) {
                if (!inputsToReview(label, defs.get(s.getId()), s.getPin())) {
                    if (current != null && !keptForReview(current) && close(tenant, current, REVIEWED, now)) {
                        closed++; // an imported label, or one drafted again, stays for review: it may say otherwise
                    }
                    continue;
                }
                if (current != null && keptForReview(current)) {
                    kept++; // an imported or drafted-again draft asks about the inputs too
                    continue;
                }
                inputs = true;
            }
            if (current == null && heldBack.getOrDefault(k, Set.of()).contains(s.getPin())) {
                rejected++; // an admin rejected the draft for this version: no new one until they put it back
                continue;
            }
            IntentCapabilityDefinitionEntity def = defs.get(s.getId());
            if (def == null || !s.getPin().equals(def.getPin())) {
                unreadable++; // the kept version isn't readable yet: the next run drafts it
                continue;
            }
            LabelDraft draft;
            try {
                LabelDrafter.Declared declared = declared(tenant, s, def.getDefinitionText(), facts);
                if (inputs) {
                    // Read like a label drafted again: the label in force is the reference, so only the roles are new.
                    StoredLabel inForce = LabelStore.stored(label);
                    draft = drafter.draftAgain(declared, new LabelPack.PackLabel(inForce.protocol(), inForce.owner(),
                                    inForce.key(), inForce.pinFormat(), inForce.pin(), inForce.riskTier(),
                                    inForce.label()),
                            IN_FORCE_SOURCE + inForce.id() + "/" + inForce.version());
                } else {
                    draft = drafter.draft(declared);
                }
            } catch (RuntimeException e) {
                unreadable++;
                log.warn("The label drafter couldn't draft a {} of '{}' ({}); it tries again on the next change",
                        s.getKind().toLowerCase(), s.getOwnerName(), e.getClass().getSimpleName());
                continue;
            }
            String why = inputs ? INPUTS : why(label);
            boolean sameWhy = current != null && (why.equals(current.getWhy())
                    || (!inputs && !INPUTS.equals(current.getWhy())));
            if (sameWhy && same(current, s, draft, noteFor(draft, label))) {
                kept++;
                continue;
            }
            try {
                if (write(tenant, current, s, label, draft, why, null, null, now)) {
                    drafted++;
                    if (current != null) {
                        closed++;
                    }
                }
            } catch (DataIntegrityViolationException e) {
                kept++; // another gateway copy drafted it first: theirs stands
            }
        }
        for (Map.Entry<String, IntentLabelDraftEntity> e : openAt.entrySet()) {
            if (!listed.contains(e.getKey()) && close(tenant, e.getValue(), NOT_LISTED, now)) {
                closed++;
            }
        }
        LabelPreviews p = previews;
        if (closed > 0 && p != null) {
            p.forget(tenant); // a closed draft's label in preview stops applying at once, not at the next read
        }
        return new Result(drafted, kept, closed, addressUnknown, unreadable, rejected);
    }

    /**
     * What drafting one server's or agent's tools and skills again did (build order step 43): whether another run for
     * it was already on its way (then nothing ran), how many it lists now, drafts written, drafts kept as they were
     * (already saying the same, from an imported setup file, or reviewed while this ran), versions held back because an
     * admin rejected their draft, drafts with a change waiting for a second admin, and those not drafted because what
     * they declare can't be read yet or their address isn't known.
     */
    public record Again(boolean busy, int listed, int drafted, int kept, int held, int waiting, int unreadable,
                        int addressUnknown) {
    }

    /**
     * Drafts every tool and skill one server or agent lists now again, on an admin's request (build order step 43), so
     * its labels can be reviewed afresh on the Intent setup page. A tool or skill whose label in force was written for
     * the version it declares now gets a draft (AGAIN) that reads that label like a config pack's label for this exact
     * version: its own signals still count, the stricter wins and the draft asks where they disagree, so drafting again
     * never loosens what an admin approved, and the draft starts with that label's note. Any other is drafted as the
     * gateway drafts it on its own. An open draft that already says the same stays, as does one from an imported setup
     * file; a draft with a change waiting for a second admin is left as it is; a version an admin rejected the draft for
     * stays held back until it is put back for review. Nothing applies until an admin approves a draft. One small
     * transaction per tool or skill; one run per server or agent at a time.
     *
     * @param waitingOn whether a change to this open draft waits for a second admin
     */
    public Again draftAgain(String tenant, String protocol, String owner, String askedBy, String askedBySub,
                            Predicate<UUID> waitingOn, Instant now) {
        ReentrantLock lock = againLocks.computeIfAbsent(tenant + '\u0000' + protocol + '\u0000' + owner,
                k -> new ReentrantLock());
        if (!lock.tryLock()) {
            return new Again(true, 0, 0, 0, 0, 0, 0, 0);
        }
        try {
            return draftAgainLocked(tenant, protocol, owner, askedBy, askedBySub, waitingOn, now);
        } finally {
            lock.unlock();
        }
    }

    private Again draftAgainLocked(String tenant, String protocol, String owner, String askedBy, String askedBySub,
                                   Predicate<UUID> waitingOn, Instant now) {
        if (!keysChecked) {
            checkKeys();
            keysChecked = true;
        }
        List<IntentCapabilitySnapshotEntity> active = snapshots.findByWsTenantNameAndKindInAndStatus(tenant, KINDS,
                        "ACTIVE").stream()
                .filter(s -> protocol.equals(s.getProtocol()) && owner.equals(s.getOwnerName())).toList();
        if (active.isEmpty()) {
            return new Again(false, 0, 0, 0, 0, 0, 0, 0);
        }
        Map<UUID, IntentCapabilityDefinitionEntity> defs = new HashMap<>();
        for (IntentCapabilityDefinitionEntity d : definitions.findCurrentForOwner(tenant, protocol, owner)) {
            defs.put(d.getSnapshotId(), d);
        }
        Map<String, IntentLabelEntity> labelAt = new HashMap<>();
        for (IntentLabelEntity l : labels.rows(tenant)) {
            if (protocol.equals(l.getProtocol()) && owner.equals(l.getOwnerName())) {
                labelAt.put(at(l.getProtocol(), l.getOwnerName(), l.getKind(), l.getUpstreamKeyS256(),
                        l.getEndpointS256()), l);
            }
        }
        Map<String, IntentLabelDraftEntity> openAt = new HashMap<>();
        for (IntentLabelDraftEntity d : drafts.findByWsTenantNameAndStatusAndProtocolAndOwnerName(tenant,
                IntentLabelDraftEntity.OPEN, protocol, owner)) {
            openAt.put(at(d.getProtocol(), d.getOwnerName(), d.getKind(), d.getUpstreamKeyS256(), d.getEndpointS256()),
                    d);
        }
        Map<String, Set<String>> heldBack = rejectedPins(tenant, protocol, owner);
        Map<String, Boolean> facts = new HashMap<>();
        int drafted = 0;
        int kept = 0;
        int held = 0;
        int waiting = 0;
        int unreadable = 0;
        int addressUnknown = 0;
        int replaced = 0;
        for (IntentCapabilitySnapshotEntity s : active) {
            if (s.getEndpointS256() == null) {
                addressUnknown++;
                continue;
            }
            String k = at(s.getProtocol(), s.getOwnerName(), s.getKind(), s.getUpstreamKeyS256(), s.getEndpointS256());
            IntentLabelEntity label = labelAt.get(k);
            IntentLabelDraftEntity current = openAt.get(k);
            if (current != null && waitingOn.test(current.getId())) {
                waiting++; // the second admin decides that change first
                continue;
            }
            if (current != null && imported(current) && current.getPin().equals(s.getPin())) {
                kept++; // a label from an imported setup file stays until it's reviewed: drafting again would drop it
                continue;
            }
            if (current == null && heldBack.getOrDefault(k, Set.of()).contains(s.getPin())) {
                held++; // an admin rejected the draft for this version: it is put back for review first
                continue;
            }
            IntentCapabilityDefinitionEntity def = defs.get(s.getId());
            if (def == null || !s.getPin().equals(def.getPin())) {
                unreadable++;
                continue;
            }
            boolean again = reviewedFor(label, s.getPin());
            LabelDraft draft;
            try {
                LabelDrafter.Declared declared = declared(tenant, s, def.getDefinitionText(), facts);
                if (again) {
                    StoredLabel inForce = LabelStore.stored(label);
                    if (inForce == null) {
                        unreadable++;
                        continue;
                    }
                    draft = drafter.draftAgain(declared, new LabelPack.PackLabel(inForce.protocol(), inForce.owner(),
                                    inForce.key(), inForce.pinFormat(), inForce.pin(), inForce.riskTier(),
                                    inForce.label()),
                            IN_FORCE_SOURCE + inForce.id() + "/" + inForce.version());
                } else {
                    draft = drafter.draft(declared);
                }
            } catch (RuntimeException e) {
                unreadable++;
                log.warn("The label drafter couldn't draft a {} of '{}' again ({})", s.getKind().toLowerCase(),
                        s.getOwnerName(), e.getClass().getSimpleName());
                continue;
            }
            String why = again ? AGAIN : why(label);
            if (current != null && why.equals(current.getWhy()) && sameDraft(current, s, draft, noteFor(draft, label))) {
                kept++;
                continue;
            }
            try {
                if (write(tenant, current, s, label, draft, why, askedBy, askedBySub, now)) {
                    drafted++;
                    if (current != null) {
                        replaced++;
                    }
                } else {
                    kept++; // an admin reviewed it while this ran: their review stands
                }
            } catch (DataIntegrityViolationException e) {
                kept++; // another run drafted it first: theirs stands
            }
        }
        LabelPreviews p = previews;
        if (replaced > 0 && p != null) {
            p.forget(tenant); // a replaced draft's label in preview stops applying at once
        }
        log.info("Tools and skills of '{}' drafted again at an admin's request: {} drafted, {} kept, {} held back, {} "
                + "waiting for a second admin, {} unreadable", owner, drafted, kept, held, waiting, unreadable);
        return new Again(false, active.size(), drafted, kept, held, waiting, unreadable, addressUnknown);
    }

    /**
     * Whether an open draft says exactly what this draft says: the same version, drafter and reference, the same label
     * (effect, each role's input, outside content, risk) and certainty, and the same note.
     */
    static boolean sameDraft(IntentLabelDraftEntity d, IntentCapabilitySnapshotEntity s, LabelDraft draft,
                             String note) {
        return d.getPin().equals(s.getPin()) && d.getDrafterVersion() == LabelDrafter.VERSION
                && Objects.equals(d.getReferenceSource(), draft.referenceSource())
                && Objects.equals(d.getEffect(), draft.effect() == null ? null : draft.effect().name())
                && Objects.equals(d.getTargetArg(), draft.targetArg())
                && d.isTargetIsList() == draft.targetIsList()
                && Objects.equals(d.getActionArg(), draft.actionArg())
                && Objects.equals(d.getQuantityArg(), draft.quantityArg())
                && Objects.equals(d.getRecipientArg(), draft.recipientArg())
                && d.isOutsideContent() == draft.outsideContent()
                && Objects.equals(d.getRiskTier(), draft.riskTier() == null ? null : draft.riskTier().name())
                && Objects.equals(d.getConfidence(), draft.confidence() == null ? null : draft.confidence().name())
                && Objects.equals(d.getNote(), note);
    }

    /**
     * The versions an admin rejected the draft for and hasn't put back for review, by place: one tenant's, or one
     * server's or agent's when both are given.
     */
    Map<String, Set<String>> rejectedPins(String tenant, String protocol, String owner) {
        List<IntentLabelDraftEntity> rows = protocol != null && owner != null
                ? drafts.findByWsTenantNameAndStatusAndClosedWhyAndProtocolAndOwnerName(tenant,
                IntentLabelDraftEntity.CLOSED, REJECTED, protocol, owner)
                : drafts.findByWsTenantNameAndStatusAndClosedWhy(tenant, IntentLabelDraftEntity.CLOSED, REJECTED);
        Map<String, Set<String>> out = new HashMap<>();
        for (IntentLabelDraftEntity d : rows) {
            if (d.getReopenedAt() == null) {
                out.computeIfAbsent(at(d.getProtocol(), d.getOwnerName(), d.getKind(), d.getUpstreamKeyS256(),
                        d.getEndpointS256()), x -> new HashSet<>()).add(d.getPin());
            }
        }
        return out;
    }

    /** Reviewed for this version: an approved or stale label written for exactly it. */
    static boolean reviewedFor(IntentLabelEntity label, String pin) {
        return label != null && pin != null && pin.equals(label.getPin())
                && (LabelStatus.APPROVED.name().equals(label.getStatus())
                || LabelStatus.STALE.name().equals(label.getStatus()));
    }

    /**
     * Whether a label approved for this version was written before the gateway asked what each input is for (build
     * order step 83: its roles are missing, where a label written since always has them, if only as none) while the
     * tool declares an input none of its checks reads: such an input asks on every call until an admin reviews it.
     */
    static boolean inputsToReview(IntentLabelEntity label, IntentCapabilityDefinitionEntity def, String pin) {
        if (label.getInputRoles() != null || def == null || pin == null || !pin.equals(def.getPin())) {
            return false;
        }
        StoredLabel inForce = LabelStore.stored(label);
        if (inForce == null || inForce.label() == null) {
            return false; // a label that can't be read decides nothing: it isn't kept for review
        }
        Map<String, Object> every = new HashMap<>();
        for (ReviewRules.Input in : ReviewRules.inputs(def.getDefinitionText())) {
            every.put(in.name(), "");
        }
        return !inForce.label().uncovered(every).isEmpty();
    }

    static String why(IntentLabelEntity label) {
        if (label == null) {
            return NEW;
        }
        return LabelStatus.APPROVED.name().equals(label.getStatus()) || LabelStatus.STALE.name().equals(
                label.getStatus()) ? CHANGED : NOT_REVIEWED;
    }

    /** Whether a draft was written from a label in an imported setup file (build order step 38). */
    public static boolean imported(IntentLabelDraftEntity d) {
        return d.getReferenceSource() != null && d.getReferenceSource().startsWith(IMPORT_SOURCE);
    }

    /**
     * Whether an open draft stays for review even though a label approved for its version decides: one from an imported
     * setup file, or one an admin asked to be drafted again (build order step 43).
     */
    public static boolean keptForReview(IntentLabelDraftEntity d) {
        return imported(d) || AGAIN.equals(d.getWhy());
    }

    /**
     * The note a draft starts with (build order step 43): its reference's (an imported label, a config pack's label or
     * the label in force), otherwise the note of the label at this address, so approving a draft as it stands never
     * drops a note an admin approved.
     */
    static String noteFor(LabelDraft draft, IntentLabelEntity label) {
        if (draft.note() != null && !draft.note().isBlank()) {
            return draft.note();
        }
        return label == null || label.getNote() == null || label.getNote().isBlank() ? null : label.getNote();
    }

    /** What importing one label did: its tool or skill, an outcome and the same in plain words, and its draft. */
    public record ImportOutcome(String kind, String protocol, String owner, String name, String outcome, String text,
                                String draft) {
    }

    /**
     * Writes each label of an imported setup file as a draft for review (build order step 38): only for a tool or skill
     * connected here under the same server or agent and name, declaring exactly the version the label was written for.
     * The label is read like a config pack's (the tool's own signals still count, the stricter wins, and the draft
     * asks where they disagree); it replaces the open draft, if any, unless a change to that draft waits for a second
     * admin. Nothing applies until an admin approves the draft. One small transaction per label.
     *
     * @param waitingOn whether a change to this open draft waits for a second admin
     */
    public List<ImportOutcome> importDrafts(String tenant, LabelPack pack, String source,
                                            Predicate<UUID> waitingOn, Instant now) {
        List<IntentCapabilitySnapshotEntity> active = snapshots.findByWsTenantNameAndKindInAndStatus(tenant, KINDS,
                "ACTIVE");
        Map<String, IntentLabelEntity> labelAt = new HashMap<>();
        for (IntentLabelEntity l : labels.rows(tenant)) {
            labelAt.put(at(l.getProtocol(), l.getOwnerName(), l.getKind(), l.getUpstreamKeyS256(),
                    l.getEndpointS256()), l);
        }
        Map<String, IntentLabelDraftEntity> openAt = new HashMap<>();
        for (IntentLabelDraftEntity d : drafts.findByWsTenantNameAndStatus(tenant, IntentLabelDraftEntity.OPEN)) {
            openAt.put(at(d.getProtocol(), d.getOwnerName(), d.getKind(), d.getUpstreamKeyS256(), d.getEndpointS256()),
                    d);
        }
        Map<String, Map<UUID, IntentCapabilityDefinitionEntity>> defsOf = new HashMap<>();
        List<ImportOutcome> out = new ArrayList<>();
        for (LabelPack.PackLabel p : pack.labels()) {
            String kind = p.type().name();
            String what = "SKILL".equals(kind) ? "skill" : "tool";
            List<IntentCapabilitySnapshotEntity> here = active.stream()
                    .filter(s -> p.protocol().equals(s.getProtocol()) && p.owner().equals(s.getOwnerName())
                            && kind.equals(s.getKind()) && p.key().equals(s.getUpstreamKey()))
                    .toList();
            if (here.isEmpty()) {
                out.add(new ImportOutcome(kind, p.protocol(), p.owner(), p.label().name(), NOT_HERE, "No " + what + " of this name "
                        + "is connected here under this server or agent.", null));
                continue;
            }
            for (IntentCapabilitySnapshotEntity s : here) {
                out.add(importOne(tenant, p, s, labelAt, openAt, defsOf, source, waitingOn, now));
            }
        }
        return out;
    }

    private ImportOutcome importOne(String tenant, LabelPack.PackLabel p, IntentCapabilitySnapshotEntity s,
                                    Map<String, IntentLabelEntity> labelAt,
                                    Map<String, IntentLabelDraftEntity> openAt,
                                    Map<String, Map<UUID, IntentCapabilityDefinitionEntity>> defsOf, String source,
                                    Predicate<UUID> waitingOn, Instant now) {
        String kind = s.getKind();
        String name = s.getPublishedName() != null ? s.getPublishedName() : p.label().name();
        if (s.getEndpointS256() == null || s.getPublishedName() == null) {
            return new ImportOutcome(kind, p.protocol(), p.owner(), name, NOT_READY, "It isn't published to agents here yet, so it "
                    + "can't get a label.", null);
        }
        if (!p.pin().equals(s.getPin()) || !p.pinFormat().equals(s.getPinFormat())) {
            return new ImportOutcome(kind, p.protocol(), p.owner(), name, OTHER_VERSION, "Here it declares another version than the "
                    + "label was written for, so it keeps the gateway's own draft.", null);
        }
        String keyS256 = s.getUpstreamKeyS256() != null ? s.getUpstreamKeyS256() : Pins.s256(s.getUpstreamKey());
        String k = at(s.getProtocol(), s.getOwnerName(), kind, keyS256, s.getEndpointS256());
        IntentLabelEntity label = labelAt.get(k);
        if (reviewedFor(label, s.getPin()) && sameContent(label, p)) {
            return new ImportOutcome(kind, p.protocol(), p.owner(), name, IN_FORCE, "The label in force here already says the "
                    + "same.", null);
        }
        IntentLabelDraftEntity current = openAt.get(k);
        if (current != null && waitingOn.test(current.getId())) {
            return new ImportOutcome(kind, p.protocol(), p.owner(), name, WAITING, "A change to its draft waits for a second admin. "
                    + "Decide that first, then import again.", current.getId().toString());
        }
        if (current != null && source.equals(current.getReferenceSource())) {
            return new ImportOutcome(kind, p.protocol(), p.owner(), name, DRAFTED_ALREADY, "Already drafted from this file.",
                    current.getId().toString());
        }
        IntentCapabilityDefinitionEntity def = defsOf.computeIfAbsent(s.getProtocol() + '\u0000' + s.getOwnerName(),
                o -> {
                    Map<UUID, IntentCapabilityDefinitionEntity> m = new HashMap<>();
                    for (IntentCapabilityDefinitionEntity d : definitions.findCurrentForOwner(tenant, s.getProtocol(),
                            s.getOwnerName())) {
                        m.put(d.getSnapshotId(), d);
                    }
                    return m;
                }).get(s.getId());
        if (def == null || !s.getPin().equals(def.getPin())) {
            return new ImportOutcome(kind, p.protocol(), p.owner(), name, UNREADABLE, "What it declares here can't be read yet. "
                    + "Import again shortly.", null);
        }
        LabelDraft draft;
        try {
            draft = drafter.draftImported(declared(tenant, s, def.getDefinitionText(), new HashMap<>()), p, source);
        } catch (RuntimeException e) {
            log.warn("An imported label couldn't be drafted ({})", e.getClass().getSimpleName());
            return new ImportOutcome(kind, p.protocol(), p.owner(), name, UNREADABLE, "What it declares here can't be read yet. "
                    + "Import again shortly.", null);
        }
        try {
            if (!write(tenant, current, s, label, draft, why(label), null, null, now)) {
                return new ImportOutcome(kind, p.protocol(), p.owner(), name, UNREADABLE, "Its draft was reviewed while this ran. "
                        + "Import again to draft it from the file.", null);
            }
        } catch (DataIntegrityViolationException e) {
            return new ImportOutcome(kind, p.protocol(), p.owner(), name, UNREADABLE, "Another draft was written for it while this "
                    + "ran. Import again.", null);
        }
        IntentLabelDraftEntity written = drafts
                .findFirstByWsTenantNameAndProtocolAndOwnerNameAndKindAndUpstreamKeyS256AndEndpointS256AndStatus(
                        tenant, s.getProtocol(), s.getOwnerName(), kind, keyS256, s.getEndpointS256(),
                        IntentLabelDraftEntity.OPEN).orElse(null);
        // What the admin reviewing it should know: whether the file's label differs from one in force, or none decides.
        String why = reviewedFor(label, s.getPin()) ? "It differs from the label in force here."
                : "No label decides for it here yet.";
        return new ImportOutcome(kind, p.protocol(), p.owner(), name, DRAFTED, why,
                written == null ? null : written.getId().toString());
    }

    /** Whether a label says exactly what an imported one says: what the checks read, its risk tier and its note. */
    static boolean sameContent(IntentLabelEntity label, LabelPack.PackLabel p) {
        return label.getLabelS256() != null && label.getLabelS256().equals(p.contentS256());
    }

    /**
     * Whether an open draft already says what drafting this version again would say: the same version, drafter and
     * config pack, the same effect, risk and certainty (which also follow the gateway's own setup: an agent given a
     * profile, a server marked trusted), and the same note to start from. A draft from an imported setup file, or one an
     * admin asked to be drafted again, stays as it is until it's reviewed or the tool changes: drafting again would drop
     * the label it was drafted from.
     */
    static boolean same(IntentLabelDraftEntity d, IntentCapabilitySnapshotEntity s, LabelDraft draft, String note) {
        if (keptForReview(d) && d.getPin().equals(s.getPin())) {
            return true;
        }
        return d.getPin().equals(s.getPin()) && d.getDrafterVersion() == LabelDrafter.VERSION
                && java.util.Objects.equals(d.getNote(), note)
                && java.util.Objects.equals(d.getReferenceSource(), draft.referenceSource())
                && java.util.Objects.equals(d.getEffect(), draft.effect() == null ? null : draft.effect().name())
                && java.util.Objects.equals(d.getRiskTier(), draft.riskTier() == null ? null
                : draft.riskTier().name())
                && java.util.Objects.equals(d.getConfidence(), draft.confidence() == null ? null
                : draft.confidence().name());
    }

    private boolean write(String tenant, IntentLabelDraftEntity current, IntentCapabilitySnapshotEntity s,
                          IntentLabelEntity label, LabelDraft draft, String why, String askedBy, String askedBySub,
                          Instant now) {
        IntentLabelDraftEntity row = IntentLabelDraftEntity.builder()
                .id(UUID.randomUUID())
                .wsTenantName(tenant)
                .protocol(s.getProtocol())
                .ownerName(s.getOwnerName())
                .kind(s.getKind())
                .upstreamKey(s.getUpstreamKey())
                .upstreamKeyS256(s.getUpstreamKeyS256() != null ? s.getUpstreamKeyS256()
                        : Pins.s256(s.getUpstreamKey()))
                .publishedName(s.getPublishedName())
                .endpointS256(s.getEndpointS256())
                .endpointOrigin(s.getEndpointOrigin())
                .snapshotId(s.getId())
                .pinFormat(s.getPinFormat())
                .pin(s.getPin())
                .why(why)
                .labelId(label == null ? null : label.getId())
                .labelVersion(label == null ? null : label.getVersion())
                .effect(draft.effect() == null ? null : draft.effect().name())
                .targetArg(draft.targetArg())
                .targetIsList(draft.targetIsList())
                .actionArg(draft.actionArg())
                .quantityArg(draft.quantityArg())
                .recipientArg(draft.recipientArg())
                .outsideContent(draft.outsideContent())
                .riskTier(draft.riskTier().name())
                .flags(draft.flags().isEmpty() ? null : draft.flags().stream().map(Enum::name).sorted()
                        .collect(Collectors.joining(",")))
                .confidence(draft.confidence().name())
                .rolesJson(json(draft.roles()))
                .evidenceJson(json(draft.evidence()))
                .questionsJson(json(draft.questions()))
                .questionCount(draft.questions().size())
                .referenceSource(draft.referenceSource())
                .note(noteFor(draft, label))
                .askedBy(askedBy)
                .askedBySub(askedBySub)
                .drafterVersion(LabelDrafter.VERSION)
                .status(IntentLabelDraftEntity.OPEN)
                .openSlot(1)
                .createdAt(utc(now))
                .build();
        return Boolean.TRUE.equals(inTx(() -> {
            if (current != null) {
                IntentLabelDraftEntity old = drafts.lockForReview(current.getId(), tenant).orElse(null);
                if (old == null || !IntentLabelDraftEntity.OPEN.equals(old.getStatus())) {
                    return false; // an admin approved or rejected it while this ran: the next run looks again
                }
                closeRow(old, REDRAFTED, now);
                drafts.saveAndFlush(old); // before the new open draft takes the one open place
            }
            drafts.saveAndFlush(row);
            return true;
        }));
    }

    private boolean close(String tenant, IntentLabelDraftEntity d, String why, Instant now) {
        return Boolean.TRUE.equals(inTx(() -> {
            IntentLabelDraftEntity row = drafts.findByIdAndWsTenantName(d.getId(), tenant).orElse(null);
            if (row == null || !IntentLabelDraftEntity.OPEN.equals(row.getStatus())) {
                return false;
            }
            closeRow(row, why, now);
            drafts.saveAndFlush(row);
            return true;
        }));
    }

    private static void closeRow(IntentLabelDraftEntity row, String why, Instant now) {
        row.setStatus(IntentLabelDraftEntity.CLOSED);
        row.setOpenSlot(null);
        row.setClosedWhy(why);
        row.setClosedAt(utc(now));
    }

    static String at(String protocol, String owner, String kind, String keyS256, String endpointS256) {
        return protocol + '\u0000' + owner + '\u0000' + kind + '\u0000' + keyS256 + '\u0000' + endpointS256;
    }

    private static String json(Object value) {
        try {
            return JSON.writeValueAsString(value);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("A draft couldn't be written as JSON", e);
        }
    }

    private <T> T inTx(Supplier<T> work) {
        return tx == null ? work.get() : tx.execute(status -> work.get());
    }

    private static LocalDateTime utc(Instant now) {
        return LocalDateTime.ofInstant(now == null ? Instant.now() : now, ZoneOffset.UTC);
    }

    /** The open drafts of a tenant, newest first. */
    public List<IntentLabelDraftEntity> openDrafts(String tenant) {
        List<IntentLabelDraftEntity> out = new ArrayList<>(drafts.findByWsTenantNameAndStatus(tenant,
                IntentLabelDraftEntity.OPEN));
        out.sort((a, b) -> b.getCreatedAt().compareTo(a.getCreatedAt()));
        return out;
    }
}
