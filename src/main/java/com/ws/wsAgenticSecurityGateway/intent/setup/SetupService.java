package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.Pins;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelStatus;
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
import java.util.UUID;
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
 * for gets no new draft until an admin puts it back for review or the tool changes (build order step 37). Nothing here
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

    static final String REVIEWED = "REVIEWED";
    static final String REDRAFTED = "REDRAFTED";
    static final String NOT_LISTED = "NOT_LISTED";

    /** An admin's review on the Intent setup page (build order step 37): approved as drafted, with changes, or not. */
    public static final String APPROVED = "APPROVED";
    public static final String EDITED = "EDITED";
    public static final String REJECTED = "REJECTED";

    /** The unique keys the drafts rely on: one open draft per tool or skill per address. */
    static final int DRAFT_KEYS = 1;

    private static final List<String> KINDS = List.of("TOOL", "SKILL");
    private static final ObjectMapper JSON = new ObjectMapper();

    private final IntentCapabilitySnapshotRepository snapshots;
    private final IntentCapabilityDefinitionRepository definitions;
    private final IntentLabelDraftRepository drafts;
    private final LabelStore labels;
    private final LabelDrafter drafter;
    private final TransactionTemplate tx;
    private volatile boolean keysChecked;

    @Autowired
    public SetupService(IntentCapabilitySnapshotRepository snapshots, IntentCapabilityDefinitionRepository definitions,
                        IntentLabelDraftRepository drafts, LabelStore labels, PlatformTransactionManager transactions) {
        this(snapshots, definitions, drafts, labels,
                new LabelDrafter(Lexicon.english(), List.of(LabelPack.load(LabelPack.FINANCE))), transactions);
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
        for (IntentCapabilitySnapshotEntity s : active) {
            if (s.getEndpointS256() == null) {
                addressUnknown++; // a label is written for one address; this one is drafted once its address is known
                continue;
            }
            String k = at(s.getProtocol(), s.getOwnerName(), s.getKind(), s.getUpstreamKeyS256(), s.getEndpointS256());
            listed.add(k);
            IntentLabelEntity label = labelAt.get(k);
            IntentLabelDraftEntity current = openAt.get(k);
            if (reviewedFor(label, s.getPin())) {
                if (current != null && close(tenant, current, REVIEWED, now)) {
                    closed++;
                }
                continue;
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
                draft = drafter.draft(new LabelDrafter.Declared(s.getProtocol(), s.getOwnerName(),
                        CapabilityType.valueOf(s.getKind()), s.getUpstreamKey(), s.getPinFormat(), s.getPin(),
                        def.getDefinitionText()));
            } catch (RuntimeException e) {
                unreadable++;
                log.warn("The label drafter couldn't draft a {} of '{}' ({}); it tries again on the next change",
                        s.getKind().toLowerCase(), s.getOwnerName(), e.getClass().getSimpleName());
                continue;
            }
            if (current != null && same(current, s, draft)) {
                kept++;
                continue;
            }
            try {
                if (write(tenant, current, s, label, draft, now)) {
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
        return new Result(drafted, kept, closed, addressUnknown, unreadable, rejected);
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

    static String why(IntentLabelEntity label) {
        if (label == null) {
            return NEW;
        }
        return LabelStatus.APPROVED.name().equals(label.getStatus()) || LabelStatus.STALE.name().equals(
                label.getStatus()) ? CHANGED : NOT_REVIEWED;
    }

    /** Whether an open draft already says what drafting this version again would say. */
    private static boolean same(IntentLabelDraftEntity d, IntentCapabilitySnapshotEntity s, LabelDraft draft) {
        return d.getPin().equals(s.getPin()) && d.getDrafterVersion() == LabelDrafter.VERSION
                && java.util.Objects.equals(d.getReferenceSource(), draft.referenceSource());
    }

    private boolean write(String tenant, IntentLabelDraftEntity current, IntentCapabilitySnapshotEntity s,
                          IntentLabelEntity label, LabelDraft draft, Instant now) {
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
                .why(why(label))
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
