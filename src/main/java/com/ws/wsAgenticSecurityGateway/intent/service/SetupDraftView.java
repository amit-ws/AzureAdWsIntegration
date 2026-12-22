package com.ws.wsAgenticSecurityGateway.intent.service;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelRiskTier;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelStatus;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredLabel;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolLabel;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolEffect;
import com.ws.wsAgenticSecurityGateway.intent.setup.DefinitionChange;
import com.ws.wsAgenticSecurityGateway.intent.setup.IntentCapabilityDefinitionEntity;
import com.ws.wsAgenticSecurityGateway.intent.setup.IntentCapabilityDefinitionRepository;
import com.ws.wsAgenticSecurityGateway.intent.setup.IntentCapabilitySnapshotEntity;
import com.ws.wsAgenticSecurityGateway.intent.setup.IntentCapabilitySnapshotRepository;
import com.ws.wsAgenticSecurityGateway.intent.setup.IntentLabelDraftEntity;
import com.ws.wsAgenticSecurityGateway.intent.setup.IntentLabelDraftRepository;
import com.ws.wsAgenticSecurityGateway.intent.setup.IntentLabelEntity;
import com.ws.wsAgenticSecurityGateway.intent.setup.IntentLabelRepository;
import com.ws.wsAgenticSecurityGateway.intent.setup.IntentPendingChangeRepository;
import com.ws.wsAgenticSecurityGateway.intent.setup.IntentPendingChangeEntity;
import com.ws.wsAgenticSecurityGateway.intent.setup.LabelDraft;
import com.ws.wsAgenticSecurityGateway.intent.setup.IntentReviewTargetEntity;
import com.ws.wsAgenticSecurityGateway.intent.setup.LabelPack;
import com.ws.wsAgenticSecurityGateway.intent.setup.LabelPreviews;
import com.ws.wsAgenticSecurityGateway.intent.setup.LabelStore;
import com.ws.wsAgenticSecurityGateway.intent.setup.LabelStrictness;
import com.ws.wsAgenticSecurityGateway.intent.setup.ReviewGroups;
import com.ws.wsAgenticSecurityGateway.intent.setup.ReviewRules;
import com.ws.wsAgenticSecurityGateway.intent.setup.ReviewTargets;
import com.ws.wsAgenticSecurityGateway.intent.setup.SetupReviewService;
import com.ws.wsAgenticSecurityGateway.intent.setup.SetupService;
import com.ws.wsAgenticSecurityGateway.audit.repository.PdpAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.UUID;

/**
 * What the dashboard's Intent setup page reads (build order steps 36 and 37): read-only, always for one tenant.
 * <ul>
 *   <li>{@link #queues}: per server or agent, its tools and skills waiting for review, by how sure the draft is and why
 *       it was drafted, how many an admin rejected the draft for, and how many are reviewed for the version they
 *       declare now;</li>
 *   <li>{@link #drafts}: one server's or agent's open drafts, each saying whether it can be approved with others;</li>
 *   <li>{@link #rejected}: the drafts an admin rejected that still hold a tool back;</li>
 *   <li>{@link #draft}: one draft with its inputs' roles, the evidence behind it, the questions a person must answer,
 *       the label in force today, what keeps it from being approved as drafted, the tool's inputs for the role
 *       picker, its review once reviewed, and what the tool declares, marked as written by the server and not
 *       verified.</li>
 * </ul>
 */
@Service
public class SetupDraftView {

    static final String NOT_VERIFIED = "Written by the server or agent. The gateway hasn't verified it.";
    static final String DRAFTS_DECIDE_NOTHING = "The gateway drafts these from what each tool, skill, prompt or "
            + "resource declares. A draft decides nothing: nothing here applies until an admin approves it.";
    static final String CLOSED_DECIDES_NOTHING = "This draft is closed and decides nothing. What decides for it now is "
            + "the label in force, if it has one.";

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final TypeReference<List<Map<String, Object>>> ROWS = new TypeReference<>() {
    };
    private static final TypeReference<List<String>> STRINGS = new TypeReference<>() {
    };

    private final IntentLabelDraftRepository drafts;
    private final IntentCapabilitySnapshotRepository snapshots;
    private final IntentCapabilityDefinitionRepository definitions;
    private final LabelStore labels;
    private final IntentLabelRepository labelRows;
    private final IntentPendingChangeRepository changes;

    public SetupDraftView(IntentLabelDraftRepository drafts, IntentCapabilitySnapshotRepository snapshots,
                          IntentCapabilityDefinitionRepository definitions, LabelStore labels,
                          IntentLabelRepository labelRows, IntentPendingChangeRepository changes) {
        this.drafts = drafts;
        this.snapshots = snapshots;
        this.definitions = definitions;
        this.labels = labels;
        this.labelRows = labelRows;
        this.changes = changes;
    }

    // ── Build order step 42: due dates, groups, labels in preview, what people get now, the model's suggestions ──

    /** How many days back "what people get now" counts. */
    static final int NOW_DAYS = 7;

    static final String MODEL_NOTE = "Suggestions from the gateway's local model, kept as evidence only. They change "
            + "nothing: the draft stays as written. Using one is your own change to the draft, and a change that "
            + "loosens it needs a reason.";
    static final String NOW_NOT_REVIEWED = "No label decides for this tool. In On, the gateway treats it as a tool "
            + "that may change or send anything, so steps through it are blocked or asked about unless the request "
            + "allows that.";
    static final String NOW_CHANGED = "It changed beyond wording since its label was approved. Until an admin "
            + "approves it again it is treated as a tool nobody reviewed: in On, steps through it are blocked or asked "
            + "about, and people are told it changed.";
    static final String NOW_WORDING = "Only its wording changed since its label was approved. Its label still decides, "
            + "and agents get the approved wording.";
    /** Build order step 83: a tool that only gained inputs a call may leave out. */
    static final String NOW_INPUT_ADDED = "It only gained inputs a call may leave out since its label was approved. Its "
            + "label still decides; a step that uses a new input is asked about until an admin approves it again.";
    static final String NOW_REVIEWED = "Its approved label decides every step through it.";

    private ReviewTargets targets;
    private LabelPreviews previews;
    private PdpAuditLogRepository decisions;
    private java.time.ZoneId auditZone = java.time.ZoneId.systemDefault();

    @Autowired(required = false)
    void setTargets(ReviewTargets targets) {
        this.targets = targets;
    }

    @Autowired(required = false)
    void setPreviews(LabelPreviews previews) {
        this.previews = previews;
    }

    @Autowired(required = false)
    void setDecisions(PdpAuditLogRepository decisions) {
        this.decisions = decisions;
    }

    /** For tests: the zone the decision records' times are written in. */
    void setAuditZone(java.time.ZoneId auditZone) {
        this.auditZone = auditZone;
    }

    private int defaultDays() {
        return targets == null ? 7 : targets.defaultDays();
    }

    private Map<String, IntentReviewTargetEntity> ownTargets(String tenant) {
        return targets == null ? Map.of() : targets.byQueue(tenant);
    }

    private static int days(Map<String, IntentReviewTargetEntity> own, int fallback, String protocol, String owner) {
        IntentReviewTargetEntity t = own.get(ReviewTargets.key(protocol, owner));
        return t == null ? fallback : t.getDays();
    }

    /**
     * The tenant's queues, one per server or agent: the ones with tools that changed since they were reviewed and are
     * blocked or ask until approved again first (build order step 41), then in name order.
     */
    public Map<String, Object> queues(String tenant) {
        Map<String, Map<String, Object>> byOwner = new TreeMap<>();
        Map<String, StoredLabel> reviewedAt = new HashMap<>();
        for (StoredLabel l : labels.all(tenant)) {
            if (l.status() == LabelStatus.APPROVED || l.status() == LabelStatus.STALE) {
                reviewedAt.put(at(l.protocol(), l.owner(), l.label().type().name(), l.key(), l.endpointS256()), l);
            }
        }
        int listed = 0;
        int reviewed = 0;
        int unknownAddress = 0;
        int rejected = 0;
        Map<String, Set<String>> heldBack = heldBack(tenant, null, null);
        for (IntentCapabilitySnapshotEntity s : snapshots.findByWsTenantNameAndKindInAndStatus(tenant,
                LabelStore.LABELLED_KINDS, "ACTIVE")) {
            Map<String, Object> q = owner(byOwner, s.getProtocol(), s.getOwnerName());
            listed++;
            bump(q, "listed");
            if (s.getEndpointS256() == null) {
                unknownAddress++;
                bump(q, "addressUnknown");
                continue;
            }
            StoredLabel l = reviewedAt.get(at(s.getProtocol(), s.getOwnerName(), s.getKind(), s.getUpstreamKey(),
                    s.getEndpointS256()));
            if (l != null && l.changedSinceApproval()) {
                bump(q, "changedBlocked"); // changed beyond wording: blocked or asks until approved again
            } else if (l != null && l.status() == LabelStatus.STALE
                    && StoredLabel.INPUT_ADDED.equals(l.changeKind())) {
                bump(q, "changedInputs"); // only optional inputs added: still works, a call using one asks
            } else if (l != null && l.status() == LabelStatus.STALE) {
                bump(q, "changedWording"); // only its wording changed: still works, agents get the approved wording
            }
            if (l != null && s.getPin() != null && s.getPin().equals(l.pin())) {
                reviewed++;
                bump(q, "reviewed");
            } else if (heldBack.getOrDefault(at(s.getProtocol(), s.getOwnerName(), s.getKind(), s.getUpstreamKey(),
                    s.getEndpointS256()), Set.of()).contains(s.getPin())) {
                rejected++;
                bump(q, "rejected");
            }
        }
        int open = 0;
        int overdue = 0;
        Map<String, IntentReviewTargetEntity> own = ownTargets(tenant);
        int fallback = defaultDays();
        LocalDateTime now = LocalDateTime.now(ZoneOffset.UTC);
        // By the queue's own map (its contents change as it is counted, so never by its value).
        Map<Map<String, Object>, Map<String, Map<String, Object>>> groupsOf = new java.util.IdentityHashMap<>();
        for (IntentLabelDraftEntity d : drafts.findByWsTenantNameAndStatus(tenant, IntentLabelDraftEntity.OPEN)) {
            Map<String, Object> q = owner(byOwner, d.getProtocol(), d.getOwnerName());
            open++;
            bump(q, "open");
            LocalDateTime due = ReviewTargets.due(d.getCreatedAt(), days(own, fallback, d.getProtocol(),
                    d.getOwnerName()));
            if (due != null) {
                if (due.isBefore(now)) {
                    overdue++;
                    bump(q, "overdue");
                }
                LocalDateTime first = (LocalDateTime) q.get("firstDue");
                if (first == null || due.isBefore(first)) {
                    q.put("firstDue", due);
                }
            }
            ReviewGroups.Group g = ReviewGroups.of(d);
            if (g != null) {
                Map<String, Object> group = groupsOf.computeIfAbsent(q, k -> new LinkedHashMap<>())
                        .computeIfAbsent(g.id(), k -> {
                            Map<String, Object> m = new LinkedHashMap<>();
                            m.put("id", g.id());
                            m.put("title", g.title());
                            m.put("count", 0);
                            return m;
                        });
                bump(group, "count");
                LocalDateTime first = (LocalDateTime) group.get("firstDue");
                if (due != null && (first == null || due.isBefore(first))) {
                    group.put("firstDue", due);
                }
            }
            bumpIn(q, "byConfidence", lower(d.getConfidence()));
            bumpIn(q, "byWhy", why(d.getWhy()));
            if ("HIGH".equals(d.getRiskTier())) {
                bump(q, "highRisk");
            }
            if (d.getQuestionCount() > 0) {
                bump(q, "withQuestions");
            }
        }
        for (Map<String, Object> q : byOwner.values()) {
            String protocol = (String) q.get("protocol");
            String server = (String) q.get("server");
            IntentReviewTargetEntity t = own.get(ReviewTargets.key(protocol, server));
            q.put("targetDays", t == null ? fallback : t.getDays());
            q.put("targetSet", t != null);
            q.put("targetSetBy", t == null ? null : t.getSetBy());
            LocalDateTime first = (LocalDateTime) q.remove("firstDue");
            q.put("dueAt", instant(first));
            List<Map<String, Object>> groups = new ArrayList<>();
            for (Map<String, Object> g : groupsOf.getOrDefault(q, Map.of()).values()) {
                if ((Integer) g.get("count") >= ReviewGroups.MIN_MEMBERS) {
                    LocalDateTime gDue = (LocalDateTime) g.remove("firstDue");
                    g.put("dueAt", instant(gDue));
                    g.put("overdue", gDue != null && gDue.isBefore(now));
                    groups.add(g);
                }
            }
            groups.sort(Comparator.comparing((Map<String, Object> g) -> -((Integer) g.get("count")))
                    .thenComparing(g -> (String) g.get("title")));
            q.put("groups", groups);
        }
        Map<String, Object> totals = new LinkedHashMap<>();
        totals.put("listed", listed);
        totals.put("reviewed", reviewed);
        totals.put("open", open);
        totals.put("rejected", rejected);
        totals.put("addressUnknown", unknownAddress);
        totals.put("overdue", overdue);
        totals.put("defaultDays", fallback);
        List<Map<String, Object>> owners = new ArrayList<>(byOwner.values());
        owners.sort(Comparator.comparing((Map<String, Object> q) -> (Integer) q.get("changedBlocked") == 0));
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("owners", owners);
        out.put("totals", totals);
        out.put("note", DRAFTS_DECIDE_NOTHING);
        return out;
    }

    /**
     * One server's or agent's open drafts: tools that changed since they were reviewed and are blocked or ask until
     * approved again first, then ones whose wording only changed (build order step 41), then the ones with questions,
     * then the least sure, then by name.
     */
    public List<Map<String, Object>> drafts(String tenant, String protocol, String owner) {
        List<IntentLabelDraftEntity> rows = new ArrayList<>(drafts.findByWsTenantNameAndStatusAndProtocolAndOwnerName(
                tenant, IntentLabelDraftEntity.OPEN, protocol, owner));
        Map<String, StoredLabel> inForceAt = inForceAt(tenant);
        int days = days(ownTargets(tenant), defaultDays(), protocol, owner);
        LocalDateTime now = LocalDateTime.now(ZoneOffset.UTC);
        rows.sort(Comparator.comparing((IntentLabelDraftEntity d) -> changeRank(inForceAt.get(at(d.getProtocol(),
                        d.getOwnerName(), d.getKind(), d.getUpstreamKey(), d.getEndpointS256()))))
                .thenComparing(d -> d.getQuestionCount() == 0)
                .thenComparing(d -> confidenceRank(d.getConfidence()))
                .thenComparing(IntentLabelDraftEntity::getUpstreamKey));
        // Build order step 42: each draft's group, shown only where the group has enough members, as in the queue.
        Map<UUID, ReviewGroups.Group> groupOf = new HashMap<>();
        Map<String, Integer> members = new HashMap<>();
        for (IntentLabelDraftEntity d : rows) {
            ReviewGroups.Group g = ReviewGroups.of(d);
            if (g != null) {
                groupOf.put(d.getId(), g);
                members.merge(g.id(), 1, Integer::sum);
            }
        }
        List<Map<String, Object>> out = new ArrayList<>();
        for (IntentLabelDraftEntity d : rows) {
            Map<String, Object> m = row(d);
            StoredLabel inForce = inForceAt.get(at(d.getProtocol(), d.getOwnerName(), d.getKind(), d.getUpstreamKey(),
                    d.getEndpointS256()));
            putChange(m, inForce);
            // As far as the page can tell: the approval checks again, against the label in force then.
            m.put("bulkReady", SetupReviewService.bulkCandidate(d) && (inForce == null || inForce.label() == null
                    || looser(inForce, d).isEmpty()));
            // Build order step 42: when it is due, and the group it can be approved with, if any.
            LocalDateTime due = ReviewTargets.due(d.getCreatedAt(), days);
            m.put("dueAt", instant(due));
            m.put("overdue", due != null && due.isBefore(now));
            ReviewGroups.Group g = groupOf.get(d.getId());
            m.put("group", g == null || members.get(g.id()) < ReviewGroups.MIN_MEMBERS ? null
                    : Map.of("id", g.id(), "title", g.title()));
            m.put("modelState", d.getModelState() == null ? null : d.getModelState().toLowerCase(Locale.ROOT));
            out.add(m);
        }
        return out;
    }

    /**
     * One server's or agent's drafts an admin rejected that still hold a tool back: the tool declares that version
     * now and has no label for it. Newest first, each with who rejected it, when and why.
     */
    public List<Map<String, Object>> rejected(String tenant, String protocol, String owner) {
        Map<String, String> currentPin = new HashMap<>();
        for (IntentCapabilitySnapshotEntity s : snapshots.findByWsTenantNameAndKindInAndStatus(tenant,
                LabelStore.LABELLED_KINDS, "ACTIVE")) {
            if (protocol.equals(s.getProtocol()) && owner.equals(s.getOwnerName()) && s.getEndpointS256() != null) {
                currentPin.put(at(s.getProtocol(), s.getOwnerName(), s.getKind(), s.getUpstreamKey(),
                        s.getEndpointS256()), s.getPin());
            }
        }
        Map<String, StoredLabel> inForceAt = inForceAt(tenant);
        List<IntentLabelDraftEntity> rows = new ArrayList<>();
        for (IntentLabelDraftEntity d : drafts.findByWsTenantNameAndStatusAndClosedWhyAndProtocolAndOwnerName(tenant,
                IntentLabelDraftEntity.CLOSED, SetupService.REJECTED, protocol, owner)) {
            String k = at(d.getProtocol(), d.getOwnerName(), d.getKind(), d.getUpstreamKey(), d.getEndpointS256());
            StoredLabel l = inForceAt.get(k);
            boolean reviewedNow = l != null && d.getPin().equals(l.pin());
            if (d.getReopenedAt() == null && d.getPin().equals(currentPin.get(k)) && !reviewedNow) {
                rows.add(d);
            }
        }
        rows.sort(Comparator.comparing(IntentLabelDraftEntity::getClosedAt,
                Comparator.nullsLast(Comparator.reverseOrder())));
        List<Map<String, Object>> out = new ArrayList<>();
        for (IntentLabelDraftEntity d : rows) {
            Map<String, Object> m = row(d);
            m.put("review", review(d));
            out.add(m);
        }
        return out;
    }

    /** One draft in full, or empty for a draft of another tenant or none. */
    /**
     * The change to an open draft waiting for a second admin (build order step 38), if any and not yet past its time:
     * who asked, when, why, and until when it waits.
     */
    private Map<String, Object> waiting(String tenant, IntentLabelDraftEntity d) {
        IntentPendingChangeEntity c = changes.findFirstByWsTenantNameAndKindAndSubjectIdAndStatus(tenant,
                IntentPendingChangeEntity.LABEL_LOOSEN, d.getId(), IntentPendingChangeEntity.WAITING).orElse(null);
        if (c == null || !c.getExpiresAt().isAfter(LocalDateTime.now(ZoneOffset.UTC))) {
            return null;
        }
        Map<String, Object> w = new LinkedHashMap<>();
        w.put("id", c.getId().toString());
        w.put("requestedBy", c.getRequestedBy());
        w.put("requestedAt", c.getRequestedAt().toString() + "Z");
        w.put("expiresAt", c.getExpiresAt().toString() + "Z");
        w.put("reason", c.getReason());
        return w;
    }

    public Optional<Map<String, Object>> draft(String tenant, UUID id) {
        Optional<IntentLabelDraftEntity> found = drafts.findByIdAndWsTenantName(id, tenant);
        if (found.isEmpty()) {
            return Optional.empty();
        }
        IntentLabelDraftEntity d = found.get();
        // Only an open draft can be approved: a closed one has nothing to loosen, nothing in its way and no reason to
        // ask for.
        boolean open = IntentLabelDraftEntity.OPEN.equals(d.getStatus());
        Map<String, Object> m = row(d);
        m.put("status", d.getStatus());
        m.put("closedWhy", d.getClosedWhy());
        m.put("closedAt", instant(d.getClosedAt()));
        m.put("roles", read(d.getRolesJson(), ROWS));
        // Build order step 84: the values the draft proposes for each scope input, as an approval keeps them unless the
        // admin changes them (the values its schema lists; none when it lists none).
        m.put("scopes", ReviewRules.asDrafted(d).scopes());
        m.put("evidence", read(d.getEvidenceJson(), ROWS));
        m.put("questions", read(d.getQuestionsJson(), STRINGS));
        m.put("referenceSource", d.getReferenceSource() == null ? null : LabelPack.displayName(d.getReferenceSource()));
        m.put("imported", SetupService.imported(d)); // drafted from a label in an imported setup file (step 38)
        // The note the draft starts with (step 43): its reference's or the label in force's, kept when approved as is.
        m.put("labelNote", d.getNote());
        m.put("drafterVersion", d.getDrafterVersion());
        m.put("item", d.getSnapshotId().toString());
        // The label at this address today, read now, as an approval reads it: an approved or stale one keeps deciding
        // until an admin approves a draft. Its version goes back with an approval, to say which one the admin saw.
        IntentLabelEntity here = labelRows
                .findFirstByWsTenantNameAndProtocolAndOwnerNameAndKindAndUpstreamKeyS256AndEndpointS256(tenant,
                        d.getProtocol(), d.getOwnerName(), d.getKind(), d.getUpstreamKeyS256(), d.getEndpointS256())
                .orElse(null);
        StoredLabel inForce = here == null ? null : labels.find(tenant, here.getId()).orElse(null);
        Map<String, Object> current = inForce == null ? null : label(inForce);
        m.put("current", current);
        m.put("inForceVersion", here == null ? null : here.getVersion());
        putChange(m, inForce);
        boolean deciding = inForce != null && inForce.label() != null
                && (inForce.status() == LabelStatus.APPROVED || inForce.status() == LabelStatus.STALE);
        // Where approving the draft as it stands would loosen the checks the label in force makes: a call it stops or
        // asks about could pass. Empty when nothing would loosen, with no label in force, or for a closed draft.
        m.put("looser", !open || !deciding ? List.of()
                : looser(inForce, d));
        // For a changed tool, the side-by-side of what it declared when its label was approved and what it declares.
        m.put("compareLabel", "CHANGED".equals(d.getWhy()) && current != null ? inForce.id().toString() : null);
        // What an admin needs to approve it (build order step 37): the tool's inputs for the role picker, what keeps it
        // from being approved as drafted, and whether approving it as drafted needs a reason.
        String definition = definition(d);
        List<Map<String, Object>> inputs = new ArrayList<>();
        for (ReviewRules.Input i : ReviewRules.inputs(definition)) {
            Map<String, Object> in = new LinkedHashMap<>();
            in.put("name", i.name());
            in.put("required", i.required());
            inputs.add(in);
        }
        m.put("inputs", inputs);
        m.put("problems", !open ? List.of() : ReviewRules.problems(CapabilityType.valueOf(d.getKind()),
                ReviewRules.asDrafted(d), ReviewRules.inputNames(definition)));
        m.put("reasonNeeded", !((List<?>) m.get("looser")).isEmpty());
        // Approved as it stands, a loosening of a tool that moves money, sends or changes privileges waits for a second
        // admin (build order step 38): why, in plain words, or null.
        m.put("secondAdminText", (Boolean) m.get("reasonNeeded")
                ? SetupReviewService.secondAdminText(d, here, ReviewRules.asDrafted(d)) : null);
        m.put("review", review(d));
        m.put("canReopen", SetupService.REJECTED.equals(d.getClosedWhy()) && d.getReopenedAt() == null);
        m.put("waiting", open ? waiting(tenant, d) : null);
        // Build order step 42: when it is due, what people get from the tool now, what the local model suggested for
        // its blanks (evidence only), and its label in preview, if one runs.
        LocalDateTime due = open ? ReviewTargets.due(d.getCreatedAt(), days(ownTargets(tenant), defaultDays(),
                d.getProtocol(), d.getOwnerName())) : null;
        m.put("dueAt", instant(due));
        m.put("overdue", due != null && due.isBefore(LocalDateTime.now(ZoneOffset.UTC)));
        m.put("now", now(tenant, d, inForce));
        m.put("model", model(d));
        m.put("preview", open && previews != null ? previews.forDraft(tenant, d.getId()) : null);
        Map<String, Object> declared = new LinkedHashMap<>();
        declared.put("text", pretty(definition));
        declared.put("verified", false);
        declared.put("note", NOT_VERIFIED);
        m.put("declared", declared);
        m.put("note", open ? DRAFTS_DECIDE_NOTHING : CLOSED_DECIDES_NOTHING);
        return Optional.of(m);
    }

    /**
     * What people get from the draft's tool now (build order step 42): whether a label decides for it, in plain words,
     * and how its steps went in the last {@value #NOW_DAYS} days.
     */
    private Map<String, Object> now(String tenant, IntentLabelDraftEntity d, StoredLabel inForce) {
        String state;
        String text;
        if (inForce == null || inForce.label() == null
                || (inForce.status() != LabelStatus.APPROVED && inForce.status() != LabelStatus.STALE)) {
            state = "notReviewed";
            text = NOW_NOT_REVIEWED;
        } else if (inForce.status() == LabelStatus.STALE && inForce.changedSinceApproval()) {
            state = "changed";
            text = NOW_CHANGED;
        } else if (inForce.status() == LabelStatus.STALE && StoredLabel.INPUT_ADDED.equals(inForce.changeKind())) {
            state = "inputAdded";
            text = NOW_INPUT_ADDED;
        } else if (inForce.status() == LabelStatus.STALE) {
            state = "wording";
            text = NOW_WORDING;
        } else {
            state = "reviewed";
            text = NOW_REVIEWED;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("state", state);
        out.put("text", text);
        out.put("lastDays", NOW_DAYS);
        out.put("counts", counts(tenant, d.getPublishedName()));
        return out;
    }

    /** Allowed, asked and blocked steps through a published tool in the last days; null when they can't be read. */
    private Map<String, Object> counts(String tenant, String publishedName) {
        PdpAuditLogRepository r = decisions;
        if (r == null || publishedName == null) {
            return null;
        }
        try {
            LocalDateTime since = LocalDateTime.now(auditZone).minusDays(NOW_DAYS);
            List<Object[]> rows = r.toolOutcomes(tenant, publishedName, since);
            Object[] row = rows.isEmpty() ? new Object[]{0L, 0L, 0L} : rows.get(0);
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("allowed", number(row[0]));
            out.put("asked", number(row[1]));
            out.put("blocked", number(row[2]));
            return out;
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static long number(Object o) {
        return o instanceof Number n ? n.longValue() : 0L;
    }

    /**
     * The local model's suggestions for the draft's blanks, as evidence (build order step 42); null when the draft
     * leaves nothing blank and the model was never asked.
     */
    private static Map<String, Object> model(IntentLabelDraftEntity d) {
        boolean blanks = d.getEffect() == null || (d.getRolesJson() != null
                && d.getRolesJson().contains("\"role\":null"));
        if (d.getModelState() == null && !blanks) {
            return null;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("state", d.getModelState() == null ? "notAsked" : d.getModelState().toLowerCase(Locale.ROOT));
        out.put("askedAt", instant(d.getModelAskedAt()));
        out.put("tries", d.getModelTries() == null ? 0 : d.getModelTries());
        Map<String, Object> said = read(d.getModelJson(), new TypeReference<Map<String, Object>>() {
        });
        out.put("effect", said == null ? null : said.get("effect"));
        out.put("roles", said == null || said.get("roles") == null ? List.of() : said.get("roles"));
        out.put("dropped", said == null || said.get("dropped") == null ? List.of() : said.get("dropped"));
        out.put("modelId", said == null ? null : said.get("model"));
        out.put("promptVersion", said == null ? null : said.get("promptVersion"));
        out.put("verified", false);
        out.put("note", MODEL_NOTE);
        return out;
    }

    /** What the tool declared at the version the draft was written for, as kept. */
    private String definition(IntentLabelDraftEntity d) {
        for (IntentCapabilityDefinitionEntity def : definitions.findBySnapshotIdOrderByFirstSeenAtAsc(
                d.getSnapshotId())) {
            if (d.getPin().equals(def.getPin())) {
                return def.getDefinitionText();
            }
        }
        return null;
    }

    private static String pretty(String definition) {
        if (definition == null) {
            return null;
        }
        try {
            JsonNode node = JSON.readTree(definition);
            return JSON.writerWithDefaultPrettyPrinter().writeValueAsString(node);
        } catch (Exception e) {
            return definition;
        }
    }

    /** A reviewed draft's review, in the page's words; null while it's open or closed without one. */
    private static Map<String, Object> review(IntentLabelDraftEntity d) {
        String why = d.getClosedWhy();
        if (!SetupService.APPROVED.equals(why) && !SetupService.EDITED.equals(why)
                && !SetupService.REJECTED.equals(why)) {
            return null;
        }
        Map<String, Object> r = new LinkedHashMap<>();
        r.put("outcome", SetupService.REJECTED.equals(why) ? "rejected"
                : SetupService.EDITED.equals(why) ? "approved with changes" : "approved");
        r.put("by", d.getReviewedBy());
        r.put("reason", d.getReviewReason());
        r.put("at", instant(d.getClosedAt()));
        r.put("labelVersion", d.getReviewedLabelVersion());
        r.put("reopenedBy", d.getReopenedBy());
        r.put("reopenedAt", instant(d.getReopenedAt()));
        return r;
    }

    /** The labels deciding today (approved or stale), by tool and address. */
    private Map<String, StoredLabel> inForceAt(String tenant) {
        Map<String, StoredLabel> out = new HashMap<>();
        for (StoredLabel l : labels.all(tenant)) {
            if (l.status() == LabelStatus.APPROVED || l.status() == LabelStatus.STALE) {
                out.put(at(l.protocol(), l.owner(), l.label().type().name(), l.key(), l.endpointS256()), l);
            }
        }
        return out;
    }

    /** The versions an admin rejected the draft for and hasn't put back for review, by tool and address. */
    private Map<String, Set<String>> heldBack(String tenant, String protocol, String owner) {
        List<IntentLabelDraftEntity> rows = protocol != null && owner != null
                ? drafts.findByWsTenantNameAndStatusAndClosedWhyAndProtocolAndOwnerName(tenant,
                IntentLabelDraftEntity.CLOSED, SetupService.REJECTED, protocol, owner)
                : drafts.findByWsTenantNameAndStatusAndClosedWhy(tenant, IntentLabelDraftEntity.CLOSED,
                SetupService.REJECTED);
        Map<String, Set<String>> out = new HashMap<>();
        for (IntentLabelDraftEntity d : rows) {
            if (d.getReopenedAt() == null) {
                out.computeIfAbsent(at(d.getProtocol(), d.getOwnerName(), d.getKind(), d.getUpstreamKey(),
                        d.getEndpointS256()), x -> new HashSet<>()).add(d.getPin());
            }
        }
        return out;
    }

    private static Map<String, Object> row(IntentLabelDraftEntity d) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", d.getId().toString());
        m.put("type", d.getKind());
        m.put("protocol", d.getProtocol());
        m.put("server", d.getOwnerName());
        m.put("name", d.getUpstreamKey());
        m.put("publicName", d.getPublishedName());
        m.put("why", why(d.getWhy()));
        // Who asked for it to be drafted again (build order step 43); null when the gateway drafted it on its own.
        m.put("askedBy", d.getAskedBy());
        m.put("effect", lower(d.getEffect()));
        m.put("targetArg", d.getTargetArg());
        m.put("targetIsList", d.isTargetIsList());
        m.put("actionArg", d.getActionArg());
        m.put("quantityArg", d.getQuantityArg());
        m.put("recipientArg", d.getRecipientArg());
        m.put("outsideContent", d.isOutsideContent());
        m.put("riskTier", lower(d.getRiskTier()));
        m.put("flags", d.getFlags() == null ? List.of() : List.of(d.getFlags().toLowerCase(Locale.ROOT).split(",")));
        m.put("confidence", lower(d.getConfidence()));
        m.put("questionCount", d.getQuestionCount());
        m.put("origin", d.getEndpointOrigin());
        m.put("version", d.getPin().substring(0, Math.min(12, d.getPin().length())));
        m.put("labelId", d.getLabelId() == null ? null : d.getLabelId().toString());
        m.put("labelVersion", d.getLabelVersion());
        m.put("draftedAt", instant(d.getCreatedAt()));
        return m;
    }

    private static Map<String, Object> label(StoredLabel s) {
        ToolLabel l = s.label();
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", s.id().toString());
        m.put("status", s.status().name());
        m.put("version", s.version());
        m.put("effect", l.effect() == null ? null : l.effect().name().toLowerCase(Locale.ROOT));
        m.put("targetArg", l.targetArg());
        m.put("targetIsList", l.targetIsList());
        m.put("actionArg", l.sideArg());
        m.put("quantityArg", l.quantityArg());
        m.put("recipientArg", l.recipientArg());
        m.put("outsideContent", l.outsideContent());
        m.put("riskTier", s.riskTier() == null ? null : s.riskTier().name().toLowerCase(Locale.ROOT));
        m.put("note", l.note()); // so the page shows the note in force next to the one the draft starts with (step 43)
        m.put("source", LabelPack.displayName(s.source()));
        m.put("approvedBy", s.approvedBy());
        m.put("approvedAt", s.approvedAt() == null ? null : s.approvedAt().toString());
        return m;
    }

    private static Map<String, Object> owner(Map<String, Map<String, Object>> byOwner, String protocol, String name) {
        return byOwner.computeIfAbsent(name + '\u0000' + protocol, k -> {
            Map<String, Object> q = new LinkedHashMap<>();
            q.put("protocol", protocol);
            q.put("server", name);
            q.put("listed", 0);
            q.put("reviewed", 0);
            q.put("open", 0);
            q.put("rejected", 0);
            q.put("addressUnknown", 0);
            q.put("highRisk", 0);
            q.put("withQuestions", 0);
            q.put("changedBlocked", 0);
            q.put("changedWording", 0);
            q.put("changedInputs", 0);
            q.put("overdue", 0);
            Map<String, Object> conf = new LinkedHashMap<>();
            conf.put("high", 0);
            conf.put("medium", 0);
            conf.put("low", 0);
            q.put("byConfidence", conf);
            Map<String, Object> why = new LinkedHashMap<>();
            why.put("new", 0);
            why.put("changed", 0);
            why.put("notReviewed", 0);
            why.put("again", 0);
            why.put("inputs", 0);
            q.put("byWhy", why);
            return q;
        });
    }

    private static void bump(Map<String, Object> m, String key) {
        m.merge(key, 1, (a, b) -> (Integer) a + (Integer) b);
    }

    @SuppressWarnings("unchecked")
    private static void bumpIn(Map<String, Object> m, String key, String inner) {
        if (inner != null) {
            bump((Map<String, Object>) m.get(key), inner);
        }
    }

    static String why(String code) {
        if (code == null) {
            return null;
        }
        return switch (code) {
            case "NEW" -> "new";
            case "CHANGED" -> "changed";
            case "AGAIN" -> "again";
            case "INPUTS" -> "inputs";
            default -> "notReviewed";
        };
    }

    /**
     * Where a draft's tool stands in its queue by how it changed since its label was approved (build order step 41):
     * blocked or asking until approved again first, then wording only, then the rest.
     */
    static int changeRank(StoredLabel inForce) {
        if (inForce == null || inForce.status() != LabelStatus.STALE) {
            return 2;
        }
        return inForce.changedSinceApproval() ? 0 : 1;
    }

    /** How the tool changed since its label in force was approved, as the screens show it; null when it didn't. */
    static void putChange(Map<String, Object> m, StoredLabel inForce) {
        boolean stale = inForce != null && inForce.status() == LabelStatus.STALE;
        m.put("change", stale ? LabelReviewView.changeWord(inForce.changeKind()) : null);
        m.put("changedParts", stale ? DefinitionChange.wordsOf(inForce.changedParts()) : List.of());
    }

    private static int confidenceRank(String c) {
        return "LOW".equals(c) ? 0 : "MEDIUM".equals(c) ? 1 : 2;
    }

    private static String lower(String s) {
        return s == null ? null : s.toLowerCase(Locale.ROOT);
    }

    private static <T> T read(String json, TypeReference<T> type) {
        try {
            return json == null ? null : JSON.readValue(json, type);
        } catch (Exception e) {
            return null;
        }
    }

    private static String at(String protocol, String owner, String kind, String key, String endpointS256) {
        return protocol + '\u0000' + owner + '\u0000' + kind + '\u0000' + key + '\u0000' + endpointS256;
    }

    /** A stored time (kept in UTC) as an instant with its zone, so a browser shows it in the reader's own time. */
    static String instant(java.time.LocalDateTime utc) {
        return utc == null ? null : utc.toInstant(java.time.ZoneOffset.UTC).toString();
    }

    /**
     * Where approving the draft as it stands would loosen the label in force, its proposed input roles included (build
     * order step 83) and the values it proposes for its scope inputs (build order step 84).
     */
    private static List<String> looser(StoredLabel inForce, IntentLabelDraftEntity d) {
        ReviewRules.Proposed drafted = ReviewRules.asDrafted(d);
        return LabelStrictness.looser(inForce.label(), inForce.riskTier(), asDraft(d), drafted.inputs(),
                drafted.pinned(), drafted.scopes());
    }

    /** A kept draft's label fields, as the strictness check reads them. */
    static LabelDraft asDraft(IntentLabelDraftEntity d) {
        return new LabelDraft(d.getEffect() == null ? null : ToolEffect.valueOf(d.getEffect()), d.getTargetArg(),
                d.isTargetIsList(), d.getActionArg(), d.getQuantityArg(), d.getRecipientArg(), d.isOutsideContent(),
                d.getRiskTier() == null ? null : LabelRiskTier.valueOf(d.getRiskTier()), null, null, null, null, null,
                null);
    }
}
