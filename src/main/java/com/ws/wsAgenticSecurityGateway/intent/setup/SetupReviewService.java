package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.ws.wsAgenticSecurityGateway.intent.model.LabelRiskTier;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelStatus;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredLabel;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolEffect;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolLabel;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import java.util.function.Supplier;

/**
 * An admin's review of the labels the gateway drafted, on the Intent setup page (build order step 37). Nothing a draft
 * proposes applies until an admin approves it here:
 *
 * <ul>
 *   <li><b>approve</b> a draft as drafted, or with changes (the page's role picker), into the label store: a new label
 *       for a tool with none at its address, else a new version of the one there. The draft must still be open and
 *       its tool still declare the version it was drafted for; the label in force must be the version the admin saw;
 *       and the label must meet the same rules a config pack's does (an admin may also mark a change low risk), each
 *       input it names being one of the tool's own;</li>
 *   <li>a <b>reason</b> is required when the approved label is looser than the draft (a change that lets more through
 *       than the gateway proposed) or than the label in force (Microsoft Purview asks for one to lower a label);</li>
 *   <li><b>reject</b> a draft: nothing changes in force, and the tool gets no new draft for that version until an
 *       admin puts it back for review, or the tool changes;</li>
 *   <li><b>approve many</b> at once: only drafts the gateway is sure of that only read, with no questions, no problems
 *       and nothing looser than the label in force; each one stands alone, so one that changed is skipped, not the
 *       rest;</li>
 *   <li>a <b>second admin</b> (build order step 38; engine plan section 6): an approval that loosens the label of a
 *       tool that moves money, sends, or changes privileges doesn't apply when the first admin approves it. It waits
 *       as a change for another admin to approve or decline, and the asker may withdraw it; until then the stricter
 *       label stays, so a one-admin tenant keeps it. The second approval runs every check again on the change as it
 *       was asked, and applies it only if nothing moved in between (SOX segregation of duties; no self-review, as in
 *       GitHub environments).</li>
 * </ul>
 * Each review is one transaction holding the draft (and the label in force) locked, so two admins reviewing the same
 * draft act one after the other and the second is told it was already reviewed. Every label change is in the label's
 * history with who did it and why.
 */
@Slf4j
@Service
public class SetupReviewService {

    /** The most drafts one bulk approval takes. */
    public static final int MAX_BULK = 200;
    /** A reason's length after trimming, in characters (as for the Intent setting). */
    static final int REASON_MIN = 10;
    static final int REASON_MAX = 500;

    /** Who wrote a label's content when an admin approves a draft as drafted: the gateway, in the label's history. */
    static final String DRAFTER = "Gateway label drafter";

    static final String NO_SUCH_DRAFT = "There is no such draft.";
    static final String ALREADY_CLOSED = "This draft was already reviewed, or a newer one replaced it. Reload the page.";
    static final String OUT_OF_DATE = "What it declares changed since this draft was written. A new draft replaces it "
            + "shortly: review that one.";
    static final String NOT_PUBLISHED = "It isn't published to agents, so it can't get a label.";
    static final String LABEL_CHANGED = "The label in force changed since you opened this draft. Reload it and look "
            + "again.";
    static final String PROBLEMS = "This label can't be approved as it stands.";
    static final String BAD_REASON = "Give a reason of 10 to 500 characters, in plain text.";
    static final String NOT_REJECTED = "Only a rejected draft can be put back for review.";
    static final String BULK_SIZE = "Choose 1 to " + MAX_BULK + " drafts.";
    static final String WAITS = "This loosens the label of a %s that %s, so a second admin must approve it. Until "
            + "then nothing changes.";
    static final String ALREADY_WAITING = "A change to this draft already waits for a second admin, asked by %s. "
            + "Withdraw it, or wait for the decision.";
    static final String NO_SUCH_CHANGE = "There is no such change.";
    static final String NOT_WAITING = "This change isn't waiting any more: %s.";
    static final String OWN_CHANGE = "A second admin must approve this: you asked for it.";
    static final String OWN_DECLINE = "Another admin must decide this: you asked for it. To take it back, withdraw it.";
    static final String NOT_YOURS = "Only the admin who asked for this change can withdraw it. Decline it instead.";
    static final String EXPIRED_NOW = "Nobody approved this change within " + IntentPendingChangeEntity.WAIT_DAYS
            + " days, so it expired. Nothing changed.";
    static final String STALE_NOW = "This change no longer applies as it was asked. %s Nothing changed; ask again "
            + "from %s.";
    static final String CANT_DECIDE_HERE = "This change can't be decided on this gateway copy. Nothing changed.";
    static final String MARK_CHANGED = "The mark changed since the change was asked for. Reload the page.";
    static final String DRAFT_MOVED = "The draft was reviewed another way, or replaced.";
    static final String LABEL_MOVED = "The label in force changed since the change was asked for.";
    static final String BAD_NOTE = "Keep the note to 500 characters, in plain text.";
    static final String BAD_STATE = "Show changes that are waiting, approved, declined, withdrawn, expired or stale.";

    /** The most changes one list shows. */
    static final int MAX_CHANGES = 200;

    private static final ObjectMapper JSON = new ObjectMapper();

    /** How a review ended, for the route to answer with. */
    public enum Status { DONE, NOT_FOUND, CONFLICT, NEEDS_INPUT, BAD_REQUEST, WAITING, FORBIDDEN }

    /**
     * What a review did or why it didn't: a plain message for people (none when done) and what the page shows.
     */
    public record Review(Status status, String message, Map<String, Object> body) {
        static Review done(Map<String, Object> body) {
            return new Review(Status.DONE, null, body);
        }

        static Review refused(Status status, String message) {
            return new Review(status, message, Map.of());
        }

        static Review refused(Status status, String message, Map<String, Object> details) {
            return new Review(status, message, details);
        }

        static Review waiting(String message, Map<String, Object> body) {
            return new Review(Status.WAITING, message, body);
        }
    }

    /**
     * A label as the page sends it, in the page's words: effect "read", "write", "send" or, for a skill, "handover";
     * risk "none", "low", "medium" or "high"; each role the name of one of the tool's inputs, or empty.
     */
    public record LabelInput(String effect, String targetArg, Boolean targetIsList, String actionArg,
                             String quantityArg, String recipientArg, Boolean outsideContent, String riskTier,
                             String note) {
    }

    /**
     * An approval, or a check of one.
     *
     * @param label          the label to approve; null approves the draft as drafted
     * @param inForceVersion the version of the label in force the admin saw; null when the page showed none
     * @param reason         why, in the admin's words: required when it loosens a label
     */
    public record ApproveRequest(LabelInput label, Integer inForceVersion, String reason) {
    }

    private final IntentLabelDraftRepository drafts;
    private final IntentCapabilitySnapshotRepository snapshots;
    private final IntentCapabilityDefinitionRepository definitions;
    private final IntentLabelRepository labelRows;
    private final LabelStore labels;
    private final SetupService setup;
    private final IntentPendingChangeRepository changes;
    private final TransactionTemplate tx;
    private TrustMarks marks;

    public SetupReviewService(IntentLabelDraftRepository drafts, IntentCapabilitySnapshotRepository snapshots,
                              IntentCapabilityDefinitionRepository definitions, IntentLabelRepository labelRows,
                              LabelStore labels, SetupService setup, IntentPendingChangeRepository changes,
                              PlatformTransactionManager transactions) {
        this.changes = changes;
        this.drafts = drafts;
        this.snapshots = snapshots;
        this.definitions = definitions;
        this.labelRows = labelRows;
        this.labels = labels;
        this.setup = setup;
        this.tx = transactions == null ? null : new TransactionTemplate(transactions);
    }

    /** The marks on agents and servers, whose setting waits in the same inbox (build order step 39). */
    @Autowired(required = false)
    void setMarks(TrustMarks marks) {
        this.marks = marks;
    }

    // ── Approve, and its check ───────────────────────────────────────────────────────────────────────────────────

    /**
     * What approving would do, without doing it: the label's problems, whether it was edited, where it is looser than
     * the draft and than the label in force, and whether a reason is needed. The same assessment as an approval, so
     * the page and the approval never disagree.
     */
    public Review check(String tenant, UUID draftId, ApproveRequest request) {
        IntentLabelDraftEntity d = drafts.findByIdAndWsTenantName(draftId, tenant).orElse(null);
        if (d == null) {
            return Review.refused(Status.NOT_FOUND, NO_SUCH_DRAFT);
        }
        Assessment a = assess(tenant, d, request);
        if (a.refusal() != null && a.refusal().status() != Status.NEEDS_INPUT) {
            return a.refusal();
        }
        changes.findFirstByWsTenantNameAndKindAndSubjectIdAndStatus(tenant, IntentPendingChangeEntity.LABEL_LOOSEN,
                d.getId(), IntentPendingChangeEntity.WAITING).ifPresent(c -> a.summary().put("waiting", brief(c)));
        return Review.done(a.summary());
    }

    /** Approves a draft, as drafted or with the admin's changes. */
    public Review approve(String tenant, UUID draftId, ApproveRequest request, String actor, String actorSub,
                          Instant now) {
        Review out;
        try {
            out = inTx(() -> approveLocked(tenant, draftId, request, actor, actorSub, now, false));
        } catch (DataIntegrityViolationException e) {
            out = Review.refused(Status.CONFLICT, LABEL_CHANGED); // another approval wrote a label there first
        }
        labels.forget(tenant); // after the commit, so no reader keeps the label as it was
        return out;
    }

    private Review approveLocked(String tenant, UUID draftId, ApproveRequest request, String actor, String actorSub,
                                 Instant now, boolean bulk) {
        IntentLabelDraftEntity d = drafts.lockForReview(draftId, tenant).orElse(null);
        if (d == null) {
            return Review.refused(Status.NOT_FOUND, NO_SUCH_DRAFT);
        }
        String skip = bulk && IntentLabelDraftEntity.OPEN.equals(d.getStatus()) ? bulkSkip(d) : null;
        if (skip != null) {
            return Review.refused(Status.CONFLICT, skip);
        }
        Assessment a = assess(tenant, d, request);
        if (bulk && Boolean.TRUE.equals(a.summary().get("reasonNeeded"))) {
            return Review.refused(Status.CONFLICT, BULK_LOOSENS); // a reason given for the batch doesn't cover it
        }
        if (a.refusal() != null) {
            return a.refusal();
        }
        if (Boolean.TRUE.equals(a.summary().get("secondAdminNeeded"))) {
            return bulk ? Review.refused(Status.CONFLICT, BULK_LOOSENS) : ask(tenant, d, a, request, actor, actorSub, now);
        }
        return apply(tenant, d, a, actor, actorSub, null, now);
    }

    /** Applies an approval that passed every check: the label written and the draft closed, in this transaction. */
    private Review apply(String tenant, IntentLabelDraftEntity d, Assessment a, String actor, String actorSub,
                         String requester, Instant now) {
        ToolLabel label = a.proposed().asLabel(a.type(), a.seen().getPublishedName());
        LabelPack.PackLabel content = new LabelPack.PackLabel(d.getProtocol(), d.getOwnerName(), d.getUpstreamKey(),
                d.getPinFormat(), d.getPin(), a.proposed().riskTier(), label);
        IntentLabelEntity inForce = a.inForce();
        Optional<StoredLabel> stored = labels.review(tenant, content, LabelPack.REVIEWED_DRAFT + d.getId(), a.seen(),
                inForce == null ? null : inForce.getId(), inForce == null ? null : inForce.getVersion(),
                a.edited() ? null : DRAFTER, actor, requester, a.reason(), now);
        if (stored.isEmpty()) {
            return Review.refused(Status.CONFLICT, LABEL_CHANGED);
        }
        String why = a.edited() ? SetupService.EDITED : SetupService.APPROVED;
        close(d, why, actor, actorSub, a.reason(), now);
        d.setReviewedLabelId(stored.get().id());
        d.setReviewedLabelVersion(stored.get().version());
        drafts.saveAndFlush(d);
        if (requester == null) {
            staleWaiting(tenant, d.getId(), DRAFT_MOVED, now); // approved another way: a change waiting on it is moot
        }
        log.info("An admin approved the drafted label for {} '{}' of '{}' ({}{}{})",
                d.getKind().toLowerCase(Locale.ROOT), d.getUpstreamKey(), d.getOwnerName(),
                a.edited() ? "with changes" : "as drafted", a.reason() == null ? "" : ", with a reason",
                requester == null ? "" : ", as a second admin");
        Map<String, Object> body = a.summary();
        body.put("closedWhy", why);
        body.put("label", Map.of("id", stored.get().id().toString(), "version", stored.get().version(),
                "status", stored.get().status().name()));
        return Review.done(body);
    }

    /**
     * Everything an approval checks, read in one place. A refusal when it can't go ahead: the draft is closed or out
     * of date, the label in force isn't the one the admin saw, the label breaks a rule, or a reason is missing or
     * malformed (NEEDS_INPUT, so a check can still show the rest).
     */
    private Assessment assess(String tenant, IntentLabelDraftEntity d, ApproveRequest request) {
        if (!IntentLabelDraftEntity.OPEN.equals(d.getStatus())) {
            return Assessment.refused(Review.refused(Status.CONFLICT, ALREADY_CLOSED));
        }
        IntentCapabilitySnapshotEntity seen = snapshots.findByIdAndWsTenantName(d.getSnapshotId(), tenant)
                .orElse(null);
        if (seen == null || !"ACTIVE".equals(seen.getStatus()) || !d.getPin().equals(seen.getPin())
                || !d.getEndpointS256().equals(seen.getEndpointS256())) {
            return Assessment.refused(Review.refused(Status.CONFLICT, OUT_OF_DATE));
        }
        if (seen.getPublishedName() == null) {
            return Assessment.refused(Review.refused(Status.CONFLICT, NOT_PUBLISHED));
        }
        CapabilityType type = CapabilityType.valueOf(d.getKind());
        ReviewRules.Proposed drafted = ReviewRules.asDrafted(d);
        List<String> problems = new ArrayList<>();
        ReviewRules.Proposed proposed = request == null || request.label() == null ? drafted
                : parse(request.label(), problems);
        boolean edited = proposed != null && !sameChecks(proposed, drafted);
        Set<String> inputs = ReviewRules.inputNames(declared(d));
        if (proposed != null) {
            problems.addAll(ReviewRules.problems(type, proposed, inputs));
        }

        // The label at this address now, and whether it's the one the admin saw.
        IntentLabelEntity inForce = labelRows
                .findFirstByWsTenantNameAndProtocolAndOwnerNameAndKindAndUpstreamKeyS256AndEndpointS256(tenant,
                        d.getProtocol(), d.getOwnerName(), d.getKind(), d.getUpstreamKeyS256(), d.getEndpointS256())
                .orElse(null);
        Integer saw = request == null ? null : request.inForceVersion();
        if (inForce == null ? saw != null : saw == null || inForce.getVersion() != saw) {
            return Assessment.refused(Review.refused(Status.CONFLICT, LABEL_CHANGED));
        }
        boolean deciding = inForce != null && (LabelStatus.APPROVED.name().equals(inForce.getStatus())
                || LabelStatus.STALE.name().equals(inForce.getStatus()));

        List<String> looserThanDraft = proposed == null || !edited ? List.of() : looserThanDraft(drafted, proposed);
        List<String> looserThanInForce = List.of();
        if (proposed != null && deciding) {
            StoredLabel now = LabelStore.stored(inForce);
            looserThanInForce = now == null || now.label() == null ? List.of()
                    : LabelStrictness.looser(now.label(), now.riskTier(), proposed.asDraft());
        }

        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("draft", d.getId().toString());
        summary.put("edited", edited);
        summary.put("problems", problems);
        summary.put("looserThanDraft", looserThanDraft);
        summary.put("looserThanInForce", looserThanInForce);
        String looserText = looserText(looserThanInForce, looserThanDraft);
        summary.put("reasonNeeded", looserText != null);
        summary.put("looserText", looserText);
        String secondAdminText = looserText == null ? null : secondAdminText(d, inForce, proposed);
        summary.put("secondAdminNeeded", secondAdminText != null);
        summary.put("secondAdminText", secondAdminText);
        summary.put("inForceVersion", inForce == null ? null : inForce.getVersion());

        String reason = request == null || request.reason() == null ? null : request.reason().strip();
        if (reason != null && reason.isEmpty()) {
            reason = null;
        }
        if (!problems.isEmpty()) {
            Map<String, Object> details = new LinkedHashMap<>(summary);
            return new Assessment(Review.refused(Status.NEEDS_INPUT, PROBLEMS, details), summary, d, seen, type,
                    proposed, edited, inForce, null);
        }
        if (reason != null && !validReason(reason)) {
            return new Assessment(Review.refused(Status.BAD_REQUEST, BAD_REASON, new LinkedHashMap<>(summary)),
                    summary, d, seen, type, proposed, edited, inForce, null);
        }
        if (looserText != null && reason == null) {
            String text = looserText + " Say why in 10 to 500 characters.";
            return new Assessment(Review.refused(Status.NEEDS_INPUT, text, new LinkedHashMap<>(summary)), summary, d,
                    seen, type, proposed, edited, inForce, null);
        }
        return new Assessment(null, summary, d, seen, type, proposed, edited, inForce, reason);
    }

    private record Assessment(Review refusal, Map<String, Object> summary, IntentLabelDraftEntity draft,
                              IntentCapabilitySnapshotEntity seen, CapabilityType type,
                              ReviewRules.Proposed proposed, boolean edited, IntentLabelEntity inForce,
                              String reason) {
        static Assessment refused(Review r) {
            return new Assessment(r, new LinkedHashMap<>(), null, null, null, null, false, null, null);
        }
    }

    /**
     * Where approving lets through more than the label in force, or the admin's changes more than the draft, in plain
     * words; null when it doesn't.
     */
    static String looserText(List<String> thanInForce, List<String> thanDraft) {
        return looserText(thanInForce, thanDraft, "your changes");
    }

    /** The same, naming the admin's edits as {@code changes} ("the changes asked for", for a second admin). */
    static String looserText(List<String> thanInForce, List<String> thanDraft, String changes) {
        if (thanInForce.isEmpty() && thanDraft.isEmpty()) {
            return null;
        }
        if (thanDraft.isEmpty()) {
            return "Approving this is looser than the label in force on " + ReviewRules.words(thanInForce) + ".";
        }
        if (thanInForce.isEmpty()) {
            return Character.toUpperCase(changes.charAt(0)) + changes.substring(1) + " are looser than the draft on "
                    + ReviewRules.words(thanDraft) + ".";
        }
        return "Approving this is looser than the label in force on " + ReviewRules.words(thanInForce)
                + ", and " + changes + " are looser than the draft on " + ReviewRules.words(thanDraft) + ".";
    }

    /**
     * Where an edited label lets more through than the draft proposed. A draft that couldn't tell what the tool does
     * counts as one that changes and sends at high risk, as an unreviewed tool is checked: so choosing what it does
     * loosens it, and so does any risk below high.
     */
    static List<String> looserThanDraft(ReviewRules.Proposed drafted, ReviewRules.Proposed proposed) {
        if (drafted.effect() == null) {
            List<String> out = new ArrayList<>();
            out.add("effect");
            if (proposed.riskTier() != null && proposed.riskTier() != LabelRiskTier.HIGH) {
                out.add("risk");
            }
            return out;
        }
        ToolLabel asLabel = new ToolLabel(CapabilityType.TOOL, "draft", drafted.effect(), drafted.targetArg(),
                drafted.targetIsList(), drafted.actionArg(), drafted.quantityArg(), drafted.recipientArg(),
                drafted.outsideContent(), null);
        return LabelStrictness.looser(asLabel, drafted.riskTier(), proposed.asDraft());
    }

    /** Whether two labels say the same to the checks (the note is for people, not the checks). */
    static boolean sameChecks(ReviewRules.Proposed a, ReviewRules.Proposed b) {
        return a.effect() == b.effect() && a.targetIsList() == b.targetIsList()
                && a.outsideContent() == b.outsideContent() && a.riskTier() == b.riskTier()
                && java.util.Objects.equals(a.targetArg(), b.targetArg())
                && java.util.Objects.equals(a.actionArg(), b.actionArg())
                && java.util.Objects.equals(a.quantityArg(), b.quantityArg())
                && java.util.Objects.equals(a.recipientArg(), b.recipientArg());
    }

    /** The page's words as a label; null, with the problem added, when what it does or its risk isn't one we know. */
    static ReviewRules.Proposed parse(LabelInput in, List<String> problems) {
        ToolEffect effect = null;
        if (in.effect() != null && !in.effect().isBlank()) {
            try {
                effect = ToolEffect.valueOf(in.effect().trim().toUpperCase(Locale.ROOT));
            } catch (IllegalArgumentException e) {
                problems.add("Choose what it does: reads only, changes something, or sends something.");
                return null;
            }
        }
        LabelRiskTier tier = null;
        if (in.riskTier() != null && !in.riskTier().isBlank()) {
            try {
                tier = LabelRiskTier.valueOf(in.riskTier().trim().toUpperCase(Locale.ROOT));
            } catch (IllegalArgumentException e) {
                problems.add("Choose its risk.");
                return null;
            }
        }
        return new ReviewRules.Proposed(effect, in.targetArg(), Boolean.TRUE.equals(in.targetIsList()),
                in.actionArg(), in.quantityArg(), in.recipientArg(), Boolean.TRUE.equals(in.outsideContent()), tier,
                in.note());
    }

    // ── A second admin (build order step 38) ─────────────────────────────────────────────────────────────────────

    /**
     * For a label that loosens the one in force or the draft: why a second admin must approve it, in plain words, or
     * null when one admin may (the tool moves no money, sends nothing, changes no privileges and hands no work over).
     */
    public static String secondAdminText(IntentLabelDraftEntity d, IntentLabelEntity inForce,
                                         ReviewRules.Proposed proposed) {
        List<String> why = secondAdminWhy(d, inForce, proposed);
        return why.isEmpty() ? null : String.format(WAITS, "SKILL".equals(d.getKind()) ? "skill" : "tool",
                ReviewRules.words(why));
    }

    /**
     * What makes loosening this label need a second admin, in plain words; empty when one admin may. The tool moves
     * money or changes privileges by the drafter's flags (read only from its names and typed inputs), or it sends or
     * hands work to another agent by the label in force, the draft or the admin's version of it.
     */
    static List<String> secondAdminWhy(IntentLabelDraftEntity d, IntentLabelEntity inForce,
                                       ReviewRules.Proposed proposed) {
        Set<String> flags = new TreeSet<>();
        if (d.getFlags() != null) {
            for (String f : d.getFlags().split(",")) {
                flags.add(f.strip());
            }
        }
        List<String> out = new ArrayList<>();
        if (flags.contains(Lexicon.Flag.MONEY.name())) {
            out.add("moves money");
        }
        boolean sends = ToolEffect.SEND.name().equals(d.getEffect())
                || (proposed != null && proposed.effect() == ToolEffect.SEND)
                || (inForce != null && ToolEffect.SEND.name().equals(inForce.getEffect()));
        if (sends) {
            out.add("sends");
        }
        if (flags.contains(Lexicon.Flag.PRIVILEGE.name())) {
            out.add("changes privileges");
        }
        // Loosening a handover lets work reach another agent without the mark two admins set (build order step 39).
        boolean handsOver = ToolEffect.HANDOVER.name().equals(d.getEffect())
                || (proposed != null && proposed.effect() == ToolEffect.HANDOVER)
                || (inForce != null && ToolEffect.HANDOVER.name().equals(inForce.getEffect()));
        if (handsOver) {
            out.add("hands work to another agent");
        }
        return out;
    }

    /** Keeps an approval that needs a second admin as a waiting change: nothing applies, the draft stays open. */
    private Review ask(String tenant, IntentLabelDraftEntity d, Assessment a, ApproveRequest request, String actor,
                       String actorSub, Instant now) {
        Optional<IntentPendingChangeEntity> waiting = changes.findFirstByWsTenantNameAndKindAndSubjectIdAndStatus(
                tenant, IntentPendingChangeEntity.LABEL_LOOSEN, d.getId(), IntentPendingChangeEntity.WAITING);
        if (waiting.isPresent()) {
            return Review.refused(Status.CONFLICT, String.format(ALREADY_WAITING, waiting.get().getRequestedBy()));
        }
        Map<String, Object> summary = new LinkedHashMap<>(a.summary());
        summary.put("tool", toolOf(d));
        summary.put("label", labelOf(a.proposed(), d)); // exactly what a second admin's approval applies
        @SuppressWarnings("unchecked")
        String forReviewer = looserText((List<String>) a.summary().get("looserThanInForce"),
                (List<String>) a.summary().get("looserThanDraft"), "the changes asked for");
        summary.put("looserText", forReviewer); // read by another admin: not "your changes"
        LocalDateTime at = utc(now);
        IntentPendingChangeEntity c = IntentPendingChangeEntity.builder()
                .id(UUID.randomUUID())
                .wsTenantName(tenant)
                .kind(IntentPendingChangeEntity.LABEL_LOOSEN)
                .subjectId(d.getId())
                .requestJson(json(new ApproveRequest(request == null ? null : request.label(),
                        request == null ? null : request.inForceVersion(), a.reason())))
                .summaryJson(json(summary))
                .status(IntentPendingChangeEntity.WAITING)
                .waitingSlot(1)
                .requestedBy(actor)
                .requestedBySub(actorSub)
                .reason(a.reason())
                .requestedAt(at)
                .expiresAt(at.plusDays(IntentPendingChangeEntity.WAIT_DAYS))
                .build();
        changes.saveAndFlush(c);
        log.info("An admin asked to loosen the label for {} '{}' of '{}'; it waits for a second admin",
                d.getKind().toLowerCase(Locale.ROOT), d.getUpstreamKey(), d.getOwnerName());
        Map<String, Object> body = new LinkedHashMap<>(a.summary());
        body.put("waiting", brief(c));
        return Review.waiting((String) a.summary().get("secondAdminText"), body);
    }

    /** Marks the change waiting on a draft stale: the draft was reviewed another way or replaced. */
    private void staleWaiting(String tenant, UUID draftId, String what, Instant now) {
        changes.findFirstByWsTenantNameAndKindAndSubjectIdAndStatus(tenant, IntentPendingChangeEntity.LABEL_LOOSEN,
                draftId, IntentPendingChangeEntity.WAITING).ifPresent(c -> {
                    IntentPendingChangeEntity held = changes.lockForDecision(c.getId(), tenant).orElse(null);
                    if (held != null && IntentPendingChangeEntity.WAITING.equals(held.getStatus())) {
                        decide(held, IntentPendingChangeEntity.STALE, null, null, what, now);
                        changes.saveAndFlush(held);
                    }
                });
    }

    /**
     * The tenant's changes in one state (all when null), newest first. A waiting one past its time is marked expired,
     * and one whose draft was reviewed another way is marked stale, before they are shown.
     */
    public Review changes(String tenant, String state, String actorSub, Instant now) {
        String status = state == null || state.isBlank() ? null : state.strip().toUpperCase(Locale.ROOT);
        if (status != null && !List.of(IntentPendingChangeEntity.WAITING, IntentPendingChangeEntity.APPROVED,
                IntentPendingChangeEntity.DECLINED, IntentPendingChangeEntity.WITHDRAWN,
                IntentPendingChangeEntity.EXPIRED, IntentPendingChangeEntity.STALE).contains(status)) {
            return Review.refused(Status.BAD_REQUEST, BAD_STATE);
        }
        settleWaiting(tenant, now);
        PageRequest page = PageRequest.of(0, MAX_CHANGES);
        List<IntentPendingChangeEntity> rows = status == null
                ? changes.findByWsTenantNameOrderByRequestedAtDesc(tenant, page)
                : changes.findByWsTenantNameAndStatusOrderByRequestedAtDesc(tenant, status, page);
        List<Map<String, Object>> out = new ArrayList<>();
        for (IntentPendingChangeEntity c : rows) {
            Map<String, Object> one = view(c);
            one.put("mine", c.getRequestedBySub().equals(actorSub)); // the asker withdraws; another admin decides
            out.add(one);
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("changes", out);
        body.put("waitDays", IntentPendingChangeEntity.WAIT_DAYS);
        return Review.done(body);
    }

    /**
     * Expires the waiting changes past their time and marks stale the ones that moved: a label change whose draft was
     * reviewed another way, a mark whose agent or server moved, is gone, or was marked meanwhile.
     */
    private void settleWaiting(String tenant, Instant now) {
        LocalDateTime at = utc(now);
        for (IntentPendingChangeEntity c : changes.findByWsTenantNameAndStatusOrderByRequestedAtDesc(tenant,
                IntentPendingChangeEntity.WAITING, PageRequest.of(0, MAX_CHANGES))) {
            boolean late = !c.getExpiresAt().isAfter(at);
            String moved = late ? null : movedWhy(c, tenant);
            if (late || moved != null) {
                inTx(() -> {
                    IntentPendingChangeEntity held = changes.lockForDecision(c.getId(), tenant).orElse(null);
                    if (held != null && IntentPendingChangeEntity.WAITING.equals(held.getStatus())) {
                        decide(held, late ? IntentPendingChangeEntity.EXPIRED : IntentPendingChangeEntity.STALE,
                                null, null, moved, now);
                        changes.saveAndFlush(held);
                    }
                    return null;
                });
            }
        }
    }

    /** Why a waiting change no longer applies as it was asked, or null when it still does. */
    private String movedWhy(IntentPendingChangeEntity c, String tenant) {
        if (TrustMarks.isMark(c)) {
            if (marks == null) {
                return null; // decided where marks can be read
            }
            try {
                return marks.moved(c).orElse(null);
            } catch (RuntimeException e) {
                log.warn("A waiting mark change couldn't be checked ({}); it stays waiting",
                        e.getClass().getSimpleName());
                return null;
            }
        }
        IntentLabelDraftEntity d = drafts.findByIdAndWsTenantName(c.getSubjectId(), tenant).orElse(null);
        return d != null && IntentLabelDraftEntity.OPEN.equals(d.getStatus()) ? null : DRAFT_MOVED;
    }

    /**
     * A second admin approves a waiting change: every check runs again on the change exactly as it was asked, with the
     * draft and the label in force held, and it applies only if nothing moved; else it is marked stale and nothing
     * changes. The admin who asked can't approve it.
     */
    public Review approveChange(String tenant, UUID changeId, String note, String actor, String actorSub,
                                Instant now) {
        String given = note == null || note.isBlank() ? null : note.strip();
        if (given != null && !validNote(given)) {
            return Review.refused(Status.BAD_REQUEST, BAD_NOTE);
        }
        IntentPendingChangeEntity first = changeId == null ? null
                : changes.findByIdAndWsTenantName(changeId, tenant).orElse(null);
        if (TrustMarks.isMark(first)) {
            return approveMark(tenant, changeId, given, actor, actorSub, now);
        }
        Review out;
        try {
            out = inTx(() -> {
                IntentPendingChangeEntity c = changes.lockForDecision(changeId, tenant).orElse(null);
                Review refused = decidable(c, now);
                if (refused != null) {
                    return refused;
                }
                if (c.getRequestedBySub().equals(actorSub)) {
                    return Review.refused(Status.FORBIDDEN, OWN_CHANGE);
                }
                if (TrustMarks.isMark(c)) {
                    return Review.refused(Status.CONFLICT, CANT_DECIDE_HERE); // kinds never change; never reached
                }
                IntentLabelDraftEntity d = drafts.lockForReview(c.getSubjectId(), tenant).orElse(null);
                if (d == null) {
                    return stale(c, DRAFT_MOVED, now);
                }
                ApproveRequest asked = request(c);
                Assessment a = assess(tenant, d, asked);
                if (a.refusal() != null) {
                    return stale(c, forSecondAdmin(a.refusal().message()), now);
                }
                Review applied = apply(tenant, d, a, actor, actorSub, c.getRequestedBy(), now);
                if (applied.status() != Status.DONE) {
                    return stale(c, forSecondAdmin(applied.message()), now);
                }
                decide(c, IntentPendingChangeEntity.APPROVED, actor, actorSub, given, now);
                @SuppressWarnings("unchecked")
                Map<String, Object> label = (Map<String, Object>) applied.body().get("label");
                c.setAppliedLabelId(UUID.fromString((String) label.get("id")));
                c.setAppliedLabelVersion((Integer) label.get("version"));
                changes.saveAndFlush(c);
                log.info("A second admin approved the waiting change to the label for {} '{}' of '{}'",
                        d.getKind().toLowerCase(Locale.ROOT), d.getUpstreamKey(), d.getOwnerName());
                Map<String, Object> body = new LinkedHashMap<>(applied.body());
                body.put("change", view(c));
                return Review.done(body);
            });
        } catch (DataIntegrityViolationException e) {
            out = Review.refused(Status.CONFLICT, LABEL_CHANGED); // another approval wrote a label there first
        }
        labels.forget(tenant);
        return out;
    }

    /**
     * A second admin approves a waiting mark: it is checked again (the agent or server still at the address it was
     * asked for, and not marked meanwhile) and set, with the asker as who asked and this admin as who approved; else
     * the change is marked stale and nothing changes.
     */
    private Review approveMark(String tenant, UUID changeId, String note, String actor, String actorSub,
                               Instant now) {
        if (marks == null) {
            return Review.refused(Status.CONFLICT, CANT_DECIDE_HERE);
        }
        Review out;
        try {
            out = inTx(() -> {
                IntentPendingChangeEntity c = changes.lockForDecision(changeId, tenant).orElse(null);
                Review refused = decidable(c, now);
                if (refused != null) {
                    return refused;
                }
                if (c.getRequestedBySub().equals(actorSub)) {
                    return Review.refused(Status.FORBIDDEN, OWN_CHANGE);
                }
                TrustMarks.Applied applied = marks.apply(c, actor, actorSub, note, now);
                if (applied.mark() == null) {
                    return stale(c, applied.stale(), now);
                }
                decide(c, IntentPendingChangeEntity.APPROVED, actor, actorSub, note, now);
                changes.saveAndFlush(c);
                Map<String, Object> body = new LinkedHashMap<>();
                body.put("mark", TrustMarks.markView(applied.mark()));
                body.put("change", view(c));
                return Review.done(body);
            });
        } catch (DataIntegrityViolationException e) {
            out = Review.refused(Status.CONFLICT, MARK_CHANGED); // another approval set a mark there first
        }
        if (out.status() == Status.DONE) {
            @SuppressWarnings("unchecked")
            Map<String, Object> m = (Map<String, Object>) out.body().get("mark");
            marks.changed(tenant, TrustMarks.kindOf((String) m.get("kind")), (String) m.get("protocol"),
                    (String) m.get("owner"));
        } else {
            marks.forget(tenant);
        }
        return out;
    }

    /** Another admin declines a waiting change, saying why: nothing changes, and the draft stays open. */
    public Review declineChange(String tenant, UUID changeId, String reason, String actor, String actorSub,
                                Instant now) {
        String why = reason == null ? null : reason.strip();
        if (why == null || !validReason(why)) {
            return Review.refused(Status.BAD_REQUEST, BAD_REASON);
        }
        return inTx(() -> {
            IntentPendingChangeEntity c = changes.lockForDecision(changeId, tenant).orElse(null);
            Review refused = decidable(c, now);
            if (refused != null) {
                return refused;
            }
            if (c.getRequestedBySub().equals(actorSub)) {
                return Review.refused(Status.FORBIDDEN, OWN_DECLINE);
            }
            decide(c, IntentPendingChangeEntity.DECLINED, actor, actorSub, why, now);
            changes.saveAndFlush(c);
            log.info("A second admin declined a waiting change to {}", TrustMarks.isMark(c) ? "a mark" : "a label");
            return Review.done(Map.of("change", view(c)));
        });
    }

    /** The admin who asked takes a waiting change back: nothing changes, and the draft stays open. */
    public Review withdrawChange(String tenant, UUID changeId, String actor, String actorSub, Instant now) {
        return inTx(() -> {
            IntentPendingChangeEntity c = changes.lockForDecision(changeId, tenant).orElse(null);
            Review refused = decidable(c, now);
            if (refused != null) {
                return refused;
            }
            if (!c.getRequestedBySub().equals(actorSub)) {
                return Review.refused(Status.FORBIDDEN, NOT_YOURS);
            }
            decide(c, IntentPendingChangeEntity.WITHDRAWN, actor, actorSub, null, now);
            changes.saveAndFlush(c);
            log.info("An admin withdrew their waiting change to {}", TrustMarks.isMark(c) ? "a mark" : "a label");
            return Review.done(Map.of("change", view(c)));
        });
    }

    /** Why a change can't be decided now, or null when it can; one past its time is marked expired here. */
    private Review decidable(IntentPendingChangeEntity c, Instant now) {
        if (c == null) {
            return Review.refused(Status.NOT_FOUND, NO_SUCH_CHANGE);
        }
        if (!IntentPendingChangeEntity.WAITING.equals(c.getStatus())) {
            return Review.refused(Status.CONFLICT, notWaiting(c.getStatus()));
        }
        if (!c.getExpiresAt().isAfter(utc(now))) {
            decide(c, IntentPendingChangeEntity.EXPIRED, null, null, null, now);
            changes.saveAndFlush(c);
            return Review.refused(Status.CONFLICT, EXPIRED_NOW);
        }
        return null;
    }

    /** Why a change can't be decided any more, by what became of it. */
    static String notWaiting(String status) {
        return String.format(NOT_WAITING, switch (status) {
            case IntentPendingChangeEntity.APPROVED -> "it was approved";
            case IntentPendingChangeEntity.DECLINED -> "it was declined";
            case IntentPendingChangeEntity.WITHDRAWN -> "it was withdrawn";
            case IntentPendingChangeEntity.EXPIRED -> "it expired";
            default -> "it no longer applies as it was asked";
        });
    }

    /** A refusal written for the admin reviewing a draft, as the second admin reads it about a change asked for. */
    private static String forSecondAdmin(String message) {
        return LABEL_CHANGED.equals(message) ? LABEL_MOVED : message;
    }

    private Review stale(IntentPendingChangeEntity c, String what, Instant now) {
        String said = what == null ? DRAFT_MOVED : what;
        decide(c, IntentPendingChangeEntity.STALE, null, null, said, now);
        changes.saveAndFlush(c);
        return Review.refused(Status.CONFLICT, String.format(STALE_NOW, said, askAgainFrom(c)));
    }

    /** Where an admin asks again for a change that no longer applies. */
    static String askAgainFrom(IntentPendingChangeEntity c) {
        return switch (c.getKind()) {
            case IntentPendingChangeEntity.MARK_GATEWAY_ONLY -> "the Agents page";
            case IntentPendingChangeEntity.MARK_TRUSTED_SERVER -> "the MCP Servers page";
            default -> "the draft";
        };
    }

    private static void decide(IntentPendingChangeEntity c, String status, String actor, String actorSub, String note,
                               Instant now) {
        c.setStatus(status);
        c.setWaitingSlot(null);
        c.setDecidedBy(actor);
        c.setDecidedBySub(actorSub);
        c.setDecidedAt(utc(now));
        c.setDecisionNote(note == null ? null : note.length() > REASON_MAX ? note.substring(0, REASON_MAX) : note);
    }

    private static boolean validNote(String note) {
        return note.codePointCount(0, note.length()) <= REASON_MAX
                && note.codePoints().noneMatch(c -> Character.isISOControl(c) && c != '\n' && c != '\r' && c != '\t');
    }

    private static ApproveRequest request(IntentPendingChangeEntity c) {
        try {
            return JSON.readValue(c.getRequestJson(), ApproveRequest.class);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("A waiting change can't be read back", e);
        }
    }

    /** A change as the inbox lists it: who asked, when, why, what it loosens, and how it was decided. */
    static Map<String, Object> view(IntentPendingChangeEntity c) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", c.getId().toString());
        m.put("kind", c.getKind());
        m.put("draft", TrustMarks.isMark(c) ? null : c.getSubjectId().toString());
        m.put("status", c.getStatus().toLowerCase(Locale.ROOT));
        m.put("requestedBy", c.getRequestedBy());
        m.put("requestedAt", c.getRequestedAt().toString() + "Z");
        m.put("expiresAt", c.getExpiresAt().toString() + "Z");
        m.put("reason", c.getReason());
        m.put("summary", summaryOf(c));
        m.put("decidedBy", c.getDecidedBy());
        m.put("decidedAt", c.getDecidedAt() == null ? null : c.getDecidedAt().toString() + "Z");
        m.put("note", c.getDecisionNote());
        m.put("appliedLabelVersion", c.getAppliedLabelVersion());
        return m;
    }

    static Map<String, Object> brief(IntentPendingChangeEntity c) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", c.getId().toString());
        m.put("requestedBy", c.getRequestedBy());
        m.put("requestedAt", c.getRequestedAt().toString() + "Z");
        m.put("expiresAt", c.getExpiresAt().toString() + "Z");
        return m;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> summaryOf(IntentPendingChangeEntity c) {
        try {
            return JSON.readValue(c.getSummaryJson(), LinkedHashMap.class);
        } catch (JsonProcessingException e) {
            return Map.of();
        }
    }

    /** The label a waiting change applies, as the draft view shows a label, with the tool's flags. */
    private static Map<String, Object> labelOf(ReviewRules.Proposed p, IntentLabelDraftEntity d) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("effect", p.effect() == null ? null : p.effect().name().toLowerCase(Locale.ROOT));
        m.put("targetArg", p.targetArg());
        m.put("targetIsList", p.targetIsList());
        m.put("actionArg", p.actionArg());
        m.put("quantityArg", p.quantityArg());
        m.put("recipientArg", p.recipientArg());
        m.put("outsideContent", p.outsideContent());
        m.put("riskTier", p.riskTier() == null ? null : p.riskTier().name().toLowerCase(Locale.ROOT));
        m.put("note", p.note());
        m.put("flags", d.getFlags() == null || d.getFlags().isBlank() ? List.of()
                : List.of(d.getFlags().toLowerCase(Locale.ROOT).split(",")));
        return m;
    }

    private static Map<String, Object> toolOf(IntentLabelDraftEntity d) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("protocol", d.getProtocol());
        m.put("kind", d.getKind().toLowerCase(Locale.ROOT));
        m.put("name", d.getPublishedName());
        m.put("owner", d.getOwnerName());
        m.put("key", d.getUpstreamKey());
        return m;
    }

    private static String json(Object value) {
        try {
            return JSON.writeValueAsString(value);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("A waiting change can't be written", e);
        }
    }

    // ── Reject, and put back for review ──────────────────────────────────────────────────────────────────────────

    /** Rejects a draft: nothing changes in force, and its version gets no new draft until it's put back for review. */
    public Review reject(String tenant, UUID draftId, String reason, String actor, String actorSub, Instant now) {
        String why = reason == null ? null : reason.strip();
        if (why != null && why.isEmpty()) {
            why = null;
        }
        if (why != null && !validReason(why)) {
            return Review.refused(Status.BAD_REQUEST, BAD_REASON);
        }
        String given = why;
        return inTx(() -> {
            IntentLabelDraftEntity d = drafts.lockForReview(draftId, tenant).orElse(null);
            if (d == null) {
                return Review.refused(Status.NOT_FOUND, NO_SUCH_DRAFT);
            }
            if (!IntentLabelDraftEntity.OPEN.equals(d.getStatus())) {
                return Review.refused(Status.CONFLICT, ALREADY_CLOSED);
            }
            close(d, SetupService.REJECTED, actor, actorSub, given, now);
            drafts.saveAndFlush(d);
            staleWaiting(tenant, d.getId(), DRAFT_MOVED, now);
            log.info("An admin rejected the drafted label for {} '{}' of '{}'", d.getKind().toLowerCase(Locale.ROOT),
                    d.getUpstreamKey(), d.getOwnerName());
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("draft", d.getId().toString());
            body.put("closedWhy", SetupService.REJECTED);
            return Review.done(body);
        });
    }

    /**
     * Puts a rejected draft back for review: the rejection stops holding the tool back, and the tool is drafted again
     * if it still has no label for the version it declares. Answers with the new open draft, if one was written.
     */
    public Review reopen(String tenant, UUID draftId, String actor, Instant now) {
        Lifted lifted = inTx(() -> {
            IntentLabelDraftEntity d = drafts.lockForReview(draftId, tenant).orElse(null);
            if (d == null || !IntentLabelDraftEntity.CLOSED.equals(d.getStatus())
                    || !SetupService.REJECTED.equals(d.getClosedWhy()) || d.getReopenedAt() != null) {
                return new Lifted(d, false);
            }
            d.setReopenedAt(utc(now));
            d.setReopenedBy(actor);
            drafts.saveAndFlush(d);
            return new Lifted(d, true);
        });
        if (lifted.draft() == null) {
            return Review.refused(Status.NOT_FOUND, NO_SUCH_DRAFT);
        }
        if (!lifted.now()) {
            return Review.refused(Status.CONFLICT, NOT_REJECTED);
        }
        IntentLabelDraftEntity rejected = lifted.draft();
        setup.reconcile(tenant, rejected.getProtocol(), rejected.getOwnerName(), now);
        Optional<IntentLabelDraftEntity> open = drafts
                .findFirstByWsTenantNameAndProtocolAndOwnerNameAndKindAndUpstreamKeyS256AndEndpointS256AndStatus(
                        tenant, rejected.getProtocol(), rejected.getOwnerName(), rejected.getKind(),
                        rejected.getUpstreamKeyS256(), rejected.getEndpointS256(), IntentLabelDraftEntity.OPEN);
        log.info("An admin put the drafted label for {} '{}' of '{}' back for review",
                rejected.getKind().toLowerCase(Locale.ROOT), rejected.getUpstreamKey(), rejected.getOwnerName());
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("draft", rejected.getId().toString());
        body.put("open", open.map(o -> o.getId().toString()).orElse(null));
        return Review.done(body);
    }

    private record Lifted(IntentLabelDraftEntity draft, boolean now) {
    }

    // ── Approve many ─────────────────────────────────────────────────────────────────────────────────────────────

    /**
     * Approves each named draft that the gateway is sure of, that only reads, with no questions, no problems and
     * nothing looser than the label in force, each in its own transaction; says for each what happened.
     */
    public Review approveMany(String tenant, List<UUID> ids, String reason, String actor, String actorSub,
                              Instant now) {
        Set<UUID> unique = ids == null ? Set.of() : new LinkedHashSet<>(ids);
        if (unique.isEmpty() || unique.size() > MAX_BULK || unique.contains(null)) {
            return Review.refused(Status.BAD_REQUEST, BULK_SIZE);
        }
        String why = reason == null ? null : reason.strip();
        if (why != null && why.isEmpty()) {
            why = null;
        }
        if (why != null && !validReason(why)) {
            return Review.refused(Status.BAD_REQUEST, BAD_REASON);
        }
        List<Map<String, Object>> results = new ArrayList<>();
        int approved = 0;
        for (UUID id : unique) {
            IntentLabelDraftEntity seen = drafts.findByIdAndWsTenantName(id, tenant).orElse(null);
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("draft", id.toString());
            if (seen == null) {
                row.put("approved", false);
                row.put("why", NO_SUCH_DRAFT);
                results.add(row);
                continue;
            }
            // As shown: the label in force the bulk list was drawn against is the one at the address now.
            Integer inForce = labelRows
                    .findFirstByWsTenantNameAndProtocolAndOwnerNameAndKindAndUpstreamKeyS256AndEndpointS256(tenant,
                            seen.getProtocol(), seen.getOwnerName(), seen.getKind(), seen.getUpstreamKeyS256(),
                            seen.getEndpointS256())
                    .map(IntentLabelEntity::getVersion).orElse(null);
            ApproveRequest request = new ApproveRequest(null, inForce, why);
            Review r;
            try {
                r = inTx(() -> approveLocked(tenant, id, request, actor, actorSub, now, true));
            } catch (DataIntegrityViolationException e) {
                r = Review.refused(Status.CONFLICT, LABEL_CHANGED);
            } catch (RuntimeException e) {
                log.warn("A bulk approval couldn't approve one draft ({}); the rest go on", e.getClass().getSimpleName());
                r = Review.refused(Status.CONFLICT, "It couldn't be approved right now. Try it on its own.");
            }
            boolean ok = r.status() == Status.DONE;
            row.put("approved", ok);
            row.put("why", ok ? null : r.message());
            if (ok) {
                approved++;
            }
            results.add(row);
        }
        labels.forget(tenant);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("approved", approved);
        body.put("skipped", unique.size() - approved);
        body.put("results", results);
        return Review.done(body);
    }

    static final String BULK_LOOSENS = "Approving it loosens the label in force. Review it on its own.";

    /**
     * Why a draft can't be approved with others, as far as the draft alone says, in plain words; null when it can (the
     * approval checks the rest). Only a draft for a new or changed tool: one whose label was retired or never approved
     * was set aside by a person, so a person looks at it again.
     */
    static String bulkSkip(IntentLabelDraftEntity d) {
        if (!"HIGH".equals(d.getConfidence())) {
            return "The gateway isn't sure enough of it. Review it on its own.";
        }
        if (ToolEffect.HANDOVER.name().equals(d.getEffect())) {
            return "Work handed to another agent is never approved together with others. Review it on its own.";
        }
        if (!ToolEffect.READ.name().equals(d.getEffect())) {
            return "Only tools that only read can be approved together. Review it on its own.";
        }
        if (d.getQuestionCount() > 0) {
            return "It has questions to answer. Review it on its own.";
        }
        if (!SetupService.NEW.equals(d.getWhy()) && !SetupService.CHANGED.equals(d.getWhy())) {
            return "Its label was retired or never approved. Review it on its own.";
        }
        return null;
    }

    /** Whether a draft can be approved with others, as far as the draft alone says. */
    public static boolean bulkCandidate(IntentLabelDraftEntity d) {
        return IntentLabelDraftEntity.OPEN.equals(d.getStatus()) && bulkSkip(d) == null;
    }

    // ── Helpers ──────────────────────────────────────────────────────────────────────────────────────────────────

    private static void close(IntentLabelDraftEntity d, String why, String actor, String actorSub, String reason,
                              Instant now) {
        d.setStatus(IntentLabelDraftEntity.CLOSED);
        d.setOpenSlot(null);
        d.setClosedWhy(why);
        d.setClosedAt(utc(now));
        d.setReviewedBy(actor);
        d.setReviewedBySub(actorSub);
        d.setReviewReason(reason);
    }

    /** What the tool declared at the version the draft was written for. */
    private String declared(IntentLabelDraftEntity d) {
        for (IntentCapabilityDefinitionEntity def : definitions.findBySnapshotIdOrderByFirstSeenAtAsc(
                d.getSnapshotId())) {
            if (d.getPin().equals(def.getPin())) {
                return def.getDefinitionText();
            }
        }
        return null;
    }

    static boolean validReason(String reason) {
        if (reason == null) {
            return false;
        }
        int length = reason.codePointCount(0, reason.length());
        if (length < REASON_MIN || length > REASON_MAX) {
            return false;
        }
        return reason.codePoints().noneMatch(c -> Character.isISOControl(c) && c != '\n' && c != '\r' && c != '\t');
    }

    private <T> T inTx(Supplier<T> work) {
        return tx == null ? work.get() : tx.execute(status -> work.get());
    }

    private static LocalDateTime utc(Instant now) {
        return LocalDateTime.ofInstant(now == null ? Instant.now() : now, ZoneOffset.UTC);
    }
}
