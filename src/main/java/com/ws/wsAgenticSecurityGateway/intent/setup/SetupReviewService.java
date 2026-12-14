package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.ws.wsAgenticSecurityGateway.intent.model.LabelRiskTier;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelStatus;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredLabel;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolEffect;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolLabel;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import lombok.extern.slf4j.Slf4j;
import org.springframework.dao.DataIntegrityViolationException;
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
 *       rest.</li>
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

    /** How a review ended, for the route to answer with. */
    public enum Status { DONE, NOT_FOUND, CONFLICT, NEEDS_INPUT, BAD_REQUEST }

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
    }

    /**
     * A label as the page sends it, in the page's words: effect "read", "write" or "send"; risk "none", "low", "medium"
     * or "high"; each role the name of one of the tool's inputs, or empty.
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
    private final TransactionTemplate tx;

    public SetupReviewService(IntentLabelDraftRepository drafts, IntentCapabilitySnapshotRepository snapshots,
                              IntentCapabilityDefinitionRepository definitions, IntentLabelRepository labelRows,
                              LabelStore labels, SetupService setup, PlatformTransactionManager transactions) {
        this.drafts = drafts;
        this.snapshots = snapshots;
        this.definitions = definitions;
        this.labelRows = labelRows;
        this.labels = labels;
        this.setup = setup;
        this.tx = transactions == null ? null : new TransactionTemplate(transactions);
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
        ToolLabel label = a.proposed().asLabel(a.type(), a.seen().getPublishedName());
        LabelPack.PackLabel content = new LabelPack.PackLabel(d.getProtocol(), d.getOwnerName(), d.getUpstreamKey(),
                d.getPinFormat(), d.getPin(), a.proposed().riskTier(), label);
        IntentLabelEntity inForce = a.inForce();
        Optional<StoredLabel> stored = labels.review(tenant, content, LabelPack.REVIEWED_DRAFT + d.getId(), a.seen(),
                inForce == null ? null : inForce.getId(), inForce == null ? null : inForce.getVersion(),
                a.edited() ? null : DRAFTER, actor, a.reason(), now);
        if (stored.isEmpty()) {
            return Review.refused(Status.CONFLICT, LABEL_CHANGED);
        }
        String why = a.edited() ? SetupService.EDITED : SetupService.APPROVED;
        close(d, why, actor, actorSub, a.reason(), now);
        d.setReviewedLabelId(stored.get().id());
        d.setReviewedLabelVersion(stored.get().version());
        drafts.saveAndFlush(d);
        log.info("An admin approved the drafted label for {} '{}' of '{}' ({}{})", d.getKind().toLowerCase(Locale.ROOT),
                d.getUpstreamKey(), d.getOwnerName(), a.edited() ? "with changes" : "as drafted",
                a.reason() == null ? "" : ", with a reason");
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
        if (thanInForce.isEmpty() && thanDraft.isEmpty()) {
            return null;
        }
        if (thanDraft.isEmpty()) {
            return "Approving this is looser than the label in force on " + ReviewRules.words(thanInForce) + ".";
        }
        if (thanInForce.isEmpty()) {
            return "Your changes are looser than the draft on " + ReviewRules.words(thanDraft) + ".";
        }
        return "Approving this is looser than the label in force on " + ReviewRules.words(thanInForce)
                + ", and your changes are looser than the draft on " + ReviewRules.words(thanDraft) + ".";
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
