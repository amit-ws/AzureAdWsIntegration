package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType;
import com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.audit.service.RunStamp;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldCard;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldCheck;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldEnvelope;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldKind;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldOutcome;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldRequest;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldStatus;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentFacts;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentReservation;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentRules;
import com.ws.wsAgenticSecurityGateway.intent.model.NewHold;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredHold;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskEnvelope;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskRef;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskState;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolEffect;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolLabel;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import com.ws.wsAgenticSecurityGateway.orchestration.model.Hop;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationResult;
import jakarta.annotation.PostConstruct;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.BooleanSupplier;

/**
 * Holds a step that needs the person's approval (intent-authZ MVP, piece 8). When the policy check answers "ask a
 * person", the step is never run here: an exact tool call is stored for the person to approve (it runs once if they
 * do, in piece 9), and the agent is told it's waiting. Nothing hangs.
 *
 * <p>What a step becomes, in order:
 * <ol>
 *   <li>a step in Off: today's reply, nothing stored;</li>
 *   <li>no valid task, or a blocking fact is true (words from the wrong place, send not asked, off task, loop):
 *       refused, since no approval can lift those;</li>
 *   <li>the same tool call in the same task (any agent; labelled values compared as the facts compare them) already
 *       has a hold: that hold (same reference), or the reason it can't be asked again (handled, declined, expired,
 *       stopped);</li>
 *   <li>the call-budget rule asked: if a "continue?" is already waiting, refused without a new card; if the budget
 *       rule is the only reason to ask, the task's one "continue?" question is raised (carrying the call when the step
 *       is a tool). Any other reason (an unreviewed tool, an order, a send, an administrator's own approval rule) gets
 *       that action's own card instead, so Continue can only ever answer the budget;</li>
 *   <li>not a tool call (agent-to-agent, prompt, resource): refused, since only tool calls can be held in the MVP;</li>
 *   <li>too many calls already waiting in this task, or too many calls held in it in all (the "continue?" question
 *       doesn't count, so the budget never ends a request on its own): refused;</li>
 *   <li>otherwise the call is held, with the first matching card: unreviewed tool, order in a research request,
 *       order to confirm, send, or an approval rule.</li>
 * </ol>
 * The agent gets -33020 only when a card is really waiting; any other refusal is -33003. Separately, an allowed tool
 * call is checked against the person's earlier answers ({@link #priorHold}): once a call is held in a task it only
 * ever runs through its hold.
 *
 * <p>The database decides, not memory: the task's waiting question is read from the database under the task's lock,
 * so a restart or a second gateway copy can't leave a task "waiting" with no card. It never throws (a failure refuses
 * the step) and never stores or logs the person's words or argument values in plain.
 */
@Slf4j
@Service
public class HoldService {

    static final String HELD = "Held for the person's approval (ref %s). It runs once if they approve, and the result "
            + "goes to them. Do not retry it.";
    static final String BUDGET_ASKED_TOOL = "This request has used its allowance of steps, so the person was asked "
            + "whether to continue (ref %s). If they do, this call runs once and the result goes to them. Do not retry it.";
    static final String BUDGET_ASKED_STEP = "This request has used its allowance of steps, so the person was asked "
            + "whether to continue (ref %s). This step was not run; it can be tried again once they continue.";
    static final String BUDGET_WAITING = "Waiting for the person to allow more lookups (ref %s). This step was not run.";
    static final String ALREADY_HANDLED = "This exact action was already approved and handled for this request (ref %s)."
            + " It will not run again.";
    static final String DECLINED = "The person declined this action (ref %s). It was not run and won't be.";
    static final String EXPIRED = "Nobody approved this action in time (ref %s). It was not run and won't be.";
    static final String CANCELLED = "This request was stopped (ref %s). This action was not run and won't be.";
    static final String NOT_HOLDABLE = "This step needs a person's approval, which isn't available for this kind of "
            + "step yet, so it was not run.";
    static final String CAP_REACHED = "Too many actions in this request are already waiting for the person's approval, "
            + "so this one was not run.";
    static final String HOLD_LIMIT = "This request has already asked the person about too many actions, so this one "
            + "was not run.";
    static final String TOO_LARGE = "This action is too large to hold for the person's approval, so it was not run.";
    static final String NOT_HELD = "This action needs a person's approval but couldn't be held for it, so it was not run.";
    static final String NOT_CHECKED = HoldOutcome.notChecked().detail();
    static final String STOPPED = "This request was stopped, so this action was not run and won't be.";
    static final String POLICY_REASON = "an approval rule asked for this action";
    static final String BUDGET_REASON = "this request has used its allowance of steps";
    static final String APPROVED = "approved by the person";
    static final String CONTINUED = "continued by the person";
    static final String INTERRUPTED = "the gateway restarted while this was running, so whether it ran is unknown";
    static final Duration MAX_LOGIN_AGE = Duration.ofMinutes(15);

    private final IntentProperties properties;
    private final HoldStore store;
    private final HoldKeys keys;
    private final TaskStateRegistry states;
    private final ToolLabelCatalog labels;
    private final GatewayAuditService audit;

    public HoldService(IntentProperties properties, HoldStore store, HoldKeys keys, TaskStateRegistry states,
                       ToolLabelCatalog labels, GatewayAuditService audit) {
        this.properties = properties;
        this.store = store;
        this.keys = keys;
        this.states = states;
        this.labels = labels;
        this.audit = audit;
    }

    /**
     * The hold settings must make sense, or the gateway doesn't start. Checked in every state: a step may run in On
     * whatever state the gateway started in.
     */
    @PostConstruct
    void validateSettings() {
        List<String> bad = new ArrayList<>();
        Duration ttl = properties.getApprovalTtl();
        if (ttl == null || ttl.getSeconds() < 30) {
            bad.add("approval-ttl (at least 30s)");
        }
        if (properties.getMaxPendingHoldsPerTask() < 1) {
            bad.add("max-pending-holds-per-task (at least 1)");
        }
        if (properties.getMaxHoldsPerTask() < 1) {
            bad.add("max-holds-per-task (at least 1)");
        }
        if (properties.getMaxHeldArgsBytes() < 1024) {
            bad.add("max-held-args-bytes (at least 1024)");
        }
        Duration loginAge = properties.getApprovalLoginMaxAge();
        if (loginAge == null || loginAge.getSeconds() < 30 || loginAge.compareTo(MAX_LOGIN_AGE) > 0) {
            bad.add("approval-login-max-age (30s to 15m)");
        }
        if (!bad.isEmpty()) {
            throw new IllegalStateException("These ws.gateway.intent hold settings are wrong: " + bad);
        }
        if (properties.isBackgroundJobs()) {
            markInterruptedRuns(Instant.now());
        }
    }

    /**
     * Runs that were under way when the gateway last stopped can never be finished or run again: whether they ran is
     * unknown (piece 9). Marked once here, at startup, before the gateway takes any call (the web server starts after
     * every service is built), and only for runs that started before this start. Never throws: a run left unmarked
     * still can't run again, and the next start marks it.
     */
    private void markInterruptedRuns(Instant now) {
        try {
            int marked = store.markUnknownAfterRestart(INTERRUPTED, now, now);
            if (marked > 0) {
                log.warn("Intent hold: {} approved run(s) were under way when the gateway last stopped; whether they "
                        + "ran is unknown, and they won't run again", marked);
            }
        } catch (RuntimeException e) {
            log.warn("Intent hold: couldn't mark the runs the last stop interrupted ({}); they stay unfinished and "
                    + "can't run again", e.getClass().getSimpleName());
        }
    }

    /**
     * What to do with a step the policy check answered "ask a person" for. A step that isn't in On is never held: it
     * behaves exactly as before the feature. Never throws.
     */
    public HoldOutcome hold(HoldRequest q) {
        if (q != null && q.hop() != null && !q.hop().stepMode().mode().enforces()) {
            return HoldOutcome.off();
        }
        try {
            HoldOutcome outcome = decide(q);
            record(q, outcome);
            return outcome;
        } catch (RuntimeException e) {
            log.warn("Intent hold [{}]: couldn't hold '{}' ({}); it was refused", q != null ? q.correlationId() : null,
                    q != null && q.hop() != null ? q.hop().publicName() : null, e.getClass().getSimpleName());
            HoldOutcome outcome = HoldOutcome.notHeld();
            safeRecord(q, outcome, null);
            return outcome;
        }
    }

    /**
     * An allowed tool call, checked against the person's earlier answers: if this call (as a hold's identity sees it)
     * already has a hold in this task, the hold decides it (waiting: the same reference; declined, expired, stopped or
     * handled: refused). Empty means go ahead, as for every step that isn't in On. Never throws; if the check fails,
     * the call is refused.
     */
    public Optional<HoldOutcome> priorHold(HoldRequest q) {
        if (q == null || q.hop() == null || !q.hop().stepMode().mode().enforces()
                || q.hop().capabilityType() != CapabilityType.TOOL) {
            return Optional.empty();
        }
        try {
            Hop hop = q.hop();
            IntentReservation r = hop.intentReservation();
            TaskRef ref = hop.taskRef();
            if (!validTask(q, r, ref, facts(q))) {
                return Optional.empty();
            }
            String callMac = callMac(hop, ref.id(), q.inputSchema(), r.envelope());
            ReentrantLock lock = r.state().holdLock();
            if (!tryLock(lock)) {
                return Optional.of(recorded(q, refused(HoldOutcome.Result.NOT_CHECKED, NOT_CHECKED)));
            }
            try {
                if (r.state().isStopped()) {
                    return Optional.of(recorded(q, refused(HoldOutcome.Result.CANCELLED, STOPPED)));
                }
                Optional<StoredHold> existing = store.findForCall(ref.id(), callMac);
                if (existing.isEmpty()) {
                    return Optional.empty();
                }
                return Optional.of(recorded(q, byStatus(q, existing.get(), Instant.now())));
            } finally {
                lock.unlock();
            }
        } catch (RuntimeException e) {
            log.warn("Intent hold [{}]: couldn't check '{}' against earlier answers ({}); it was refused",
                    q.correlationId(), q.hop().publicName(), e.getClass().getSimpleName());
            HoldOutcome outcome = refused(HoldOutcome.Result.NOT_CHECKED, NOT_CHECKED);
            safeRecord(q, outcome, null);
            return Optional.of(outcome);
        }
    }

    // ── Deciding ─────────────────────────────────────────────────────────────────────────────────────────

    private HoldOutcome decide(HoldRequest q) {
        Hop hop = q.hop();
        IntentReservation r = hop != null ? hop.intentReservation() : null;
        TaskRef ref = hop != null ? hop.taskRef() : null;
        Map<String, Object> f = facts(q);
        if (!validTask(q, r, ref, f) || q.pdpResult() == null || !q.pdpResult().isApprovalRequired()) {
            return refused(HoldOutcome.Result.NO_TASK, NOT_HELD);
        }
        if (isTrue(f, IntentFacts.WORDS_WRONG_PLACE) || isTrue(f, IntentFacts.SEND_NOT_ASKED)
                || isTrue(f, IntentFacts.OFF_TASK) || isTrue(f, IntentFacts.LOOP)) {
            return refused(HoldOutcome.Result.DENY_FACT, NOT_HELD);
        }

        boolean tool = hop.capabilityType() == CapabilityType.TOOL;
        String argsJson = null;
        String callMac = null;
        if (tool) {
            byte[] argBytes = CanonicalJson.bytes(hop.arguments() != null ? hop.arguments() : Map.of());
            if (argBytes.length > properties.getMaxHeldArgsBytes()) {
                return refused(HoldOutcome.Result.TOO_LARGE, TOO_LARGE);
            }
            argsJson = new String(argBytes, StandardCharsets.UTF_8);
            callMac = callMac(hop, ref.id(), q.inputSchema(), r.envelope());
        }
        List<String> askedBy = askedBy(q.pdpResult());
        List<HoldCard> asks = asks(f, askedBy);
        boolean budgetReached = isTrue(f, IntentFacts.BUDGET_REACHED);
        boolean budgetAsked = budgetReached && askedBy.contains(IntentRules.CALL_BUDGET);
        boolean onlyBudget = budgetAsked && asks.isEmpty() && askedBy.equals(List.of(IntentRules.CALL_BUDGET));

        TaskState state = r.state();
        ReentrantLock lock = state.holdLock();
        if (!tryLock(lock)) {
            return refused(HoldOutcome.Result.NOT_HELD, NOT_HELD);
        }
        try {
            Instant now = Instant.now();
            if (state.isStopped()) {
                return refused(HoldOutcome.Result.CANCELLED, STOPPED); // a loop stopped the task while this was decided
            }
            if (tool) {
                Optional<StoredHold> existing = store.findForCall(ref.id(), callMac);
                if (existing.isPresent()) {
                    return byStatus(q, existing.get(), now);
                }
            }
            if (budgetAsked) {
                Optional<StoredHold> waiting = liveQuestion(q, ref.id(), state, now);
                if (waiting.isPresent()) {
                    return budgetWaiting(waiting.get());
                }
                if (onlyBudget) {
                    return askToContinue(q, r, ref, f, askedBy, tool, callMac, argsJson, now);
                }
            }
            if (!tool) {
                return refused(HoldOutcome.Result.NOT_HOLDABLE, NOT_HOLDABLE);
            }
            if (store.pendingCallCount(ref.id(), now) >= properties.getMaxPendingHoldsPerTask()) {
                return refused(HoldOutcome.Result.CAP_REACHED, CAP_REACHED);
            }
            if (store.callHoldCount(ref.id()) >= properties.getMaxHoldsPerTask()) {
                return refused(HoldOutcome.Result.HOLD_LIMIT, HOLD_LIMIT);
            }
            HoldCard card = asks.isEmpty() ? HoldCard.POLICY : asks.get(0);
            HoldStore.Created c = store.create(newHold(q, r, ref, f, HoldKind.CALL, card, asks, askedBy, callMac,
                    argsJson), now);
            if (c.created()) {
                return new HoldOutcome(HoldOutcome.Result.HELD, c.hold().id(), true, String.format(HELD, c.hold().id()));
            }
            return byStatus(q, c.hold(), now);
        } finally {
            lock.unlock();
        }
    }

    /**
     * The task's waiting "continue?" question, read from the database (the in-memory flag only mirrors it): a live one
     * is returned; one past its expiry is expired now, so a later step can ask again; none clears the flag.
     */
    private Optional<StoredHold> liveQuestion(HoldRequest q, UUID taskId, TaskState state, Instant now) {
        Optional<StoredHold> found = store.pendingQuestion(taskId);
        if (found.isPresent()) {
            StoredHold h = found.get();
            if (h.pendingAt(now)) {
                state.questionOpened(h.id());
                return found;
            }
            if (store.expire(h.id(), "nobody answered in time", now)) {
                expired(h, q.correlationId());
            }
        }
        state.clearQuestion();
        return Optional.empty();
    }

    /** The task's one "continue?" question: raised once; the slot in the database is what makes it one. */
    private HoldOutcome askToContinue(HoldRequest q, IntentReservation r, TaskRef ref, Map<String, Object> f,
                                      List<String> askedBy, boolean tool, String callMac, String argsJson,
                                      Instant now) {
        TaskState state = r.state();
        for (int attempt = 0; attempt < 2; attempt++) {
            HoldStore.Created c = store.create(newHold(q, r, ref, f, HoldKind.BUDGET, HoldCard.BUDGET, List.of(),
                    askedBy, tool ? callMac : null, tool ? argsJson : null), now);
            StoredHold h = c.hold();
            if (c.created()) {
                state.questionOpened(h.id());
                return new HoldOutcome(HoldOutcome.Result.BUDGET_ASKED, h.id(), true,
                        String.format(tool ? BUDGET_ASKED_TOOL : BUDGET_ASKED_STEP, h.id()));
            }
            if (h.kind() == HoldKind.BUDGET && h.status() == HoldStatus.PENDING) {
                if (h.pendingAt(now)) {
                    // Another gateway copy raised the question first: wait on it.
                    state.questionOpened(h.id());
                    return tool && Objects.equals(callMac, h.callMac())
                            ? new HoldOutcome(HoldOutcome.Result.SAME, h.id(), true, String.format(HELD, h.id()))
                            : budgetWaiting(h);
                }
                // A question past its expiry still holds the slot: expire it, then ask again (once).
                if (store.expire(h.id(), "nobody answered in time", now)) {
                    expired(h, q.correlationId());
                }
                continue;
            }
            return byStatus(q, h, now); // this exact call already has its own hold
        }
        return refused(HoldOutcome.Result.NOT_HELD, NOT_HELD);
    }

    /** An existing hold for the same call: the same reference while it waits, otherwise why it can't be asked again. */
    private HoldOutcome byStatus(HoldRequest q, StoredHold h, Instant now) {
        switch (h.status()) {
            case PENDING -> {
                if (h.pendingAt(now)) {
                    return new HoldOutcome(HoldOutcome.Result.SAME, h.id(), true, String.format(HELD, h.id()));
                }
                if (store.expire(h.id(), "nobody answered in time", now)) {
                    expired(h, q != null ? q.correlationId() : null);
                }
                return refusedRef(HoldOutcome.Result.EXPIRED, h.id(), EXPIRED);
            }
            case EXECUTING, DONE, FAILED, OUTCOME_UNKNOWN -> {
                return refusedRef(HoldOutcome.Result.ALREADY_HANDLED, h.id(), ALREADY_HANDLED);
            }
            case REJECTED -> {
                return refusedRef(HoldOutcome.Result.DECLINED, h.id(), DECLINED);
            }
            case EXPIRED -> {
                return refusedRef(HoldOutcome.Result.EXPIRED, h.id(), EXPIRED);
            }
            case CANCELLED -> {
                return refusedRef(HoldOutcome.Result.CANCELLED, h.id(), CANCELLED);
            }
            default -> {
                return refused(HoldOutcome.Result.NOT_HELD, NOT_HELD);
            }
        }
    }

    private static HoldOutcome budgetWaiting(StoredHold question) {
        return new HoldOutcome(HoldOutcome.Result.BUDGET_WAITING, question.id(), true,
                String.format(BUDGET_WAITING, question.id()));
    }

    /** Whether the step has a valid task this hold can be bound to (the same one the facts were worked out for). */
    private static boolean validTask(HoldRequest q, IntentReservation r, TaskRef ref, Map<String, Object> f) {
        return r != null && ref != null && f != null && r.envelope() != null
                && Boolean.TRUE.equals(f.get(IntentFacts.TASK_VALID))
                && ref.id().equals(r.taskId()) && ref.id().toString().equals(f.get(IntentFacts.TASK_ID))
                && Objects.equals(r.envelope().tenant(), q.tenant());
    }

    private static Map<String, Object> facts(HoldRequest q) {
        return q != null && q.pdpRequest() != null ? q.pdpRequest().getCustomAttributes() : null;
    }

    /** The ids of the approval rules that asked, sorted. */
    private static List<String> askedBy(PolicyEvaluationResult result) {
        if (result == null || result.getMatchedPolicies() == null) {
            return List.of();
        }
        return result.getMatchedPolicies().stream().filter(Objects::nonNull).sorted().toList();
    }

    /**
     * Every reason to ask, in card order: the task facts, then POLICY when an administrator's own rule asked (or the
     * engine didn't say which rule asked).
     */
    private static List<HoldCard> asks(Map<String, Object> f, List<String> askedBy) {
        List<HoldCard> asks = new ArrayList<>(5);
        if (isTrue(f, IntentFacts.UNLABELLED)) {
            asks.add(HoldCard.UNLABELLED);
        }
        if (isTrue(f, IntentFacts.CHANGE_IN_RESEARCH)) {
            asks.add(HoldCard.CHANGE_IN_RESEARCH);
        }
        if (isTrue(f, IntentFacts.CHANGE_NOT_CONFIRMED)) {
            asks.add(HoldCard.CHANGE_NOT_CONFIRMED);
        }
        if (isTrue(f, IntentFacts.ANY_SEND)) {
            asks.add(HoldCard.SEND);
        }
        if (askedBy.isEmpty() || askedBy.stream().anyMatch(id -> !IntentRules.isIntentRule(id))) {
            asks.add(HoldCard.POLICY);
        }
        return asks;
    }

    /**
     * The call's keyed identity in its task: the task, the capability and the arguments its schema declares, with the
     * labelled values (company, side, amount, recipient, where "me" is the task's owner) compared the way the facts
     * compare them. Undeclared inputs are left out, so padding a call can't make it a different one.
     */
    private String callMac(Hop hop, UUID taskId, String inputSchema, TaskEnvelope task) {
        ToolLabel label = labels.find(CapabilityType.TOOL, hop.publicName()).orElse(null);
        String ownerEmail = task != null && task.owner() != null ? task.owner().email() : null;
        Map<String, Object> identity = new LinkedHashMap<>();
        identity.put("v", 1);
        identity.put("task", taskId.toString());
        identity.put("type", CapabilityType.TOOL.name());
        identity.put("publicName", hop.publicName());
        identity.put("server", hop.serverName());
        identity.put("original", hop.originalName());
        identity.put("args", IntentFactsService.holdIdentityArgs(hop.arguments(), label,
                IntentFactsService.schemaInputNames(inputSchema), ownerEmail));
        return keys.callId(CanonicalJson.bytes(identity));
    }

    private NewHold newHold(HoldRequest q, IntentReservation r, TaskRef ref, Map<String, Object> f, HoldKind kind,
                            HoldCard card, List<HoldCard> asks, List<String> askedBy, String callMac,
                            String argsJson) {
        Hop hop = q.hop();
        TaskEnvelope task = r.envelope();
        boolean hasCall = callMac != null;
        TaskState state = r.state();
        boolean outsideContent = isTrue(f, IntentFacts.OUTSIDE_CONTENT_READ) || state.outsideContentRead();
        HoldEnvelope.Flags flags = new HoldEnvelope.Flags(outsideContent, state.outsideContentSource().orElse(null),
                isTrue(f, IntentFacts.FALLBACK), isTrue(f, IntentFacts.BUDGET_REACHED),
                isTrue(f, IntentFacts.LABEL_BROKEN),
                f.get(IntentFacts.EFFECT) instanceof String effect ? effect : null);
        String reason = card == HoldCard.POLICY ? POLICY_REASON : card == HoldCard.BUDGET ? BUDGET_REASON
                : f.get(IntentFacts.REASON) instanceof String s ? s : null;
        return new NewHold(task.tenant(), ref.id(), ref.s256(), task.owner().sub(), task.owner().idp(), kind, card,
                asks.stream().map(Enum::name).toList(), askedBy, hop.capabilityType().name(), hop.publicName(),
                hop.serverName(), hop.originalName(), q.protocol(), IntentFactsService.actorKey(q.chain()),
                q.agentId() != null ? q.agentId().toString() : null, q.sessionId(), q.ownCredentials(), callMac,
                argsJson, hasCall ? new String(CanonicalJson.bytes(q.pdpRequest()), StandardCharsets.UTF_8) : null,
                flags, hasCall ? retypeArg(hop) : null, reason, q.correlationId(), hop.traceId());
    }

    /** The input the person re-types on a flagged card: the quantity of an order, the recipient of a send. */
    private String retypeArg(Hop hop) {
        Optional<ToolLabel> label = labels.find(CapabilityType.TOOL, hop.publicName());
        if (label.isEmpty()) {
            return null;
        }
        return label.get().effect() == ToolEffect.WRITE ? label.get().quantityArg()
                : label.get().effect() == ToolEffect.SEND ? label.get().recipientArg() : null;
    }

    private static boolean tryLock(ReentrantLock lock) {
        try {
            return lock.tryLock(2, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        }
    }

    private static HoldOutcome refused(HoldOutcome.Result result, String detail) {
        return new HoldOutcome(result, null, false, detail);
    }

    private static HoldOutcome refusedRef(HoldOutcome.Result result, UUID id, String detail) {
        return new HoldOutcome(result, id, false, String.format(detail, id));
    }

    private static boolean isTrue(Map<String, Object> f, String fact) {
        return Boolean.TRUE.equals(f.get(fact));
    }

    // ── Answers (piece 9) ────────────────────────────────────────────────────────────────────────────────

    /** Whether an answer may change a waiting hold now, decided under the task's lock. */
    public enum Claim {
        /** This answer won: the hold left PENDING (for a "continue?", the allowance was granted). */
        WON,
        /** The task's lock stayed busy for 2 seconds: nothing changed, the answer can be sent again. */
        BUSY,
        /** The request was stopped: nothing changed. */
        STOPPED,
        /** Another answer, or the expiry, won: nothing changed by this answer. */
        LOST
    }

    /**
     * Claims a verified, waiting hold for its one run: PENDING to EXECUTING (bound to the sealed expiry), under the
     * task's lock and refused once the task is stopped. Only the caller that wins may run the call. For a "continue?"
     * question the allowance is granted and the question closed right here, under the same lock: leaving PENDING frees
     * the question's slot at once, so granting only after the run would let a parallel step raise a second question.
     * Never throws.
     */
    public Claim claimForRun(HoldCheck check, TaskState state, Instant now) {
        StoredHold h = check != null ? check.hold() : null;
        boolean question = h != null && h.kind() == HoldKind.BUDGET;
        return claim(state, h, () -> store.startExecuting(check, question ? CONTINUED : APPROVED, now), question);
    }

    /**
     * Continue on a verified "continue?" question that carries no call: PENDING to DONE, the allowance granted and the
     * question closed, under the task's lock. Never throws.
     */
    public Claim continueQuestion(HoldCheck check, TaskState state, Instant now) {
        StoredHold h = check != null ? check.hold() : null;
        return claim(state, h, () -> store.continueWithoutCall(check, CONTINUED, now), true);
    }

    private Claim claim(TaskState state, StoredHold h, BooleanSupplier change, boolean grant) {
        if (state == null || h == null) {
            return Claim.LOST;
        }
        ReentrantLock lock = state.holdLock();
        if (!tryLock(lock)) {
            return Claim.BUSY;
        }
        try {
            if (state.isStopped()) {
                return Claim.STOPPED;
            }
            if (!change.getAsBoolean()) {
                return Claim.LOST;
            }
            if (grant) {
                state.grantAllowance();
                state.questionClosed(h.id());
            }
            return Claim.WON;
        } catch (RuntimeException e) {
            // Not run: a hold the update did change stays EXECUTING, which can't run again (the next start marks it).
            log.warn("Intent hold: couldn't claim hold {} ({}); it was not run", h.id(), e.getClass().getSimpleName());
            return Claim.LOST;
        } finally {
            lock.unlock();
        }
    }

    /**
     * Why an approved call may not run on its fresh facts, or null when it may: the task must be valid and be the one
     * these facts were worked out for, and no fact an approval can't lift may be true (words from the wrong place, a
     * send nobody asked for, off task, a loop). These gates stay in code until piece 12 writes them as rules.
     */
    public static String approvedRunBlock(Map<String, Object> facts, UUID taskId, IntentReservation r) {
        if (facts == null || taskId == null || r == null || !Boolean.TRUE.equals(facts.get(IntentFacts.TASK_VALID))
                || !taskId.equals(r.taskId()) || !taskId.toString().equals(facts.get(IntentFacts.TASK_ID))) {
            return "TASK";
        }
        if (isTrue(facts, IntentFacts.WORDS_WRONG_PLACE)) {
            return "WORDS_WRONG_PLACE";
        }
        if (isTrue(facts, IntentFacts.SEND_NOT_ASKED)) {
            return "SEND_NOT_ASKED";
        }
        if (isTrue(facts, IntentFacts.OFF_TASK)) {
            return "OFF_TASK";
        }
        if (isTrue(facts, IntentFacts.LOOP)) {
            return "LOOP";
        }
        return null;
    }

    /**
     * Whether every rule asking now is one the person already answered for this hold, or the call-budget rule (running
     * the approved call is one more step). An empty list means the engine didn't say which rule asked: no.
     */
    public static boolean asksWithin(List<String> askedBy, Collection<String> askingNow) {
        if (askingNow == null || askingNow.isEmpty()) {
            return false;
        }
        Set<String> answered = new HashSet<>(askedBy != null ? askedBy : List.of());
        for (String id : askingNow) {
            if (id == null || !(answered.contains(id) || IntentRules.CALL_BUDGET.equals(id))) {
                return false;
            }
        }
        return true;
    }

    // ── A stopped task ───────────────────────────────────────────────────────────────────────────────────

    /**
     * The task was stopped (a loop, or the person's Stop in piece 9): no new hold may be created for it, its
     * "continue?" question is closed and its waiting holds are cancelled. The stop is marked first and the cancel runs
     * under the task's lock, so a hold decision already under way either finishes before the cancel (and is cancelled
     * with the rest) or sees the stop and refuses. Done in every state: a card may outlive the On step that made it.
     * Never throws.
     */
    public void taskStopped(UUID taskId, TaskState state, String reason, Instant now) {
        if (state != null) {
            state.markStopped();
        }
        if (taskId == null) {
            return;
        }
        ReentrantLock lock = state != null ? state.holdLock() : null;
        boolean locked = lock != null && tryLock(lock);
        try {
            if (state != null) {
                state.clearQuestion();
            }
            int cancelled = store.cancelPendingForTask(taskId, reason, now);
            if (cancelled > 0) {
                log.info("Intent hold: task {} was stopped; {} waiting hold(s) cancelled", taskId, cancelled);
            }
        } catch (RuntimeException e) {
            log.warn("Intent hold: task {} was stopped, but its waiting holds couldn't be cancelled ({}); they expire on "
                    + "their own and can't run, since the task is stopped", taskId, e.getClass().getSimpleName());
        } finally {
            if (locked) {
                lock.unlock();
            }
        }
    }

    // ── Expiry ───────────────────────────────────────────────────────────────────────────────────────────

    /**
     * Marks waiting holds past their expiry EXPIRED, so the approvals panel stops showing them. Runs in every state, on
     * a gateway that runs the intent background jobs.
     */
    @Scheduled(fixedDelayString = "${ws.gateway.intent.hold-sweep-interval-ms:30000}")
    public void sweep() {
        if (!properties.isBackgroundJobs()) {
            return;
        }
        try {
            Instant now = Instant.now();
            for (StoredHold h : store.expiredPending(now)) {
                if (store.expire(h.id(), "nobody answered in time", now)) {
                    expired(h, null);
                }
            }
        } catch (RuntimeException e) {
            log.warn("Intent hold sweep failed ({})", e.getClass().getSimpleName());
        }
    }

    /** The one caller that expired a hold: closes a "continue?" question and records it. */
    private void expired(StoredHold h, String correlationId) {
        if (h.kind() == HoldKind.BUDGET) {
            states.find(h.taskId()).ifPresent(state -> state.questionClosed(h.id()));
        }
        log.info("Intent hold [{}]: EXPIRED hold={} kind={} card={} task={} on '{}'", correlationId, h.id(), h.kind(),
                h.card(), h.taskId(), h.publicName());
        try {
            Map<String, Object> payload = new LinkedHashMap<>();
            payload.put("holdId", h.id().toString());
            payload.put("outcome", "EXPIRED");
            payload.put("kind", h.kind().name());
            payload.put("card", h.card().name());
            payload.put("taskId", h.taskId().toString());
            // Filed under the held step's own trace and correlation id, whoever noticed the expiry (the sweep, or a
            // later step of another trace), so the held step's trace shows how it ended (piece 13). Taken only from the
            // verified hold; an edited hold keeps the current ones.
            String traceId = null;
            String corr = correlationId;
            HoldEnvelope env = h.envelope();
            if (env == null) {
                try {
                    HoldCheck check = store.verify(h.id());
                    env = check != null && check.isValid() && check.hold() != null ? check.hold().envelope() : null;
                } catch (RuntimeException e) {
                    env = null; // still recorded, under the current trace
                }
            }
            if (env != null) {
                traceId = env.traceId();
                if (env.correlationId() != null) {
                    corr = env.correlationId();
                }
            }
            audit.auditIntentHold(AuditEventType.INTENT_HOLD_EXPIRED, h.tenant(), traceId, corr, null, null,
                    h.publicName(), null, null, null, null, payload, "Nobody approved this in time",
                    LocalDateTime.now(), null, RunStamp.NONE); // noticed by the sweep: no step, no run yet
        } catch (RuntimeException e) {
            log.warn("Intent hold: couldn't record the expiry of hold {} ({})", h.id(), e.getClass().getSimpleName());
        }
    }

    // ── Recording ────────────────────────────────────────────────────────────────────────────────────────

    private HoldOutcome recorded(HoldRequest q, HoldOutcome o) {
        record(q, o);
        return o;
    }

    private void record(HoldRequest q, HoldOutcome o) {
        if (o.result() == HoldOutcome.Result.OFF) {
            return;
        }
        safeRecord(q, o, kindOf(o));
    }

    private void safeRecord(HoldRequest q, HoldOutcome o, String kind) {
        try {
            Hop hop = q != null ? q.hop() : null;
            String publicName = hop != null ? hop.publicName() : null;
            String taskId = hop != null && hop.taskRef() != null ? hop.taskRef().id().toString() : null;
            log.info("Intent hold [{}]: {} hold={} kind={} task={} on '{}'", q != null ? q.correlationId() : null,
                    o.result(), o.holdId(), kind, taskId, publicName);
            AuditEventType type = switch (o.result()) {
                case HELD, BUDGET_ASKED -> AuditEventType.INTENT_HOLD_CREATED;
                case SAME -> AuditEventType.INTENT_HOLD_REUSED;
                default -> AuditEventType.INTENT_HOLD_REFUSED;
            };
            Map<String, Object> payload = new LinkedHashMap<>();
            payload.put("holdId", o.holdId() != null ? o.holdId().toString() : null);
            payload.put("outcome", o.result().name());
            payload.put("kind", kind);
            payload.put("taskId", taskId);
            int code = o.waiting() ? GatewayErrorCode.APPROVAL_REQUIRED.getCode() : GatewayErrorCode.PDP_DENIED.getCode();
            audit.auditIntentHold(type, q != null ? q.tenant() : null, hop != null ? hop.traceId() : null,
                    q != null ? q.correlationId() : null, q != null ? q.sessionId() : null,
                    q != null ? q.clientName() : null, publicName,
                    hop != null && hop.capabilityType() != null ? hop.capabilityType().name() : null,
                    hop != null ? hop.serverName() : null, q != null ? q.protocol() : null, code, payload,
                    o.detail(), LocalDateTime.now(), q != null ? q.seq() : null,
                    RunStamp.inState(hop != null ? hop.stepMode().mode().name() : null));
        } catch (RuntimeException e) {
            log.warn("Intent hold: couldn't record the outcome ({})", e.getClass().getSimpleName());
        }
    }

    /** The hold's kind when the outcome alone says it (a reused hold may be either; its id links to the row). */
    private static String kindOf(HoldOutcome o) {
        return switch (o.result()) {
            case HELD -> HoldKind.CALL.name();
            case BUDGET_ASKED, BUDGET_WAITING -> HoldKind.BUDGET.name();
            default -> null;
        };
    }
}
