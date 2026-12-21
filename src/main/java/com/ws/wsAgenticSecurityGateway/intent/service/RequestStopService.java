package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditStatus;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.audit.service.RunStamp;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentModeSource;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredTask;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskEnvelope;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskState;
import com.ws.wsAgenticSecurityGateway.intent.model.TurnWords;
import com.ws.wsAgenticSecurityGateway.intent.run.RunStore;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

/**
 * The person's Stop on a running request (M1): from the request box, or from the console while the turn runs. Every
 * stop does the same things in the same order as the card Stop and the limits: the request's in-memory stop first, so
 * every later decision refuses it at once; then the stored stop; then its waiting cards and its "continue?" question
 * are withdrawn; then the stop is recorded. A store failure keeps the in-memory stop and still withdraws the cards,
 * and the person is told to press Stop again.
 *
 * <p>A Stop can arrive before the turn's request exists, while the person's words are still being read. It is kept
 * as a pending Stop ({@link PendingTurnStops}) before the request is looked up, and the front door applies it as soon
 * as it makes or finds the request, so a Stop is never lost between the two.
 *
 * <p>The reply says what is true in the tenant's state at that moment: with task checks on, nothing more runs for
 * the request; otherwise nothing new starts, but work already handed to other agents may still finish. The reply is
 * the same whether or not the turn exists, so it never tells anyone whether another person's turn does.
 */
@Slf4j
@Service
public class RequestStopService {

    static final String STOPPED_ON = ApprovalService.STOPPED_NOW;
    static final String STOPPED_NOT_ON = "Stopped. The assistant won't start anything new for this message, but task "
            + "checks are off right now, so work it already handed to other agents may still finish.";
    static final String NOT_SAVED = "Stopped for now, but it couldn't be saved. Press Stop again.";
    static final String NOT_FOUND = "This request wasn't found.";
    /** The reason kept on each card the person's Stop withdrew, as for the card Stop. */
    /** What each card the person's Stop withdrew keeps (step 23: the plain name; older cards kept a sentence). */
    static final String CARD_REASON = StopCause.PERSON.cardReason(null);

    // Build order step 13: a gateway admin ends a request.
    static final String ENDED_ON = "Ended. Nothing more runs for this request, and its waiting approvals were "
            + "withdrawn.";
    static final String ENDED_NOT_ON = "Ended. Nothing new starts for this request, but task checks are off right now, "
            + "so work it already handed to other agents may still finish.";
    static final String ALREADY_STOPPED = "This request had already stopped.";
    static final String ALREADY_ENDED = "This request had already ended: its time ran out.";
    /** Build order step 72: a request the person's newer message already ended; a card of it may still wait. */
    static final String ALREADY_ENDED_NEWER = "This request had already ended: the person sent a newer message. A card "
            + "of it that still waits can be withdrawn on its own.";
    static final String END_NOT_SAVED = "Ended in this gateway for now, but it couldn't be saved. Press End again.";
    /** What each card an admin's End withdrew keeps: the plain name. */
    static final String ADMIN_CARD_REASON = StopCause.ADMIN.cardReason(null);
    /** The longest reason an admin may give for ending a request or withdrawing a card (step 13). */
    public static final int MAX_ADMIN_REASON = 500;

    /**
     * The reason an admin gave, as it is kept: a string with its control characters and runs of spaces made single
     * spaces, trimmed; null when it isn't a string, is empty, or is longer than {@link #MAX_ADMIN_REASON}.
     */
    public static String adminReason(Object given) {
        if (!(given instanceof String text)) {
            return null;
        }
        String clean = text.replaceAll("[\\p{Cntrl}\\s]+", " ").trim();
        return clean.isEmpty() || clean.length() > MAX_ADMIN_REASON ? null : clean;
    }

    /**
     * Who stopped a request, and how that is kept: the stored stop code, what each withdrawn card keeps, and for an
     * admin's End the admin's recorded name and the reason they gave (step 13).
     */
    record Stopper(String code, String cardReason, String by, String reason) {
        static final Stopper PERSON = new Stopper(TaskStore.STOP_PERSON, CARD_REASON, null, null);

        static Stopper admin(String by, String reason) {
            return new Stopper(TaskStore.STOP_ADMIN, ADMIN_CARD_REASON, by, reason);
        }

        boolean isAdmin() {
            return TaskStore.STOP_ADMIN.equals(code);
        }
    }

    private final TaskStore tasks;
    private final TaskStateRegistry states;
    private final HoldService holds;
    private final PendingTurnStops pending;
    private final GatewayAuditService audit;
    private final IntentProperties properties;

    private volatile IntentModeSource modes;
    private volatile RunStore runs;

    public RequestStopService(TaskStore tasks, TaskStateRegistry states, HoldService holds, PendingTurnStops pending,
                              GatewayAuditService audit, IntentProperties properties) {
        this.tasks = tasks;
        this.states = states;
        this.holds = holds;
        this.pending = pending;
        this.audit = audit;
        this.properties = properties;
    }

    @Autowired(required = false)
    public void setIntentModeSource(IntentModeSource modes) {
        this.modes = modes;
    }

    /** Where runs are kept (M0b): the stop's record names its request's run. Absent in unit tests. */
    @Autowired(required = false)
    public void setRunStore(RunStore runs) {
        this.runs = runs;
    }

    /** How one stop went: whether this call stopped the request, and whether the stored stop was written. */
    record Outcome(boolean stoppedNow, boolean saved) {
    }

    /**
     * Stops the person's own request for one console turn. Safe to repeat. 404 only for a turn id the console can't
     * have made; 503 when the Stop couldn't be kept or saved; otherwise 200 with the reply for the tenant's state.
     */
    public ApprovalService.Reply stopOwnTurn(ApprovalGuard.Person p, String turnId, Instant now) {
        if (!TurnWords.validTurnId(turnId)) {
            return ApprovalService.error(404, NOT_FOUND);
        }
        // The turn is the person's at the door of the app they signed in to (build order step 44): the console by default.
        String door = p.client() != null ? p.client() : properties.getFrontDoorAzp();
        PendingTurnStops.Key key = new PendingTurnStops.Key(p.tenant(), p.sub(), p.iss(), door, turnId);
        // Kept before the look-up, so a request the front door makes meanwhile is stopped by it (it looks after making).
        boolean kept = pending.add(key, now);
        Optional<StoredTask> found = findOwn(key);
        if (found.isEmpty()) {
            if (!kept) {
                return ApprovalService.error(503, ApprovalService.BUSY, false, true);
            }
            log.info("Intent stop: turn {} has no request yet; the Stop is kept for it", turnId);
            return stopped(p.tenant(), door);
        }
        pending.forget(key);
        Outcome o = stop(found.get(), now);
        if (!o.saved() && TaskStore.ACTIVE.equals(found.get().status())) {
            return ApprovalService.error(503, NOT_SAVED, false, true);
        }
        return stopped(p.tenant(), door);
    }

    /**
     * The front door's part (M1): once it has made or found the turn's request, it applies a Stop the person pressed
     * before the request existed. Returns true when there was one. Never throws.
     */
    public boolean applyPending(PendingTurnStops.Key key, Instant now) {
        try {
            if (!pending.take(key, now)) {
                return false;
            }
            Optional<StoredTask> found = findOwn(key);
            if (found.isEmpty()) {
                log.warn("Intent stop: a Stop was kept for turn {}, but its request couldn't be read back; the front "
                        + "door sends the Stop again when the turn ends", key.turnId());
                return true;
            }
            stop(found.get(), now);
            log.info("Intent stop: the Stop pressed before turn {} had a request was applied to it", key.turnId());
            return true;
        } catch (RuntimeException e) {
            log.warn("Intent stop: a kept Stop couldn't be applied ({})", e.getClass().getSimpleName());
            return false;
        }
    }

    /**
     * A gateway admin ends a request in their own tenant (build order step 13): the same stop in the same order as the
     * person's Stop (in memory, stored, its waiting cards withdrawn, recorded), kept as ended by an administrator, with
     * the admin's name and reason in its record. Safe to repeat: a request that already stopped or ran out of time says
     * so. 404 for a request that isn't in the admin's tenant; 503 when the stop couldn't be saved.
     */
    public ApprovalService.Reply endForAdmin(String tenant, UUID taskId, String by, String reason, Instant now) {
        Optional<StoredTask> found = taskId == null ? Optional.empty() : tasks.findInTenant(tenant, taskId);
        if (found.isEmpty()) {
            return ApprovalService.error(404, NOT_FOUND);
        }
        StoredTask t = found.get();
        if (t.superseded()) {
            return reply("already-ended", ALREADY_ENDED_NEWER);
        }
        if (!TaskStore.ACTIVE.equals(t.status())) {
            return reply("already-stopped", ALREADY_STOPPED);
        }
        if (t.envelope() == null || !now.isBefore(Instant.ofEpochSecond(t.envelope().exp()))) {
            return reply("already-ended", ALREADY_ENDED);
        }
        Outcome o = stop(t, now, Stopper.admin(by, reason));
        if (!o.saved()) {
            return ApprovalService.error(503, END_NOT_SAVED, false, true);
        }
        // Whether the request's steps were being checked: its door's setting, else the tenant's (build order step 44).
        String door = t.envelope().owner() != null ? t.envelope().owner().azp() : null;
        return reply("ended", checksOn(tenant, door) ? ENDED_ON : ENDED_NOT_ON);
    }

    private static ApprovalService.Reply reply(String outcome, String message) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("outcome", outcome);
        body.put("message", message);
        return new ApprovalService.Reply(200, body, null);
    }

    /** Records a Stop the person check refused, when the token itself verified (so the refusal is someone's). */
    public void recordRefusedSignIn(ApprovalGuard.Refusal refusal, String turnId) {
        if (refusal == null || refusal.seen() == null) {
            return;
        }
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("turnId", TurnWords.validTurnId(turnId) ? turnId : null);
        payload.put("answer", "STOP_REQUEST");
        payload.put("why", refusal.why());
        ApprovalGuard.Person seen = refusal.seen();
        try {
            audit.auditIntentApproval(AuditEventType.INTENT_HOLD_ANSWER_REFUSED, AuditStatus.DENIED, seen.tenant(),
                    null, null, seen.username(), seen.sub(), null, null, payload, refusal.message(),
                    LocalDateTime.now(), RunStamp.NONE);
        } catch (RuntimeException e) {
            log.warn("Intent stop: couldn't record a refused Stop ({})", e.getClass().getSimpleName());
        }
    }

    // ── The stop itself ─────────────────────────────────────────────────────────────────────────────────

    /** Stops one request in the shared order: in memory, stored, cards, record ({@link #recordsTheStop}). */
    Outcome stop(StoredTask t, Instant now) {
        return stop(t, now, Stopper.PERSON);
    }

    /** The shared stop, for the person's Stop or an admin's End (step 13). */
    Outcome stop(StoredTask t, Instant now, Stopper by) {
        UUID taskId = t.id();
        TaskEnvelope env = t.envelope();
        // A running request gets in-memory state if this gateway has none yet (after a restart), so the stop holds here
        // even if the store can't be written; an ended request gets none.
        TaskState state = env != null && TaskStore.ACTIVE.equals(t.status())
                ? states.get(taskId, Instant.ofEpochSecond(env.exp()))
                : states.find(taskId).orElse(null);
        boolean first = state != null && state.markStopped(by.code());
        boolean stored = false;
        boolean saved;
        try {
            stored = tasks.stop(taskId, by.code(), now);
            saved = true;
        } catch (RuntimeException e) {
            saved = false;
            log.warn("Intent stop: request {} is stopped in this gateway, but the stop couldn't be saved ({}); its "
                    + "later steps here are refused", taskId, e.getClass().getSimpleName());
        }
        holds.taskStopped(taskId, state, by.code(), by.cardReason(), now);
        boolean stoppedNow = recordsTheStop(TaskStore.ACTIVE.equals(t.status()), first, saved, stored, state,
                by.code());
        if (stoppedNow) {
            String tenant = env != null ? env.tenant() : null;
            try {
                RunStamp run = new RunStamp(runOf(tenant, taskId), null);
                if (by.isAdmin()) {
                    audit.auditIntentTaskEndedByAdmin(tenant, taskId, run, LocalDateTime.now(), by.by(), by.reason());
                } else {
                    audit.auditIntentTaskStopped(tenant, taskId, by.code(), null, run, LocalDateTime.now());
                }
            } catch (RuntimeException e) {
                log.warn("Intent stop: couldn't record the stopped request ({})", e.getClass().getSimpleName());
            }
        }
        log.info("Intent stop: request {} stopped by {}{}", taskId, by.isAdmin() ? "an administrator" : "the person",
                stoppedNow ? "" : " (already stopped)");
        return new Outcome(stoppedNow, saved);
    }

    /**
     * Whether a person's Stop writes the stopped record, so each stop is recorded once (M1). Never for a request the
     * store already showed stopped or ended (recorded when that happened). When the store was written: only if this
     * call stopped the stored request (a second gateway, or a repeat, finds it already stopped), and not when the
     * person's own earlier Stop already set the in-memory stop and was recorded then (pressed again after "it couldn't
     * be saved"). When the store couldn't be written: only if this call set the in-memory stop.
     *
     * @param wasActive whether the store showed the request running when it was read for this Stop
     */
    static boolean recordsTheStop(boolean wasActive, boolean first, boolean saved, boolean stored, TaskState state) {
        return recordsTheStop(wasActive, first, saved, stored, state, TaskStore.STOP_PERSON);
    }

    /** The same rule for any stopper (step 13): "the person's own earlier Stop" reads as this stopper's own. */
    static boolean recordsTheStop(boolean wasActive, boolean first, boolean saved, boolean stored, TaskState state,
                                  String code) {
        if (!wasActive) {
            return false;
        }
        if (!saved) {
            return first;
        }
        return stored && (first || state == null || !code.equals(state.stopCode()));
    }

    private Optional<StoredTask> findOwn(PendingTurnStops.Key key) {
        return tasks.findOwnTurn(key.tenant(), key.sub(), key.idp(), key.azp(), key.turnId());
    }

    private ApprovalService.Reply stopped(String tenant, String door) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("outcome", "stopped");
        body.put("message", checksOn(tenant, door) ? STOPPED_ON : STOPPED_NOT_ON);
        return new ApprovalService.Reply(200, body, null);
    }

    /**
     * Whether task checks are on right now for a door's requests: the door's own setting, else the tenant's (build
     * order step 44); when the state can't be read, assume on (fail safe).
     */
    private boolean checksOn(String tenant, String door) {
        IntentModeSource source = modes;
        if (source == null) {
            return true;
        }
        try {
            IntentMode mode = source.modeFor(tenant, door).mode();
            return mode == null || mode.enforces();
        } catch (RuntimeException e) {
            log.warn("Intent stop: the intent state couldn't be read ({})", e.getClass().getSimpleName());
            return true;
        }
    }

    private UUID runOf(String tenant, UUID taskId) {
        RunStore r = runs;
        if (r == null || tenant == null) {
            return null;
        }
        try {
            return r.runIdForTask(tenant, taskId).orElse(null);
        } catch (RuntimeException e) {
            log.warn("Intent stop: couldn't read the run of request {} ({})", taskId, e.getClass().getSimpleName());
            return null;
        }
    }
}
