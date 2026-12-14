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
        PendingTurnStops.Key key = new PendingTurnStops.Key(p.tenant(), p.sub(), p.iss(),
                properties.getFrontDoorAzp(), turnId);
        // Kept before the look-up, so a request the front door makes meanwhile is stopped by it (it looks after making).
        boolean kept = pending.add(key, now);
        Optional<StoredTask> found = findOwn(key);
        if (found.isEmpty()) {
            if (!kept) {
                return ApprovalService.error(503, ApprovalService.BUSY, false, true);
            }
            log.info("Intent stop: turn {} has no request yet; the Stop is kept for it", turnId);
            return stopped(p.tenant());
        }
        pending.forget(key);
        Outcome o = stop(found.get(), now);
        if (!o.saved() && TaskStore.ACTIVE.equals(found.get().status())) {
            return ApprovalService.error(503, NOT_SAVED, false, true);
        }
        return stopped(p.tenant());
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
        UUID taskId = t.id();
        TaskEnvelope env = t.envelope();
        // A running request gets in-memory state if this gateway has none yet (after a restart), so the stop holds here
        // even if the store can't be written; an ended request gets none.
        TaskState state = env != null && TaskStore.ACTIVE.equals(t.status())
                ? states.get(taskId, Instant.ofEpochSecond(env.exp()))
                : states.find(taskId).orElse(null);
        boolean first = state != null && state.markStopped(TaskStore.STOP_PERSON);
        boolean stored = false;
        boolean saved;
        try {
            stored = tasks.stop(taskId, TaskStore.STOP_PERSON, now);
            saved = true;
        } catch (RuntimeException e) {
            saved = false;
            log.warn("Intent stop: request {} is stopped in this gateway, but the stop couldn't be saved ({}); its "
                    + "later steps here are refused", taskId, e.getClass().getSimpleName());
        }
        holds.taskStopped(taskId, state, TaskStore.STOP_PERSON, CARD_REASON, now);
        boolean stoppedNow = recordsTheStop(TaskStore.ACTIVE.equals(t.status()), first, saved, stored, state);
        if (stoppedNow) {
            String tenant = env != null ? env.tenant() : null;
            try {
                audit.auditIntentTaskStopped(tenant, taskId, TaskStore.STOP_PERSON, null, new RunStamp(runOf(tenant, taskId),
                        null), LocalDateTime.now());
            } catch (RuntimeException e) {
                log.warn("Intent stop: couldn't record the stopped request ({})", e.getClass().getSimpleName());
            }
        }
        log.info("Intent stop: request {} stopped by the person{}", taskId, stoppedNow ? "" : " (already stopped)");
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
        if (!wasActive) {
            return false;
        }
        if (!saved) {
            return first;
        }
        return stored && (first || state == null || !TaskStore.STOP_PERSON.equals(state.stopCode()));
    }

    private Optional<StoredTask> findOwn(PendingTurnStops.Key key) {
        return tasks.findOwnTurn(key.tenant(), key.sub(), key.idp(), key.azp(), key.turnId());
    }

    private ApprovalService.Reply stopped(String tenant) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("outcome", "stopped");
        body.put("message", checksOn(tenant) ? STOPPED_ON : STOPPED_NOT_ON);
        return new ApprovalService.Reply(200, body, null);
    }

    /** Whether the tenant's task checks are on right now; when the state can't be read, assume on (fail safe). */
    private boolean checksOn(String tenant) {
        IntentModeSource source = modes;
        if (source == null) {
            return true;
        }
        try {
            IntentMode mode = source.modeFor(tenant).mode();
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
