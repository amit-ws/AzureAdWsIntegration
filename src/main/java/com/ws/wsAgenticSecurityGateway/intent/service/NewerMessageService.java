package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.audit.service.RunStamp;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredTask;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskEnvelope;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskState;
import com.ws.wsAgenticSecurityGateway.intent.run.RunStore;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.util.Comparator;
import java.util.List;
import java.util.UUID;

/**
 * Build order step 72: a newer message ends the old request. When a person's message in a conversation makes a new
 * request at a door, the same person's earlier requests in that conversation at that door end: their later steps are
 * refused, the steps that finished stand, their exact-action cards stay answerable until they expire, and their
 * open-ended cards (a "continue?" question, a value to add) close as no longer needed. A request whose message is older
 * than one already made in the conversation (read later, say because its first step came after the newer message's
 * first step) ends at once instead. Never queued: a queued step would run under a request the person replaced.
 *
 * <p>Basis: LangGraph's double-texting options (reject, enqueue, interrupt, rollback; this is interrupt, never enqueue)
 * and GitHub Actions concurrency, which cancels the older pending run.
 *
 * <p>Each end goes in the order every stop does: in memory first, so this gateway refuses the request's later steps at
 * once, then the store (sealed with the request's status, so it survives a restart and is checked at every door),
 * then the cards, then the record under the ended request's run, naming the newer request and its run.
 */
@Slf4j
@Service
public class NewerMessageService {

    /** How far back a conversation's requests are looked at: well past any request's life and its cards'. */
    static final Duration LOOK_BACK = Duration.ofHours(24);

    /** What a new request's message did. */
    public record Outcome(int ended, boolean endedItself) {
        static final Outcome NONE = new Outcome(0, false);
    }

    private final TaskStore tasks;
    private final TaskStateRegistry states;
    private final HoldService holds;
    private volatile RunStore runs;
    private volatile GatewayAuditService audit;

    public NewerMessageService(TaskStore tasks, TaskStateRegistry states, HoldService holds) {
        this.tasks = tasks;
        this.states = states;
        this.holds = holds;
    }

    @Autowired(required = false)
    public void setRunStore(RunStore runs) {
        this.runs = runs;
    }

    @Autowired(required = false)
    public void setAudit(GatewayAuditService audit) {
        this.audit = audit;
    }

    /**
     * A request was just stored for a person's message (build order step 72). With no conversation it changes nothing.
     * Never throws and never stops the new request from being used: a failure is logged and leaves the earlier
     * requests as they were.
     *
     * @param id     the new request
     * @param env    its sealed envelope, as stored
     * @param runId  its run, or null when it has none on record
     * @param mode   the state of the step that made it (ON or WATCH), for the records
     */
    public Outcome requestMade(UUID id, TaskEnvelope env, UUID runId, String mode, Instant now) {
        if (id == null || env == null || env.seal() == null || env.seal().conversation() == null || now == null) {
            return Outcome.NONE;
        }
        try {
            List<StoredTask> others = tasks.othersInConversation(id, env, now.minus(LOOK_BACK));
            // A message older than one already made in the conversation: this request ends now, by the newest.
            StoredTask newest = others.stream().filter(o -> TaskStore.earlier(env, o.envelope()))
                    .max(Comparator.comparing(NewerMessageService::sentAtOf)).orElse(null);
            if (newest != null) {
                UUID newestRun = runOf(env.tenant(), newest.id());
                boolean ended = end(id, env, runId, newest.id(), newestRun, mode, now);
                log.info("Newer message: request {} came from an older message than request {} in its "
                        + "conversation, so it ended at once", id, newest.id());
                return new Outcome(0, ended);
            }
            int ended = 0;
            for (StoredTask o : others) {
                TaskEnvelope e = o.envelope();
                if (!TaskStore.earlier(e, env) || !TaskStore.ACTIVE.equals(o.status())
                        || now.getEpochSecond() >= e.exp()) {
                    continue; // not earlier (or the same moment), already ended, or past its time
                }
                if (end(o.id(), e, runOf(env.tenant(), o.id()), id, runId, mode, now)) {
                    ended++;
                }
            }
            if (ended > 0) {
                log.info("Newer message: request {} ended {} earlier request(s) in its conversation", id, ended);
            }
            return new Outcome(ended, false);
        } catch (RuntimeException e) {
            log.warn("Newer message: couldn't end the earlier requests of request {}'s conversation ({})", id,
                    e.getClass().getSimpleName());
            return Outcome.NONE;
        }
    }

    /** When a request's message came: as the door said, else when the request was made (milliseconds). */
    private static long sentAtOf(StoredTask t) {
        TaskEnvelope e = t.envelope();
        return e.seal() != null && e.seal().sentAt() != null ? e.seal().sentAt() : e.iat() * 1000L;
    }

    /**
     * Ends one request, in the order of every stop: in memory, the store, its open-ended cards, the record. True when
     * this call ended it in the store.
     */
    private boolean end(UUID taskId, TaskEnvelope env, UUID runId, UUID newerId, UUID newerRunId, String mode,
                        Instant now) {
        TaskState state = states.find(taskId).orElse(null);
        if (state != null) {
            state.markSuperseded();
        }
        boolean stored;
        boolean failed = false;
        try {
            stored = tasks.supersede(taskId, now);
        } catch (RuntimeException e) {
            stored = false;
            failed = true;
            log.warn("Newer message: request {} is ended in this gateway, but the end couldn't be saved ({})", taskId,
                    e.getClass().getSimpleName());
        }
        if (stored || failed) {
            holds.requestSuperseded(taskId, state, runId, env.tenant(), now);
        }
        if (stored) {
            GatewayAuditService a = audit;
            if (a != null) {
                try {
                    a.auditIntentTaskSuperseded(env.tenant(), taskId, newerId, newerRunId, new RunStamp(runId, mode),
                            LocalDateTime.now());
                } catch (RuntimeException e) {
                    log.warn("Newer message: couldn't record the end of request {} ({})", taskId,
                            e.getClass().getSimpleName());
                }
            }
        }
        return stored;
    }

    private UUID runOf(String tenant, UUID taskId) {
        RunStore r = runs;
        if (r == null) {
            return null;
        }
        try {
            return r.runIdForTask(tenant, taskId).orElse(null);
        } catch (RuntimeException e) {
            return null;
        }
    }
}
