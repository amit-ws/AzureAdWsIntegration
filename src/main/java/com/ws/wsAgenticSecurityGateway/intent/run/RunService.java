package com.ws.wsAgenticSecurityGateway.intent.run;

import com.ws.wsAgenticSecurityGateway.audit.service.AuditGapTracker;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.audit.service.RunStamp;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.capture.ReaderCauses;
import com.ws.wsAgenticSecurityGateway.intent.door.DoorRegistry;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredHold;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskState;
import com.ws.wsAgenticSecurityGateway.intent.model.TurnWords;
import com.ws.wsAgenticSecurityGateway.intent.service.HoldService;
import com.ws.wsAgenticSecurityGateway.intent.service.TaskStateRegistry;
import com.ws.wsAgenticSecurityGateway.intent.service.TaskStore;
import com.ws.wsAgenticSecurityGateway.orchestration.model.Hop;
import com.ws.wsAgenticSecurityGateway.orchestration.model.RequestAttributeKeys;
import com.ws.wsAgenticSecurityGateway.orchestration.model.RequestAttributes;
import com.ws.wsAgenticSecurityGateway.security.StsJwtDecoder;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Predicate;
import java.util.regex.Pattern;

/**
 * Runs (M0b): which person's request each step belongs to, from its first step to its last, across agents. Every step
 * gets its run when it starts, in every intent state, so the records of one request can be read together.
 *
 * <ul>
 *   <li>A step on a token the gateway issued carries its run in the token ({@code run_id}): it joins that run, when the
 *       token was issued for the step's tenant.</li>
 *   <li>The console's own call for a person's message (the front door) names its turn: the run is that turn, keyed
 *       like the turn's task, so a message's run and its task can't disagree.</li>
 *   <li>Any other call gets a run of its own, one per caller and trace.</li>
 * </ul>
 *
 * <p>It also keeps the Off mark: a run that took a step while task checks were off can't go on once they are on
 * (its task is stopped and its waiting cards withdrawn), because nothing checked the steps it took meanwhile. The mark
 * is kept in memory first, so it can't be lost to a slow database; a write that fails is retried every few seconds.
 *
 * <p>Runs are cached (at most {@value #MAX_CACHED}, dropped after {@link #IDLE} unused), and a run's activity time is
 * written at most every {@link #TOUCH_EVERY}. Nothing here ever throws into a step.
 */
@Slf4j
@Service
public class RunService {

    static final int MAX_CACHED = 10_000;
    static final Duration IDLE = Duration.ofMinutes(15);
    static final Duration TOUCH_EVERY = Duration.ofSeconds(30);
    static final int MAX_PENDING = 10_000;
    /** How long an Off mark the store won't take is retried before it is given up (and noted as a gap in the records). */
    static final Duration PENDING_MAX_AGE = Duration.ofHours(24);
    /** Retries that keep failing are logged together, at most this often, so an outage doesn't flood the log. */
    static final Duration RETRY_LOG_EVERY = Duration.ofMinutes(1);
    static final int MAX_USERNAME = 256;
    static final String RUN_ID_CLAIM = "run_id";
    static final String TENANT_CLAIM = "ws_tenant";
    /** Turn ids can't hold a space, so a run keyed by its trace never shares a key with a console turn. */
    static final String TRACE_KEY = "trace ";
    private static final Pattern PLAIN_TRACE = Pattern.compile("[A-Za-z0-9._:-]{1,100}");

    /** What linking a request's task to its run found. */
    public enum TaskLink {
        /** The task is the run's task: the step goes on. */
        LINKED,
        /** The run already took a step while task checks were off: the task was stopped and can't be used. */
        OFF_SEEN,
        /** The link couldn't be read or written: the step can't use the task. */
        FAILED,
        /** The step has no run (none could be made, or runs aren't kept here): the step goes on as before runs. */
        NO_RUN
    }

    private final RunStore store;
    private final IntentProperties properties;
    private final StsJwtDecoder sts;
    private final TaskStateRegistry states;
    private volatile AuditGapTracker gaps;
    private volatile HoldService holds;
    private volatile GatewayAuditService audit;
    /** The doors (build order step 44): which apps' sign-ins may carry the person's words. */
    private volatile DoorRegistry doors;

    private final Object lock = new Object();
    /** A keyed run's id, by its key (console turn or trace). */
    private final LinkedHashMap<RunKey, UUID> byKey = lru();
    /** What this gateway knows about a run, by its id. */
    private final LinkedHashMap<UUID, Cached> byId = lru();
    /** Runs this gateway already noted a no-request reason for (bounded; the store keeps the first note). */
    private final LinkedHashMap<UUID, Boolean> noTaskNoted = lru();
    /** Runs this gateway marked with an Off step (bounded; the store keeps the mark for good). */
    private final LinkedHashMap<UUID, Boolean> offSeen = lru();
    /** Off marks not yet written to the store, retried every few seconds (oldest first). */
    private final LinkedHashMap<UUID, Pending> pending = new LinkedHashMap<>();
    /** When the retries last logged that marks still couldn't be saved. */
    private volatile Instant retryLoggedAt;

    public RunService(RunStore store, IntentProperties properties, StsJwtDecoder sts, TaskStateRegistry states) {
        this.store = store;
        this.properties = properties;
        this.sts = sts;
        this.states = states;
    }

    @Autowired(required = false)
    public void setAuditGapTracker(AuditGapTracker gaps) {
        this.gaps = gaps;
    }

    @Autowired(required = false)
    public void setHoldService(HoldService holds) {
        this.holds = holds;
    }

    @Autowired(required = false)
    public void setAuditService(GatewayAuditService audit) {
        this.audit = audit;
    }

    @Autowired(required = false)
    public void setDoorRegistry(DoorRegistry doors) {
        this.doors = doors;
    }

    /** Whether an app's sign-in may carry the person's words in this tenant: a door that takes them. */
    private boolean wordsDoor(String tenant, String azp) {
        DoorRegistry d = doors;
        return d != null ? d.takesWords(tenant, azp) : azp != null && azp.equals(properties.getFrontDoorAzp());
    }

    // ── Finding a step's run ─────────────────────────────────────────────────────────────────────────────

    /**
     * Finds or starts the run of a step that just started, and sets it on the step. A step with no tenant has no run.
     * When the run can't be read or saved, the step has none and is marked so (in On the step is then refused, because
     * the gateway can't tell whether its request took a step while task checks were off). Never throws.
     */
    public RunRef resolve(Hop hop, String tenant, Instant now) {
        if (hop == null || tenant == null || tenant.isBlank() || "unknown".equals(tenant)) {
            return RunRef.NONE;
        }
        try {
            return find(hop, tenant, now);
        } catch (RuntimeException e) {
            return failed(hop, tenant, now, e);
        }
    }

    private RunRef find(Hop hop, String tenant, Instant now) {
        RequestAttributes attrs = hop.requestContext() != null ? hop.requestContext().attributes() : null;
        Map<?, ?> raw = attrs != null && attrs.get(RequestAttributeKeys.RAW_JWT_CLAIMS) instanceof Map<?, ?> m
                ? m : null;
        String iss = attrs != null ? str(attrs.get(RequestAttributeKeys.IDP_ISSUER)) : null;
        boolean gatewayToken = iss != null && sts != null && sts.handles(iss);

        // 1 and 2: a run carried in a token the gateway issued, for this tenant only.
        if (gatewayToken && raw != null && raw.get(RUN_ID_CLAIM) != null) {
            UUID carried = uuid(raw.get(RUN_ID_CLAIM));
            if (carried != null && tenant.equals(raw.get(TENANT_CLAIM))) {
                return carried(hop, carried, tenant, now);
            }
            log.warn("Run: the gateway's token on '{}' names a run {}; the step gets a run of its own",
                    hop.publicName(), carried == null ? "that isn't well-formed" : "of another tenant");
        }

        // 3, 4 and 5: a run keyed by the console's turn, or by the caller and trace.
        String sub = attrs != null ? str(attrs.get(RequestAttributeKeys.JWT_SUBJECT)) : null;
        String azp = raw != null ? str(raw.get("azp")) : null;
        String turnId = attrs != null ? str(attrs.get(RequestAttributeKeys.TURN_ID)) : null;
        boolean frontDoor = !gatewayToken && attrs != null
                && FrontDoorTokens.whyNotToken(attrs, (Predicate<String>) a -> wordsDoor(tenant, a),
                sts != null ? sts::handles : null) == null;
        RunOrigin origin;
        String key;
        if (frontDoor && TurnWords.validTurnId(turnId)) {
            origin = RunOrigin.CONSOLE;
            key = turnId;
        } else {
            origin = RunOrigin.GATEWAY;
            key = traceKey(hop.traceId());
        }
        String username = attrs != null ? str(attrs.get(RequestAttributeKeys.USER_IDENTITY)) : null;
        // Build order step 72: a console turn's conversation, to group a conversation's runs.
        String conversation = origin == RunOrigin.CONSOLE && attrs != null
                && TurnWords.validConversationId(str(attrs.get(RequestAttributeKeys.CONVERSATION_ID)))
                ? str(attrs.get(RequestAttributeKeys.CONVERSATION_ID)) : null;
        return keyed(hop, new RunKey(tenant, nz(sub), nz(azp), key), origin, cut(username, MAX_USERNAME),
                hop.stepMode().mode().name(), conversation, now);
    }

    private RunRef keyed(Hop hop, RunKey key, RunOrigin origin, String username, String mode, String conversation,
                         Instant now) {
        UUID cachedId;
        Cached c;
        synchronized (lock) {
            cachedId = byKey.get(key);
            c = cachedId != null ? live(cachedId, key.tenant(), now) : null;
        }
        if (c != null) {
            maybeTouch(cachedId, c, now);
            return set(hop, cachedId, origin, c);
        }
        RunStore.RunRow row;
        try {
            row = store.findOrCreate(key, origin, username, mode, conversation, now);
        } catch (RuntimeException e) {
            return failed(hop, key.tenant(), now, e);
        }
        Cached fresh = new Cached(key.tenant(), row.taskId(), row.offSeen(), now, now);
        fresh.finishTaskId = row.finishTaskId();
        synchronized (lock) {
            byKey.put(key, row.id());
            byId.put(row.id(), fresh);
        }
        return set(hop, row.id(), origin, fresh);
    }

    private RunRef carried(Hop hop, UUID id, String tenant, Instant now) {
        Cached c;
        synchronized (lock) {
            c = live(id, tenant, now);
        }
        if (c == null) {
            c = new Cached(tenant, null, false, null, now);
            touch(id, c, now);
            synchronized (lock) {
                byId.put(id, c);
            }
        } else {
            maybeTouch(id, c, now);
        }
        return set(hop, id, RunOrigin.CARRIED, c);
    }

    private RunRef set(Hop hop, UUID id, RunOrigin origin, Cached c) {
        boolean off = c.offSeenInStore || offSeenHere(id);
        hop.setRun(id, origin);
        if (off) {
            hop.markRunOffSeen();
        }
        return new RunRef(id, origin, off);
    }

    private RunRef failed(Hop hop, String tenant, Instant now, RuntimeException e) {
        hop.markRunFailed();
        AuditGapTracker g = gaps;
        if (g != null) {
            g.noteDropped(AuditGapTracker.Reason.RUN_SAVE_FAILED, tenant, now);
        }
        log.warn("Run: couldn't find or save the run of '{}' ({}); {}", hop.publicName(), e.getClass().getSimpleName(),
                hop.stepMode().mode().enforces() ? "the step is refused" : "the step goes on without a run");
        return RunRef.NONE;
    }

    /** A cached run still in use, in this tenant; drops it when idle too long. Call under the lock. */
    private Cached live(UUID id, String tenant, Instant now) {
        Cached c = byId.get(id);
        if (c == null) {
            return null;
        }
        if (!c.tenant.equals(tenant) || Duration.between(c.usedAt, now).compareTo(IDLE) > 0) {
            if (c.tenant.equals(tenant)) {
                byId.remove(id);
            }
            return null;
        }
        c.usedAt = now;
        return c;
    }

    private void maybeTouch(UUID id, Cached c, Instant now) {
        Instant last = c.touchedAt;
        if (last != null && Duration.between(last, now).compareTo(TOUCH_EVERY) < 0) {
            return;
        }
        touch(id, c, now);
    }

    /** Notes activity on the run and reads its Off mark and task back. A failed write keeps the run. */
    private void touch(UUID id, Cached c, Instant now) {
        c.touchedAt = now; // first, so parallel steps don't all write
        try {
            Optional<RunStore.RunRow> row = store.touch(id, c.tenant, now);
            if (row.isPresent()) {
                c.offSeenInStore = c.offSeenInStore || row.get().offSeen();
                if (row.get().taskId() != null) {
                    c.taskId = row.get().taskId();
                }
                if (row.get().finishTaskId() != null) {
                    c.finishTaskId = row.get().finishTaskId();
                }
            } else {
                log.warn("Run {} named in the gateway's token isn't stored for its tenant; the step keeps it", id);
            }
        } catch (RuntimeException e) {
            log.warn("Run {}: couldn't note its activity ({}); the step keeps its run", id,
                    e.getClass().getSimpleName());
        }
    }

    // ── The Off mark ─────────────────────────────────────────────────────────────────────────────────────

    /**
     * A step of this run ran while task checks were off (called for every Off step; acts once per run). In memory
     * first: the run is marked and its task's state stopped. Then the store: the run's mark is written, its task stopped
     * and its waiting cards withdrawn, each recorded. When the store can't be written, the mark is kept and retried every
     * few seconds. The Off step itself is never refused. Never throws.
     */
    public void noteOffStep(Hop hop, Instant at) {
        try {
            UUID id = hop != null ? hop.runId() : null;
            String tenant = hop != null ? hop.stepMode().tenant() : null;
            if (id == null || tenant == null || tenant.isBlank()) {
                return;
            }
            boolean first;
            Cached c;
            synchronized (lock) {
                first = offSeen.put(id, Boolean.TRUE) == null && !pending.containsKey(id);
                c = byId.get(id);
            }
            if (!first) {
                return;
            }
            if (c != null && c.taskId != null) {
                states.find(c.taskId).ifPresent(s -> s.markStopped(TaskStore.STOP_INTENT_OFF));
            }
            if (c != null && c.finishTaskId != null) {
                // The request the run's turn finishes (build order step 71) can't go on either.
                states.find(c.finishTaskId).ifPresent(s -> s.markStopped(TaskStore.STOP_INTENT_OFF));
            }
            writeOffMark(id, tenant, at, hop.stepMode().mode().name());
        } catch (RuntimeException e) {
            log.warn("Run: couldn't note a step that ran with task checks off ({})", e.getClass().getSimpleName());
        }
    }

    /** Writes the Off mark, or keeps it for a retry when the store can't be written. */
    private void writeOffMark(UUID id, String tenant, Instant at, String mode) {
        RuntimeException failure = saveOffMark(id, tenant, at, mode);
        if (failure != null) {
            keepForRetry(id, tenant, at, mode);
            log.warn("Run {}: couldn't save that it ran a step with task checks off ({}); kept, retried shortly", id,
                    failure.getClass().getSimpleName());
        }
    }

    /** Saves the Off mark and acts on it (the task stopped, its cards withdrawn). The store's failure, or null. */
    private RuntimeException saveOffMark(UUID id, String tenant, Instant at, String mode) {
        RunStore.OffMark mark;
        try {
            mark = store.markOffStep(id, tenant, at);
        } catch (RuntimeException e) {
            return e;
        }
        Cached c;
        synchronized (lock) {
            pending.remove(id);
            c = byId.get(id);
        }
        if (!mark.found()) {
            log.warn("Run {} wasn't found while saving that it ran a step with task checks off", id);
            return null;
        }
        if (c != null) {
            c.offSeenInStore = true;
            if (mark.taskId() != null && c.taskId == null && !mark.taskId().equals(c.finishTaskId)) {
                c.taskId = mark.taskId();
            }
        }
        if (mark.firstMark()) {
            log.info("Run {} ran a step with task checks off; its request can't go on once they are on", id);
        }
        if (mark.taskId() != null) {
            stoppedForOff(mark.taskId(), id, tenant, mark.stoppedTask(), at, mode);
        }
        return null;
    }

    private void keepForRetry(UUID id, String tenant, Instant at, String mode) {
        synchronized (lock) {
            if (pending.containsKey(id)) {
                return;
            }
            if (pending.size() >= MAX_PENDING) {
                log.error("Run {}: too many unsaved task-checks-off marks; this one can't be kept", id);
                AuditGapTracker g = gaps;
                if (g != null) {
                    g.noteDropped(AuditGapTracker.Reason.RUN_SAVE_FAILED, tenant, at);
                }
                return;
            }
            pending.put(id, new Pending(id, tenant, at, mode, Instant.now()));
        }
    }

    /** Retries the Off marks the store couldn't take, oldest first. Runs on every gateway, whatever its jobs. */
    @Scheduled(fixedDelayString = "${ws.gateway.intent.run-mark-retry-ms:5000}")
    public void retryPending() {
        retryPending(Instant.now());
    }

    /**
     * As {@link #retryPending()}, at this time. Marks that still can't be saved are logged together, at most once a
     * minute. A mark kept longer than {@link #PENDING_MAX_AGE} is given up and noted as a gap in the records; this
     * gateway still refuses the run's steps, from memory.
     */
    void retryPending(Instant now) {
        List<Pending> due;
        synchronized (lock) {
            if (pending.isEmpty()) {
                return;
            }
            due = new ArrayList<>(pending.values());
        }
        int unsaved = 0;
        for (Pending p : due) {
            if (Duration.between(p.keptAt(), now).compareTo(PENDING_MAX_AGE) > 0) {
                giveUp(p, now);
                continue;
            }
            RuntimeException failure;
            try {
                failure = saveOffMark(p.runId(), p.tenant(), p.at(), p.mode());
            } catch (RuntimeException e) {
                failure = e;
            }
            if (failure != null) {
                unsaved++;
            }
        }
        Instant logged = retryLoggedAt;
        if (unsaved > 0 && (logged == null || Duration.between(logged, now).compareTo(RETRY_LOG_EVERY) >= 0)) {
            retryLoggedAt = now;
            log.warn("Runs: {} task-checks-off mark(s) still couldn't be saved; retrying every few seconds", unsaved);
        }
    }

    private void giveUp(Pending p, Instant now) {
        synchronized (lock) {
            pending.remove(p.runId());
        }
        AuditGapTracker g = gaps;
        if (g != null) {
            g.noteDropped(AuditGapTracker.Reason.RUN_SAVE_FAILED, p.tenant(), now);
        }
        log.error("Run {}: its task-checks-off mark couldn't be saved for {} hours, so it is given up; this gateway "
                + "still refuses the request's steps", p.runId(), PENDING_MAX_AGE.toHours());
    }

    /** The run's task was stopped for its Off step: its state stopped, its waiting cards withdrawn, both recorded. */
    private void stoppedForOff(UUID taskId, UUID runId, String tenant, boolean stoppedNow, Instant at, String mode) {
        states.find(taskId).ifPresent(s -> s.markStopped(TaskStore.STOP_INTENT_OFF));
        HoldService h = holds;
        if (h != null) {
            h.withdrawForRun(taskId, runId, tenant, StoredHold.WITHDRAWN_INTENT_OFF, at, mode);
        }
        if (stoppedNow) {
            log.info("Task {} stopped: its request ran a step while task checks were off", taskId);
            GatewayAuditService a = audit;
            if (a != null) {
                try {
                    a.auditIntentTaskStopped(tenant, taskId, TaskStore.STOP_INTENT_OFF, null, new RunStamp(runId, mode),
                            LocalDateTime.now());
                } catch (RuntimeException e) {
                    log.warn("Run {}: couldn't record the stopped task ({})", runId, e.getClass().getSimpleName());
                }
            }
        }
    }

    /**
     * Build order step 19: notes on the step's run why its console message got no request (the first note stays), so
     * the person can be told the real reason and admins can count the per-person limit's hits. Only for a step that
     * reads the request (Watch only or On), and only once per run on this gateway. Never throws.
     */
    public void noteNoTask(Hop hop, String tenant, String cause, Instant at) {
        UUID runId = hop != null ? hop.runId() : null;
        if (runId == null || tenant == null || !hop.stepMode().mode().readsRequest()) {
            return;
        }
        synchronized (lock) {
            if (noTaskNoted.containsKey(runId)) {
                return;
            }
            noTaskNoted.put(runId, Boolean.TRUE);
        }
        try {
            store.noteNoTask(runId, tenant, cause, hop.stepMode().mode().name(), at);
        } catch (RuntimeException e) {
            synchronized (lock) {
                noTaskNoted.remove(runId); // a later step of the same message may note it
            }
            log.warn("Run: couldn't note why run {} got no request ({})", runId, e.getClass().getSimpleName());
        }
    }

    /**
     * Build order step 73: whether a turn's message was already refused a request because a step of an earlier answer
     * in its conversation was under way, so every call of that turn is refused for the same reason. False when it
     * wasn't, or that can't be read.
     */
    public boolean waitedForEarlier(String tenant, String sub, String azp, String turnId) {
        try {
            return store.noTaskCause(new RunKey(tenant, sub, azp, turnId))
                    .filter(ReaderCauses.EARLIER_RUNNING::equals).isPresent();
        } catch (RuntimeException e) {
            return false;
        }
    }

    /** Whether this gateway marked the run with an Off step (written or still waiting to be written). */
    public boolean offSeenHere(UUID runId) {
        if (runId == null) {
            return false;
        }
        synchronized (lock) {
            return offSeen.containsKey(runId) || pending.containsKey(runId);
        }
    }

    /**
     * Whether the run took a step while task checks were off: from memory, else from the store. For the run of an
     * approved card. A run that can't be read counts as not marked (its task's own check still refuses it).
     */
    public boolean offSeen(UUID runId, String tenant) {
        if (runId == null || tenant == null) {
            return false;
        }
        if (offSeenHere(runId)) {
            return true;
        }
        synchronized (lock) {
            Cached c = byId.get(runId);
            if (c != null && c.tenant.equals(tenant) && c.offSeenInStore) {
                return true;
            }
        }
        try {
            return store.find(runId, tenant).map(r -> r.getOffSeenAt() != null).orElse(false);
        } catch (RuntimeException e) {
            log.warn("Run {}: couldn't read its task-checks-off mark ({})", runId, e.getClass().getSimpleName());
            return false;
        }
    }

    // ── Linking a request's task ─────────────────────────────────────────────────────────────────────────

    /**
     * Links the task the front door found or made for this step to the step's run, under the run's lock, before the
     * step uses it. A run that already took a step while task checks were off can't use a task: the task is stopped
     * then and there. Never throws.
     */
    public TaskLink linkTask(Hop hop, UUID taskId, Instant at) {
        UUID runId = hop != null ? hop.runId() : null;
        if (runId == null || taskId == null) {
            return TaskLink.NO_RUN;
        }
        String tenant = hop.stepMode().tenant();
        String mode = hop.stepMode().mode().name();
        boolean offInMemory = offSeenHere(runId);
        RunStore.LinkResult r;
        try {
            r = store.linkTask(runId, tenant, taskId, at);
        } catch (RuntimeException e) {
            log.warn("Run {}: couldn't link task {} ({})", runId, taskId, e.getClass().getSimpleName());
            if (offInMemory) {
                stopUnlinked(taskId, runId, tenant, at, mode);
                return TaskLink.OFF_SEEN;
            }
            return TaskLink.FAILED;
        }
        switch (r.link()) {
            case LINKED -> {
                synchronized (lock) {
                    Cached c = byId.get(runId);
                    if (c != null) {
                        c.taskId = taskId;
                    }
                }
                if (offInMemory) {
                    stopUnlinked(taskId, runId, tenant, at, mode);
                    return TaskLink.OFF_SEEN;
                }
                return TaskLink.LINKED;
            }
            case OFF_SEEN -> {
                stoppedForOff(taskId, runId, tenant, r.stoppedTask(), at, mode);
                return TaskLink.OFF_SEEN;
            }
            default -> {
                log.warn("Run {}: task {} couldn't be linked ({})", runId, taskId, r.link());
                if (offInMemory) {
                    stopUnlinked(taskId, runId, tenant, at, mode);
                    return TaskLink.OFF_SEEN;
                }
                return TaskLink.FAILED;
            }
        }
    }

    /**
     * Build order step 71: links the earlier request this step's turn finishes ("Finish the answer") to the step's run,
     * under the run's lock, before the step uses it. The run has no request of its own; its steps use the one it
     * finishes. A run that already took a step while task checks were off stops that request then and there, as
     * {@link #linkTask} does. Never throws.
     *
     * @param finishesRunId the run of the turn it finishes, or null when that turn has none on record
     */
    public TaskLink linkFinish(Hop hop, UUID taskId, UUID finishesRunId, Instant at) {
        UUID runId = hop != null ? hop.runId() : null;
        if (runId == null || taskId == null) {
            return TaskLink.NO_RUN;
        }
        String tenant = hop.stepMode().tenant();
        String mode = hop.stepMode().mode().name();
        boolean offInMemory = offSeenHere(runId);
        RunStore.LinkResult r;
        try {
            r = store.linkFinish(runId, tenant, taskId, finishesRunId, at);
        } catch (RuntimeException e) {
            log.warn("Run {}: couldn't link the request {} it finishes ({})", runId, taskId,
                    e.getClass().getSimpleName());
            if (offInMemory) {
                stopUnlinked(taskId, runId, tenant, at, mode);
                return TaskLink.OFF_SEEN;
            }
            return TaskLink.FAILED;
        }
        switch (r.link()) {
            case LINKED -> {
                synchronized (lock) {
                    Cached c = byId.get(runId);
                    if (c != null) {
                        c.finishTaskId = taskId;
                    }
                }
                if (offInMemory) {
                    stopUnlinked(taskId, runId, tenant, at, mode);
                    return TaskLink.OFF_SEEN;
                }
                return TaskLink.LINKED;
            }
            case OFF_SEEN -> {
                stoppedForOff(taskId, runId, tenant, r.stoppedTask(), at, mode);
                return TaskLink.OFF_SEEN;
            }
            default -> {
                log.warn("Run {}: the request {} it finishes couldn't be linked ({})", runId, taskId, r.link());
                if (offInMemory) {
                    stopUnlinked(taskId, runId, tenant, at, mode);
                    return TaskLink.OFF_SEEN;
                }
                return TaskLink.FAILED;
            }
        }
    }

    /** Build order step 71: the run a request belongs to, or null when it has none on record (or can't be read). */
    public UUID runIdForTask(String tenant, UUID taskId) {
        try {
            return store.runIdForTask(tenant, taskId).orElse(null);
        } catch (RuntimeException e) {
            log.warn("Run: couldn't read the run of request {} ({})", taskId, e.getClass().getSimpleName());
            return null;
        }
    }

    /**
     * Build order step 71: the earlier request this step's run finishes ("Finish the answer"), or null when its run
     * finishes none (or can't be read). From memory, else from the store; only in the step's tenant.
     */
    public UUID finishTaskOf(Hop hop) {
        UUID runId = hop != null ? hop.runId() : null;
        String tenant = hop != null ? hop.stepMode().tenant() : null;
        if (runId == null || tenant == null) {
            return null;
        }
        synchronized (lock) {
            Cached c = byId.get(runId);
            if (c != null && c.tenant.equals(tenant)) {
                // Read with the run and kept current when it's linked here: a run that finishes a request is linked
                // by the console's first call, before any agent's step carries it, so no read is needed per step.
                return c.finishTaskId;
            }
        }
        try {
            return store.find(runId, tenant).map(IntentRunEntity::getFinishTaskId).orElse(null);
        } catch (RuntimeException e) {
            log.warn("Run {}: couldn't read the request it finishes ({})", runId, e.getClass().getSimpleName());
            return null;
        }
    }

    /** A task of a run marked in memory only (its mark not yet saved): stopped here, so it can't be used. */
    private void stopUnlinked(UUID taskId, UUID runId, String tenant, Instant at, String mode) {
        boolean stopped = false;
        try {
            stopped = store.stopTaskForOff(taskId, at);
        } catch (RuntimeException e) {
            log.warn("Run {}: couldn't stop task {} ({}); this step can't use it", runId, taskId,
                    e.getClass().getSimpleName());
        }
        stoppedForOff(taskId, runId, tenant, stopped, at, mode);
    }

    // ── Helpers ──────────────────────────────────────────────────────────────────────────────────────────

    /** The key of a run the gateway starts for a call: its trace, or a fingerprint of a long or unusual one. */
    static String traceKey(String traceId) {
        if (traceId == null || traceId.isBlank()) {
            return TRACE_KEY + "#" + UUID.randomUUID(); // no trace: a run of its own
        }
        if (PLAIN_TRACE.matcher(traceId).matches()) {
            return TRACE_KEY + traceId;
        }
        return TRACE_KEY + "#" + s256(traceId);
    }

    private static String s256(String value) {
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(d);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static UUID uuid(Object value) {
        if (!(value instanceof String s) || s.length() != 36) {
            return null;
        }
        try {
            return UUID.fromString(s);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static String str(Object value) {
        return value instanceof String s && !s.isBlank() ? s : null;
    }

    private static String nz(String value) {
        return value != null ? value : "";
    }

    private static String cut(String value, int max) {
        return value == null || value.length() <= max ? value : value.substring(0, max);
    }

    private static <K, V> LinkedHashMap<K, V> lru() {
        return new LinkedHashMap<>(256, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<K, V> eldest) {
                return size() > MAX_CACHED;
            }
        };
    }

    /** What this gateway knows about a run. */
    private static final class Cached {
        final String tenant;
        volatile UUID taskId;
        /** The earlier request the run's turn finishes (build order step 71), or null. */
        volatile UUID finishTaskId;
        volatile boolean offSeenInStore;
        volatile Instant touchedAt;
        volatile Instant usedAt;

        Cached(String tenant, UUID taskId, boolean offSeenInStore, Instant touchedAt, Instant usedAt) {
            this.tenant = tenant;
            this.taskId = taskId;
            this.offSeenInStore = offSeenInStore;
            this.touchedAt = touchedAt;
            this.usedAt = usedAt;
        }
    }

    /** An Off mark waiting to be written: the Off step's time, and when this gateway first kept it. */
    private record Pending(UUID runId, String tenant, Instant at, String mode, Instant keptAt) {
    }

    /** For tests: how many Off marks wait to be written. */
    int pendingCount() {
        synchronized (lock) {
            return pending.size();
        }
    }

    /** For tests: the most entries any of the in-memory maps holds (each is capped at {@value #MAX_CACHED}). */
    int cachedCount() {
        synchronized (lock) {
            return Math.max(byKey.size(), Math.max(byId.size(), offSeen.size()));
        }
    }

    /** For tests: forgets every cached run (the store and the Off marks stay). */
    void forgetCache() {
        synchronized (lock) {
            byKey.clear();
            byId.clear();
        }
    }
}
