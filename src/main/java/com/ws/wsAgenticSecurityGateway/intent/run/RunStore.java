package com.ws.wsAgenticSecurityGateway.intent.run;

import com.ws.wsAgenticSecurityGateway.intent.capture.ReaderCauses;
import com.ws.wsAgenticSecurityGateway.intent.service.TaskStore;
import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.Optional;
import java.util.UUID;

/**
 * Where runs are kept (M0b). Every write is one short transaction bounded at two seconds (the driver gets the time
 * left as its statement timeout, which also bounds a wait for a row lock), so a slow database can't hold a step for
 * long. Every lookup names the tenant.
 *
 * <p>The Off mark and a task's link take the same row lock, so they can't race: either the link sees the mark (and the
 * task is stopped with it), or the mark sees the linked task and stops it. A linked, active task on a run that took a
 * step while task checks were off can't exist.
 */
@Service
public class RunStore {

    /**
     * A run as a step needs it.
     *
     * @param finishTaskId the earlier request the run's turn finishes (build order step 71), or null
     */
    public record RunRow(UUID id, boolean offSeen, UUID taskId, UUID finishTaskId) {

        public RunRow(UUID id, boolean offSeen, UUID taskId) {
            this(id, offSeen, taskId, null);
        }
    }

    /**
     * What marking a run's step under Off did.
     *
     * @param found       whether the run exists in this tenant
     * @param firstMark   whether this call set the mark (false when it was already set)
     * @param taskId      the run's task, or null when it has none
     * @param stoppedTask whether this call stopped that task (false when it had no task or it was already stopped)
     */
    public record OffMark(boolean found, boolean firstMark, UUID taskId, boolean stoppedTask) {

        static OffMark notFound() {
            return new OffMark(false, false, null, false);
        }
    }

    /** What linking a task to its run did. */
    public enum Link {
        /** The task is the run's task. */
        LINKED,
        /** The run already took a step while task checks were off: the task can't be used (and is stopped). */
        OFF_SEEN,
        /** No such run in this tenant. */
        NO_RUN,
        /** The run already has another task. */
        CONFLICT
    }

    /** What linking did, and whether it stopped the task (only with {@link Link#OFF_SEEN}). */
    public record LinkResult(Link link, boolean stoppedTask) {
    }

    private final IntentRunRepository runs;
    /** Stops a run's task with its status sealed (build order step 57). */
    private final TaskStore tasks;

    public RunStore(IntentRunRepository runs, TaskStore tasks) {
        this.runs = runs;
        this.tasks = tasks;
    }

    /**
     * The two unique keys that make runs race-free must exist, or the gateway doesn't start (Hibernate only logs a
     * warning when it can't create them). Checked in every state.
     */
    @PostConstruct
    void checkConstraints() {
        long found = runs.countRunConstraints();
        if (found != 2) {
            throw new IllegalStateException("The intent_run table is missing its unique keys (found " + found
                    + " of 2: uk_intent_run_turn, uk_intent_run_task); runs can't be recorded safely");
        }
    }

    /** The run with this key, made now when there is none (a parallel step may make it first; both get the same). */
    @Transactional(timeout = 2)
    public RunRow findOrCreate(RunKey key, RunOrigin origin, String username, String mode, Instant now) {
        return findOrCreate(key, origin, username, mode, null, now);
    }

    /** As above, with the conversation the turn belongs to (build order step 72), or null. */
    @Transactional(timeout = 2)
    public RunRow findOrCreate(RunKey key, RunOrigin origin, String username, String mode, String conversation,
                               Instant now) {
        LocalDateTime at = utc(now);
        runs.insertIfAbsent(UUID.randomUUID(), key.tenant(), origin.name(), key.sub(), username, key.azp(),
                key.turnId(), at, mode, conversation);
        IntentRunEntity row = runs.findByWsTenantNameAndOwnerSubAndFrontDoorAzpAndTurnId(key.tenant(), key.sub(),
                key.azp(), key.turnId()).orElseThrow(() -> new IllegalStateException("the run wasn't stored"));
        return new RunRow(row.getId(), row.getOffSeenAt() != null, row.getTaskId(), row.getFinishTaskId());
    }

    /** Notes activity on a run named in a token, and reads it. Empty when the run doesn't exist in this tenant. */
    @Transactional(timeout = 2)
    public Optional<RunRow> touch(UUID runId, String tenant, Instant now) {
        if (runs.touch(runId, tenant, utc(now)) == 0) {
            return Optional.empty();
        }
        return runs.findByIdAndWsTenantName(runId, tenant)
                .map(r -> new RunRow(r.getId(), r.getOffSeenAt() != null, r.getTaskId(), r.getFinishTaskId()));
    }

    /**
     * Marks that the run took a step while task checks were off (once; later marks keep the first time) and stops its
     * task, in one transaction under the run's lock.
     */
    @Transactional(timeout = 2)
    public OffMark markOffStep(UUID runId, String tenant, Instant now) {
        Optional<IntentRunEntity> found = runs.lockForUpdate(runId, tenant);
        if (found.isEmpty()) {
            return OffMark.notFound();
        }
        IntentRunEntity row = found.get();
        boolean first = row.getOffSeenAt() == null;
        if (first) {
            row.setOffSeenAt(utc(now)); // written when the transaction commits
        }
        // The request the run uses: its own, or the one its turn finishes (build order step 71).
        UUID taskId = row.getTaskId() != null ? row.getTaskId() : row.getFinishTaskId();
        boolean stopped = taskId != null && tasks.stop(taskId, TaskStore.STOP_INTENT_OFF, now);
        return new OffMark(true, first, taskId, stopped);
    }

    /**
     * Links a task to its run, under the run's lock. When the run already took a step while task checks were off, the
     * task is stopped in the same transaction and can't be used.
     */
    @Transactional(timeout = 2)
    public LinkResult linkTask(UUID runId, String tenant, UUID taskId, Instant now) {
        Optional<IntentRunEntity> found = runs.lockForUpdate(runId, tenant);
        if (found.isEmpty()) {
            return new LinkResult(Link.NO_RUN, false);
        }
        IntentRunEntity row = found.get();
        if ((row.getTaskId() != null && !row.getTaskId().equals(taskId)) || row.getFinishTaskId() != null) {
            // A run has one request; a run that finishes an earlier one never takes one of its own (step 71).
            return new LinkResult(Link.CONFLICT, false);
        }
        if (row.getTaskId() == null) {
            row.setTaskId(taskId);
        }
        if (row.getOffSeenAt() != null) {
            boolean stopped = tasks.stop(taskId, TaskStore.STOP_INTENT_OFF, now);
            return new LinkResult(Link.OFF_SEEN, stopped);
        }
        return new LinkResult(Link.LINKED, false);
    }

    /**
     * Build order step 71: links the earlier request a run's turn finishes, under the run's lock. A run that has a
     * request of its own, or finishes another one, can't; a run that already took a step while task checks were off
     * stops the request in the same transaction, as {@link #linkTask} does.
     *
     * @param finishesRunId the run of the turn it finishes, or null when that turn has none on record
     */
    @Transactional(timeout = 2)
    public LinkResult linkFinish(UUID runId, String tenant, UUID taskId, UUID finishesRunId, Instant now) {
        Optional<IntentRunEntity> found = runs.lockForUpdate(runId, tenant);
        if (found.isEmpty()) {
            return new LinkResult(Link.NO_RUN, false);
        }
        IntentRunEntity row = found.get();
        if (row.getTaskId() != null
                || (row.getFinishTaskId() != null && !row.getFinishTaskId().equals(taskId))
                || runId.equals(finishesRunId)) {
            return new LinkResult(Link.CONFLICT, false);
        }
        if (row.getFinishTaskId() == null) {
            row.setFinishTaskId(taskId);
            row.setFinishesRunId(finishesRunId);
        }
        if (row.getOffSeenAt() != null) {
            boolean stopped = tasks.stop(taskId, TaskStore.STOP_INTENT_OFF, now);
            return new LinkResult(Link.OFF_SEEN, stopped);
        }
        return new LinkResult(Link.LINKED, false);
    }

    /** Build order step 71: the runs that finished a run's request, oldest first; none for a run of another tenant. */
    @Transactional(readOnly = true, timeout = 2)
    public java.util.List<IntentRunEntity> finishing(String tenant, UUID runId) {
        if (tenant == null || runId == null) {
            return java.util.List.of();
        }
        return runs.findFinishing(tenant, runId);
    }

    /** No run has this id. */
    private static final UUID NO_RUN = new UUID(0, 0);

    /**
     * Build order step 115: when the last run that went on with a request started (UTC, to the second); empty when none
     * did, or for a request of another tenant.
     *
     * @param ownRun the run that asks, which doesn't count, or null: a turn's first steps may come side by side, and
     *               the first of them links the turn's run to the request
     */
    @Transactional(readOnly = true, timeout = 2)
    public Optional<LocalDateTime> lastGoneOnWith(String tenant, UUID taskId, UUID ownRun) {
        if (tenant == null || taskId == null) {
            return Optional.empty();
        }
        return Optional.ofNullable(runs.lastGoneOnWith(tenant, taskId, ownRun != null ? ownRun : NO_RUN));
    }

    /** Stops a task because its run took a step while task checks were off. True when this call stopped it. */
    @Transactional(timeout = 2)
    public boolean stopTaskForOff(UUID taskId, Instant now) {
        return taskId != null && tasks.stop(taskId, TaskStore.STOP_INTENT_OFF, now);
    }

    /** The run a task belongs to, if it has one. */
    @Transactional(readOnly = true, timeout = 2)
    public Optional<UUID> runIdForTask(String tenant, UUID taskId) {
        if (tenant == null || taskId == null) {
            return Optional.empty();
        }
        return runs.findIdByTask(tenant, taskId);
    }

    /**
     * Build order step 19: notes why the run's console message got no request, with the state of the step that found
     * it. The first note stays. True when this call wrote it.
     */
    @Transactional(timeout = 2)
    public boolean noteNoTask(UUID runId, String tenant, String cause, String mode, Instant now) {
        if (runId == null || tenant == null || !ReaderCauses.NO_REQUEST.contains(cause)) {
            return false;
        }
        return runs.noteNoTask(runId, tenant, cause, mode, utc(now)) > 0;
    }

    /**
     * Build order step 19: why one person's console message got no request, as an On step noted it; empty when no On
     * step noted a reason (a Watch only step's note stays off the person's screens, as Watch only's requests do).
     */
    @Transactional(readOnly = true, timeout = 2)
    public Optional<String> noTaskCause(RunKey key) {
        if (key == null || key.tenant() == null || key.sub() == null || key.azp() == null || key.turnId() == null) {
            return Optional.empty();
        }
        return runs.findByWsTenantNameAndOwnerSubAndFrontDoorAzpAndTurnId(key.tenant(), key.sub(), key.azp(),
                        key.turnId())
                .filter(r -> "ON".equals(r.getNoTaskMode()))
                .map(IntentRunEntity::getNoTaskCause)
                .filter(ReaderCauses.NO_REQUEST::contains);
    }

    /** Build order step 19: how many of a tenant's runs started since then got no request for this reason. */
    @Transactional(readOnly = true, timeout = 2)
    public long countNoTask(String tenant, Instant from, String cause) {
        return runs.countNoTask(tenant, utc(from), cause);
    }

    /** One run, only in its own tenant. */
    @Transactional(readOnly = true, timeout = 2)
    public Optional<IntentRunEntity> find(UUID runId, String tenant) {
        if (runId == null || tenant == null) {
            return Optional.empty();
        }
        return runs.findByIdAndWsTenantName(runId, tenant);
    }

    private static LocalDateTime utc(Instant at) {
        return LocalDateTime.ofEpochSecond(at.getEpochSecond(), 0, ZoneOffset.UTC);
    }
}
