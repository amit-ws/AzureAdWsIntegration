package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskState;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Holds each task's {@link TaskState} in memory (the design keeps per-task state in memory; one gateway copy in the
 * MVP). State is kept until the task has expired, plus the approval window (a held action can still run until its
 * approval expires), plus the lifetime of the last token issued for it.
 */
@Slf4j
@Component
public class TaskStateRegistry {

    /** Lifetime of a token the gateway issues for a step (the STS default), so late steps still find their state. */
    static final long TOKEN_LIFETIME_SECONDS = 120;

    private final Map<UUID, TaskState> states = new ConcurrentHashMap<>();
    private final IntentProperties properties;

    public TaskStateRegistry(IntentProperties properties) {
        this.properties = properties;
    }

    /** Starts fresh state for a task just created. If state already exists for it, that state is kept. */
    public TaskState register(UUID taskId, Instant taskExpiry) {
        return states.computeIfAbsent(taskId, id -> new TaskState(true, evictAt(taskExpiry)));
    }

    /**
     * The task's state. If none exists (for example the gateway restarted since the task was created), unknown state
     * is created: it counts as outside content already read, and its counts start from zero.
     */
    public TaskState get(UUID taskId, Instant taskExpiry) {
        return states.computeIfAbsent(taskId, id -> {
            log.warn("No in-memory state for task {} (the gateway may have restarted); treating it as having read outside content", id);
            return new TaskState(false, evictAt(taskExpiry));
        });
    }

    /** The task's state if this gateway has it; never creates state and never logs (for the hold sweep). */
    public java.util.Optional<TaskState> find(UUID taskId) {
        return taskId == null ? java.util.Optional.empty() : java.util.Optional.ofNullable(states.get(taskId));
    }

    /** Drops every state whose keep-until time has come. Returns how many were dropped. */
    public int evictExpired(Instant now) {
        int dropped = 0;
        for (Map.Entry<UUID, TaskState> e : states.entrySet()) {
            if (!now.isBefore(e.getValue().evictAt()) && states.remove(e.getKey(), e.getValue())) {
                dropped++;
            }
        }
        return dropped;
    }

    /** How many tasks have state in memory. */
    public int size() {
        return states.size();
    }

    /** Regular clean-up, in every state, on a gateway that runs the intent background jobs. */
    @Scheduled(fixedDelayString = "${ws.gateway.intent.state-sweep-interval-ms:60000}")
    public void sweep() {
        if (!properties.isBackgroundJobs()) {
            return;
        }
        try {
            int dropped = evictExpired(Instant.now());
            if (dropped > 0) {
                log.debug("Dropped in-memory state for {} finished tasks", dropped);
            }
        } catch (Exception e) {
            log.warn("Task state clean-up failed: {}", e.getMessage());
        }
    }

    private Instant evictAt(Instant taskExpiry) {
        return taskExpiry.plus(properties.getApprovalTtl()).plusSeconds(TOKEN_LIFETIME_SECONDS);
    }
}
