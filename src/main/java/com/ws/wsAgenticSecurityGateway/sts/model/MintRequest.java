package com.ws.wsAgenticSecurityGateway.sts.model;

import java.util.Map;
import java.util.UUID;

/**
 * Input to {@code StsService.mint} — the per-hop OBO mint contract. The root {@code sub} and the
 * {@code actor} claim are derived from {@link #actChain()} (root / actor).
 *
 * <p>{@link #taskId()} and {@link #taskS256()} are the person's task for this hop (intent-authZ MVP, piece 6), sealed
 * into the token as {@code task_ref}; both null when intent is off or the hop has no task. {@link #runId()} is the
 * person's request the hop belongs to (M0b), sealed as {@code run_id} so the next agent's steps join it; null when the
 * hop has no run.
 */
public record MintRequest(
        String tenant,
        ActChain actChain,
        String targetServer,
        String scope,
        String traceId,
        String correlationId,
        long ttlSeconds,
        UUID taskId,
        String taskS256,
        UUID runId
) {

    /** A request with no task: intent is off, or the hop has none. */
    public MintRequest(String tenant, ActChain actChain, String targetServer, String scope, String traceId,
                       String correlationId, long ttlSeconds) {
        this(tenant, actChain, targetServer, scope, traceId, correlationId, ttlSeconds, null, null, null);
    }

    /** A request with a task (or none) and no run. */
    public MintRequest(String tenant, ActChain actChain, String targetServer, String scope, String traceId,
                       String correlationId, long ttlSeconds, UUID taskId, String taskS256) {
        this(tenant, actChain, targetServer, scope, traceId, correlationId, ttlSeconds, taskId, taskS256, null);
    }

    /** The {@code task_ref} claim to seal, or null when there is no well-formed task reference. */
    public Map<String, Object> taskRefClaim() {
        return TaskRefClaim.toClaim(taskId, taskS256);
    }
}
