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
 * hop has no run. {@link #door()} is the app id of the door the request came through (build order step 44), sealed as
 * {@code ws_door} so the next agent's steps are decided by that door's setting; null when it came through none.
 * {@link #approval()} (build order step 89) is the approval an approved run carries, sealed as {@code ws_approval}
 * into its token and the tokens of the steps it causes; the token then ends no later than the approval's run does.
 * Null for every other hop. {@link #handed()} (build order step 90) is what work handed to another agent carries of
 * the request's values, sealed as {@code ws_handed} into that agent's token; null for a hop that hands nothing on.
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
        UUID runId,
        String door,
        ApprovalClaim.Value approval,
        HandedClaim.Value handed
) {
    /** A request carrying an approval (or none), handing nothing on. */
    public MintRequest(String tenant, ActChain actChain, String targetServer, String scope, String traceId,
                       String correlationId, long ttlSeconds, UUID taskId, String taskS256, UUID runId,
                       String door, ApprovalClaim.Value approval) {
        this(tenant, actChain, targetServer, scope, traceId, correlationId, ttlSeconds, taskId, taskS256, runId, door,
                approval, null);
    }


    /** A request with a task (or none), a run (or none) and a door (or none), carrying no approval. */
    public MintRequest(String tenant, ActChain actChain, String targetServer, String scope, String traceId,
                       String correlationId, long ttlSeconds, UUID taskId, String taskS256, UUID runId,
                       String door) {
        this(tenant, actChain, targetServer, scope, traceId, correlationId, ttlSeconds, taskId, taskS256, runId, door,
                null);
    }

    /** A request with a task (or none) and a run (or none), through no door. */
    public MintRequest(String tenant, ActChain actChain, String targetServer, String scope, String traceId,
                       String correlationId, long ttlSeconds, UUID taskId, String taskS256, UUID runId) {
        this(tenant, actChain, targetServer, scope, traceId, correlationId, ttlSeconds, taskId, taskS256, runId, null);
    }

    /** A request with no task: intent is off, or the hop has none. */
    public MintRequest(String tenant, ActChain actChain, String targetServer, String scope, String traceId,
                       String correlationId, long ttlSeconds) {
        this(tenant, actChain, targetServer, scope, traceId, correlationId, ttlSeconds, null, null, null, null);
    }

    /** A request with a task (or none) and no run. */
    public MintRequest(String tenant, ActChain actChain, String targetServer, String scope, String traceId,
                       String correlationId, long ttlSeconds, UUID taskId, String taskS256) {
        this(tenant, actChain, targetServer, scope, traceId, correlationId, ttlSeconds, taskId, taskS256, null, null);
    }

    /** The {@code task_ref} claim to seal, or null when there is no well-formed task reference. */
    public Map<String, Object> taskRefClaim() {
        return TaskRefClaim.toClaim(taskId, taskS256);
    }
}
