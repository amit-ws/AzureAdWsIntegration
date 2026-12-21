package com.ws.wsAgenticSecurityGateway.sts.service;

import java.time.Instant;
import java.util.UUID;

/**
 * Hears of each token the gateway hands to an agent for a person's request (build order step 73): an agent-to-agent
 * token, bound to the agent that receives it, that carries the request. Told before the token leaves the gateway; a
 * listener that throws stops the token from being issued, so no hand-off goes unrecorded.
 */
public interface HandOffListener {

    /**
     * @param tenant   the tenant the token is minted for
     * @param ownerSub the person at the root of the token's chain (its subject)
     * @param ownerIdp the person's identity provider
     * @param agent    the agent the token is bound to (its {@code cnf.workload_id})
     * @param taskId   the person's request the token carries
     * @param jti      the token's id
     * @param at       when it was minted
     */
    void handedOff(String tenant, String ownerSub, String ownerIdp, String agent, UUID taskId, String jti, Instant at);
}
