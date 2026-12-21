package com.ws.wsAgenticSecurityGateway.intent.model;

import java.time.Instant;

/**
 * The token a step presented when it carried the person's request on a token the gateway handed to an agent (build
 * order step 73), as far as the rule that an agent can't pick between the person's live requests needs it.
 *
 * @param agent    the agent the token is bound to (its {@code cnf.workload_id}); the call's own checks already made
 *                 sure that agent is the one presenting it
 * @param jti      the token's id, or null when it has none
 * @param issuedAt when the gateway issued it, or null when that can't be read
 */
public record CarriedToken(String agent, String jti, Instant issuedAt) {
}
