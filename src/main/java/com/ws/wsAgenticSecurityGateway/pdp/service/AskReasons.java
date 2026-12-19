package com.ws.wsAgenticSecurityGateway.pdp.service;

import java.util.Optional;

/**
 * The reason an ask policy gives the person (build order step 20): the plain words an admin wrote with
 * {@code @reason("...")} on a forbid marked {@code @outcome("approval")}, shown on the approval card that policy raises.
 */
public interface AskReasons {

    /**
     * The reason of the ask policy {@code policyRef} (its id, else its name) in {@code tenant}'s policies; empty when it
     * isn't an ask policy, has no reason, or the reason doesn't read as plain words.
     */
    Optional<String> reasonFor(String tenant, String policyRef);
}
