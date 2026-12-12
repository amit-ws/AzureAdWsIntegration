package com.ws.wsAgenticSecurityGateway.intent.run;

import java.util.UUID;

/**
 * The run a step belongs to (M0b), as worked out when the step starts.
 *
 * @param runId   the run, or null when the step has none (no tenant, or the run couldn't be read or saved)
 * @param origin  how the step found it, or null when it has none
 * @param offSeen whether the run already took a step while task checks were off
 */
public record RunRef(UUID runId, RunOrigin origin, boolean offSeen) {

    /** No run. */
    public static final RunRef NONE = new RunRef(null, null, false);
}
