package com.ws.wsAgenticSecurityGateway.intent.run;

/**
 * How a step found its run (M0b). A run is one person's request from start to end: every step of it, across agents,
 * shares one run id.
 */
public enum RunOrigin {
    /** The console's own call for a person's message: the run is that message (its turn). */
    CONSOLE,
    /** An agent's call carrying the run id the gateway sealed into the token it issued: the step joins that run. */
    CARRIED,
    /** Any other call: the gateway starts a run for it, one per caller and trace. */
    GATEWAY
}
