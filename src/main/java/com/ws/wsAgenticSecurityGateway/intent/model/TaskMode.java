package com.ws.wsAgenticSecurityGateway.intent.model;

/**
 * What the person asked the assistant to do, as captured from their words: only look things up, or also change
 * something. ("Research" and "trade" in the plan are READ and WRITE here.) Whether a send was asked for is captured
 * separately, in {@link TaskSpec#sendAsked()}.
 */
public enum TaskMode {

    /** Look things up only. Any change in a read task needs a person's approval. */
    READ,

    /** The person asked for a change (for example an order). */
    WRITE
}
