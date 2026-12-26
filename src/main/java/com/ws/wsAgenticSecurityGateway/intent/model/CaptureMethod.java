package com.ws.wsAgenticSecurityGateway.intent.model;

/** How a task was written from the person's words. */
public enum CaptureMethod {

    /** The local model wrote it, and code checked every value against the words. */
    MODEL,

    /**
     * The model was down, too slow or unsure, so the safe fallback applies: reads only, within the open-request limit
     * and one target's step allowance; every change and send is refused.
     */
    FALLBACK,

    /**
     * Build order step 114: the message couldn't be read, but the person filled in and confirmed the plan it asked for,
     * so the request is what they confirmed. Never stored: only the request as confirmed says so.
     */
    PLAN
}
