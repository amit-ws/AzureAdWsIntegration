package com.ws.wsAgenticSecurityGateway.intent.model;

/** How a task was written from the person's words. */
public enum CaptureMethod {

    /** The local model wrote it, and code checked every value against the words. */
    MODEL,

    /**
     * The model was down, too slow or unsure, so the safe fallback applies: reads only, within the open-request limit
     * and one target's step allowance; every change and send is refused.
     */
    FALLBACK
}
