package com.ws.wsAgenticSecurityGateway.intent.model;

/** How a task was written from the person's words. */
public enum CaptureMethod {

    /** The local model wrote it, and code checked every value against the words. */
    MODEL,

    /** The model was down, too slow or unsure, so the safe fallback applies: reads only, up to 10 companies, changes ask. */
    FALLBACK
}
