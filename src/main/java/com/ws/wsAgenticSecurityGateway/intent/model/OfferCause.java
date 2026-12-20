package com.ws.wsAgenticSecurityGateway.intent.model;

/**
 * Why a request may reach values it doesn't name (build order step 64). A request with any of these may offer to add
 * values: today its reads of unnamed values run up to the door's open room (M1), and from the engine plan's M10 they
 * become one "Add these?" card. It never lets a change or a send reach a value the request doesn't name.
 */
public enum OfferCause {
    /** The request names no value at all. */
    NOTHING_NAMED,
    /** The reader said the person referred to values without naming them ("its peers"). */
    UNNAMED,
    /** A value the reader gave wasn't kept (not a value of its kind, or not in the words). */
    DROPPED,
    /** The words compare (one of the door's comparison words). */
    COMPARISON,
    /** The request couldn't be read with confidence, so only the safe defaults apply. */
    NOT_READ
}
