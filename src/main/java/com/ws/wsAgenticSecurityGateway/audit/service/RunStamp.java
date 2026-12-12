package com.ws.wsAgenticSecurityGateway.audit.service;

import java.util.UUID;

/**
 * The run and intent state written on an audit row that isn't written inside a step: an expiry noticed by the sweep, a
 * person's answer to a card, the record of an approved run. Such a row never takes them from the log context, so it
 * can't borrow another request's run or state. Either value may be null when it isn't known.
 *
 * @param runId      the person's request the row belongs to
 * @param intentMode the state the row's work ran in (OFF, WATCH or ON); null when the row records no step
 */
public record RunStamp(UUID runId, String intentMode) {

    /** Nothing known: the row is written with no run and no state. */
    public static final RunStamp NONE = new RunStamp(null, null);

    /** No run known yet, in the given state. */
    public static RunStamp inState(String intentMode) {
        return new RunStamp(null, intentMode);
    }
}
