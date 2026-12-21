package com.ws.wsAgenticSecurityGateway.intent.door;

import java.util.Locale;
import java.util.Optional;

/**
 * What a door does with a person's new message while the answer to their earlier message in the same conversation is
 * still running (build order step 73).
 *
 * <ul>
 *   <li>{@link #END_EARLIER} (the default): the person may send at any time, and the new message ends the earlier
 *       request's remaining steps (build order step 72).</li>
 *   <li>{@link #ONE_AT_A_TIME}: the app holds the new message until the earlier answer ends, and the gateway makes no
 *       request for a new message while a step of the earlier answer is still under way.</li>
 * </ul>
 *
 * <p>Never queued: a queued step would run under a request the person replaced. Either way, a message sent once the
 * earlier answer ended ends the earlier request as build order step 72 says.
 *
 * <p>Basis: LangGraph's double-texting options (reject, enqueue, interrupt, rollback): {@link #END_EARLIER} is
 * interrupt, {@link #ONE_AT_A_TIME} is reject. Stored as the names, never by position; a door with none stored ends
 * earlier steps.
 */
public enum NewerMessage {
    END_EARLIER, ONE_AT_A_TIME;

    /** The name used on the page and in the API: "end-earlier" or "one-at-a-time". */
    public String wire() {
        return name().toLowerCase(Locale.ROOT).replace('_', '-');
    }

    /** A value from a page or a record: either name, in any case, trimmed, with dashes or underscores. */
    public static Optional<NewerMessage> parse(String s) {
        if (s == null || s.isBlank()) {
            return Optional.empty();
        }
        String v = s.strip().toUpperCase(Locale.ROOT).replace('-', '_');
        for (NewerMessage m : values()) {
            if (m.name().equals(v)) {
                return Optional.of(m);
            }
        }
        return Optional.empty();
    }

    /** A stored value: the default when there is none, or it is no longer known. */
    public static NewerMessage stored(String s) {
        return parse(s).orElse(END_EARLIER);
    }
}
