package com.ws.wsAgenticSecurityGateway.intent.model;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonInclude;

/**
 * A value from an earlier message of the same conversation, at the same door (build order step 75; engine plan M11). A
 * request keeps the values its person named in their earlier messages as context: never as values it asks for. A change
 * or a send that would use one is shown to the person with it restated on its card ("you named this in an earlier
 * message"), and runs only once they approve; a read may use one, and says so. Only values read from what the person
 * typed count: an earlier message read before typed text was marked gives none.
 *
 * <p>Since build order step 113 a request also keeps who its person's earlier sends went to, and the values that came
 * back in the answers to their earlier messages, each with the typed value it came back through: every earlier value
 * traces to one the person typed.
 *
 * @param value   the value as the request reader wrote it (for example a code), or as its kind shows it when it came
 *                back in an answer
 * @param request the id of the earlier request whose message named it, or whose answer brought it back
 * @param at      when that message was sent (epoch seconds): when the door received it, else when its request was made
 * @param role    what the value is to a request: null for what one is about, {@link #RECIPIENT} for who an earlier send
 *                went to; left out of the stored request when null
 * @param through the value the person typed that this one came back through in an answer, as this request writes it;
 *                null for a value the person typed, and left out of the stored request then
 */
public record EarlierValue(String value, String request, long at,
                           @JsonInclude(JsonInclude.Include.NON_NULL) String role,
                           @JsonInclude(JsonInclude.Include.NON_NULL) String through) {

    /** Who an earlier send went to. */
    public static final String RECIPIENT = "recipient";

    /** The record's own constructor reads a stored request: the shorter one is for code, never for stored bytes. */
    @JsonCreator
    public EarlierValue {
        if (value == null || value.isBlank() || request == null || request.isBlank() || at <= 0) {
            throw new IllegalArgumentException("an earlier value needs its value, its request and when it was sent");
        }
        if (role != null && !RECIPIENT.equals(role)) {
            throw new IllegalArgumentException("an earlier value is what a request is about, or who a send went to");
        }
        if (through != null && (through.isBlank() || role != null || through.equals(value))) {
            throw new IllegalArgumentException("only a value a request is about comes back through another one");
        }
    }

    /** A value the person typed that an earlier request was about (every earlier value before build order step 113). */
    public EarlierValue(String value, String request, long at) {
        this(value, request, at, null, null);
    }

    /** Whether it is who an earlier send went to (build order step 113). */
    @JsonIgnore
    public boolean recipient() {
        return RECIPIENT.equals(role);
    }

    /** Whether the person typed it; one that came back in an answer they didn't (build order step 113). */
    @JsonIgnore
    public boolean typed() {
        return through == null;
    }
}
