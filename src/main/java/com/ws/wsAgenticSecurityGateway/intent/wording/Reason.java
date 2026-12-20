package com.ws.wsAgenticSecurityGateway.intent.wording;

import java.util.Objects;

/**
 * A reason as people read it and as the records keep it (build order step 52): its stable code, and its sentence
 * worded for the door the request came through.
 *
 * @param code the stable code
 * @param text the sentence, in plain lower-case words
 */
public record Reason(ReasonCode code, String text) {

    public Reason {
        Objects.requireNonNull(code, "code");
        Objects.requireNonNull(text, "text");
    }

    /** The same reason with more words after it ("; your request was stopped"). */
    public Reason followedBy(String more) {
        return more == null || more.isEmpty() ? this : new Reason(code, text + more);
    }

    /** The same reason, its sentence cut to at most {@code max} characters. */
    public Reason cut(int max) {
        return text.length() <= max ? this : new Reason(code, text.substring(0, max));
    }

    /** Whether this is the reason of a step with nothing wrong. */
    public boolean onTask() {
        return code == ReasonCode.ON_TASK;
    }
}
