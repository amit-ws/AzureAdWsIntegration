package com.ws.wsAgenticSecurityGateway.intent.model;

import com.fasterxml.jackson.annotation.JsonIgnore;

/**
 * What of the person's message they typed (build order step 74; engine plan M11), kept with how the request was read.
 * Only the typed part was read for what the person asked; pasted text informed the assistant but decided nothing. Counts
 * only, never words.
 *
 * @param marks       whether the app the person typed in marked what they typed: {@link Marks#MARKED}; else the whole
 *                    message counted as pasted
 * @param typed       how many characters of the message were typed
 * @param pasted      how many characters were pasted (all of them when the app didn't mark what was typed)
 * @param pastedParts how many separate pasted parts the message had
 */
public record TypedWords(Marks marks, int typed, int pasted, int pastedParts) {

    /** Whether, and how, the app marked what the person typed. */
    public enum Marks {
        /** The app marked each part of the message as typed or pasted. */
        MARKED,
        /** The app sent no marks (another app, or an older version of one): the whole message counts as pasted. */
        NOT_MARKED,
        /** The app's marks couldn't be read (they don't cover the message exactly): the whole message counts as pasted. */
        UNREADABLE
    }

    public TypedWords {
        if (marks == null) {
            throw new IllegalArgumentException("marks is required");
        }
        if (typed < 0 || pasted < 0 || pastedParts < 0 || (pasted > 0) != (pastedParts > 0)) {
            throw new IllegalArgumentException("counts must be whole, and pasted characters come in pasted parts");
        }
        if (marks != Marks.MARKED && typed != 0) {
            throw new IllegalArgumentException("nothing counts as typed without readable marks");
        }
    }

    /**
     * Whether some of the message counts as pasted: a pasted part, or no readable marks at all. A value such a message
     * carries that the person didn't type is confirmed by typing it on the card.
     */
    @JsonIgnore
    public boolean anyPasted() {
        return marks != Marks.MARKED || pasted > 0;
    }
}
