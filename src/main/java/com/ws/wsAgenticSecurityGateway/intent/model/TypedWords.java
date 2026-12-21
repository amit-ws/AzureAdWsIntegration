package com.ws.wsAgenticSecurityGateway.intent.model;

import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonInclude;

/**
 * What of the person's message they typed (build order step 74; engine plan M11), kept with how the request was read.
 * Only the typed part was read for what the person asked; pasted text informed the assistant but decided nothing. Counts
 * only, never words.
 *
 * <p>Build order step 75: a message over the size the gateway reads is cut to the parts the person typed, each pasted
 * part kept as one mark in its place ({@link #cutFrom} says how long the message was), and a message that is one of its
 * app's suggestions from the door's config pack, word for word, counts as typed ({@link #suggestion}). The counts are
 * of the words the gateway read: for a cut message, its typed parts and the marks that stand for its pasted parts.
 *
 * @param marks       whether the app the person typed in marked what they typed: {@link Marks#MARKED}; else the whole
 *                    message counted as pasted
 * @param typed       how many characters of the message were typed
 * @param pasted      how many characters were pasted (all of them when the app didn't mark what was typed)
 * @param pastedParts how many separate pasted parts the message had
 * @param cutFrom     build order step 75: how many characters the person's message had when it was cut to its typed
 *                    parts, by their app or by the gateway, because it was over the size the gateway reads; 0 when it
 *                    wasn't cut. Left out of the stored request when 0, so a request that wasn't cut is stored as before
 * @param suggestion  build order step 75: the key of the app's suggestion the message was, word for word, so it counted
 *                    as typed; null when it wasn't one. Left out of the stored request when null
 */
public record TypedWords(Marks marks, int typed, int pasted, int pastedParts,
                         @JsonInclude(JsonInclude.Include.NON_DEFAULT) int cutFrom,
                         @JsonInclude(JsonInclude.Include.NON_NULL) String suggestion) {

    /** The longest message the gateway says it cut, in characters. */
    public static final int MOST_CUT_FROM = 1_000_000;

    /** A message that wasn't cut and wasn't a suggestion (build order step 74). */
    public TypedWords(Marks marks, int typed, int pasted, int pastedParts) {
        this(marks, typed, pasted, pastedParts, 0, null);
    }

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
        if (cutFrom != 0 && (cutFrom <= (long) typed + pasted || cutFrom > MOST_CUT_FROM)) {
            throw new IllegalArgumentException("a cut message was longer than what was read of it, within the most");
        }
        if (suggestion != null && (marks != Marks.MARKED || pasted != 0 || cutFrom != 0 || suggestion.isBlank())) {
            throw new IllegalArgumentException("a suggestion is read whole, as typed");
        }
    }

    /** Whether the message was cut to its typed parts (build order step 75). */
    @JsonIgnore
    public boolean cut() {
        return cutFrom > 0;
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
