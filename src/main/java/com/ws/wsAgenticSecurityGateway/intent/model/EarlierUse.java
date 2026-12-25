package com.ws.wsAgenticSecurityGateway.intent.model;

import java.util.HashSet;
import java.util.List;

/**
 * Build order step 113: the values a step uses that its request knows only from the person's earlier messages, and the
 * one its card asks them to pick when their words could mean more than one ("refund that order", after two orders).
 * Sealed with the step's hold, so the card restates exactly what the checks found. Each value is its place in the
 * request's own sealed list of earlier values, never a copy of it.
 *
 * @param used each earlier value the step uses, in the step's order
 * @param pick what the card asks the person to pick, or null when it only restates them
 */
public record EarlierUse(List<Used> used, Pick pick) {

    /** The most earlier values one step's card restates. */
    public static final int MOST_USED = 25;
    /** The most a card asks the person to pick from. */
    public static final int MOST_OPTIONS = 20;
    /** The longest value, or word for one, kept. */
    static final int MOST_TEXT = 256;

    public EarlierUse {
        used = used == null ? List.of() : List.copyOf(used);
        if (used.isEmpty() || used.size() > MOST_USED) {
            throw new IllegalArgumentException("a step uses 1 to " + MOST_USED + " earlier values, or none is kept");
        }
    }

    /**
     * One earlier value a step uses.
     *
     * @param place its place in the request's list of earlier values, from 0; for a value of the step that a read of
     *              this request brought back through a typed one, the typed one's place
     * @param as    that value of the step, as its kind shows it, when it isn't the one at the place; else null
     */
    public record Used(int place, String as) {
        public Used {
            if (place < 0 || as != null && (as.isBlank() || as.length() > MOST_TEXT)) {
                throw new IllegalArgumentException("an earlier value a step uses has its place");
            }
        }

        /** Never the value. */
        @Override
        public String toString() {
            return "Used[" + place + "]";
        }
    }

    /**
     * What a card asks the person to pick.
     *
     * @param role    null for what the request is about, {@link EarlierValue#RECIPIENT} for who a send goes to
     * @param word    what one of them is called ("order"), or null for who a send goes to
     * @param held    the place of the one the held step uses (or that its value came back through)
     * @param options the places of those the person may mean, the held one among them, in the order they are shown
     */
    public record Pick(String role, String word, int held, List<Integer> options) {
        public Pick {
            options = options == null ? List.of() : List.copyOf(options);
            if (role != null && !EarlierValue.RECIPIENT.equals(role)
                    || (word == null) != (role != null) || word != null && (word.isBlank() || word.length() > MOST_TEXT)
                    || options.size() < 2 || options.size() > MOST_OPTIONS || !options.contains(held)
                    || new HashSet<>(options).size() != options.size() || options.stream().anyMatch(o -> o < 0)) {
                throw new IllegalArgumentException("a pick is one of 2 to " + MOST_OPTIONS + " earlier values, the "
                        + "step's own among them");
            }
        }
    }
}
