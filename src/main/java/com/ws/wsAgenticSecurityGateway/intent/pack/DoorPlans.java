package com.ws.wsAgenticSecurityGateway.intent.pack;

import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * What a door can ask a person to fill in before a request runs (build order step 114): the plans its config pack has
 * in force, and each of its request forms in force as a step of its own, for a request that asks for several things and
 * leaves something out. Everything here was approved by an admin with the pack; the assistant adds nothing.
 *
 * @param plans the plans, in key order
 * @param steps each request form in force as one step, by the part of a request it reads ("read", "change", "send")
 */
public record DoorPlans(List<Plan> plans, Map<String, Step> steps) {

    /**
     * The most values a step may be about when its form sets no limit of its own: as many as one part of a stored
     * request may name. The door's own limit on one request lowers it.
     */
    static final int MOST_NAMED = 50;

    /** A door with no plans and no forms. */
    public static final DoorPlans NONE = new DoorPlans(List.of(), Map.of());

    private static final Pattern BETWEEN = Pattern.compile("[\\s\\p{Pd}_]+");

    public DoorPlans {
        plans = plans == null ? List.of() : List.copyOf(plans);
        steps = steps == null ? Map.of() : Map.copyOf(steps);
    }

    /**
     * A plan: the steps a big goal takes.
     *
     * @param key     its key in the pack
     * @param title   its title
     * @param phrases the words that ask for it, as {@link #plain} writes them
     * @param steps   its steps, in the order its card shows them
     */
    public record Plan(String key, String title, List<String> phrases, List<Step> steps) {

        public Plan {
            phrases = List.copyOf(phrases);
            steps = List.copyOf(steps);
        }
    }

    /**
     * One step of a plan.
     *
     * @param part     the part of a request it is ("read", "change" or "send")
     * @param action   the pack's action it takes
     * @param text     its line on the card
     * @param optional whether the person may leave it out
     * @param fields   what the person fills in for it
     */
    public record Step(String part, String action, String text, boolean optional, List<Field> fields) {

        public Step {
            fields = List.copyOf(fields);
        }
    }

    /**
     * One part of a request a step asks for.
     *
     * @param role  the part ("target", "amount", ...)
     * @param kind  the kind of value it is, by key; null for a way an action goes
     * @param rule  how the gateway holds a step to it ("is", "exactly", "as typed", "at most")
     * @param most  the most values it takes
     * @param label what the card calls it
     * @param type  the one of its kind's types it must be; null for any
     * @param ways  for a way an action goes, the pack's codes to choose from; else empty
     */
    public record Field(String role, String kind, String rule, int most, String label, String type,
                        List<String> ways) {

        public Field {
            ways = ways == null ? List.of() : List.copyOf(ways);
        }

        /**
         * Whether a step can't be done without it. Only a limit ("at most") may stay open: with none, the step's own
         * card shows the amount before it runs.
         */
        public boolean required() {
            return !"at most".equals(rule);
        }
    }

    /**
     * The plan these words ask for: the one with the longest phrase in them, whole words, in any case, with any spaces
     * or dashes between its words; null when they ask for none.
     *
     * @param typed only what the person typed, never pasted text
     */
    public Plan askedFor(String typed) {
        if (typed == null || typed.isBlank() || plans.isEmpty()) {
            return null;
        }
        String words = plain(typed);
        Plan best = null;
        int longest = 0;
        for (Plan p : plans) {
            for (String phrase : p.phrases()) {
                if (phrase.length() > longest && PackFile.quotedIn(words, phrase)) {
                    best = p;
                    longest = phrase.length();
                }
            }
        }
        return best;
    }

    /** Words as phrases are compared: in lower case, with one space for every run of spaces and dashes. */
    static String plain(String words) {
        return words == null ? "" : BETWEEN.matcher(words.toLowerCase(Locale.ROOT)).replaceAll(" ").strip();
    }
}
