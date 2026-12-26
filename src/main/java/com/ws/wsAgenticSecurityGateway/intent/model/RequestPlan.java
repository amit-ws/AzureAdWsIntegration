package com.ws.wsAgenticSecurityGateway.intent.model;

import com.fasterxml.jackson.annotation.JsonIgnore;

import java.util.List;

/**
 * The steps a request asks the person to fill in and confirm before anything runs (build order step 114). A big goal
 * ("handle this return") names no exact action, and several asks at once may leave out what one of them is about, so
 * the person says so first, on one card. The steps come from the door's config pack, which an admin approved, and from
 * the parts the person asked for: never from the assistant. It is sealed inside the request as it was asked; what the
 * person answered is kept with the card ({@link PlanAnswer}).
 *
 * @param key   the plan's key in the config pack; null for one made of the request's own parts
 * @param title what the card calls it; null for one made of the request's own parts
 * @param steps its steps, in the order the card shows them, at most one for each part of a request
 */
public record RequestPlan(String key, String title, List<Step> steps) {

    /** The part of a request a step is, as config packs name parts. */
    public static final String READ = "read";
    public static final String CHANGE = "change";
    public static final String SEND = "send";
    /** The most steps a plan has: one for each part of a request. */
    public static final int MOST_STEPS = 3;

    public RequestPlan {
        steps = steps == null ? List.of() : List.copyOf(steps);
    }

    /**
     * One step.
     *
     * @param part     the part of a request it is ("read", "change" or "send")
     * @param action   the config pack action it takes
     * @param text     its line on the card
     * @param optional whether the person may leave it out
     * @param fields   what the person fills in for it
     */
    public record Step(String part, String action, String text, boolean optional, List<Field> fields) {

        public Step {
            fields = fields == null ? List.of() : List.copyOf(fields);
        }

        /** What the step does; null for a part no request has. */
        @JsonIgnore
        public Clause.Effect effect() {
            if (part == null) {
                return null;
            }
            return switch (part) {
                case READ -> Clause.Effect.READ;
                case CHANGE -> Clause.Effect.CHANGE;
                case SEND -> Clause.Effect.SEND;
                default -> null;
            };
        }

        /** Whether everything the step can't be done without already has a value from the message. */
        @JsonIgnore
        public boolean filled() {
            return fields.stream().noneMatch(f -> f.required() && f.values().isEmpty());
        }
    }

    /**
     * One value, or list of values, the person fills in for a step.
     *
     * @param role     the part of the request it gives ("target", "amount", ...), as config packs name them
     * @param kind     the kind of value it is, by its key in the config pack; null for a way an action goes
     * @param required whether the step can't be done without it
     * @param most     the most values it takes
     * @param label    what the card calls it
     * @param type     the one of its kind's types it must be ("payment"); null for any
     * @param ways     for a way an action goes, the config pack's codes to choose from; else empty
     * @param values   the values the message already names for it, as their kind shows them: the card starts with them
     */
    public record Field(String role, String kind, boolean required, int most, String label, String type,
                        List<String> ways, List<String> values) {

        public Field {
            ways = ways == null ? List.of() : List.copyOf(ways);
            values = values == null ? List.of() : List.copyOf(values);
        }

        /** The same field starting with these values. */
        public Field starting(List<String> with) {
            return new Field(role, kind, required, most, label, type, ways, with);
        }
    }
}
