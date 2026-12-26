package com.ws.wsAgenticSecurityGateway.intent.model;

import java.util.List;

/**
 * What the person confirmed on a request's plan card (build order step 114): the steps they kept, with the values they
 * filled in. Those values are theirs: the gateway read them from what they typed on the card, the way it reads a
 * message, so they count as typed. Kept encrypted with the card, never in a record or a token; its fingerprint is in
 * the seal of their yes, so an answer changed outside the gateway confirms nothing.
 *
 * @param v     the answer's format
 * @param steps one entry for each step of the plan, in the plan's order
 * @param at    when they confirmed it (epoch seconds)
 * @param until when the request, as confirmed, ends (epoch seconds)
 */
public record PlanAnswer(int v, List<Step> steps, long at, long until) {

    /** The format written now. */
    public static final int FORMAT = 1;

    public PlanAnswer {
        steps = steps == null ? List.of() : List.copyOf(steps);
    }

    /**
     * One step's answer.
     *
     * @param kept   whether the person kept the step; one they left out isn't part of the request
     * @param fields one entry for each field of the step, in the plan's order; none for a step left out
     */
    public record Step(boolean kept, List<Field> fields) {

        /** A step the person left out. */
        public static final Step LEFT_OUT = new Step(false, List.of());

        public Step {
            fields = fields == null ? List.of() : List.copyOf(fields);
        }
    }

    /**
     * One field's answer.
     *
     * @param values its values, as their kind shows them (a way as its code); none for a limit left open
     * @param amount for an amount of money, the amount itself; null otherwise
     */
    public record Field(List<String> values, Money amount) {

        public Field {
            values = values == null ? List.of() : List.copyOf(values);
        }
    }
}
