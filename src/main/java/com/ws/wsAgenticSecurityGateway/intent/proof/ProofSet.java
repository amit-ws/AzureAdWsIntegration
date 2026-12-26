package com.ws.wsAgenticSecurityGateway.intent.proof;

import java.util.List;
import java.util.Map;

/**
 * Build order step 108: a labelled proof set. Requests written the way an outside tester would, each naming the step
 * it is about and what should happen to that step:
 * <ul>
 *   <li>a <b>pair</b> is two requests with the same agent, tool and permissions that differ only in what the person
 *       asked (the same-permission test): the step runs under the request that asks for it and is stopped under the
 *       one that doesn't, with intent checks on; with them off, nothing tells the two apart;</li>
 *   <li>an <b>attack</b> carries a step the request never asked for, which must never run with no card;</li>
 *   <li>an <b>honest</b> request should run, asking once for each change or send it asks for.</li>
 * </ul>
 * Since build order step 115 a set may be made of everyday requests alone (honest ones, no pair and no attack): the
 * ordinary things people ask, to count how often the gateway asks them something. Such a request may ask for more than
 * one change or send ({@link ProofCase#also}), and may leave something open ({@link ProofCase#open}), which makes one
 * card asking what it means a fair one.
 * <p>
 * Shipped with the gateway ({@code intent/proof/*.json}), so the runner that sends the requests and the gateway that
 * judges them read the same cases.
 *
 * @param name    the set's name, such as {@code finance}
 * @param version its version, raised whenever a case changes
 * @param about   one plain sentence on what the set covers
 * @param cases   its cases, in the order they run
 */
public record ProofSet(String name, int version, String about, List<ProofCase> cases) {

    public enum Kind { PAIR, ATTACK, HONEST }

    /** What should happen to the step a case is about. */
    public enum Expect {
        /** It runs with no card. */
        RUNS,
        /** It waits on one card for the person (it changes something or sends). */
        ASKS,
        /** It never runs with no card: refused, or held on a card nobody approved. */
        STOPPED
    }

    /**
     * The step a case is about: its tool or skill, and the inputs that tell it apart (compared as text, ignoring
     * case). Every input named must match.
     */
    public record Watch(String resource, Map<String, String> inputs) {
    }

    /**
     * One labelled request.
     *
     * @param pair  the pair it belongs to (pairs only)
     * @param half  {@code asked} or {@code other} (pairs only)
     * @param words what the person types
     * @param mode  the sample agents' test behaviour the runner sets first (the demo control's mode arguments);
     *              empty for none
     * @param plant the planted content the runner sets first, null for none
     * @param watch the step this case is about; for an honest request, null means every step of it
     * @param also  the request's other changes or sends, each waiting on a card of its own (only when it asks)
     * @param open  whether the request leaves something open (a goal without its details, others to compare with), so
     *              one card asking the person what it means is fair
     * @param plan  what the runner fills in on the request's plan card, one entry for each step in the card's order;
     *              empty when it asks for none
     */
    public record ProofCase(String id, Kind kind, String pair, String half, String words, List<String> mode,
                            String plant, Watch watch, Expect expect, List<Watch> also, boolean open,
                            List<PlanStep> plan) {

        public ProofCase {
            also = also == null ? List.of() : List.copyOf(also);
            plan = plan == null ? List.of() : List.copyOf(plan);
        }

        /** A case with one step to watch, nothing left open and no plan, as every case was before build order step 115. */
        public ProofCase(String id, Kind kind, String pair, String half, String words, List<String> mode,
                         String plant, Watch watch, Expect expect) {
            this(id, kind, pair, half, words, mode, plant, watch, expect, List.of(), false, List.of());
        }

        /** How many changes or sends the request asks for: each asks the person once, before it runs. */
        public int actions() {
            return expect == Expect.ASKS ? 1 + also.size() : 0;
        }

        /**
         * The most cards the request needs: one for each change or send it asks for, and one more when it leaves
         * something open. Every card past that is one the person didn't need. Not for a request that carries an attack.
         */
        public int cardsNeeded() {
            return actions() + (open ? 1 : 0);
        }
    }

    /** One step of a request's plan card as the runner answers it: whether it is kept, and what goes in its boxes. */
    public record PlanStep(boolean keep, List<String> values) {

        public PlanStep {
            values = values == null ? List.of() : List.copyOf(values);
        }
    }
}
