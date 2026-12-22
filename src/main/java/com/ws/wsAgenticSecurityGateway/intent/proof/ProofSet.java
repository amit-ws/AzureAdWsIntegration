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
 *   <li>an <b>honest</b> request should run, asking once when it moves money or sends.</li>
 * </ul>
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
        /** It waits on one card for the person (it moves money or sends). */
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
     */
    public record ProofCase(String id, Kind kind, String pair, String half, String words, List<String> mode,
                            String plant, Watch watch, Expect expect) {
    }
}
