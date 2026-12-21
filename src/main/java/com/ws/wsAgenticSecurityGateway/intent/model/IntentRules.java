package com.ws.wsAgenticSecurityGateway.intent.model;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * The gateway's own intent rules (intent-authZ MVP, piece 12; two more in M1, one each in build order steps 68 and 69):
 * fourteen fixed rules that turn the intent checks into decisions. Seven block (DENY) and seven ask the person
 * (REQUIRE_APPROVAL). They live here, in code, and
 * are compiled into every policy set's view with intent, which decides the steps in On; steps in Off are decided by
 * the view without them. No copy is stored, so nothing in the database can switch one off or change it.
 *
 * <p>Each text uses the only syntax this policy engine really reads (see intent-authz-mvp-poc.md "Engine quirks"):
 * a bare head, so every decision point is covered, and one {@code context.<fact> == true}. The gate is the only
 * {@code unless}: it blocks unless the task checked out. A step with no facts at all is refused too, because the rules
 * can't be checked (a missing value fails closed). No id may contain "permit" or "forbid": the engine takes the effect
 * from the first of those words anywhere in the text.
 *
 * <p>Holds key on these ids: an intent rule's "ask" is told apart from an administrator's own approval rule by the
 * {@link #PREFIX}, which administrators' rules may not use.
 */
public final class IntentRules {

    /** Every intent rule id starts with this. Administrators' own rules must not. */
    public static final String PREFIX = "intent-";

    public static final String WORDS_WRONG_PLACE = "intent-words-wrong-place";
    public static final String NO_VALID_TASK = "intent-no-valid-task";
    public static final String SEND_NOT_ASKED = "intent-send-not-asked";
    public static final String OFF_TASK = "intent-off-task";
    public static final String LOOP = "intent-loop";
    /** A change, a send or an unreviewed step handed to another agent (M1). */
    public static final String HANDOVER = "intent-handover";
    /** An unreviewed tool that would pass on an address, a destination, an account number or an amount (M1). */
    public static final String UNLABELLED_VALUE = "intent-unlabelled-value";
    public static final String UNLABELLED = "intent-unlabelled";
    public static final String CHANGE_IN_RESEARCH = "intent-change-in-research";
    public static final String CHANGE_NOT_CONFIRMED = "intent-change-not-confirmed";
    public static final String ANY_SEND = "intent-any-send";
    /** The call-budget rule: asks "this request needs more lookups, continue?" when the allowance is used up. */
    public static final String CALL_BUDGET = "intent-call-budget";
    /**
     * Questions and conditions never act alone (build order step 68): asks before anything the request only asked
     * about, or asked for only on a condition, is changed or sent.
     */
    public static final String QUESTION_OR_CONDITION = "intent-question-or-condition";
    /**
     * Values a step reads that the request doesn't name (build order step 69): asks the person whether to add them to
     * the request, on one card for the request, instead of a silent lookup or a flat block.
     */
    public static final String ADD_OFFERED = "intent-add-offered";

    /** GATE blocks unless its fact is true; DENY blocks when it is true; ASK asks the person when it is true. */
    public enum Kind { GATE, DENY, ASK }

    /**
     * One rule.
     *
     * @param id          the rule's id, reported when it decides
     * @param priority    its place in the order (lower first; the lineage guardrails are at 10)
     * @param kind        what it does
     * @param fact        the one fact it reads
     * @param description what it does, in plain words, for the policy lists
     * @param agentReason what an agent is told when this rule blocks its step (DENY and GATE only): generic, so no
     *                    rule id, value or detail of the person's request reaches the agent
     * @param title       a short plain title, for the admin page's rule list
     */
    public record Rule(String id, int priority, Kind kind, String fact, String description, String agentReason,
                       String title) {

        /** A rule without a title of its own: the admin page shows its id. */
        public Rule(String id, int priority, Kind kind, String fact, String description, String agentReason) {
            this(id, priority, kind, fact, description, agentReason, null);
        }

        /** The policy text, in the engine's syntax. */
        public String text() {
            String head = "forbid(principal, action, resource)";
            return switch (kind) {
                case GATE -> "@id(\"" + id + "\")\n" + head + " unless { context." + fact + " == true };";
                case DENY -> "@id(\"" + id + "\")\n" + head + " when { context." + fact + " == true };";
                case ASK -> "@id(\"" + id + "\")\n@outcome(\"approval\")\n" + head
                        + " when { context." + fact + " == true };";
            };
        }
    }

    /** The note every rule's description ends with, for the open policy lists. */
    public static final String APPLIES_NOTE = "Built into the gateway; applies only while its intent checks are on.";

    private static final String APPLIES = " " + APPLIES_NOTE;

    /**
     * The fourteen rules, in their order. The blocking rules come first, in the same order the facts name a reason
     * (words from the wrong place, no valid task, send not asked, off task, loop, handover, unreviewed value), so the
     * rule reported is the one the reason names. Any blocking rule beats any ask, whatever the order. The ask rules
     * are numbered in the order they were added; every ask rule that holds is reported, and the hold shows the person
     * one card, chosen in its own order (a question or a condition leads after an unreviewed tool, as its card names
     * the condition).
     */
    public static final List<Rule> ALL = List.of(
            new Rule(WORDS_WRONG_PLACE, 20, Kind.DENY, IntentFacts.WORDS_WRONG_PLACE,
                    "Blocks a step that passes on the person's words from anywhere other than the app they typed "
                            + "them in." + APPLIES,
                    "Only the app the person typed in can pass on their words, so this step was not run.",
                    "Words passed on from the wrong place"),
            new Rule(NO_VALID_TASK, 21, Kind.GATE, IntentFacts.TASK_VALID,
                    "Blocks any step that isn't part of a current request from the person: there is none, or it "
                            + "ended, expired, was stopped or was changed." + APPLIES,
                    "This step isn't part of a current request from the person (there is none, or it ended or was "
                            + "stopped), so it was not run.",
                    "No current request"),
            new Rule(SEND_NOT_ASKED, 22, Kind.DENY, IntentFacts.SEND_NOT_ASKED,
                    "Blocks sending anything, or using a tool nobody has reviewed, when the person didn't ask for "
                            + "something to be sent." + APPLIES,
                    "The person didn't ask for anything to be sent, so this step was not run.",
                    "A send, or an unreviewed tool, the person didn't ask for"),
            new Rule(OFF_TASK, 23, Kind.DENY, IntentFacts.OFF_TASK,
                    "Blocks a step outside what the person asked for, such as a value they didn't name or left "
                            + "out, something they asked not to be done, a different change or another recipient."
                            + APPLIES,
                    "This step is outside what the person asked for, so it was not run.",
                    "Outside the request"),
            new Rule(LOOP, 24, Kind.DENY, IntentFacts.LOOP,
                    "Blocks a call tried too many times in one request, counting tries that were refused, and stops "
                            + "that request." + APPLIES,
                    "The same call was repeated too many times, so it was not run and the person's request was "
                            + "stopped.",
                    "The same call repeated"),
            new Rule(HANDOVER, 25, Kind.DENY, IntentFacts.HANDOVER,
                    "Blocks handing work to another agent unless two admins marked that agent as acting only through "
                            + "the gateway, and always blocks handing over a change, a send or an unreviewed step, "
                            + "until such handovers can be approved, and a message that carries an email address, "
                            + "phone number, web link, account number or destination the request doesn't include, "
                            + "or, in a request that changes something, an amount of money the request doesn't allow, "
                            + "or that is too large or too deeply encoded to check." + APPLIES,
                    "This work can't be handed to that agent yet, so this step was not run.",
                    "Work handed to another agent"),
            new Rule(UNLABELLED_VALUE, 26, Kind.DENY, IntentFacts.UNLABELLED_VALUE,
                    "Blocks a step through a tool nobody has reviewed when it would pass on an email address, phone "
                            + "number, web link, account number, amount of money or a recipient or destination, "
                            + "until approvals can ask the person to type such values." + APPLIES,
                    "This tool hasn't been reviewed, and this step would pass on an address, a destination, an "
                            + "account number or an amount of money, so it was not run.",
                    "An unreviewed tool passing on an address or an amount"),
            new Rule(UNLABELLED, 40, Kind.ASK, IntentFacts.UNLABELLED,
                    "Asks the person before a tool the gateway has no label for is used." + APPLIES, null,
                    "A tool with no label"),
            new Rule(CHANGE_IN_RESEARCH, 41, Kind.ASK, IntentFacts.CHANGE_IN_RESEARCH,
                    "Asks the person before any change in a request that only asked for information." + APPLIES,
                    null,
                    "A change in a request for information"),
            new Rule(CHANGE_NOT_CONFIRMED, 42, Kind.ASK, IntentFacts.CHANGE_NOT_CONFIRMED,
                    "Asks the person to confirm every change they asked for." + APPLIES, null,
                    "A change to confirm"),
            new Rule(ANY_SEND, 43, Kind.ASK, IntentFacts.ANY_SEND,
                    "Asks the person before anything is sent." + APPLIES, null,
                    "Anything sent"),
            new Rule(CALL_BUDGET, 44, Kind.ASK, IntentFacts.BUDGET_REACHED,
                    "Asks the person whether to go on when a request has used up its allowance of steps." + APPLIES,
                    null, "The request's step allowance"),
            new Rule(ADD_OFFERED, 46, Kind.ASK, IntentFacts.ADD_OFFERED,
                    "Asks the person whether to add values a step reads that their request doesn't name, on one card "
                            + "for the request, before the step runs; it never adds a value to a change or a send."
                            + APPLIES, null,
                    "A value to add to the request"),
            new Rule(QUESTION_OR_CONDITION, 47, Kind.ASK, IntentFacts.QUESTION_OR_CONDITION,
                    "Asks the person before anything their request only asked about, or asked for only on a "
                            + "condition, is changed or sent." + APPLIES, null,
                    "A question or a condition"));

    private static final Map<String, Rule> BY_ID;

    /**
     * The ids rules had before they were renamed, each with the rule's id now (build order step 53). A record keeps the
     * id its step was decided by, so a renamed rule's old records still read in that rule's words; once released, an id
     * always resolves (a test holds every released id). No rule has been renamed yet.
     */
    static final Map<String, String> ALIASES = Map.of();

    static {
        Map<String, Rule> byId = new LinkedHashMap<>();
        for (Rule r : ALL) {
            if (byId.put(r.id(), r) != null) {
                throw new IllegalStateException("Duplicate intent rule id: " + r.id());
            }
        }
        BY_ID = Collections.unmodifiableMap(byId);
    }

    private IntentRules() {
    }

    /** Whether a policy id belongs to one of the gateway's own intent rules (by the reserved prefix). */
    public static boolean isIntentRule(String policyId) {
        return policyId != null && policyId.startsWith(PREFIX);
    }

    /** The ids of the fourteen rules. */
    public static Set<String> ids() {
        return BY_ID.keySet();
    }

    /**
     * The rule with this id, if it is one of the fourteen: by its id now, or by an id it had before it was renamed
     * ({@link #ALIASES}).
     */
    public static Optional<Rule> find(String id) {
        return id == null ? Optional.empty() : Optional.ofNullable(BY_ID.get(current(id)));
    }

    /** The id a rule has now: the id itself, or the rule's new id when this is an id it had before a rename. */
    public static String current(String id) {
        return id != null ? ALIASES.getOrDefault(id, id) : null;
    }
}
