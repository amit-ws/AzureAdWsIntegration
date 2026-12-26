package com.ws.wsAgenticSecurityGateway.intent.model;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * The gateway's own intent rules (intent-authZ MVP, piece 12; two more in M1, one each in build order steps 68 and 69,
 * two in step 83, one each in steps 86, 87, 101 and 114): twenty fixed rules that turn the intent checks into decisions.
 * Nine block (DENY) and eleven ask the person (REQUIRE_APPROVAL). They live here, in code, and are compiled into every
 * policy set's view with intent, which decides the steps in On; steps in Off are decided by the view without them. No
 * copy is stored, so nothing in the database can switch one off or change it.
 *
 * <p>Each text uses the only syntax this policy engine really reads (see intent-authz-mvp-poc.md "Engine quirks"):
 * a bare head, so every decision point is covered, and one {@code context.<fact> == true}. The gate is the only
 * {@code unless}: it blocks unless the task checked out. A step with no facts at all is refused too, because the rules
 * can't be checked (a missing value fails closed). No id may contain "permit" or "forbid": the engine takes the effect
 * from the first of those words anywhere in the text.
 *
 * <p>Holds key on these ids: an intent rule's "ask" is told apart from an administrator's own approval rule by the
 * {@link #PREFIX}, which administrators' rules may not use.
 *
 * <p>Since build order step 79 each rule also says what it does beyond its decision, and the holds read it here: a
 * blocking rule's fact refuses a step for good (no approval lifts it, so the step is never held and an approved step
 * it blocks on its fresh facts doesn't run); an ask rule names the card it asks with and that card's place among the
 * cards. Nothing else lists the rules, so a rule added here is enforced the same way everywhere at once.
 */
public final class IntentRules {

    /** Every intent rule id starts with this. Administrators' own rules must not. */
    public static final String PREFIX = "intent-";

    public static final String WORDS_WRONG_PLACE = "intent-words-wrong-place";
    public static final String NO_VALID_TASK = "intent-no-valid-task";
    public static final String SEND_NOT_ASKED = "intent-send-not-asked";
    public static final String OFF_TASK = "intent-off-task";
    public static final String LOOP = "intent-loop";
    /** Work handed to another agent that can't run and can't wait for the person (M1; build order step 87). */
    public static final String HANDOVER = "intent-handover";
    /**
     * Work handed to an agent nobody marked, or a change, a send or an unreviewed step handed to any agent (build order
     * step 87): asks the person, on a card with the exact message.
     */
    public static final String HANDOVER_ASK = "intent-handover-ask";
    /** An unreviewed tool that would pass on an address, a destination, an account number or an amount (M1). */
    public static final String UNLABELLED_VALUE = "intent-unlabelled-value";
    /** A value a reviewed tool's label doesn't allow for one of its inputs (build order step 83). */
    public static final String INPUT_NOT_ALLOWED = "intent-input-not-allowed";
    /** Build order step 101: a step that would move more money than its request allows. */
    public static final String OVER_LIMIT = "intent-over-limit";
    /** An input of a reviewed tool its label gives no role (build order step 83, rule 45): asks the person. */
    public static final String UNCOVERED_INPUT = "intent-uncovered-input";
    public static final String UNLABELLED = "intent-unlabelled";
    /**
     * A change in a request that only asked for information. The id was released before the engine was made neutral
     * (build order step 79) and a released id never changes, so it keeps its first wording.
     */
    public static final String CHANGE_IN_READ_ONLY = "intent-change-in-research";
    public static final String CHANGE_NOT_CONFIRMED = "intent-change-not-confirmed";
    public static final String ANY_SEND = "intent-any-send";
    /** The call-budget rule: asks "this request needs more steps, continue?" when the allowance is used up. */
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
    /**
     * Search words or free text that carry an address, or an amount of money, the request doesn't include (build order
     * step 86): asks the person before the step runs.
     */
    public static final String FREE_TEXT_VALUE = "intent-free-text-value";
    /**
     * A request with a plan the person hasn't confirmed (build order step 114): asks them to fill in and confirm it, on
     * one card for the request, before any of its steps runs.
     */
    public static final String CONFIRM_PLAN = "intent-confirm-plan";

    /** GATE blocks unless its fact is true; DENY blocks when it is true; ASK asks the person when it is true. */
    public enum Kind { GATE, DENY, ASK }

    /**
     * Where the card an administrator's own approval rule asks with goes among the rules' cards (build order step 79):
     * after every exact reason a rule names, before values to add.
     */
    public static final int POLICY_CARD_RANK = 60;

    /**
     * The card an ask rule asks the person with when its fact holds (build order step 79): its own card, or another
     * one when a second fact has a given value (a tool that changed since it was reviewed; a step asked for only on a
     * condition, whose card names the condition).
     *
     * @param card      the card shown
     * @param whenFact  the fact that picks the other card, or null when there is none
     * @param whenValue the value of that fact that picks it
     * @param instead   the other card
     */
    public record Card(HoldCard card, String whenFact, Object whenValue, HoldCard instead) {

        /** A card with no other. */
        public static Card of(HoldCard card) {
            return new Card(card, null, null, null);
        }

        /** The card these facts pick. */
        public HoldCard pick(Map<String, Object> facts) {
            return whenFact != null && facts != null && Objects.equals(whenValue, facts.get(whenFact)) ? instead : card;
        }
    }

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
     * @param card        the card an ask rule asks with (build order step 79), or null: a blocking rule and the gate
     *                    have none, and so does the call-budget rule, which asks on its own "continue?" card and adds
     *                    nothing to another card
     * @param cardRank    the card's place among the cards (lower first; the policy card is at
     *                    {@link #POLICY_CARD_RANK}); 0 for a rule with no card
     */
    public record Rule(String id, int priority, Kind kind, String fact, String description, String agentReason,
                       String title, Card card, int cardRank) {

        /** A rule with a title and no card. */
        public Rule(String id, int priority, Kind kind, String fact, String description, String agentReason,
                    String title) {
            this(id, priority, kind, fact, description, agentReason, title, null, 0);
        }

        /** A rule without a title of its own: the admin page shows its id. */
        public Rule(String id, int priority, Kind kind, String fact, String description, String agentReason) {
            this(id, priority, kind, fact, description, agentReason, null);
        }

        /** Whether the rule's fact holds in these facts: true, not just present. */
        public boolean holds(Map<String, Object> facts) {
            return facts != null && Boolean.TRUE.equals(facts.get(fact));
        }

        /**
         * The code an approved step this blocking rule refuses is reported with (build order step 79): the id
         * without the prefix, in capitals ("intent-off-task" is OFF_TASK).
         */
        public String blockCode() {
            String rest = id.startsWith(PREFIX) ? id.substring(PREFIX.length()) : id;
            return rest.replace('-', '_').toUpperCase(Locale.ROOT);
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
     * The twenty rules, in their order. The blocking rules come first, in the same order the facts name a reason
     * (words from the wrong place, no valid task, send not asked, off task, loop, handover, unreviewed value, a value
     * the tool's review doesn't allow), so the rule reported is the one the reason names. Any blocking rule beats any
     * ask, whatever the order. The ask rules are numbered in the order they were added; every ask rule that holds is
     * reported, and the hold shows the person one card, chosen in its own order (a question or a condition leads after
     * an unreviewed tool, as its card names the condition).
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
                            + "something to be sent. After a request the gateway couldn't read, a reviewed send to "
                            + "one recipient asks instead." + APPLIES,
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
                    "Blocks handing work to another agent when the message is too large or too deeply encoded to "
                            + "check or carries values that can't all be typed again on a card; when it goes to an "
                            + "agent two admins marked as acting only through the gateway and carries an email "
                            + "address, phone number, web link, account number or destination the request doesn't "
                            + "include, or, in a request that changes something, an amount of money the request "
                            + "doesn't allow; and when nobody has reviewed the step and the person didn't ask for "
                            + "something to be sent." + APPLIES,
                    "This work can't be handed to that agent, so this step was not run.",
                    "Work handed to another agent"),
            new Rule(UNLABELLED_VALUE, 26, Kind.DENY, IntentFacts.UNLABELLED_VALUE,
                    "Blocks a step through a tool nobody has reviewed when its inputs are too large or too deeply "
                            + "encoded to check, or would pass on an email address, phone number, web link, account "
                            + "number, amount of money or a recipient or destination that can't all be typed again on "
                            + "a card; otherwise the person types each of them again before the step runs." + APPLIES,
                    "This tool hasn't been reviewed, and the person can't confirm what this step would pass on, "
                            + "so it was not run.",
                    "An unreviewed tool passing on values that can't be confirmed"),
            new Rule(INPUT_NOT_ALLOWED, 27, Kind.DENY, IntentFacts.INPUT_NOT_ALLOWED,
                    "Blocks a step that gives one of a reviewed tool's inputs a value its review doesn't allow: an "
                            + "input the review says is never used, or a fixed input with any other value." + APPLIES,
                    "This tool's review doesn't allow a value this step gives one of its inputs, so it was not run.",
                    "A value the tool's review doesn't allow"),
            new Rule(OVER_LIMIT, 28, Kind.DENY, IntentFacts.OVER_LIMIT,
                    "Blocks a step that would move more money than its request allows. In each currency, what the "
                            + "request's steps spent, what waits for the person and this step together can't go past "
                            + "the lowest \"up to\" amount the request names (or its exact amounts added up); a step "
                            + "in a currency the request names no amount in is blocked too, and a step that moves "
                            + "money without saying how much counts as the whole amount. Totals are kept by the "
                            + "gateway, so they hold through the person's approvals and restarts." + APPLIES,
                    "This step would move more money than the request allows, so it was not run.",
                    "Money past what the request allows"),
            new Rule(UNLABELLED, 40, Kind.ASK, IntentFacts.UNLABELLED,
                    "Asks the person before a tool the gateway has no label for is used." + APPLIES, null,
                    "A tool with no label",
                    new Card(HoldCard.UNLABELLED, IntentFacts.TOOL_CHANGED, Boolean.TRUE, HoldCard.CHANGED_TOOL), 10),
            new Rule(CHANGE_IN_READ_ONLY, 41, Kind.ASK, IntentFacts.CHANGE_IN_READ_ONLY,
                    "Asks the person before any change in a request that only asked for information." + APPLIES,
                    null,
                    "A change in a request for information", Card.of(HoldCard.CHANGE_IN_RESEARCH), 30),
            new Rule(CHANGE_NOT_CONFIRMED, 42, Kind.ASK, IntentFacts.CHANGE_NOT_CONFIRMED,
                    "Asks the person to confirm every change they asked for." + APPLIES, null,
                    "A change to confirm", Card.of(HoldCard.CHANGE_NOT_CONFIRMED), 40),
            new Rule(ANY_SEND, 43, Kind.ASK, IntentFacts.ANY_SEND,
                    "Asks the person before anything is sent. For a recipient the request didn't name, or after a "
                            + "request the gateway couldn't read, the person types the recipient again; for a group "
                            + "the request didn't name, the card says which one." + APPLIES,
                    null, "Anything sent",
                    new Card(HoldCard.SEND, IntentFacts.NEW_RECIPIENT, Boolean.TRUE, HoldCard.NEW_RECIPIENT), 50),
            new Rule(CALL_BUDGET, 44, Kind.ASK, IntentFacts.BUDGET_REACHED,
                    "Asks the person whether to go on when a request has used up its allowance of steps." + APPLIES,
                    null, "The request's step allowance"),
            new Rule(UNCOVERED_INPUT, 45, Kind.ASK, IntentFacts.UNCOVERED_INPUT,
                    "Asks the person before a reviewed tool is used with an input its review doesn't say what it's "
                            + "for, such as one the tool gained after its review; a call that leaves such an input "
                            + "out isn't asked about." + APPLIES, null,
                    "An input nobody has reviewed", Card.of(HoldCard.UNCOVERED_INPUT), 15),
            new Rule(ADD_OFFERED, 46, Kind.ASK, IntentFacts.ADD_OFFERED,
                    "Asks the person whether to add values a step reads that their request doesn't name, on one card "
                            + "for the request, before the step runs; it never adds a value to a change or a send."
                            + APPLIES, null,
                    "A value to add to the request", Card.of(HoldCard.ADD), 70),
            new Rule(QUESTION_OR_CONDITION, 47, Kind.ASK, IntentFacts.QUESTION_OR_CONDITION,
                    "Asks the person before anything their request only asked about, or asked for only on a "
                            + "condition, is changed or sent." + APPLIES, null,
                    "A question or a condition",
                    new Card(HoldCard.QUESTION, IntentFacts.STEP_MOOD, Clause.Mood.CONDITION.name(),
                            HoldCard.CONDITION),
                    20),
            new Rule(FREE_TEXT_VALUE, 48, Kind.ASK, IntentFacts.FREE_TEXT_VALUE,
                    "Asks the person before a reviewed tool reads or changes something with search words or free "
                            + "text that carry an email address, phone number, web link, account number or "
                            + "destination the request doesn't include, or, in a request that changes something, an "
                            + "amount of money the request doesn't allow, or text too large or too deeply encoded to "
                            + "check." + APPLIES,
                    null, "Free text carrying an address or an amount", Card.of(HoldCard.FREE_TEXT), 55),
            new Rule(HANDOVER_ASK, 49, Kind.ASK, IntentFacts.HANDOVER_ASK,
                    "Asks the person before work is handed to an agent nobody marked as acting only through the "
                            + "gateway, or a change, a send or a step nobody has reviewed is handed to any agent: the "
                            + "card shows the exact message, and the person types again each record number, address "
                            + "and amount of money in it that the request doesn't include." + APPLIES,
                    null, "Work handed to another agent, to approve", Card.of(HoldCard.HANDOVER), 5),
            new Rule(CONFIRM_PLAN, 50, Kind.ASK, IntentFacts.PLAN_TO_CONFIRM,
                    "Asks the person to fill in and confirm a short plan before any step runs, when their request is a "
                            + "goal the app's config pack has a plan for, or asks for several things and doesn't say "
                            + "what one of them acts on." + APPLIES, null,
                    "A plan to confirm", Card.of(HoldCard.PLAN), 1));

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

    /**
     * The first blocking rule whose fact holds, in the rules' order, or none (build order step 79). No approval lifts
     * it: a step it blocks is never held, and an approved step it blocks on its fresh facts doesn't run.
     */
    public static Optional<Rule> refusing(Map<String, Object> facts) {
        return ALL.stream().filter(r -> r.kind() == Kind.DENY && r.holds(facts)).findFirst();
    }

    /** Whether the gate is shut: its fact doesn't hold, so no step may run (build order step 79). */
    public static boolean gateShut(Map<String, Object> facts) {
        return ALL.stream().anyMatch(r -> r.kind() == Kind.GATE && !r.holds(facts));
    }

    /**
     * Every card the person is asked with, in card order (build order step 79): the card of each ask rule whose fact
     * holds, and the policy card when an administrator's own rule asked. The first is the card shown; the rest are its
     * other reasons.
     *
     * @param policyAsked whether an administrator's own approval rule asked (or the engine didn't say which rule did)
     */
    public static List<HoldCard> cards(Map<String, Object> facts, boolean policyAsked) {
        List<Rule> asking = new ArrayList<>();
        for (Rule r : ALL) {
            if (r.kind() == Kind.ASK && r.card() != null && r.holds(facts)) {
                asking.add(r);
            }
        }
        asking.sort(Comparator.comparingInt(Rule::cardRank));
        List<HoldCard> out = new ArrayList<>(asking.size() + 1);
        boolean policyPlaced = !policyAsked;
        for (Rule r : asking) {
            if (!policyPlaced && r.cardRank() > POLICY_CARD_RANK) {
                out.add(HoldCard.POLICY);
                policyPlaced = true;
            }
            out.add(r.card().pick(facts));
        }
        if (!policyPlaced) {
            out.add(HoldCard.POLICY);
        }
        return out;
    }

    /**
     * The cards that say what the request itself asked of a change or a send, strongest first (build order step 113):
     * asked for only on a condition, only asked about, and made in a request for information.
     */
    public static List<HoldCard> onlyAsked() {
        Card asked = BY_ID.get(QUESTION_OR_CONDITION).card();
        return List.of(asked.instead(), asked.card(), BY_ID.get(CHANGE_IN_READ_ONLY).card().card());
    }

    /** Whether a policy id belongs to one of the gateway's own intent rules (by the reserved prefix). */
    public static boolean isIntentRule(String policyId) {
        return policyId != null && policyId.startsWith(PREFIX);
    }

    /** The ids of the twenty rules. */
    public static Set<String> ids() {
        return BY_ID.keySet();
    }

    /**
     * The rule with this id, if it is one of the twenty: by its id now, or by an id it had before it was renamed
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
