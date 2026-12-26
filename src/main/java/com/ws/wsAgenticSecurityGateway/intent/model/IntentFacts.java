package com.ws.wsAgenticSecurityGateway.intent.model;

import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.util.HashSet;
import java.util.Set;

/**
 * The names of the facts the gateway works out for every step in On (intent-authZ MVP, piece 7). They
 * reach the policy engine as {@code context.<name>} and are stored with each decision. The rules (piece 12) are
 * written on them, and the screens (piece 13) read them.
 *
 * <p>Every name starts with {@value #PREFIX}. That prefix is reserved: before the facts are added, any incoming
 * attribute starting with it is removed, so nothing a caller can influence can stand in for a fact.
 *
 * <p>Each rule has one ready-made yes/no fact, so a rule is a plain {@code context.<fact> == true}. The one exception is
 * the gate, written {@code unless { context.intentTaskValid == true }}. A missing fact is never read as false: a rule
 * that can't be checked fails closed (engine plan M6), so every fact a rule reads is written for every step in On.
 */
public final class IntentFacts {

    /** Every fact name starts with this; the prefix is reserved for the gateway. */
    public static final String PREFIX = "intent";

    // Always written for a step in On
    /** The step ran in On for this decision. */
    public static final String ON = "intentOn";
    /** The step has a valid task, and every other fact was worked out. Read by the gate. */
    public static final String TASK_VALID = "intentTaskValid";
    /**
     * VALID, NONE, EDITED, TOKEN_MISMATCH, STOPPED, REVOKED, WRONG_OWNER, WRONG_TENANT, EXPIRED, NO_PERSON (build
     * order step 65) or ERROR.
     */
    public static final String TASK_STATUS = "intentTaskStatus";
    /** The task's id, when the step has one. */
    public static final String TASK_ID = "intentTaskId";
    /** What the front door did with the person's words. */
    public static final String WORDS_OUTCOME = "intentWordsOutcome";
    /** What was found sealed into the caller's token. */
    public static final String SEAL_OUTCOME = "intentSealOutcome";
    /** The person's words arrived somewhere other than the console's own call. */
    public static final String WORDS_WRONG_PLACE = "intentWordsWrongPlace";
    /** A short plain-words reason for screens; never the person's words. */
    public static final String REASON = "intentReason";
    /**
     * The reason's stable code (build order step 52): one of the decision codes of the gateway's reason codes, the
     * same whatever words the door's config pack gives the reason, so records can be searched and counted by it.
     */
    public static final String REASON_CODE = "intentReasonCode";

    // Written only for a valid task
    /** READ (a request for information) or WRITE (a request for a change). */
    public static final String TASK_MODE = "intentTaskMode";
    /** The person named no value for what the request is about, or one was dropped. */
    public static final String OPEN_TASK = "intentOpenTask";
    /** The task came from the safe fallback, not the model. */
    public static final String FALLBACK = "intentFallback";
    /** READ, WRITE, SEND or UNKNOWN for this step. */
    public static final String EFFECT = "intentEffect";
    /** A tool or skill with no label, or with a broken one. */
    public static final String UNLABELLED = "intentUnlabelled";
    /** The label names an input the tool doesn't have. */
    public static final String LABEL_BROKEN = "intentLabelBroken";
    /** A value, direction, quantity or recipient on this step isn't what the task allows. */
    public static final String OFF_TASK = "intentOffTask";
    /** A send in a task that didn't ask for one. */
    public static final String SEND_NOT_ASKED = "intentSendNotAsked";
    /**
     * A change while the task only asked for information. The name was released before the engine was made neutral
     * (build order step 79) and a released fact name never changes, so it keeps its first wording.
     */
    public static final String CHANGE_IN_READ_ONLY = "intentChangeInResearch";
    /** A change the task asked for: the person confirms every change. */
    public static final String CHANGE_NOT_CONFIRMED = "intentChangeNotConfirmed";
    /** Any send. */
    public static final String ANY_SEND = "intentAnySend";
    /** The same agent already tried this exact call the maximum number of times (sent or refused). */
    public static final String LOOP = "intentLoop";
    /** How many times this exact call has been tried (sent or refused) by this agent, including this one. */
    public static final String LOOP_COUNT = "intentLoopCount";
    /** This step's number in the task (every step that is sent counts). */
    public static final String STEPS_USED = "intentStepsUsed";
    /** The task's current step allowance. */
    public static final String STEP_ALLOWANCE = "intentStepAllowance";
    /** This step is over the allowance. */
    public static final String BUDGET_REACHED = "intentBudgetReached";
    /** A "needs more steps, continue?" question is already waiting for this task. */
    public static final String BUDGET_QUESTION_PENDING = "intentBudgetQuestionPending";
    /** Some step of this task has already read content from outside (for example news). */
    public static final String OUTSIDE_CONTENT_READ = "intentOutsideContentRead";
    /**
     * How many values the person didn't name this task reaches so far: since build order step 69, the values the
     * person added to it (before, those an open task looked up without asking).
     */
    public static final String OPEN_TARGETS_USED = "intentOpenTargetsUsed";
    /**
     * A step for another agent that can't run and can't wait for the person (build order step 87): its message is too
     * large or too deeply encoded to check, or carries values that can't all be typed again on a card; it hands work
     * to an agent two admins marked as acting only through the gateway with an address the request doesn't have, or,
     * in a request that changes something, an amount of money it doesn't allow (build order steps 63 and 66); or
     * nobody reviewed it and the person didn't ask for something to be sent (M1).
     */
    public static final String HANDOVER = "intentHandover";
    /**
     * A step for another agent that waits for the person (build order step 87): it hands work to an agent nobody marked
     * as acting only through the gateway, or hands over a change, a send or a step nobody reviewed. Its card shows the
     * exact message, and the person types again each value in it the request doesn't have.
     */
    public static final String HANDOVER_ASK = "intentHandoverAsk";
    /**
     * For a step that hands work to an agent marked as acting only through the gateway (build order step 63): the
     * values its message carries that the request doesn't have and that don't stop it, in plain words and counts
     * ("1 amount of money and 2 flights"), or {@value Values#NOTHING_CARRIED}. Never a value itself.
     */
    public static final String HANDOVER_VALUES = "intentHandoverValues";
    /**
     * A step through a tool nobody has reviewed whose inputs couldn't be checked, or carry an email address, a phone
     * number, a web link, an account number, an amount of money or a recipient or destination that can't all be typed
     * again on a card (M1; since build order step 87 the person types such values again when they can be).
     */
    public static final String UNLABELLED_VALUE = "intentUnlabelledValue";
    /**
     * A step through a reviewed tool that gives a value to an input its label doesn't understand (build order step 83,
     * rule 45): an input with no role, one the tool gained after its review, or one whose role needs it to be one of
     * the label's own checked inputs. Asks the person, since nobody has said what that input does. An input the call
     * leaves out asks nothing.
     */
    public static final String UNCOVERED_INPUT = "intentUncoveredInput";
    /**
     * A step through a reviewed tool that reads or changes something whose search words or free text (inputs its label
     * says are a search or free text; a send's message is left alone) carry an email address, a phone number, a web link, an account number or a destination the request doesn't
     * include, or, in a request that changes something, an amount of money the request doesn't allow, or text too large
     * or too deeply encoded to check (build order step 86). Asks the person.
     */
    public static final String FREE_TEXT_VALUE = "intentFreeTextValue";
    /**
     * A step through a reviewed tool that gives a value its label doesn't allow (build order step 83): an input marked
     * never to be used, or a fixed input with another value. Blocks: the tool's review rules the call out.
     */
    public static final String INPUT_NOT_ALLOWED = "intentInputNotAllowed";
    /**
     * The step's tool or skill was reviewed, but it changed beyond wording since (its inputs, output shape, hints, modes,
     * security or signers): its label decides nothing until an admin approves it again, so the step is also
     * {@link #UNLABELLED} (build order step 41). Read with it to tell the person the tool changed.
     */
    public static final String TOOL_CHANGED = "intentToolChanged";
    /**
     * The step changes or sends what the person's request only asked about ("did we rebook?") or asked for only on a
     * condition the gateway can't check ("rebook it if it's late") (build order step 68): it never runs without the
     * person's OK. A tool nobody reviewed counts as changing and sending.
     */
    public static final String QUESTION_OR_CONDITION = "intentQuestionOrCondition";
    /**
     * How the request asked for what the step does (build order step 68), a {@link Clause.Mood}: PLAIN, QUESTION when
     * it only asked about it, or CONDITION when it asked for it only on a condition. A condition wins over a question.
     */
    public static final String STEP_MOOD = "intentStepMood";
    /**
     * The step reads values of the door's kind for what a request is about that the request doesn't name, and the
     * person may add them to the request (build order step 69): it waits on one card for the request instead of being
     * looked up silently or refused. Never true for a change or a send.
     */
    public static final String ADD_OFFERED = "intentAddOffered";
    /**
     * The value the person confirms on the step's card (how many, for a change; who gets it, for a send) isn't one they
     * typed, and their message had pasted text in it or came from an app that didn't say what was typed (build order
     * step 74). Pasted text decides nothing, so such a value runs only once the person types it on the card. False for
     * a request read before typed text was marked.
     */
    public static final String PASTED_VALUE = "intentPastedValue";
    /**
     * The step uses a value the request has only from the person's earlier messages in the same conversation, at the
     * same door (build order step 75): one they named there, one that came back in an answer to them, or who one of them
     * was to be sent to (build order step 113). A change or a send may use one only when the request leaves what it is
     * about open; it goes on to every other check and always asks the person, whose card says where it came from or asks
     * which one they mean. A read runs, and its record says so. False for a request with no earlier messages.
     */
    public static final String EARLIER_VALUE = "intentEarlierValue";
    /**
     * How many of the step's values a read of the request bound to it from fields the system writes (build order step
     * 97): values the person never typed that the step acts on as the request's own. 0 for none, and for a step off
     * task.
     */
    public static final String BOUND_VALUES = "intentBoundValues";
    /**
     * Whether the step is a read of a value that came back in an earlier answer of the request instead of from the
     * person's words (build order step 98): it runs, and its answer waits until a field the system writes in it names
     * the person or someone bound to the request, or the person releases it. False for any other step.
     */
    public static final String ANSWER_HELD = "intentAnswerHeld";
    /**
     * Whether the step would move more money than its request allows (build order step 101): what the request's steps
     * spent, what waits for the person and what this step moves, added up in each currency, goes past the lowest "up
     * to" amount the request names in that currency (or its exact amounts together), or the step moves money in a
     * currency the request names no amount in. A step that moves money without saying how much counts as the whole
     * limit. False for a step that moves no money, and in a request that names no amount.
     */
    public static final String OVER_LIMIT = "intentOverLimit";
    /**
     * The step that first brought outside content into the request, by its capability's name (build order step 90), or
     * {@link Values#NO_SOURCE} when the request hasn't read any, or has but the gateway can't tell which step did (its
     * state of the request was lost, so it counts as read). Once set, a change or a send has every value it passes on
     * that the request lacks typed again on its card.
     */
    public static final String OUTSIDE_CONTENT_SOURCE = "intentOutsideContentSource";
    /**
     * A step's answer in the request carried planted instructions, as the response scanner found them (build order
     * step 90): the request then counts as having read outside content, whatever that step's tool was.
     */
    public static final String PLANTED_INSTRUCTIONS = "intentPlantedInstructions";
    /**
     * The step's agent got its work from a handover, whose token says which of the request's values that work carries
     * (build order step 90): its changes and sends may use only those, and with none it may only read. Not the change
     * or send the person approved on its card, which is their yes.
     */
    public static final String NARROWED = "intentNarrowed";
    /** How many of the request's values the work handed to the step's agent carries (0 when it isn't narrowed). */
    public static final String NARROWED_VALUES = "intentNarrowedValues";
    /**
     * The step is an agent handing work on to another agent (build order step 90): the other agent's token lists which
     * of the request's values the work carries. Not the step that hands the person's request to their own agent.
     */
    public static final String HANDS_ON = "intentHandsOn";
    /**
     * How many of the request's values a handover carries on to the other agent: those its message names, within what
     * the work handed to this agent carried (build order step 90). 0 for a handover naming none, whose agent may then
     * only read, and for a step that hands nothing on ({@link #HANDS_ON} false).
     */
    public static final String HANDOVER_CARRIES = "intentHandoverCarries";
    /**
     * A reviewed send to one recipient the request didn't name (build order step 91): it waits for the person, who
     * types the recipient again on its card, instead of being refused, as a bank confirms a new payee. Also true for a
     * send to a group its server picks when the request didn't say who to tell (build order step 115): the card says
     * which group, and nothing is typed. False for a send
     * the request didn't ask for, which is refused, and for a send after a request that couldn't be read, which waits
     * for that reason.
     */
    public static final String NEW_RECIPIENT = "intentNewRecipient";
    /**
     * Whether the step's request has a plan the person hasn't confirmed (build order step 114): nothing of the request
     * runs, and the person is asked to fill in and confirm the plan. While it is true the step's own checks haven't been
     * made, so every other yes/no fact about the step is false; once the person confirms, each step is checked against
     * what they confirmed. False for a request that needs no plan and for one whose plan is confirmed.
     */
    public static final String PLAN_TO_CONFIRM = "intentPlanToConfirm";

    private static final Set<String> NAMES = readNames();

    private IntentFacts() {
    }

    /**
     * The writer's own values for odd cases, beside each fact's enum values, and the fixed word and length limit of
     * {@link IntentFacts#REASON}. The fact contract lists them, so changing one needs a new contract version that
     * declares it (VALUES_CHANGED, SENTINELS_CHANGED or MAX_LENGTH_CHANGED). (Kept apart from the fact names above,
     * which the contract reads from this class's own constants.)
     */
    public static final class Values {

        /** {@link IntentFacts#TASK_STATUS} when the task couldn't be checked at all. */
        public static final String STATUS_ERROR = "ERROR";
        /** {@link IntentFacts#TASK_MODE}, {@link IntentFacts#EFFECT}, {@link IntentFacts#WORDS_OUTCOME} or
         * {@link IntentFacts#SEAL_OUTCOME} when there is no value. */
        public static final String UNKNOWN = "UNKNOWN";
        /** {@link IntentFacts#REASON} when nothing is wrong with the step: a fixed word screens compare against. */
        public static final String ON_TASK = "on task";
        /** The longest {@link IntentFacts#REASON} the gateway writes, in characters. */
        public static final int MAX_REASON = 200;
        /** {@link IntentFacts#HANDOVER_VALUES} when a step carries nothing its request doesn't have, or hands nothing over. */
        public static final String NOTHING_CARRIED = "none";
        /** The longest {@link IntentFacts#HANDOVER_VALUES} the gateway writes, in characters. */
        public static final int MAX_CARRIED = 200;
        /**
         * {@link IntentFacts#REASON} for a step of a request that already ran a step while task checks were off (M0b):
         * nothing checked the steps it took meanwhile, so it can't go on once they are on.
         */
        public static final String OFF_STEP_REASON =
                "this request ran while task checks were off; send your message again";

        /**
         * {@link IntentFacts#REASON} for a change or a send in a request the gateway couldn't read with confidence
         * (M1): it is never widened and never put on a card, since nobody knows what the person asked for.
         */
        public static final String FALLBACK_REASON = "your request couldn't be read with confidence, so nothing can "
                + "be changed or sent for it; please send your message again";

        /**
         * {@link IntentFacts#REASON} in place of {@link #FALLBACK_REASON} when the request wasn't read because the app
         * it came from has no request form in force for it (build order step 45): sending it again won't help until an
         * administrator sets the app up, so the person isn't told to.
         */
        public static final String NOT_SET_UP_REASON = "this app isn't set up to read requests like yours yet, so "
                + "nothing can be changed or sent for it until an administrator sets it up";

        /**
         * {@link IntentFacts#REASON} in place of {@link #FALLBACK_REASON} when nothing in the person's message was typed
         * (build order step 74): pasted text informs the assistant but asks for nothing, so sending it again won't help;
         * the person is told to type what they want done.
         */
        public static final String NOTHING_TYPED_REASON = "nothing in your message was typed, and pasted text can't ask "
                + "for anything, so nothing can be changed or sent for it; type what you want done";

        /**
         * {@link IntentFacts#REASON} in place of {@link #FALLBACK_REASON} when the app the request came from doesn't say
         * which words the person typed (build order step 74): the whole message counts as pasted, so sending it again
         * won't help until the app does.
         */
        /** {@link IntentFacts#OUTSIDE_CONTENT_SOURCE} when no step is known to have brought outside content in. */
        public static final String NO_SOURCE = "none";
        /** The longest {@link IntentFacts#OUTSIDE_CONTENT_SOURCE} the gateway writes, in characters. */
        public static final int MAX_SOURCE = 200;
        public static final String TYPING_NOT_MARKED_REASON = "the app this request came from doesn't say which words "
                + "you typed, so nothing can be changed or sent for it until it does";

        private Values() {
        }
    }

    /** Every fact name (the public text constants above, without the prefix itself). */
    public static Set<String> names() {
        return NAMES;
    }

    private static Set<String> readNames() {
        Set<String> names = new HashSet<>();
        for (Field f : IntentFacts.class.getDeclaredFields()) {
            int m = f.getModifiers();
            if (Modifier.isPublic(m) && Modifier.isStatic(m) && Modifier.isFinal(m) && f.getType() == String.class) {
                try {
                    names.add((String) f.get(null));
                } catch (IllegalAccessException e) {
                    throw new IllegalStateException(e);
                }
            }
        }
        names.remove(PREFIX);
        return Set.copyOf(names);
    }

    /** Whether a name is reserved for the gateway's facts (starts with "intent", in any case). */
    public static boolean isReserved(String name) {
        return name != null && name.regionMatches(true, 0, PREFIX, 0, PREFIX.length());
    }
}
