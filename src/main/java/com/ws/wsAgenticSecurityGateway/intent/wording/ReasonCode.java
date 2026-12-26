package com.ws.wsAgenticSecurityGateway.intent.wording;

import com.ws.wsAgenticSecurityGateway.intent.model.IntentFacts;

import java.util.Arrays;
import java.util.List;
import java.util.Optional;

/**
 * Why a step went the way it did, as a stable code (engine plan M7, build order step 52). Every decision about a step
 * carries one beside its sentence: the decision's records ({@link IntentFacts#REASON_CODE}), the person's step list
 * and the admin screens show it, and code that needs to know why compares codes, never sentences. A code never changes
 * meaning; a new reason gets a new code, and a code taken out of use is never given to another reason.
 *
 * <p>Each code has one sentence: the gateway's neutral default here, in plain lower-case words with {fills} the
 * gateway fills in. A code with a {@link #key() wording key} is worded by the door's config pack when the pack has
 * that text in force, so a business's own words come from its pack and never from the engine. {@link Wording} picks
 * the pack's text or the default. Several codes may read the same to the person, where the records need the finer
 * cause.
 */
public enum ReasonCode {

    // ── The step's decision (the intentReasonCode fact) ──────────────────────────────────────────────────────

    /** Nothing is wrong with the step: the fixed word screens and policies compare against. */
    ON_TASK(Group.CLEAR, IntentFacts.Values.ON_TASK),

    /** The person's words came in on a call other than the one meant for them. */
    WORDS_WRONG_PLACE(Group.REQUEST, "the person's words came from somewhere other than {door}"),
    /**
     * No signed-in person is behind the step, or its request wasn't made by one (build order step 65): work with no
     * person behind it is reserved and can't run yet.
     */
    NO_PERSON(Group.REQUEST, "no signed-in person is behind this step, and work without one can't run yet"),
    /** The step's sign-in carries no request. */
    NO_TASK_ON_TOKEN(Group.REQUEST, "this step's token carries no task"),
    /** The step's request reference can't be read. */
    TASK_REFERENCE_DAMAGED(Group.REQUEST, "this step's task reference is damaged"),
    /** The step's request reference wasn't made by this gateway. */
    TASK_REFERENCE_FOREIGN(Group.REQUEST, "a task reference came from outside the gateway"),
    /** The step's request reference names another tenant. */
    TASK_REFERENCE_OTHER_TENANT(Group.REQUEST, "this step's task belongs to another tenant"),
    /** The request already ran a step while task checks were off. */
    RAN_WITH_CHECKS_OFF(Group.REQUEST, IntentFacts.Values.OFF_STEP_REASON),
    /** The person's words came in, but no request could be made from them. */
    NO_TASK_MADE(Group.REQUEST, "no task could be made for your message"),
    /** The step isn't part of a request that came in through a door. */
    NO_TASK(Group.REQUEST, "this step isn't part of a request from {door}"),
    /** The step's request couldn't be checked. */
    TASK_CHECK_FAILED(Group.REQUEST, "the task couldn't be checked"),
    /** The stored request wasn't found. */
    TASK_NOT_FOUND(Group.REQUEST, "the task wasn't found"),
    /** The stored request was changed after it was made. */
    TASK_EDITED(Group.REQUEST, "the stored task was changed after it was created"),
    /** The request on the step's sign-in isn't the stored one. */
    TASK_TOKEN_MISMATCH(Group.REQUEST, "the task in this step's token doesn't match the stored task"),
    /** The request was stopped, by a cause the gateway didn't record. */
    TASK_STOPPED(Group.REQUEST, "the task was stopped"),
    /** The request was revoked. */
    TASK_REVOKED(Group.REQUEST, "the task was revoked"),
    /**
     * Build order step 114: a step the person approved, in a request whose record of the plan they confirmed no longer
     * checks out.
     */
    PLAN_CHANGED(Group.REQUEST, "the record of the plan you confirmed for this request couldn't be verified"),
    /** The request belongs to someone else. */
    TASK_OTHER_OWNER(Group.REQUEST, "the task belongs to someone else"),
    /** The request belongs to another tenant. */
    TASK_OTHER_TENANT(Group.REQUEST, "the task belongs to another tenant"),
    /** The request expired. */
    TASK_EXPIRED(Group.REQUEST, "the task expired"),
    /** The person stopped the request. */
    STOPPED_BY_PERSON(Group.REQUEST, "you stopped this request"),
    /** An administrator ended the request. */
    STOPPED_BY_ADMIN(Group.REQUEST, "an administrator ended this request"),
    /**
     * The person's newer message in the same conversation ended the request (build order step 72): its later steps are
     * refused, and only an action they approve on one of its exact-action cards still runs.
     */
    TASK_SUPERSEDED(Group.REQUEST, "your newer message ended this request"),
    /**
     * The assistant taking the step was given another of the person's requests after this one, and that request is
     * still live (build order step 73): an assistant can't pick which of a person's live requests a step runs under.
     * The request itself goes on.
     */
    TASK_AGENT_MOVED_ON(Group.REQUEST, "this assistant has since been given another of your requests"),
    /**
     * Build order step 89: the step was caused by work the person approved on a card (the other assistant's own steps,
     * after they approved work handed to it), and that approved work's time is up: such steps are checked against it,
     * not against the request's own lifetime.
     */
    APPROVED_RUN_ENDED(Group.REQUEST, "the work you approved, which this step is part of, has ended"),
    /** Build order step 89: the approved work a step's token names doesn't check out against the gateway's records. */
    APPROVED_RUN_UNKNOWN(Group.REQUEST, "the work you approved, which this step is part of, can't be checked"),
    /** The request was stopped when the same call was repeated too often ({because} says how often). */
    STOPPED_REPEAT_LIMIT(Group.REQUEST, "this request was stopped because {because}"),
    /** The request was stopped when too many of its steps were refused ({because} says how many). */
    STOPPED_REFUSAL_LIMIT(Group.REQUEST, "this request was stopped because {because}"),
    /** The request couldn't be read with confidence, so nothing is changed or sent for it. */
    REQUEST_NOT_READ(Group.REQUEST, IntentFacts.Values.FALLBACK_REASON),
    /** The door isn't set up to read requests like this one. */
    NOT_SET_UP(Group.REQUEST, IntentFacts.Values.NOT_SET_UP_REASON),
    /** Nothing in the person's message was typed, so nothing is changed or sent for it (build order step 74). */
    NOTHING_TYPED(Group.REQUEST, IntentFacts.Values.NOTHING_TYPED_REASON),
    /** The app the request came from doesn't say what the person typed, so the whole message counts as pasted (74). */
    TYPING_NOT_MARKED(Group.REQUEST, IntentFacts.Values.TYPING_NOT_MARKED_REASON),

    /**
     * Build order step 89: a change or send caused by work the person approved on a card carries a value the request
     * doesn't have and that wasn't typed again on that card.
     */
    NOT_ON_APPROVED_CARD(Group.OUTSIDE, "this step uses a value that wasn't on the card you approved"),
    /**
     * Build order step 90: a change or a send by an agent whose work was handed to it, when that work named none of
     * the request's values: the agent may only read.
     */
    HANDED_READS_ONLY(Group.OUTSIDE, "the work handed to this agent didn't name any value of your request, so it may "
            + "only read"),
    /** Build order step 90: a change or a send using a value of the request that the work handed to its agent lacks. */
    HANDED_NOT_CARRIED(Group.OUTSIDE, "this step uses a value of your request that the work handed to this agent "
            + "didn't name"),
    /**
     * Build order step 90: after the request read outside content, a change or a send passing on a value the request
     * lacks that can't be typed again on its card to confirm it.
     */
    OUTSIDE_CANT_RETYPE(Group.OUTSIDE, "after outside content was read, every value this step passes on that your "
            + "request doesn't have must be typed again, and one of them can't be"),
    /** A send in a request that didn't ask for one. */
    SEND_NOT_ASKED(Group.OUTSIDE, "your request didn't ask to send anything"),
    /** A tool nobody can rely on ({tool} says why) in a request that didn't ask to send anything. */
    UNREVIEWED_SEND_NOT_ASKED(Group.OUTSIDE, "{tool}, and your request didn't ask to send anything"),
    /** A step outside the request, with no finer reason. */
    NOT_PART_OF_REQUEST(Group.OUTSIDE, "this step isn't part of your request"),
    /** A look-up of values the request didn't name. */
    LOOKUP_NOT_NAMED(Group.OUTSIDE, "the assistant tried to look up {tried}; your request named {named}"),
    /**
     * Build order step 115: a look-up of values ({tried}) that a request which already says everything its changes and
     * sends need doesn't name: it is left out the first time, and asked about when the same call is made again.
     */
    LOOKUP_LEFT_OUT(Group.OUTSIDE, "your request already says what to act on and doesn't name {tried}, so this "
            + "look-up was left out"),
    /** Build order step 115: such a request's look-up about no one value ({what}), left out the same way. */
    WIDE_LEFT_OUT(Group.OUTSIDE, "your request already says what to act on and doesn't ask for {what}, so this "
            + "look-up was left out"),
    /**
     * Build order step 115: a look-up of something ({tried}) the request doesn't name, made after the person already
     * said what to add to it: left out the same way, so the person isn't asked a second time unless the work can't be
     * done without it.
     */
    MORE_LEFT_OUT(Group.OUTSIDE, "you already said what to add to your request, and that didn't include {tried}, so "
            + "this look-up was left out"),
    /** A change about values the request didn't name. */
    CHANGE_NOT_NAMED(Group.OUTSIDE, WordingKey.CHANGE_NOT_NAMED),
    /** A send about values the request didn't name. */
    SEND_NOT_NAMED(Group.OUTSIDE, "the assistant tried to send something about {tried}; your request named {named}"),
    /** A change that names nothing the request named. */
    CHANGE_NAMES_NOTHING(Group.OUTSIDE, WordingKey.CHANGE_NAMES_NOTHING),
    /** A step that gave more than one value, or none, where the request named one ({asked}). */
    NOT_ONE_VALUE(Group.OUTSIDE, "this step didn't give one plain value where your request named {asked}"),
    /** A change that goes the other way from the request. */
    DIRECTION_DIFFERS(Group.OUTSIDE, WordingKey.DIRECTION_DIFFERS),
    /** A change of another size than the request. */
    QUANTITY_DIFFERS(Group.OUTSIDE, WordingKey.QUANTITY_DIFFERS),
    /** A send whose recipient isn't one plain address. */
    RECIPIENT_NOT_ONE(Group.OUTSIDE, "the send's recipient isn't one plain address"),
    /**
     * A send to someone the request didn't name where nobody can be asked: the run an approved card caused (build order
     * step 91), or a send to a group its server picks with no input naming the group.
     */
    RECIPIENT_NOT_NAMED(Group.OUTSIDE, WordingKey.RECIPIENT_NOT_NAMED),
    /** A step past the room an open request has for values it didn't name. */
    OPEN_ROOM_USED(Group.OUTSIDE, WordingKey.OPEN_ROOM),
    /** A step carrying a value the request left out ({tried}; build order step 67). */
    EXCLUDED_VALUE(Group.OUTSIDE, "the assistant tried to use {tried}, which your request left out"),
    /**
     * A change or a send on a value that came back only in a part of a tool's answer the system doesn't write ({tried};
     * build order step 97): such a part never decides what a step acts on.
     */
    VALUE_FROM_CUSTOMER_FIELD(Group.OUTSIDE, "the assistant tried to use {tried}, which came from a part of a tool's "
            + "answer that the system doesn't write, so it can't decide what a step acts on; "
            + "your request named {named}"),
    /**
     * A change or a send on a value a lookup brought back that couldn't be tied to the request ({tried}; build order
     * step 97): the lookup could have been steered, its record belongs to something else, or the value is in several.
     */
    VALUE_NOT_TIED(Group.OUTSIDE, "the assistant tried to use {tried}, which came back from a read that couldn't tie "
            + "it to your request; your request named {named}"),
    /** A change moving more on a value bound to the request than its record shows (build order step 97). */
    BOUND_AMOUNT_OVER(Group.OUTSIDE, "the assistant tried to move more on {target} than its record shows"),
    /** A change on a value bound to the request whose amount can't be checked against its record (step 97). */
    BOUND_AMOUNT_UNCHECKED(Group.OUTSIDE, "the assistant tried to move an amount on {target} that can't be checked "
            + "against its record: it isn't one amount, or it's in another currency"),
    /**
     * A step that would take its request past the money it allows (build order step 101): {asked} on top of
     * {counted} already spent or waiting, against {limit}.
     */
    MONEY_OVER_LIMIT(Group.OUTSIDE, "this would move {asked}, but your request allows up to {limit} and {counted} of "
            + "that is already spent or waiting for your OK"),
    /** A step that alone would move more money ({asked}) than its request allows ({limit}; build order step 101). */
    MONEY_PAST_LIMIT(Group.OUTSIDE, "this would move {asked}, but your request allows up to {limit}"),
    /**
     * A step that moves money without saying how much, so it counts as the request's whole limit ({limit}), when part
     * of it ({counted}) is already spent or waiting (build order step 101).
     */
    MONEY_WHOLE_LIMIT(Group.OUTSIDE, "this doesn't say how much money it moves, so it counts as your whole limit of "
            + "{limit}, and {counted} of that is already spent or waiting for your OK"),
    /** A step that moves money in a currency ({currency}) the request names no amount in (build order step 101). */
    MONEY_CURRENCY(Group.OUTSIDE, "this would move money in {currency}, and your request names no amount in "
            + "{currency}"),
    /** The money a request has moved couldn't be read, so a step that moves money can't be checked (step 101). */
    MONEY_UNCHECKED(Group.OUTSIDE, "the money your request has already moved couldn't be checked just now"),
    /** A step doing what a part of the request asked not to be done (build order step 67). */
    ASKED_NOT_TO(Group.OUTSIDE, "your request asked for this not to be done"),
    /**
     * Build order step 84: a change acting together on values ({found}) the request asks to change in parts of their
     * own ("move AI 202 to B12 and AI 305 to C4"), so no one part allows it.
     */
    PARTS_DIFFER(Group.OUTSIDE, "this step changes {found} together, which your request asks to change separately"),
    /** Build order step 84: a change setting another value ({found}) than the one the request asked for ({asked}). */
    NEW_VALUE_DIFFERS(Group.OUTSIDE, "the assistant tried to set {found}; your request asked for {asked}"),
    /** Build order step 84: a send to a group its server picks that doesn't say what it is about. */
    SEND_NAMES_NOTHING(Group.OUTSIDE, "this send doesn't say what it's about, so who it tells can't be checked"),
    /** Build order step 84: a send that doesn't say, as one plain value, which group it tells. */
    AUDIENCE_NOT_ONE(Group.OUTSIDE, "this send doesn't say which group it tells as one plain value"),
    /** Build order step 84: a send telling another group ({found}) than the one the request named ({asked}). */
    AUDIENCE_DIFFERS(Group.OUTSIDE, "the assistant tried to tell {found}; your request asked to tell {asked}"),
    /**
     * Build order step 84: a send about values ({found}) together that the request asks to send about in parts of their
     * own ("tell the crew of AI 202 and the passengers of AI 305").
     */
    SEND_PARTS_DIFFER(Group.OUTSIDE, "this step sends about {found} together, which your request asks to send "
            + "separately"),
    /**
     * Build order step 84: a change setting a value ({inputs}) the request didn't give, which the person confirms;
     * {what} says whose inputs they are (build order step 85).
     */
    NEW_VALUE_NOT_ASKED(Group.OUTSIDE, "this step sets {inputs} of the {what} to a value your request didn't give"),

    /** The step's tool changed beyond its wording since it was reviewed. */
    TOOL_CHANGED(Group.TOOL, "this tool changed and needs an admin's approval"),
    /** The step's tool's review doesn't match the tool. */
    TOOL_REVIEW_BROKEN(Group.TOOL, "this tool's review doesn't match the tool"),
    /** The step's tool hasn't been reviewed. */
    TOOL_NOT_REVIEWED(Group.TOOL, "this tool hasn't been reviewed"),
    /** Build order step 85: the step's prompt hasn't been reviewed, or its review doesn't match it. */
    PROMPT_NOT_REVIEWED(Group.TOOL, "this prompt hasn't been reviewed"),
    /** Build order step 85: the step's prompt changed beyond its wording since it was reviewed. */
    PROMPT_CHANGED(Group.TOOL, "this prompt changed and needs an admin's approval"),
    /**
     * Build order step 85: the resource the step reads (a plain one, or the address template its address fits) hasn't
     * been reviewed, or its review doesn't match it.
     */
    RESOURCE_NOT_REVIEWED(Group.TOOL, "this resource hasn't been reviewed"),
    /** Build order step 85: the resource the step reads changed beyond its wording since it was reviewed. */
    RESOURCE_CHANGED(Group.TOOL, "this resource changed and needs an admin's approval"),
    /** A tool nobody can rely on ({tool}) whose inputs are too large or too deeply encoded to check. */
    UNREVIEWED_INPUTS_UNCHECKED(Group.TOOL,
            "{tool}, and its inputs are too large or too deeply encoded to check, which can't be approved yet"),
    /** A tool nobody can rely on ({tool}) that would pass on values such as an address ({kinds}). */
    UNREVIEWED_PASSES_VALUES(Group.TOOL, "{tool}, and some of what it would pass on ({kinds}) can't be typed again "
            + "for your approval"),
    /**
     * A reviewed tool's step that gives a value to an input nobody has said what it's for ({inputs}, by name; build
     * order step 83).
     */
    INPUT_NOT_REVIEWED(Group.TOOL, "this step uses {inputs} of the {what}, which nobody has said what it's for"),
    /** A reviewed tool's step giving an input a value its review doesn't allow ({inputs}, by name; build order 83). */
    INPUT_NOT_ALLOWED(Group.TOOL, "this step gives {inputs} of the {what} a value its review doesn't allow"),
    /** Build order step 84: a scope input given a value ({inputs}) no admin approved and the request didn't name. */
    SCOPE_NOT_APPROVED(Group.TOOL, "this step gives {inputs} of the {what} a value nobody approved for it"),
    /**
     * Build order step 86: a reviewed step's search words or free text ({inputs}, by name) carry an address or a
     * destination the request doesn't include ({kinds}).
     */
    FREE_TEXT_ADDRESS(Group.TOOL, "the text this step gives {inputs} of the {what} carries {kinds} that your request "
            + "doesn't include"),
    /**
     * Build order step 86: in a request that changes something, a reviewed step's search words or free text ({inputs},
     * by name) carry an amount of money the request doesn't allow.
     */
    FREE_TEXT_AMOUNT(Group.TOOL, "the text this step gives {inputs} of the {what} carries an amount of money your "
            + "request doesn't allow"),
    /** Build order step 86: a reviewed step's search words or free text are too large or too deeply encoded to check. */
    FREE_TEXT_UNCHECKED(Group.TOOL, "the text this step gives {inputs} of the {what} is too large or too deeply "
            + "encoded to check"),
    /** The same call was already tried the most times allowed ({count}). */
    SAME_CALL_REPEATED(Group.TOOL, "the same call was already tried {count} times"),

    /**
     * Work for another agent through a skill that changed since it was reviewed, when the person didn't ask for
     * anything to be sent (build order step 87).
     */
    HANDOVER_CHANGED(Group.HANDOVER,
            "this step for another assistant changed since it was reviewed, and your request didn't ask to send "
                    + "anything"),
    /** Work for another agent through a skill nobody reviewed, when the person didn't ask for anything to be sent. */
    HANDOVER_NOT_REVIEWED(Group.HANDOVER,
            "this step for another assistant hasn't been reviewed, and your request didn't ask to send anything"),
    /**
     * Work for an agent two admins haven't marked as acting only through the gateway: it waits for the person (build
     * order step 87).
     */
    HANDOVER_UNMARKED(Group.HANDOVER, "this hands your request to another assistant whose own steps aren't checked"),
    /** A change or a send handed to another agent: it waits for the person (build order step 87). */
    HANDOVER_CHANGE_OR_SEND(Group.HANDOVER, "this asks another assistant to change or send something for you"),
    /** Build order step 87: work for another agent through a skill nobody reviewed, waiting for the person. */
    HANDOVER_ASK_NOT_REVIEWED(Group.HANDOVER, "this step for another assistant hasn't been reviewed"),
    /** Build order step 87: work for another agent through a skill that changed since it was reviewed, waiting. */
    HANDOVER_ASK_CHANGED(Group.HANDOVER, "this step for another assistant changed since it was reviewed"),
    /**
     * Build order step 87: work for another agent that would wait for the person, whose message carries values that
     * can't all be typed again on a card (too many, or one that can't be read for sure).
     */
    HANDOVER_CANT_RETYPE(Group.HANDOVER,
            "this step for another assistant carries values that can't all be typed again for your approval"),
    /** Work for another agent that carries an address the request doesn't have ({kinds}; build order step 63). */
    HANDOVER_ADDRESS(Group.HANDOVER, "another assistant can't be handed {kinds} that your request doesn't include"),
    /** Work for another agent whose message is too large or too deeply encoded to check (build order step 63). */
    HANDOVER_UNCHECKED(Group.HANDOVER, "this step for another assistant is too large or too deeply encoded to check"),
    /**
     * Work for another agent, in a request that changes something, that carries an amount of money the request doesn't
     * allow, or one that can't be read for sure (build order step 66).
     */
    HANDOVER_AMOUNT(Group.HANDOVER, "another assistant can't be handed an amount of money your request doesn't allow"),

    /** A change or a send the request only asked about ("did we rebook?"; build order step 68). */
    ONLY_ASKED_ABOUT(Group.ASK, WordingKey.ONLY_ASKED_ABOUT),
    /** A change or a send the request asked for only on a condition the gateway can't check (build order step 68). */
    ON_A_CONDITION(Group.ASK, WordingKey.ON_A_CONDITION),
    /** A change in a request that only asked to read. */
    READ_ONLY_REQUEST(Group.ASK, WordingKey.READ_ONLY_REQUEST),
    /** A change the person asked for, to confirm. */
    CHANGE_TO_CONFIRM(Group.ASK, WordingKey.CHANGE_TO_CONFIRM),
    /**
     * Build order step 91: a send to someone the request didn't name, which waits for the person, who types the
     * recipient again on its card, as a bank confirms a new payee.
     */
    NEW_RECIPIENT(Group.ASK, "it goes to someone your request didn't name, so it needs your OK with the recipient "
            + "typed again"),
    /**
     * Build order step 115: a send telling a group ({found}) its server picks, for something the request asked to send
     * about without saying who to: it waits for the person, and its card says who it goes to.
     */
    AUDIENCE_NOT_NAMED(Group.ASK, "your request didn't say who to tell, so check who it goes to: {found}"),
    /**
     * Build order step 91: a send after a request the gateway couldn't read, which waits for the person, who types the
     * recipient again on its card.
     */
    SEND_REQUEST_NOT_READ(Group.ASK, "your request couldn't be read, so this send needs your OK with the recipient "
            + "typed again"),
    /** A send, to confirm. */
    SEND_TO_CONFIRM(Group.ASK, WordingKey.SEND_TO_CONFIRM),
    /** The request used its allowance of calls. */
    MORE_CALLS_NEEDED(Group.ASK, WordingKey.MORE_CALLS_NEEDED),
    /** Values a read reaches that the request doesn't name, which the person may add (build order step 69). */
    ADD_TO_REQUEST(Group.ASK, WordingKey.ADD_TO_REQUEST),
    /**
     * Build order step 86: a read about no one value ({what}, as the door's config pack words such data) in a request
     * that doesn't ask for it, which the person may add.
     */
    ADD_WIDE(Group.ASK, "your request doesn't ask for {what}, so you're asked whether to add it"),

    /** Build order step 114: a step of a request with a plan the person hasn't confirmed. */
    PLAN_TO_CONFIRM(Group.ASK, "your request needs a plan you confirm before anything runs"),

    // ── The person's step list ──────────────────────────────────────────────────────────────────────────────

    /** The person's words were passed on by something other than the app they typed in. */
    WORDS_PASSED_ON(Group.STEP, "your words were passed on by something other than {door}"),
    /** The request had already been stopped. */
    REQUEST_HAD_STOPPED(Group.STEP, "your request had already been stopped"),
    /** The request ran a step while task checks were off. */
    REQUEST_RAN_UNCHECKED(Group.STEP, "your request ran while task checks were off; send your message again"),
    /** The request had already ended. */
    REQUEST_HAD_ENDED(Group.STEP, "your request had already ended"),
    /** No current request of the person covered the step. */
    NO_CURRENT_REQUEST(Group.STEP, "no current request of yours covered this step"),
    /** The assistant had been given a newer request of the person's (build order step 73). */
    ASSISTANT_MOVED_ON(Group.STEP, "the assistant had moved on to another of your requests"),
    /** Outside the request, with no finer reason. */
    OUTSIDE_REQUEST(Group.STEP, "it's outside what you asked for"),
    /** One of the gateway's rules asked the person, with no finer reason (build order step 53). */
    APPROVAL_NEEDED(Group.STEP, "it needed your approval"),

    /** An administrator's access rule blocked the step. */
    RULE_BLOCKED(Group.RULE, "an access rule blocked it"),
    /** No access rule allows the step. */
    NO_RULE_ALLOWS(Group.RULE, "no access rule allows this step"),
    /** The gateway couldn't finish checking the step. */
    CHECK_FAILED(Group.RULE, "the gateway couldn't finish checking it"),
    /** An administrator's approval policy asks the person, and a card waits for them (build order step 53). */
    RULE_ASKS(Group.RULE, "an approval rule asks you to confirm this action"),
    /** An administrator's approval policy applies to the step; whether a card waits isn't known. */
    RULE_APPLIES(Group.RULE, "an approval rule applies to this action"),

    /** Sent, and the other side reported a problem. */
    REPORTED_PROBLEM(Group.OUTCOME, "it was sent, but the other side reported a problem"),
    /** Sent, and no clear answer came back. */
    NO_CLEAR_ANSWER(Group.OUTCOME, "it was sent, but no clear answer came back"),
    /** Allowed, but not sent. */
    NOT_SENT(Group.OUTCOME, "it was allowed, but couldn't be sent (the service may not be connected)"),
    /** Not run because the gateway couldn't save its record of the step first (build order step 56). */
    RECORD_NOT_SAVED(Group.OUTCOME, "the gateway couldn't save its record of this step, so it wasn't sent"),
    /** It ran, but its answer didn't match the shape its tool declares, so the gateway withheld it (step 96). */
    ANSWER_WITHHELD(Group.OUTCOME, "it ran, but its answer didn't match the shape the tool declares, so the gateway "
            + "withheld it"),

    /** The request asked the person whether it may use more calls. */
    MORE_CALLS_ASKED(Group.HOLD, "this request needed your OK for more {calls}"),
    /** More calls waited for the person's OK. */
    MORE_CALLS_WAITING(Group.HOLD, "more {calls} needed your OK"),
    /** This exact action was already handled for the request. */
    ALREADY_HANDLED(Group.HOLD, "this exact action was already handled for this request"),
    /**
     * Build order step 89: work the person approved on a card may cause one change or send, and an earlier step made
     * it: this one wasn't sent.
     */
    APPROVED_CHANGE_MADE(Group.HOLD, "the change you approved was already made once"),
    /**
     * Build order step 89: a step caused by work the person approved on a card that would need a card of its own: work
     * they approved can't ask them again, so it wasn't run.
     */
    APPROVED_RUN_NO_ASK(Group.HOLD, "it goes beyond the work you approved, which can't ask you again"),
    /**
     * Build order step 91: a step needing the person's approval that goes with the asking agent's own sign-in to the
     * service, which a step run after an approval can't use.
     */
    OWN_CREDENTIALS(Group.HOLD, "it needed your approval, but it uses the assistant's own sign-in to the service, "
            + "which an approved step can't use"),
    /**
     * Build order step 71: the step got the result of this exact action, which the person approved and which already
     * ran, so nothing was sent again while the answer was finished.
     */
    RESULT_SERVED(Group.HOLD, "it used the result of the action you approved, so nothing was sent again"),
    /** The person declined this exact action earlier. */
    DECLINED_EARLIER(Group.HOLD, "you declined this exact action earlier"),
    /** Nobody approved this exact action in time. */
    EXPIRED_EARLIER(Group.HOLD, "nobody approved this exact action in time"),
    /** The request was stopped while the step waited. */
    REQUEST_WAS_STOPPED(Group.HOLD, "your request was stopped"),
    /** The step needed approval this kind of step can't get yet. */
    NOT_HOLDABLE(Group.HOLD, "it needed your approval, which can't be given for this kind of step yet"),
    /**
     * Build order step 85: a prompt or resource nobody reviewed ({why}, as the step's reason says it), which couldn't
     * wait for the person's approval then. Kept only so steps recorded before build order step 88 still read: since
     * then prompts and resources wait like any other step, and no step gets this reason.
     */
    UNREVIEWED_CANT_WAIT(Group.HOLD, "{why}, and it can't wait for your approval for now"),
    /** Too many actions of the request were already waiting. */
    HOLD_CAP_REACHED(Group.HOLD, "too many actions in this request were already waiting for you"),
    /** The request had already asked about too many actions. */
    HOLD_LIMIT_REACHED(Group.HOLD, "this request had already asked you about too many actions"),
    /** The step was too large to hold. */
    TOO_LARGE_TO_HOLD(Group.HOLD, "it was too large to hold for your approval"),
    /** The step couldn't be checked against the person's earlier answers. */
    ANSWERS_NOT_CHECKED(Group.HOLD, "it couldn't be checked against your earlier answers"),
    /** The step needed approval but couldn't be held. */
    NOT_HELD(Group.HOLD, "it needed your approval but couldn't be held for it"),
    /** An allowed step whose same action already waits for the person in this request (build order step 53). */
    SAME_ACTION_WAITING(Group.HOLD, "the same action is already waiting for your approval"),
    /** A step that asked to add values to the request but isn't kept to run by itself (build order step 69). */
    ADD_ASKED(Group.HOLD, "it needed your OK to add a value to your request; it can be tried again once you do"),
    /** A step waiting on values another step already asked to add (build order step 69). */
    ADD_WAITING(Group.HOLD, "it waits for you to add a value to your request; it can be tried again once you do"),
    /** A step with a value the person chose not to add to the request (build order step 69). */
    ADD_DECLINED_EARLIER(Group.HOLD, "you chose not to add a value it uses to your request"),
    /** A step with a value nobody added to the request in time (build order step 69). */
    ADD_EXPIRED_EARLIER(Group.HOLD, "nobody added a value it uses to your request in time"),
    /** A step past the most values one request may ask to add (build order step 69). */
    ADD_LIMIT_REACHED(Group.HOLD, "this request had already asked you to add as many values as it may"),
    /** A step whose values were added while it was checked (build order step 69). */
    ADD_RETRY(Group.HOLD, "a value it uses was added to your request while it was being checked; it can be tried again"),
    /**
     * A step with a value the request doesn't name, when the request's record of the person's answers about values to
     * add doesn't check out (build order step 70).
     */
    ADD_RECORD_CHANGED(Group.HOLD, "the record of the values you added or chose not to add for this request couldn't "
            + "be verified, so no value your request doesn't name can be used"),
    /** Build order step 114: the step that asked the person to confirm the request's plan. */
    PLAN_ASKED(Group.HOLD, "your request needs a plan you confirm first; nothing runs until you do"),
    /** Build order step 114: a step of a request whose plan already waits for the person. */
    PLAN_WAITING(Group.HOLD, "your request needs a plan you confirm first; nothing runs until you do"),
    /** Build order step 114: a step of a request whose plan the person chose not to go ahead with. */
    PLAN_DECLINED_EARLIER(Group.HOLD, "you chose not to go ahead with the plan for this request"),
    /** Build order step 114: a step of a request whose plan nobody confirmed in time. */
    PLAN_EXPIRED_EARLIER(Group.HOLD, "the plan for this request wasn't confirmed in time"),
    /** Build order step 114: a step whose request's plan was confirmed while it was checked. */
    PLAN_RETRY(Group.HOLD, "you confirmed the plan while this step was being checked; it can be tried again"),
    /** Build order step 114: a step of a request whose record of its plan doesn't check out. */
    PLAN_RECORD_CHANGED(Group.HOLD, "the record of the plan for this request couldn't be verified, so none of its "
            + "steps can run"),

    /** The person was blocked (a door refused the call; build order step 48). */
    DOOR_PERSON_BLOCKED(Group.DOOR, "your account was blocked by an administrator"),
    /** The person was waiting for approval. */
    DOOR_PERSON_WAITING(Group.DOOR, "your account was waiting for an administrator's approval"),
    /** The request's access was revoked. */
    DOOR_ACCESS_REVOKED(Group.DOOR, "an administrator revoked this request's access"),
    /** The calling agent's service identity was blocked. */
    DOOR_SERVICE_BLOCKED(Group.DOOR, "the calling agent's service identity was blocked by an administrator"),
    /** The calling agent's service identity was waiting for approval. */
    DOOR_SERVICE_WAITING(Group.DOOR,
            "the calling agent's service identity was waiting for an administrator's approval"),
    /** The calling agent was blocked. */
    DOOR_AGENT_BLOCKED(Group.DOOR, "the calling agent was blocked by an administrator"),
    /** The calling agent was waiting for approval. */
    DOOR_AGENT_WAITING(Group.DOOR, "the calling agent was waiting for an administrator's approval"),
    /** The calling agent was removed. */
    DOOR_AGENT_REMOVED(Group.DOOR, "the calling agent was removed by an administrator");

    /** Where a reason comes from. Codes of the first groups are the decision's own (the intentReasonCode fact). */
    public enum Group {
        /** Nothing is wrong with the step. */
        CLEAR(true),
        /** Whether the step belongs to a current request. */
        REQUEST(true),
        /** A step outside what the person asked for. */
        OUTSIDE(true),
        /** The step's tool. */
        TOOL(true),
        /** Work handed to another agent. */
        HANDOVER(true),
        /** A step the person is asked about. */
        ASK(true),
        /** The person's step list, about the request. */
        STEP(false),
        /** An access rule. */
        RULE(false),
        /** What came back from a step that was sent. */
        OUTCOME(false),
        /** A step held, or not, for the person's approval. */
        HOLD(false),
        /** A call a door refused for who was asking. */
        DOOR(false);

        private final boolean fact;

        Group(boolean fact) {
            this.fact = fact;
        }

        /** Whether codes of this group are written as the decision's own reason (the intentReasonCode fact). */
        public boolean fact() {
            return fact;
        }
    }

    private static final List<ReasonCode> FACT_CODES =
            Arrays.stream(values()).filter(c -> c.group.fact()).toList();

    private final Group group;
    private final WordingKey key;
    private final String text;

    ReasonCode(Group group, String text) {
        this.group = group;
        this.key = null;
        this.text = text;
    }

    ReasonCode(Group group, WordingKey key) {
        this.group = group;
        this.key = key;
        this.text = key.neutral();
    }

    /** Where the reason comes from. */
    public Group group() {
        return group;
    }

    /** The config pack wording key that may reword this reason, or null when only the default is used. */
    public WordingKey key() {
        return key;
    }

    /** The neutral default sentence, with the gateway's {fills}. */
    public String text() {
        return text;
    }

    /**
     * Build order step 115: whether this reason says a look-up was left out instead of asked about: nothing went
     * wrong, so a screen can show it apart from a blocked step.
     */
    public boolean leftOut() {
        return this == LOOKUP_LEFT_OUT || this == WIDE_LEFT_OUT || this == MORE_LEFT_OUT;
    }

    /** The neutral default for a count of one, or null when the reason counts nothing. */
    public String textOne() {
        return key != null ? key.neutralOne() : null;
    }

    /** The codes a step's decision may carry (the values of the intentReasonCode fact), in declaration order. */
    public static List<ReasonCode> factCodes() {
        return FACT_CODES;
    }

    /** The code of this name, if there is one. */
    public static Optional<ReasonCode> of(Object name) {
        if (!(name instanceof String s) || s.isBlank()) {
            return Optional.empty();
        }
        try {
            return Optional.of(valueOf(s));
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
    }
}
