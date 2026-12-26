package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.intent.model.Clause;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentFacts;
import com.ws.wsAgenticSecurityGateway.intent.model.SealOutcome;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskCheck;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskMode;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolEffect;
import com.ws.wsAgenticSecurityGateway.intent.model.WordsOutcome;
import com.ws.wsAgenticSecurityGateway.intent.wording.ReasonCode;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The intent values a policy may use, for admins writing policies (build order step 20): each value's name as a policy
 * writes it ({@code context.NAME}), its kind, its possible words where it has a fixed set, and what it means in plain
 * words. Every value the gateway works out is listed (a test holds this list to {@link IntentFacts#names()}).
 */
public final class IntentValueCatalog {

    /** One value: its name, kind (yes/no, number or text), its fixed words (or none) and its meaning. */
    public record Entry(String name, String kind, List<String> words, String meaning) {

        public Map<String, Object> toMap() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("name", name);
            m.put("writeAs", "context." + name);
            m.put("kind", kind);
            m.put("words", words);
            m.put("meaning", meaning);
            return m;
        }
    }

    static final String YES_NO = "yes/no";
    static final String NUMBER = "number";
    static final String TEXT = "text";

    /** Said with the list: how the values are written, and when they are there. */
    public static final String HOW_TO = "Write a value as context.NAME, like context.intentOffTask == true or "
            + "context.intentStepsUsed > 20. The gateway works these out from the person's request for each step, so "
            + "a policy that uses them decides only while intent checks are on. To see one decide, add a person's "
            + "request to a test run.";

    private static final List<Entry> ENTRIES = build();

    private IntentValueCatalog() {
    }

    /** Every value, in the order an admin reads them: the request, the step, then the counts. */
    public static List<Entry> entries() {
        return ENTRIES;
    }

    private static List<Entry> build() {
        List<Entry> e = new ArrayList<>();
        e.add(yesNo(IntentFacts.ON, "The task checks were on for this step."));
        e.add(yesNo(IntentFacts.TASK_VALID, "The step belongs to a valid request, so every other intent value was worked out."));
        e.add(new Entry(IntentFacts.TASK_STATUS, TEXT, words(TaskCheck.Result.values(), IntentFacts.Values.STATUS_ERROR),
                "What the gateway found for the step's request, such as VALID, STOPPED or EXPIRED."));
        e.add(new Entry(IntentFacts.TASK_ID, TEXT, List.of(), "The request's own reference, when the step has one."));
        e.add(new Entry(IntentFacts.TASK_MODE, TEXT, words(TaskMode.values(), IntentFacts.Values.UNKNOWN),
                "Whether the person asked only to read and look things up (READ) or for a change (WRITE)."));
        e.add(yesNo(IntentFacts.OPEN_TASK, "The person's request named no target, or one was dropped."));
        e.add(yesNo(IntentFacts.FALLBACK, "The request couldn't be read with confidence, or the app it came from isn't "
                + "set up to read it, so a safe default was used."));
        e.add(new Entry(IntentFacts.WORDS_OUTCOME, TEXT, words(WordsOutcome.Outcome.values(), IntentFacts.Values.UNKNOWN),
                "What happened to the person's words where the request came in."));
        e.add(new Entry(IntentFacts.SEAL_OUTCOME, TEXT, words(SealOutcome.Outcome.values(), IntentFacts.Values.UNKNOWN),
                "What the gateway found sealed into the caller's sign-in for this request."));
        e.add(yesNo(IntentFacts.WORDS_WRONG_PLACE,
                "The person's words came in on a call other than the one meant for them."));
        e.add(new Entry(IntentFacts.EFFECT, TEXT, words(ToolEffect.values(), IntentFacts.Values.UNKNOWN),
                "What this step does: reads, changes something, sends, hands work to another agent, or unknown."));
        e.add(new Entry(IntentFacts.REASON, TEXT, List.of(),
                "The gateway's short reason for this step, in plain words; \"" + IntentFacts.Values.ON_TASK
                        + "\" when nothing is wrong."));
        e.add(new Entry(IntentFacts.REASON_CODE, TEXT, ReasonCode.factCodes().stream().map(Enum::name).toList(),
                "The stable code of the step's reason, such as ON_TASK or SEND_NOT_ASKED: the same whatever words "
                        + "the app's config pack gives the reason, so records can be searched and counted by it."));
        e.add(yesNo(IntentFacts.OFF_TASK,
                "A value on this step, such as a target, a quantity or a recipient, isn't what the person asked for."));
        e.add(yesNo(IntentFacts.ADD_OFFERED, "The step reads values the request doesn't name, of a kind the person can "
                + "add, so the person is asked whether to add them to the request before it runs."));
        e.add(yesNo(IntentFacts.CHANGE_IN_READ_ONLY,
                "A change in a request that only asked to read and look things up."));
        e.add(yesNo(IntentFacts.CHANGE_NOT_CONFIRMED, "A change in a request that asked for one."));
        e.add(yesNo(IntentFacts.ANY_SEND, "The step sends something, such as an email."));
        e.add(yesNo(IntentFacts.SEND_NOT_ASKED, "A send in a request that didn't ask for one."));
        e.add(yesNo(IntentFacts.NEW_RECIPIENT, "A send to someone the request didn't name. It waits for the person, "
                + "who types the recipient again on its card; when the tool sends to a group it picks, like everyone "
                + "copied, the card says which group."));
        e.add(yesNo(IntentFacts.QUESTION_OR_CONDITION, "The step changes or sends something the request only asked "
                + "about, like \"did we pay it?\", or asked for only on a condition, like \"pay it if it's due\"."));
        e.add(new Entry(IntentFacts.STEP_MOOD, TEXT, Arrays.stream(Clause.Mood.values()).map(Enum::name).toList(),
                "How the request asked for what this step changes or sends: PLAIN when it asked outright, QUESTION "
                        + "when it only asked about it, CONDITION when it asked for it only on a condition. A step "
                        + "that only reads is always PLAIN."));
        e.add(yesNo(IntentFacts.UNLABELLED, "The step uses a tool or skill nobody has reviewed yet, or whose review is broken."));
        e.add(yesNo(IntentFacts.LABEL_BROKEN, "The tool's review names an input the tool doesn't have."));
        e.add(yesNo(IntentFacts.TOOL_CHANGED, "The tool or skill was reviewed, but it changed since, beyond its "
                + "wording, so it counts as not reviewed until an admin approves it again."));
        e.add(yesNo(IntentFacts.UNLABELLED_VALUE, "An unreviewed tool whose inputs couldn't be checked, or carry an "
                + "email address, a phone number, a web link, an account number, an amount of money, or a recipient "
                + "or destination that can't all be typed again on a card."));
        e.add(yesNo(IntentFacts.INPUT_NOT_ALLOWED, "The step gives one of the tool's inputs a value its review "
                + "doesn't allow: an input the review says must never be used, or a fixed input with another value."));
        e.add(yesNo(IntentFacts.UNCOVERED_INPUT, "The step uses an input of a reviewed tool that the review doesn't "
                + "say what it's for, such as one the tool gained after its review. The person is asked first."));
        e.add(yesNo(IntentFacts.FREE_TEXT_VALUE, "The step's search words or free text (not a message it sends) carry "
                + "an email address, a phone number, a web link, an account number or a destination the request "
                + "doesn't include, an amount of money a request that changes something doesn't allow, or text too "
                + "large or too deeply encoded to check. The person is asked first."));
        e.add(yesNo(IntentFacts.HANDOVER, "A step handed to another assistant that can't run and can't wait for the "
                + "person: its message can't be checked or carries values that can't all be typed again; it goes to "
                + "a marked assistant with an address the request doesn't include; or nobody reviewed it and the "
                + "person didn't ask for something to be sent."));
        e.add(yesNo(IntentFacts.HANDOVER_ASK, "A step handed to another assistant that waits for the person: the "
                + "assistant isn't marked as acting only through the gateway, or the step changes or sends something, "
                + "or nobody reviewed it. The card shows the exact message."));
        e.add(new Entry(IntentFacts.HANDOVER_VALUES, TEXT, List.of(IntentFacts.Values.NOTHING_CARRIED),
                "For a step handed to a marked assistant: the other values its message carries that the request "
                        + "doesn't include, in plain words and counts, such as \"1 amount of money\"; \""
                        + IntentFacts.Values.NOTHING_CARRIED + "\" when there are none."));
        e.add(yesNo(IntentFacts.OUTSIDE_CONTENT_READ,
                "Some step of this request already read content from outside, written by someone else. A change or "
                        + "a send then has every value it passes on that the request doesn't have typed again on its "
                        + "card."));
        e.add(new Entry(IntentFacts.OUTSIDE_CONTENT_SOURCE, TEXT, List.of(IntentFacts.Values.NO_SOURCE),
                "The tool or skill whose step first brought outside content into the request; \""
                        + IntentFacts.Values.NO_SOURCE + "\" when none did, or when the gateway can't tell which."));
        e.add(yesNo(IntentFacts.PLANTED_INSTRUCTIONS, "An answer in this request carried instructions planted for the "
                + "assistant, as the gateway's response scanner found them. The request counts as having read outside "
                + "content from then on."));
        e.add(yesNo(IntentFacts.NARROWED, "The step's assistant got its work handed over by another assistant. Its "
                + "changes and sends may use only the request's values that work named; with none, it may only "
                + "read. Not a change or send the person approved on its card."));
        e.add(new Entry(IntentFacts.NARROWED_VALUES, NUMBER, List.of(),
                "How many of the request's values the work handed to the step's assistant named (0 when it isn't "
                        + "handed work)."));
        e.add(yesNo(IntentFacts.HANDS_ON, "The step hands work on to another assistant, whose token lists which of the "
                + "request's values that work names. The step the person's own app hands their request to their "
                + "assistant with isn't one."));
        e.add(new Entry(IntentFacts.HANDOVER_CARRIES, NUMBER, List.of(),
                "For a step handing work to another assistant: how many of the request's values its message names, "
                        + "which the other assistant may then use; 0 means the other assistant may only read."));
        e.add(yesNo(IntentFacts.PASTED_VALUE, "How many a change is for, or who a send goes to, isn't something the "
                + "person typed, and their message had pasted text in it or came from an app that doesn't say what "
                + "was typed. The person types it on the card to confirm it."));
        e.add(yesNo(IntentFacts.EARLIER_VALUE, "The step uses something the request has only from the person's earlier "
                + "messages in the same chat: something they named, something an answer to one of them brought back, or "
                + "who one of them was to be sent to. A change or a send says so on its card before it runs; a look-up "
                + "runs."));
        e.add(new Entry(IntentFacts.BOUND_VALUES, NUMBER, List.of(),
                "How many of the values the step acts on came back in an earlier read of the request, in a field the "
                        + "system writes, instead of from the person's words (0 when it uses only what the request "
                        + "names)."));
        e.add(yesNo(IntentFacts.ANSWER_HELD, "The step reads something that came back in an earlier answer of the "
                + "request, not from the person's words. It runs, and its answer waits for the person unless what the "
                + "system wrote in it names them or someone the request is about."));
        e.add(yesNo(IntentFacts.OVER_LIMIT, "The step would move more money than the request allows: what its steps "
                + "spent, what waits for the person and this step together go past the amount the request names in "
                + "that currency, or the request names no amount in it. A step that doesn't say how much it moves "
                + "counts as the whole amount."));
        e.add(yesNo(IntentFacts.PLAN_TO_CONFIRM, "The request has a short plan the person hasn't confirmed yet, so "
                + "nothing of it runs and the person is asked to fill in and confirm the plan. The step's own checks "
                + "come after that, so the other yes/no values about the step are all false."));
        e.add(yesNo(IntentFacts.LOOP, "The same assistant already tried this exact call the most times allowed."));
        e.add(new Entry(IntentFacts.LOOP_COUNT, NUMBER, List.of(),
                "How many times this assistant has tried this exact call, this time included."));
        e.add(new Entry(IntentFacts.STEPS_USED, NUMBER, List.of(), "This step's number in the request."));
        e.add(new Entry(IntentFacts.STEP_ALLOWANCE, NUMBER, List.of(), "The request's current allowance of steps."));
        e.add(yesNo(IntentFacts.BUDGET_REACHED, "This step is over the request's allowance of steps."));
        e.add(yesNo(IntentFacts.BUDGET_QUESTION_PENDING,
                "A question asking the person whether to go past the step allowance is already waiting."));
        e.add(new Entry(IntentFacts.OPEN_TARGETS_USED, NUMBER, List.of(),
                "How many values the request didn't name the person has added to it so far."));
        return List.copyOf(e);
    }

    private static Entry yesNo(String name, String meaning) {
        return new Entry(name, YES_NO, List.of("true", "false"), meaning);
    }

    /** A value's fixed words, read from the gateway's own types (so a new one shows up here), plus the fallback it writes. */
    private static List<String> words(Enum<?>[] values, String fallback) {
        List<String> out = new ArrayList<>(Arrays.stream(values).map(Enum::name).toList());
        if (!out.contains(fallback)) {
            out.add(fallback);
        }
        return List.copyOf(out);
    }
}
