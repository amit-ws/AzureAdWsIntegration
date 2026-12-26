package com.ws.wsAgenticSecurityGateway.intent.report;

import com.ws.wsAgenticSecurityGateway.intent.wording.ReasonCode;
import com.fasterxml.jackson.databind.JsonNode;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType;
import com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldKind;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentRules;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredHold;
import com.ws.wsAgenticSecurityGateway.intent.run.RunOrigin;
import com.ws.wsAgenticSecurityGateway.intent.service.DoorRefusalSteps;
import com.ws.wsAgenticSecurityGateway.intent.service.StopCause;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Intent engine M0b step 10: every word a run report shows. Plain business language; no record, rule or column
 * names. Policy names an admin wrote are shown as written; the gateway's own intent rules by their titles.
 */
final class RunTexts {

    static final String NOT_SIGNED_IN = "Sign in as a gateway admin to use this page.";
    static final String NOT_FOUND = "There is no run with that reference in this tenant.";
    static final String BAD_LIST = "Check the time range (at most 92 days, start before end), the page size (1 to 100) "
            + "and the filters: a front door name, a person, agent or tool of at most 200 characters, a state of on, "
            + "watch or off, an outcome of stopped, asked, waiting, watch or unread, and a conversation id of at most 64 "
            + "letters, digits, dots, colons, dashes or underscores.";
    static final String BAD_REFERENCE = "Paste a run id, a trace id or a correlation id: letters, digits, dots, colons, "
            + "dashes or underscores, at most 128 characters.";
    static final String NOT_FOUND_BY_REFERENCE = "No run in this tenant matches that id. Paste a run id, or a trace id "
            + "or correlation id from the Audit Log.";
    /** Build order step 115: the cards of the run list's requests couldn't be counted. */
    static final String CARDS_NOT_COUNTED = "The cards people were asked can't be counted right now.";
    /** Build order step 115: why a card was asked, when this gateway doesn't know its reason. */
    static final String ANOTHER_REASON = "Another reason";

    /** Build order step 115: what a request asks for, for the card counts by kind of request. */
    static String asksFor(String asks) {
        return switch (asks) {
            case CardCounts.ACT -> "Change or send something";
            case CardCounts.LOOK -> "Only look things up";
            case CardCounts.UNREAD -> "Couldn't be read";
            default -> "All requests";
        };
    }

    static final String VIEW_NOT_RECORDED =
            "This report can't be shown right now because the view couldn't be recorded.";
    static final String SAVE_NOT_RECORDED =
            "This report can't be saved right now because the save couldn't be recorded.";

    /** Build order step 57: the save was recorded but the file couldn't be signed, so nothing was sent. */
    static final String SAVE_NOT_SIGNED =
            "This report can't be saved right now because the file couldn't be signed. Try again in a moment.";

    /** Build order step 57: what checking a saved file says when the file can't be taken in. */
    static final String FILE_TOO_LARGE = "That file is too large to be a saved run report (16 MB at most).";
    static final String FILE_NOT_READ = "Send the saved run report file to check.";
    static final String OFF_HEADING = "Intent off: request not read";
    static final String NOT_ENFORCED = "Not enforced";
    static final String GAP_WARNING = "Some records from this time may be missing, so this report may be incomplete.";
    static final String CUT_SHORT = "This run has more records than one report holds, so the report stops after the "
            + "first " + String.format(Locale.ROOT, "%,d", RunReportService.MAX_ROWS) + ".";
    static final String NOT_READ = "Not read";
    static final String NOT_READ_OFF = "Not read: intent checks were off";

    /** Build order step 65: what a run's report says about its request's seal. */
    static final String SEAL_BROKEN = "This request's stored record no longer matches its seal.";
    static final String SEAL_EARLIER = "Stored before requests were sealed with who made them, the door they came "
            + "through and the key that sealed them.";
    /** Build order step 72: a request whose app named no conversation (a message from before, or another app). */
    static final String CONVERSATION_NONE = "Not given by the app";
    /** Build order step 72: a run whose message ended the person's earlier request in the same conversation. */
    static final String ENDED_EARLIER = "This run's message ended the person's earlier request in the same "
            + "conversation.";

    /** Who made a request, in plain words; null for a source this version doesn't know. */
    static String source(String source) {
        if ("PERSON".equals(source)) {
            return "A signed-in person";
        }
        return "AUTOMATED_JOB".equals(source) ? "An automated job" : null;
    }

    /** One line on a sealed request: who made it and the door it came through. */
    static String sealLine(String source, String doorName) {
        String who = source(source);
        String line = "Made by " + (who == null ? "an unknown source" : who.substring(0, 1).toLowerCase(Locale.ROOT)
                + who.substring(1));
        return line + (doorName == null ? "" : " through " + doorName) + ", and sealed with its key.";
    }

    /** The words a report uses for recorded values. The contract fixture's labels hold the same (contract test). */
    static final Map<String, String> STATES = Map.of("on", "On", "watch", "Watch only", "off", "Off",
            "unknown", "Not recorded");
    static final Map<String, String> DECISIONS = Map.of("ALLOW", "Allowed", "DENY", "Stopped",
            "REQUIRE_APPROVAL", "Asked the person");
    static final Map<String, String> WOULD = Map.of("ALLOW", "Would have allowed", "DENY", "Would have stopped",
            "REQUIRE_APPROVAL", "Would have asked the person", "ERROR", "The check couldn't finish");
    static final Map<String, String> OUTCOMES = Map.ofEntries(
            Map.entry("sent", "Sent"),
            Map.entry("sent, the tool reported a failure", "Sent; the tool reported a failure"),
            Map.entry("sent, no clear answer came back", "Sent; no clear answer came back"),
            Map.entry("sent, the other agent reported a problem", "Sent; the other agent reported a problem"),
            Map.entry("sent (its tool-call record is missing)", "Sent (its tool-call record is missing)"),
            Map.entry("held", "Waiting for the person"),
            Map.entry("refused", "Refused"),
            Map.entry("no decision recorded", "No decision recorded"),
            Map.entry("not sent", "Not sent"),
            // Build order step 71: the person finished the answer with the result of a call they approved.
            Map.entry(RunSteps.SERVED, "Answered with the approved result; not sent again"),
            Map.entry(RunSteps.SERVED_TOOL_FAILURE, "Answered with the approved result; the tool had reported a "
                    + "failure"),
            // Build order step 96: the tool's answer against the shape it declares.
            Map.entry(RunSteps.WITHHELD, "Sent; its answer was withheld: it didn't match the shape the tool declares"),
            Map.entry(RunSteps.WOULD_WITHHOLD, "Sent; On would have withheld its answer: it didn't match the shape "
                    + "the tool declares"),
            Map.entry("unknown", "Unknown"));
    /** What a step does, as its records say it (an unreviewed tool counts as a change and a send, M1). */
    static final Map<String, String> EFFECTS = Map.of("READ", "Reads information", "WRITE",
            "Changes something", "SEND", "Sends something", "HANDOVER", "Hands work to another agent", "UNKNOWN",
            "Not reviewed: treated as a change and a send");

    private RunTexts() {
    }

    static String state(String state) {
        return STATES.getOrDefault(state, "Not recorded");
    }

    /** "ON", "WATCH", "OFF" as stored on a run, as a state word (on, watch, off) or "unknown". */
    static String stateOfRun(String stored) {
        return RunSteps.state(stored);
    }

    static String decision(String decision) {
        return decision == null ? "No decision recorded" : DECISIONS.getOrDefault(decision, "Another decision");
    }

    static String would(String decision) {
        return WOULD.getOrDefault(decision, "Another decision");
    }

    static String outcome(String outcome) {
        return OUTCOMES.getOrDefault(outcome, "Unknown");
    }

    /** The outcome, saying how a held step ended: without an answer, or with the person's answer to its card. */
    static String outcome(String outcome, String holdEnd) {
        if ("held".equals(outcome) && "expired".equals(holdEnd)) {
            return "Not sent: nobody answered in time";
        }
        if ("held".equals(outcome) && "withdrawn".equals(holdEnd)) {
            return "Not sent: the question was withdrawn";
        }
        // Build order step 68: how the person answered the card. An approved call runs once as its own step.
        if ("held".equals(outcome) && "approved".equals(holdEnd)) {
            return "Approved by the person";
        }
        if ("held".equals(outcome) && "declined".equals(holdEnd)) {
            return "Not sent: the person declined";
        }
        if ("held".equals(outcome) && "stopped".equals(holdEnd)) {
            return "Not sent: the person stopped the request";
        }
        if ("held".equals(outcome) && "continued".equals(holdEnd)) {
            return "The person let the request go on";
        }
        // Build order step 69: a step held until the person added the values it reads.
        if ("held".equals(outcome) && "added".equals(holdEnd)) {
            return "Added to the request by the person";
        }
        if ("held".equals(outcome) && "not added".equals(holdEnd)) {
            return "Not sent: the person didn't add a value it reads";
        }
        if ("held".equals(outcome) && "added, not run".equals(holdEnd)) {
            return "Not sent: the person added the value it waited on; the assistant has to ask again";
        }
        // Build order step 113: the card asked which one the person meant, and they picked another.
        if ("held".equals(outcome) && RunSteps.MEANT_ANOTHER.equals(holdEnd)) {
            return "Not sent: the person meant a different one than it used";
        }
        // Build order step 114: a step that waited for its request's plan is never sent itself.
        if ("held".equals(outcome) && RunSteps.PLAN_CONFIRMED.equals(holdEnd)) {
            return "Not sent: it waited for the plan, which the person then confirmed";
        }
        if ("held".equals(outcome) && RunSteps.PLAN_NOT_CONFIRMED.equals(holdEnd)) {
            return "Not sent: the person chose not to go ahead with the plan";
        }
        // Build order step 72: the person's newer message.
        if ("held".equals(outcome) && "replaced".equals(holdEnd)) {
            return "Not sent: replaced by the person's newer request for the same action";
        }
        if ("held".equals(outcome) && "no longer needed".equals(holdEnd)) {
            return "Not sent: no longer needed after the person's newer message";
        }
        return outcome(outcome);
    }

    /** A withdrawn card's line in a run's timeline: why it was withdrawn, from its record. */
    private static String withdrawnLine(JsonNode payload) {
        String why = payload != null && payload.isObject() ? payload.path("why").asText("") : "";
        if (StoredHold.WITHDRAWN_REPLACED.equals(why)) {
            return "A waiting card was replaced by the person's newer request for the same action"; // step 72
        }
        if (StoredHold.WITHDRAWN_NO_LONGER_NEEDED.equals(why)) {
            return "A waiting question was closed: no longer needed after the person's newer message"; // step 72
        }
        return adminText(payload, "by") != null || adminText(payload, "reason") != null
                ? "A waiting card was withdrawn by an administrator" + byAdmin(payload) // step 13
                : "A waiting question was withdrawn: the request ran a step while the checks were off";
    }

    /** The person's answer about a value to add to the request (build order step 69). */
    static final String GRANT_ADDED = "Added to the request by the person";
    static final String GRANT_NOT_ADDED = "Not added: the person chose not to add it";

    /** The request's record of the person's answers about values to add (build order step 70). */
    static final String GRANT_RECORD_INTACT = "The request's record of the values the person added or chose not to "
            + "add checks out: %d added, %d not added.";
    static final String GRANT_RECORD_CHANGED = "The request's record of the person's answers was changed outside the "
            + "gateway, so nothing they added or confirmed counts in it.";
    static final String GRANT_RECORD_UNCHECKED = "The request's record of the person's answers can't be checked right "
            + "now.";

    /** How a run started: a person's message through a front door, or a call the gateway gave a run of its own (a
     *  joined call never starts a run, but is named if one is ever stored). */
    static String origin(String stored) {
        if (stored == null || stored.isBlank()) {
            return "Not recorded";
        }
        if (RunOrigin.GATEWAY.name().equals(stored)) {
            return "A call the gateway gave a run of its own";
        }
        if (RunOrigin.CARRIED.name().equals(stored)) {
            return "An agent's call within a run";
        }
        return "A person's message";
    }

    static String effect(String effect) {
        return effect == null ? null : EFFECTS.get(effect);
    }

    /** Who decided: the gateway's intent rules by title, an admin's policy by its name. */
    static String decidedBy(List<String> ids) {
        if (ids == null || ids.isEmpty()) {
            return null;
        }
        List<String> parts = new ArrayList<>();
        for (String id : ids) {
            parts.add(decider(id));
        }
        return String.join("; ", parts);
    }

    private static String decider(String id) {
        if (RunSteps.ONCE_ONLY.equals(id)) {
            return "An earlier answer about the same call";
        }
        if ("DEFAULT_DENY".equals(id)) {
            return "No policy allows this step";
        }
        if ("EVAL_ERROR".equals(id)) {
            return "The policy check couldn't finish";
        }
        if (RunSteps.OTHER_POLICY.equals(id)) {
            return "A policy with an unusual name";
        }
        return IntentRules.find(id).map(r -> "Intent rule: " + (r.title() != null ? r.title() : r.id()))
                .orElse("Policy " + id);
    }

    /** Why, for a decision by an intent rule: the check's own reason when it gave one, else what the rule does. */
    static String reason(List<String> ids, String reasonFact) {
        return reason(ids, reasonFact, null);
    }

    /**
     * As {@link #reason(List, String)}, with the code of the check's reason (build order step 52), which decides
     * whether it is a reason at all; records from before reason codes go by its words.
     */
    static String reason(List<String> ids, String reasonFact, String reasonCode) {
        if (ids == null) {
            return null;
        }
        for (String id : ids) {
            var rule = IntentRules.find(id);
            if (rule.isPresent()) {
                if (ownReason(reasonFact, reasonCode)) {
                    return capital(reasonFact);
                }
                return ruleText(rule.get());
            }
        }
        return null;
    }

    /**
     * The code of the reason {@link #reason(List, String, String)} shows (build order step 52): the check's own
     * reason's code when it shows that, else null (what a rule does has no code).
     */
    static String reasonCode(List<String> ids, String reasonFact, String reasonCode) {
        if (ids == null || reasonCode == null) {
            return null;
        }
        for (String id : ids) {
            if (IntentRules.find(id).isPresent()) {
                return ownReason(reasonFact, reasonCode) ? reasonCode : null;
            }
        }
        return null;
    }

    /**
     * The code of a step's decision (build order step 52), in the words of the person's step list and the Audit page:
     * for a step an intent rule decided, the code of the check's own reason ({@link #reasonCode}); for a refused step
     * no intent rule decided, CHECK_FAILED when the policy check couldn't finish, NO_RULE_ALLOWS when no policy allows
     * it and RULE_BLOCKED when an administrator's policy refused it. Null for any other step, and for a step an
     * earlier answer decided (its hold line says what happened).
     */
    static String decisionCode(String decision, List<String> ids, String reasonFact, String reasonCode) {
        if (!"DENY".equalsIgnoreCase(decision)
                || ids != null && ids.stream().anyMatch(id -> IntentRules.find(id).isPresent())) {
            return reasonCode(ids, reasonFact, reasonCode);
        }
        if (ids == null || ids.isEmpty() || ids.equals(List.of("DEFAULT_DENY")) || ids.equals(List.of("NO_POLICIES"))) {
            return ReasonCode.NO_RULE_ALLOWS.name();
        }
        if (ids.contains(RunSteps.ONCE_ONLY)) {
            return null;
        }
        return ids.equals(List.of("EVAL_ERROR")) ? ReasonCode.CHECK_FAILED.name() : ReasonCode.RULE_BLOCKED.name();
    }

    /**
     * Who decided a step (build order step 53), as every screen names it: the gateway's own rules about the request,
     * an administrator's policy, no policy, or a check that didn't finish; null for a step no rule refused or held,
     * and for one an earlier answer decided.
     */
    static String ruleKind(String decision, List<String> ids) {
        if (ids != null && ids.contains(RunSteps.ONCE_ONLY)) {
            return null;
        }
        com.ws.wsAgenticSecurityGateway.intent.model.RuleKind kind =
                com.ws.wsAgenticSecurityGateway.intent.model.RuleKind.of(decision, ids != null ? ids : List.of());
        return kind != null ? kind.name() : null;
    }

    /** Whether the check gave a reason of its own: by its code, or by its words on records from before codes. */
    private static boolean ownReason(String reasonFact, String reasonCode) {
        if (reasonFact == null || reasonFact.isBlank()) {
            return false;
        }
        return reasonCode != null ? !ReasonCode.ON_TASK.name().equals(reasonCode) : !"on task".equals(reasonFact);
    }

    /** What an intent rule does, without the note that it applies only while the checks are on. */
    static String ruleText(IntentRules.Rule rule) {
        String text = rule.description() != null ? rule.description() : "";
        int note = text.indexOf(IntentRules.APPLIES_NOTE);
        return (note > 0 ? text.substring(0, note) : text).strip();
    }

    /** Why an intent rule would have decided a Watch only step: what the rule does (Watch records no reasons). */
    static String wouldReason(List<String> ids) {
        if (ids == null) {
            return null;
        }
        for (String id : ids) {
            var rule = IntentRules.find(id);
            if (rule.isPresent()) {
                return ruleText(rule.get());
            }
        }
        return null;
    }

    /**
     * What happened to a step the hold stage refused, by why, where "couldn't be held" would be wrong (build order
     * step 70): one the person had already said no to, one that only waited on a card already open, one in a stopped
     * request. A step that really couldn't be held (too many waiting, too large, no request, a kind that can't wait),
     * an outcome not listed here, and an older record with none keep the general line.
     */
    static final Map<String, String> HOLD_REFUSED = Map.ofEntries(
            Map.entry("ADD_WAITING", "Waited on the card already asking the person to add the values it uses"),
            Map.entry("ADD_DECLINED", "Refused without asking again: the person chose not to add a value it uses"),
            Map.entry("ADD_EXPIRED", "Refused without asking again: nobody added a value it uses in time, or its "
                    + "card was withdrawn"),
            Map.entry("ADD_RETRY", "Not kept: every value it needed was added while it was checked, so it can be "
                    + "tried again"),
            Map.entry("ADD_RECORD_CHANGED", "Refused without asking: the request's record of the person's answers "
                    + "about values to add was changed outside the gateway"),
            // Build order step 114: a request with a plan the person confirms before any of it runs.
            Map.entry("PLAN_WAITING", "Waited on the card already asking the person to confirm the request's plan"),
            Map.entry("PLAN_DECLINED", "Refused without asking again: the person chose not to go ahead with the "
                    + "request's plan"),
            Map.entry("PLAN_EXPIRED", "Refused without asking again: nobody confirmed the request's plan in time, or "
                    + "its card was withdrawn"),
            Map.entry("PLAN_RETRY", "Not run: the person confirmed the request's plan while it was checked, so it can "
                    + "be tried again"),
            Map.entry("PLAN_RECORD_CHANGED", "Refused without asking: the record of the request's plan was changed "
                    + "outside the gateway"),
            Map.entry("DECLINED", "Refused without asking again: the person declined this exact call"),
            Map.entry("EXPIRED", "Refused without asking again: nobody answered this exact call in time"),
            Map.entry("ALREADY_HANDLED", "Refused: this exact call was already approved and handled"),
            Map.entry("APPROVED_RUN_NO_ASK", "Refused without a card: it goes beyond the work the person approved, "
                    + "which can't ask them again"),
            Map.entry("OWN_CREDENTIALS", "Refused without a card: it uses the assistant's own sign-in to the "
                    + "service, which an approved step can't use"),
            Map.entry("APPROVED_CHANGE_MADE", "Refused: the change the person approved was already made once"),
            Map.entry("CANCELLED", "Refused: the request was stopped"),
            Map.entry("BUDGET_WAITING", "Refused without a new card: the request's question about going on is "
                    + "already waiting"),
            Map.entry("NOT_CHECKED", "Refused: it couldn't be checked against the person's earlier answers about "
                    + "it"));

    /** Build order step 71: the line on a run whose turn finished an earlier run's answer. */
    static final String FINISHES = "This turn finished the answer of an earlier run, with the result of an action the "
            + "person approved there.";
    /** Build order step 114: a turn that went on with an earlier run's request once the person confirmed its plan. */
    static final String GOES_ON = "This turn went on with the request of an earlier run, once the person confirmed its "
            + "plan.";
    /** The same, when the earlier run isn't on record. */
    static final String GOES_ON_UNKNOWN_RUN = "This turn went on with an earlier request, once the person confirmed its "
            + "plan.";

    /**
     * Build order step 114: in place of its own request, which it has none of, for a run whose turn goes on with an
     * earlier one: that request in its one line, when it is known.
     */
    static String goesOnWith(String line) {
        return line == null || line.isBlank() ? "Goes on with an earlier request" : "Goes on with: " + line;
    }

    /** {@link #FINISHES}, when the earlier run isn't on record. */
    static final String FINISHES_UNKNOWN_RUN = "This turn finished the answer of an earlier request, with the result "
            + "of an action the person approved there.";

    /**
     * Build order step 74: a step whose value to confirm (how many, who gets it) wasn't typed by the person: which value,
     * by what the step does, why it counts as not typed (the message had pasted text in it, or the app didn't say what
     * was typed, as the request's marks say), and, when the step waited for the person, that its card asked them to
     * type it. Null for any other step.
     */
    static String pastedValue(boolean pasted, String effect, String decision, String marks) {
        if (!pasted) {
            return null;
        }
        String what = "SEND".equals(effect) ? "The recipient" : "WRITE".equals(effect) ? "The quantity" : "The value";
        boolean card = "REQUIRE_APPROVAL".equals(decision);
        String whole = switch (marks == null ? "" : marks) {
            case "NOT_MARKED" -> "the app didn't say what the person typed";
            case "UNREADABLE" -> "the app's marks of what the person typed couldn't be read";
            default -> null;
        };
        if (whole != null) {
            return what + " wasn't one the person typed: " + whole + ", so the whole message counted as pasted text."
                    + (card ? " Its card asked them to type it." : "");
        }
        return what + " wasn't one the person typed, and their message had pasted text in it"
                + (card ? ", so its card asked them to type it." : ".");
    }

    /**
     * Build order step 74: what of the person's message was typed, for a run's request: a line when some of it counts
     * as pasted, null when all of it was typed (or the request kept nothing about it).
     */
    static String typedLine(String marks, int typed, int pasted, int parts) {
        return typedLine(marks, typed, pasted, parts, 0, false);
    }

    /**
     * Build order step 75: as {@link #typedLine(String, int, int, int)}, for a message that was cut to the parts the
     * person typed because it was too long to read whole ({@code cutFrom} characters; 0 when it wasn't), or that was one
     * of the app's suggestions from the door's config pack, sent word for word.
     */
    static String typedLine(String marks, int typed, int pasted, int parts, int cutFrom, boolean suggestion) {
        if (suggestion && "MARKED".equals(marks)) {
            return "The message was one of the app's suggestions from the door's config pack, sent word for word, so "
                    + "it counted as typed.";
        }
        if (cutFrom > 0) {
            String whole = "The message was too long to read whole (" + count(cutFrom, "character") + ")";
            if ("NOT_MARKED".equals(marks)) {
                return whole + ", and the app didn't say what the person typed, so it counted as pasted text "
                        + "throughout: it informed the assistant but decided nothing.";
            }
            if ("UNREADABLE".equals(marks)) {
                return whole + ", and the app's marks of what the person typed couldn't be read, so it counted as "
                        + "pasted text throughout: it informed the assistant but decided nothing.";
            }
            if ("MARKED".equals(marks)) {
                if (typed == 0) {
                    return whole + ", and nothing in it was typed: it informed the assistant but decided nothing.";
                }
                return whole + ", so it was cut to the parts the person typed (" + count(typed, "character")
                        + "), which were read for the request. " + count(parts, "pasted part") + " informed the "
                        + "assistant but decided nothing.";
            }
            return null;
        }
        if ("NOT_MARKED".equals(marks)) {
            return "The app didn't say what the person typed, so the whole message counted as pasted text: it "
                    + "informed the assistant but decided nothing.";
        }
        if ("UNREADABLE".equals(marks)) {
            return "The app's marks of what the person typed couldn't be read, so the whole message counted as pasted "
                    + "text: it informed the assistant but decided nothing.";
        }
        if (!"MARKED".equals(marks) || pasted <= 0) {
            return null;
        }
        if (typed == 0) {
            return "Nothing in the message was typed: all " + count(pasted, "character") + " were pasted, so they "
                    + "informed the assistant but decided nothing.";
        }
        return "Only the typed part of the message (" + count(typed, "character") + ") was read for the request. "
                + count(parts, "pasted part") + " (" + count(pasted, "character") + ") informed the assistant but "
                + "decided nothing.";
    }

    /**
     * Build order step 75: a step that used something the person's message doesn't name but an earlier one of the chat
     * led to (since build order step 113 also what came back in an answer, or who a send went to), and, when it waited
     * for the person, that its card said so, or asked which one they meant. Null for any other step.
     */
    static String earlierValue(boolean earlier, String decision, boolean asked) {
        if (!earlier) {
            return null;
        }
        String said = "It used something from the person's earlier messages in the chat that this one doesn't name";
        return !"REQUIRE_APPROVAL".equals(decision) ? said + "."
                : asked ? said + ", and more than one fitted, so its card asked which one they meant before anything ran."
                : said + ", so its card said so before anything ran.";
    }

    /**
     * Build order step 90: a step that came after its request read outside content, from where, and whether planted
     * instructions were found; a change or a send then had every value it passes on that the request lacks typed again
     * on its card. Null for a step before any.
     */
    static String outside(boolean read, String source, boolean planted, String effect) {
        if (!read) {
            return null;
        }
        String from = source != null ? "first from " + source : "the gateway can't tell from which step (its state "
                + "of the request was lost, so the request counts as having read it)";
        String said = planted
                ? "Planted instructions were found in an answer in this request, so it counts as having read outside "
                + "content (" + from + ")."
                : "It came after the request read outside content, " + from + ".";
        return "WRITE".equals(effect) || "SEND".equals(effect)
                ? said + " Every value it passes on that the request doesn't have is typed again on its card." : said;
    }

    /**
     * Build order step 90: what a hop carried of the request's values: for a step whose agent got its work from a
     * handover, how many of them that work carried (none: it may only read); for work an agent handed on that ran, how
     * many it carries on. Null for a step that is neither.
     */
    static String handed(boolean handsOn, String decision, int carries, boolean narrowed, int narrowedValues) {
        List<String> parts = new ArrayList<>();
        if (narrowed) {
            parts.add(narrowedValues == 0
                    ? "Its agent's work was handed to it naming none of the request's values, so it may only read."
                    : "Its agent's work was handed to it with " + count(narrowedValues, "value") + " of the request; "
                    + "its changes and sends may use only those.");
        }
        if (handsOn && "ALLOW".equals(decision)) {
            parts.add(carries == 0
                    ? "It hands work on naming none of the request's values, so the other agent may only read."
                    : "It hands on " + count(carries, "value") + " of the request; the other agent's changes and sends "
                    + "may use only those.");
        }
        return parts.isEmpty() ? null : String.join(" ", parts);
    }

    /** Build order step 75: what a request kept from the person's earlier messages, in a line. */
    static String earlierLine(List<String> named, int more, int cameBack, int people) {
        return "From the person's earlier messages in the chat: " + earlierKept(named, more, cameBack, people)
                + ". Kept as context: a look-up may use it, and a change or a send that does says so on its card before "
                + "it runs.";
    }

    /**
     * Build order step 113: what the person's earlier messages (or one of them) gave a request, in words: what they
     * named, how many values came back in answers to them and how many people they asked to send to. Only what the person
     * typed is shown; values that came back and addresses are counted.
     */
    static String earlierKept(List<String> named, int more, int cameBack, int people) {
        List<String> parts = new ArrayList<>(named);
        if (more > 0) {
            parts.add(String.format(Locale.ROOT, "%,d more", more));
        }
        if (cameBack > 0) {
            parts.add(count(cameBack, "value") + " that came back in " + (cameBack == 1 ? "an answer" : "answers"));
        }
        if (people > 0) {
            parts.add(people == 1 ? "1 person to send to" : people + " people to send to");
        }
        return parts.size() < 2 ? String.join("", parts)
                : String.join(", ", parts.subList(0, parts.size() - 1)) + " and " + parts.get(parts.size() - 1);
    }

    /** A count in words, grouped by thousands as the other report lines are: "1 character", "6,427 characters". */
    private static String count(int n, String one) {
        return String.format(Locale.ROOT, "%,d", n) + " " + one + (n == 1 ? "" : "s");
    }

    /** A hold, in a line. */
    static String hold(RunSteps.Hold hold) {
        if (hold == null) {
            return null;
        }
        String ref = hold.ref() != null ? " (reference " + hold.ref() + ")" : "";
        return switch (hold.event() == null ? "" : hold.event()) {
            case "new" -> "Held for the person's answer" + ref;
            case "same" -> "The same call was already waiting for the person" + ref;
            case "served" -> "Answered with the kept result of the call the person approved; nothing was sent again"
                    + ref;
            case "refused" -> HOLD_REFUSED.getOrDefault(hold.outcome() == null ? "" : hold.outcome(),
                    "Couldn't be held for the person, so it was refused") + ref;
            default -> "Held" + ref;
        };
    }

    /** The request's step allowance, or null. */
    static Integer allowance(JsonNode p) {
        return p != null && p.path("allowance").isInt() && p.get("allowance").asInt() > 0
                ? p.get("allowance").asInt() : null;
    }

    /** The limit a stop's record kept (step 23), or null: an older record, or a stop that wasn't a limit. */
    static Integer stopLimit(JsonNode p) {
        return p != null && p.path("limit").isInt() && p.get("limit").asInt() > 0 ? p.get("limit").asInt() : null;
    }

    /** What stopped a run's request, from its stop record, for admins (step 23): its plain name, limit and line. */
    static Map<String, Object> stop(JsonNode p) {
        StopCause cause = p != null ? StopCause.ofTask(p.path("why").asText(null)) : null;
        Integer limit = stopLimit(p);
        Map<String, Object> m = new java.util.LinkedHashMap<>();
        m.put("cause", cause != null ? cause.code() : null);
        m.put("limit", limit);
        String by = cause == StopCause.ADMIN ? adminText(p, "by") : null;
        m.put("text", StopCause.runLine(cause, limit) + (by != null ? " (" + by + ")" : ""));
        if (cause == StopCause.ADMIN) {
            // Step 13: which admin ended it and why, as they wrote it (the person's own screens never show these).
            m.put("by", by);
            m.put("reason", adminText(p, "reason"));
        }
        if (cause == StopCause.NEWER_MESSAGE) {
            // Build order step 72: the run of the person's newer message, to link the two runs.
            m.put("newerRunId", uuidText(p, "newerRunId"));
        }
        return m;
    }

    /** A run or request id kept on a record, only when it is one; null otherwise. */
    static String uuidText(JsonNode p, String field) {
        String v = adminText(p, field);
        if (v == null) {
            return null;
        }
        try {
            return java.util.UUID.fromString(v).toString().equals(v.toLowerCase(Locale.ROOT)) ? v.toLowerCase(Locale.ROOT)
                    : null;
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    /** An admin's name or reason kept on a record (step 13): text only, null when missing or blank. */
    static String adminText(JsonNode p, String field) {
        JsonNode v = p != null ? p.get(field) : null;
        if (v == null || !v.isTextual() || v.asText().isBlank()) {
            return null;
        }
        return v.asText().strip();
    }

    /** " (name). Reason: why" for an admin's step-in, as much of it as the record kept. */
    private static String byAdmin(JsonNode p) {
        String by = adminText(p, "by");
        String reason = adminText(p, "reason");
        return (by != null ? " (" + by + ")" : "") + (reason != null ? ". Reason: " + reason : "");
    }

    /** A request-level record of the run, in a line; null for kinds a report doesn't list. */
    static String event(AuditEventType type, JsonNode payload, String who) {
        return event(type, payload, who, null, null);
    }

    /**
     * A request-level record of the run, in a line, worded by the record's code where the kind has several causes (a
     * door's refusal: build order step 48, also by its method: a call that runs something is a step, an opening or a
     * list is an agent's connection); null for kinds a report doesn't list.
     */
    static String event(AuditEventType type, JsonNode payload, String who, Integer code, String method) {
        String answer = payload != null ? payload.path("answer").asText("") : "";
        // Build order step 69: an answer about a value to add, and the step that waited on added values.
        boolean add = payload != null && HoldKind.ADD.name().equals(payload.path("kind").asText(""));
        if (add && type == AuditEventType.INTENT_HOLD_ANSWERED) {
            return switch (answer) {
                case "APPROVE" -> "The person added a value to the request";
                case "REJECT" -> "The person chose not to add a value to the request";
                default -> "The person answered whether to add a value to the request";
            };
        }
        if (add && type == AuditEventType.INTENT_HOLD_RUN) {
            return "A step waiting on values the person added ran once";
        }
        // Build order step 114: the request's plan. Never what the person filled in.
        if (payload != null && HoldKind.PLAN.name().equals(payload.path("kind").asText(""))) {
            if (type == AuditEventType.INTENT_HOLD_ANSWERED) {
                return "APPROVE".equals(answer) ? "The person confirmed the request's plan"
                        : "The person chose not to go ahead with the request's plan";
            }
            if (type == AuditEventType.INTENT_HOLD_EXPIRED) {
                return "The request's plan wasn't confirmed in time";
            }
        }
        return switch (type) {
            case INTENT_TASK_CREATED -> "The request was read";
            case INTENT_TASK_STOPPED -> {
                StopCause cause = StopCause.ofTask(payload != null ? payload.path("why").asText(null) : null);
                yield StopCause.recordLine(cause, stopLimit(payload)) + (cause == StopCause.ADMIN ? byAdmin(payload) : "");
            }
            case INTENT_HOLD_ANSWERED -> switch (answer) {
                // Build order step 113: a card may ask first which one of their earlier values the person means.
                case "APPROVE" -> "HELD".equals(payload.path("pick").asText(""))
                        ? "The person picked the one they meant and approved a held step"
                        : "The person approved a held step";
                case "REJECT" -> "OTHER".equals(payload.path("pick").asText(""))
                        ? "The person meant a different one than a held step used, so it was closed"
                        : "The person declined a held step";
                case "CONTINUE" -> "The person let the request go on past its step allowance";
                case "STOP" -> "The person stopped the request";
                default -> "The person answered a question";
            };
            case INTENT_HOLD_ANSWER_REFUSED -> "An answer from the person wasn't accepted";
            case INTENT_HOLD_RUN -> "An approved step ran once";
            case INTENT_HOLD_EXPIRED -> "A held step expired: nobody answered in time";
            case INTENT_HOLD_WITHDRAWN -> withdrawnLine(payload);
            case INTENT_SIDE_DOOR_REFUSED -> "A direct call from the dashboard was refused";
            case INTENT_SIDE_DOOR_WATCHED -> "A direct call from the dashboard would have been refused (Watch only)";
            case NHI_CONNECTION_REJECTED, HUMAN_CONNECTION_REJECTED, AGENT_CONNECTION_REJECTED ->
                    refusedAtDoor(type, code, method);
            case INTENT_RUN_REPORT_VIEWED -> (who != null ? who : "An admin") + " viewed this report";
            case INTENT_RUN_REPORT_SAVED -> (who != null ? who : "An admin") + " saved this report as a file";
            // Build order step 57: a saved file of this report was checked.
            case INTENT_RUN_REPORT_CHECKED -> (who != null ? who : "An admin") + " checked a saved file of this report: "
                    + (payload != null && payload.path("ok").asBoolean(false) ? "it is as the gateway saved it"
                    : "it doesn't check out");
            default -> null;
        };
    }

    /**
     * A door's refusal in a run (build order step 48): a call that runs something (or a record that names no method) is
     * a step; an opening, a list or anything else is an agent's connection. Then why, by the record's code; a person's
     * or a service identity's record without a known code is the blocked one, as those records are written.
     */
    private static String refusedAtDoor(AuditEventType type, Integer code, String method) {
        boolean step = method == null || DoorRefusalSteps.isStep(method, code);
        String what = step ? "A step was refused at the door" : "An agent's connection was refused at the door";
        GatewayErrorCode c = code != null ? GatewayErrorCode.byCode(code) : null;
        if (type == AuditEventType.HUMAN_CONNECTION_REJECTED && c != GatewayErrorCode.HUMAN_PENDING_APPROVAL) {
            c = GatewayErrorCode.HUMAN_BLOCKED;
        } else if (type == AuditEventType.NHI_CONNECTION_REJECTED && c != GatewayErrorCode.NHI_PENDING_APPROVAL) {
            c = GatewayErrorCode.NHI_BLOCKED;
        }
        String why = c == null ? null : switch (c) {
            case HUMAN_BLOCKED -> "the person is blocked by an administrator";
            case HUMAN_PENDING_APPROVAL -> "the person is waiting for an administrator's approval";
            case TOKEN_REVOKED -> "an administrator revoked its pass";
            case SENDER_CONSTRAINT_VIOLATION -> "its pass was shown by an agent it wasn't issued to";
            case NHI_BLOCKED -> "the agent's service identity is blocked by an administrator";
            case NHI_PENDING_APPROVAL -> "the agent's service identity is waiting for an administrator's approval";
            case AGENT_BLOCKED -> "the agent is blocked by an administrator";
            case AGENT_PENDING_APPROVAL -> "the agent is waiting for an administrator's approval";
            case AGENT_DEPROVISIONED -> "the agent was removed by an administrator";
            default -> null;
        };
        return why != null ? what + ": " + why : what;
    }

    /** How long, in words: milliseconds below a second, seconds with one decimal above. */
    static String duration(long micros) {
        if (micros < 1_000) {
            return micros + " microseconds";
        }
        if (micros < 1_000_000) {
            return String.format(Locale.ROOT, "%.1f ms", micros / 1_000.0);
        }
        return String.format(Locale.ROOT, "%.1f s", micros / 1_000_000.0);
    }

    /** The time Watch only added to a run, in a sentence. */
    static String watchAdded(Integer captureMs, long checksUs) {
        String checks = duration(checksUs) + " checking its steps";
        if (captureMs == null) {
            return "Watch only added " + checks + ".";
        }
        return "Watch only added " + duration(captureMs * 1_000L) + " to read the request and " + checks + ".";
    }

    // ── Build order step 97: the request's binding trail ───────────────────────────────────────────────────────

    /** Why a value a read brought back isn't bound, by the gateway's word for it. */
    private static final java.util.Map<String, String> NOT_BOUND = java.util.Map.of(
            "CUSTOMER_WRITTEN", "the system doesn't write that field",
            "NO_TRACE", "the read acted on no value of the request",
            "NOT_FIXED", "the read's other inputs weren't fixed, so it could have been steered",
            "OWNER", "its record names other record numbers, none of them the one looked up",
            "DUPLICATE", "it came back in more than one record");

    /** One value of the trail: bound or only seen, what it is, where it came from and, when not bound, why. */
    static String bindingLine(java.util.Map<String, Object> row) {
        boolean bound = Boolean.TRUE.equals(row.get("bound"));
        String what = "recipient".equals(row.get("role")) ? "a recipient" : "a value to act on";
        String from = what + " from " + row.get("server") + " " + row.get("tool") + ", field " + row.get("field");
        if (bound) {
            return "Bound: " + from + ", written by the system";
        }
        String why = NOT_BOUND.get(String.valueOf(row.get("why")));
        return "Seen, not bound: " + from + (why != null ? "; " + why : "");
    }

    /** The trail checks out. */
    static String bindingsIntact(int bound, int seen) {
        return "The request's reads bound " + bound + (bound == 1 ? " value" : " values") + " from fields the system "
                + "writes" + (seen > 0 ? " and saw " + seen + " more that can't decide what a step acts on" : "")
                + ". The record of them checks out.";
    }

    /** Part of the trail doesn't check out: it was changed outside the gateway, and that part binds nothing. */
    static String bindingsChanged(int cut) {
        return "Part of the record of values bound to this request was changed outside the gateway: " + cut
                + (cut == 1 ? " value is" : " values are") + " left out and bind nothing.";
    }

    private static String capital(String text) {
        String t = text.strip();
        return t.isEmpty() ? t : Character.toUpperCase(t.charAt(0)) + t.substring(1);
    }

    /**
     * Build order step 101: a request's money in one currency, in plain words: what was spent of what it allows, and
     * what waits, if anything.
     */
    static String moneyTotal(String spent, String limit, String waiting) {
        return "Spent " + spent + " of up to " + limit + (waiting == null ? "." : "; " + waiting + " waiting.");
    }

    /** Build order step 101: where a step's money stands, in plain words. */
    static String moneyLine(String state, boolean wholeLimit, boolean onCard) {
        String how = switch (state == null ? "" : state) {
            case "spent" -> "Spent: the step was sent.";
            case "waiting" -> "Counted while the step waits for the person's OK.";
            case "sending" -> "Counted while the step is being sent.";
            case "released" -> "Given back: the step wasn't sent.";
            case "lapsed" -> onCard ? "No longer counted: the card's time ran out before its step was settled."
                    : "No longer counted: the step never reported back in time.";
            default -> "Counted.";
        };
        return wholeLimit ? how + " The step didn't say how much it moves, so it counted as the whole limit." : how;
    }
}
