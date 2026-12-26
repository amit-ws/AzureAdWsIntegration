package com.ws.wsAgenticSecurityGateway.intent.report;

import com.ws.wsAgenticSecurityGateway.intent.wording.ReasonCode;
import com.fasterxml.jackson.databind.JsonNode;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditStatus;
import com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode;
import com.ws.wsAgenticSecurityGateway.audit.entity.GatewayAuditLog;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldKind;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredHold;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Intent engine M0b step 10: a run's steps from the gateway's own records. A step is built from its policy-request row
 * and settled from its correlation chain exactly as the demo read-out does it (a2a-sample-agents demo_tools/readout.py,
 * {@code _step} and {@code _settle}), so a saved report and the read-out can be compared step by step. The shared
 * contract is the fixture {@code intent/report/run-steps-v1.json}, byte-identical in both repositories: for each
 * scenario, the rows in, and {@link #contract(Step)} out.
 * <p>
 * Pure: no database, no clock. Values are kept only when they have a plain shape; anything else is described, never
 * shown.
 */
public final class RunSteps {

    /** The code of a held call waiting for the person (GatewayErrorCode). */
    public static final int WAITING = -33020;

    /** The deciding check a Watch only step records when an earlier answer about the same call would have stopped it. */
    public static final String ONCE_ONLY = "once-only check";

    /** Said in place of a policy id that doesn't have a plain shape. */
    public static final String OTHER_POLICY = "(other)";

    static final Pattern NAME = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._:-]{0,127}");
    static final Pattern WORD = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._:-]{0,39}");
    private static final Pattern REF = Pattern.compile("[A-Za-z0-9][A-Za-z0-9-]{3,63}");
    private static final Pattern CORRELATION = Pattern.compile("[A-Za-z0-9_-]{1,64}");
    private static final String NOT_SHOWN = "(not shown)";

    static final List<String> DECISIONS = List.of("ALLOW", "DENY", "REQUIRE_APPROVAL");
    private static final Map<String, String> KINDS = Map.of("TOOL", "tool", "SKILL", "skill", "PROMPT", "prompt",
            "RESOURCE", "resource");
    private static final Map<String, String> ACTIONS = Map.of("toolCall", "tool", "skillInvocation", "skill",
            "promptGet", "prompt", "resourceRead", "resource");
    private static final Map<String, String> STATES = Map.of("ON", "on", "WATCH", "watch", "OFF", "off");
    private static final Map<AuditEventType, String> HOLD_EVENTS = Map.of(
            AuditEventType.INTENT_HOLD_CREATED, "new",
            AuditEventType.INTENT_HOLD_REUSED, "same",
            AuditEventType.INTENT_HOLD_REFUSED, "refused",
            AuditEventType.INTENT_HOLD_SERVED, "served");
    /**
     * Build order step 71: a step that got the kept result of a call the person approved, while they finished the
     * answer. Nothing was sent again; the tool may have reported its own failure when the approved call ran.
     */
    static final String SERVED = "answered with the approved result";
    static final String SERVED_TOOL_FAILURE = "answered with the approved result, the tool had reported a failure";
    /** Build order step 96: it ran, but On withheld its answer, which didn't match the shape the tool declares. */
    static final String WITHHELD = "sent, its answer was withheld";
    /** Build order step 96: Watch only let through an answer that On would have withheld. */
    static final String WOULD_WITHHOLD = "sent, its answer would have been withheld";
    /**
     * How a held step ended when the person answered its card (build order step 68): approved, declined, the request
     * stopped, or let go on past its allowance. The answer is recorded on the run, naming the card, not among the held
     * step's own records.
     */
    private static final Map<String, String> ANSWER_ENDS = Map.of("APPROVE", "approved", "REJECT", "declined",
            "STOP", "stopped", "CONTINUE", "continued", RunSteps.MEANT_ANOTHER, RunSteps.MEANT_ANOTHER);
    /**
     * Build order step 113: a held step whose card asked the person which one they meant, and they picked another than
     * the step used, so it was closed and never ran.
     */
    static final String MEANT_ANOTHER = "meant another";
    /**
     * How a step held until the person added the values it reads ended (build order step 69): every value it waits on
     * added, or one of them not added. Each value has its own card, so the step ends only when all are answered.
     */
    static final String ADDED = "added";
    static final String NOT_ADDED = "not added";
    /**
     * Every value it waits on added, but the step's call wasn't kept to run once they were: it only waited on values
     * another step had already asked about, or it isn't a tool call. It was never sent; the assistant has to ask again.
     */
    static final String ADDED_NOT_RUN = "added, not run";
    /**
     * Build order step 72: a held step whose card the person's newer request replaced with its own card for the same
     * action and target, and one whose open-ended card closed because the person's newer message ended its request.
     */
    static final String REPLACED = "replaced";
    static final String NO_LONGER_NEEDED = "no longer needed";
    /**
     * Build order step 114: how a step that waited for its request's plan ended: the person confirmed the plan, or chose
     * not to go ahead. Either way the step itself was never sent: the assistant takes it again when they go on.
     */
    static final String PLAN_CONFIRMED = "plan confirmed";
    static final String PLAN_NOT_CONFIRMED = "plan not confirmed";
    private static final Map<String, String> PLAN_ENDS = Map.of("APPROVE", PLAN_CONFIRMED, "REJECT",
            PLAN_NOT_CONFIRMED);
    /** Every way a held step can end, in the order a report's contract lists their words. */
    public static final List<String> HELD_ENDS = List.of("expired", "withdrawn", "approved", "declined", "stopped",
            "continued", ADDED, NOT_ADDED, ADDED_NOT_RUN, REPLACED, NO_LONGER_NEEDED, MEANT_ANOTHER, PLAN_CONFIRMED,
            PLAN_NOT_CONFIRMED);

    /** Where a step's call went: the server, the tool, and whether its tool-call record says it succeeded. */
    public record SentTo(String server, String tool, boolean ok) {
    }

    /** The step's hold record: new, same or refused; its code; the first 8 characters of its reference. */
    public record Hold(String event, Integer code, String ref, String outcome, String kind) {
    }

    /** What intent on would have done with a Watch only step; added = microseconds Watch only added to the step. */
    public record Would(String decision, String rawPolicy, String hold, String card, Long addedUs) {
    }

    /** One step. Built by {@link #step}, then {@link #settle}d. */
    public static final class Step {
        private LocalDateTime at;
        private String correlation;
        private String agent;
        private String resource;
        private String kind;
        private String server;
        private boolean approvedRun;
        private boolean recorded;
        private String state;
        private Long modeVersion;
        private UUID run;
        private String decision;
        private String rawPolicy;
        private Would would;
        private String outcome = "unknown";
        private boolean sent;
        private final List<SentTo> sentTo = new ArrayList<>();
        private Hold hold;
        private Integer errorCode;
        private JsonNode arguments;
        private String reasonFact;
        private String reasonCode;
        private String effect;
        /** Build order step 74: the value to confirm on its card wasn't one the person typed (pasted text). */
        private boolean pastedValue;
        /** Build order step 75: the step used a value the person named only in an earlier message of the chat. */
        private boolean earlierValue;
        /** Build order step 113: the places, in the request's own list, of the earlier values its card restated. */
        private final List<Integer> earlierPlaces = new ArrayList<>();
        /** Build order step 113: its card asked the person which one they meant. */
        private boolean earlierAsked;
        /** Build order step 90: the step came after its request read outside content. */
        private boolean outsideRead;
        /** Build order step 90: the step that first brought outside content in, by its capability's name, or null. */
        private String outsideSource;
        /** Build order step 90: an answer in the request carried planted instructions, as the scanner found them. */
        private boolean planted;
        /** Build order step 90: the step's agent got its work from a handover, which carried this many values. */
        private boolean narrowed;
        private int narrowedValues;
        /** Build order step 90: the step hands work on to another agent, and how many of the request's values. */
        private boolean handsOn;
        private int handoverCarries;
        private String holdEnd;
        /** The full reference of the card the step was held on, to find the person's answer by. */
        private String holdId;
        /** The full references of the cards of the values a step held to be added waits on (build order step 69). */
        private final List<String> addIds = new ArrayList<>();
        private boolean receipt;
        private UUID labelId;
        private Integer labelVersion;

        public LocalDateTime at() { return at; }
        public String correlation() { return correlation; }
        public String agent() { return agent; }
        public String resource() { return resource; }
        public String kind() { return kind; }
        public String server() { return server; }
        public boolean approvedRun() { return approvedRun; }
        public boolean recorded() { return recorded; }
        public String state() { return state; }
        public Long modeVersion() { return modeVersion; }
        public UUID run() { return run; }
        public String decision() { return decision; }
        /** The deciding policy ids as the records join them (comma-separated), or null. */
        public String rawPolicy() { return rawPolicy; }
        public Would would() { return would; }
        public String outcome() { return outcome; }
        public boolean sent() { return sent; }
        public List<SentTo> sentTo() { return Collections.unmodifiableList(sentTo); }
        public Hold hold() { return hold; }
        public Integer errorCode() { return errorCode; }
        /** The call's arguments, for the key values only; never compared and never shown whole. */
        public JsonNode arguments() { return arguments; }
        /** The intent check's own reason for this step (only while intent was on), or null. */
        public String reasonFact() { return reasonFact; }
        /** The code of the check's reason (build order step 52), or null on records from before codes. */
        public String reasonCode() { return reasonCode; }
        /**
         * What the step does: READ, WRITE, SEND, HANDOVER or UNKNOWN (not reviewed), or null when its records don't
         * say.
         */
        public String effect() { return effect; }
        /**
         * Build order step 74: whether the value the person confirms on the step's card (how many, who gets it) wasn't
         * one they typed, in a message with pasted text in it, as the step's own check recorded it.
         */
        public boolean pastedValue() { return pastedValue; }
        /**
         * Build order step 75: whether the step used a value the person named only in an earlier message of the same
         * chat, as the step's own check recorded it.
         */
        public boolean earlierValue() { return earlierValue; }
        /**
         * Build order step 113: for a step held on a card, which of the request's own list of earlier values it used, by
         * place; empty for any other step.
         */
        public List<Integer> earlierPlaces() { return Collections.unmodifiableList(earlierPlaces); }
        /** Build order step 113: whether the step's card asked the person which one they meant. */
        public boolean earlierAsked() { return earlierAsked; }
        /** Build order step 90: whether the step came after its request read outside content. */
        public boolean outsideRead() { return outsideRead; }
        /** Build order step 90: the step that first brought outside content in (its capability's name), or null. */
        public String outsideSource() { return outsideSource; }
        /** Build order step 90: whether an answer in the request carried planted instructions. */
        public boolean planted() { return planted; }
        /** Build order step 90: whether the step's agent got its work from a handover, which narrows it. */
        public boolean narrowed() { return narrowed; }
        /** Build order step 90: how many of the request's values that handover carried (0: it may only read). */
        public int narrowedValues() { return narrowedValues; }
        /** Build order step 90: whether the step hands work on to another agent, its token listing what it carries. */
        public boolean handsOn() { return handsOn; }
        /** Build order step 90: how many of the request's values the step, a handover, carries on. */
        public int handoverCarries() { return handoverCarries; }
        /** How a held step ended without an answer on its own records: "expired" or "withdrawn"; null otherwise.
         *  Shown only; not part of the compared contract. */
        public String holdEnd() { return holdEnd; }
        public String holdId() { return holdId; }
        public List<String> addIds() { return Collections.unmodifiableList(addIds); }
        /** Whether a delegation token was issued for this step, so its token receipt can be opened (step 22). */
        public boolean receipt() { return receipt; }
        /** The label that decided the step (build order step 35), or null when none applied or its records don't
         *  say. Shown only; not part of the compared contract. */
        public UUID labelId() { return labelId; }
        /** That label's version when it decided the step. Shown only; not part of the compared contract. */
        public Integer labelVersion() { return labelVersion; }
    }

    private RunSteps() {
    }

    // ── Building (readout _step) ────────────────────────────────────────────────────────────────────────────

    /** A step from its policy-request row. */
    public static Step step(GatewayAuditLog row) {
        JsonNode payload = row.getRequestPayload();
        boolean recorded = payload != null && payload.isObject();
        Step s = new Step();
        String action = row.getProtocolMethod() != null ? row.getProtocolMethod() : text(payload, "action");
        String kind = KINDS.get(upper(recorded ? payload.get("resourceType") : null));
        if (kind == null && action != null) {
            kind = ACTIONS.get(action);
        }
        s.at = row.getTimestamp();
        s.agent = first(name(recorded ? payload.get("agentName") : null), agentColumn(row.getAgentName()), "unknown");
        s.resource = first(name(recorded ? payload.get("resourceName") : null), name(row.getCapabilityName()),
                "unknown");
        s.kind = kind != null ? kind : "step";
        s.server = first(name(recorded ? payload.get("serverName") : null), name(row.getServerName()), null);
        s.approvedRun = row.getRequestId() != null && row.getRequestId().startsWith("hold:");
        s.recorded = recorded;
        String correlation = row.getCorrelationId();
        s.correlation = correlation != null && CORRELATION.matcher(correlation).matches() ? correlation : null;
        s.state = state(row.getIntentMode());
        s.modeVersion = row.getModeVersion() != null && row.getModeVersion() >= 0 ? row.getModeVersion() : null;
        s.run = row.getRunId();
        s.effect = effect(row.getStepEffect());
        if (row.getLabelId() != null && row.getLabelVersion() != null && row.getLabelVersion() >= 1) {
            s.labelId = row.getLabelId();
            s.labelVersion = row.getLabelVersion();
        }
        if (recorded) {
            JsonNode args = payload.get("arguments");
            s.arguments = args != null && args.isObject() ? args : null;
            JsonNode attrs = payload.get("customAttributes");
            if (attrs != null && attrs.isObject() && attrs.path("intentOn").isBoolean()
                    && attrs.path("intentOn").booleanValue()) {
                s.reasonFact = cut(textOf(attrs.get("intentReason")), 200);
                // Only a code the gateway knows: anything else in the records is ignored.
                s.reasonCode = ReasonCode.of(textOf(attrs.get("intentReasonCode"))).map(Enum::name).orElse(null);
                if (s.effect == null) {
                    s.effect = effect(textOf(attrs.get("intentEffect"))); // On's fact, on records from before the column
                }
                s.pastedValue = attrs.path("intentPastedValue").isBoolean()
                        && attrs.get("intentPastedValue").booleanValue(); // build order step 74
                s.earlierValue = attrs.path("intentEarlierValue").isBoolean()
                        && attrs.get("intentEarlierValue").booleanValue(); // build order step 75
                // Build order step 90: outside content, and what each hop carried. Only what the records hold.
                s.outsideRead = attrs.path("intentOutsideContentRead").asBoolean(false)
                        && attrs.path("intentOutsideContentRead").isBoolean();
                String source = cut(textOf(attrs.get("intentOutsideContentSource")), 200);
                s.outsideSource = s.outsideRead && source != null && !source.isBlank() && !"none".equals(source)
                        ? source : null;
                s.planted = attrs.path("intentPlantedInstructions").isBoolean()
                        && attrs.get("intentPlantedInstructions").booleanValue();
                s.narrowed = attrs.path("intentNarrowed").isBoolean() && attrs.get("intentNarrowed").booleanValue();
                s.narrowedValues = s.narrowed ? count(attrs.get("intentNarrowedValues")) : 0;
                s.handsOn = attrs.path("intentHandsOn").isBoolean() && attrs.get("intentHandsOn").booleanValue();
                s.handoverCarries = s.handsOn ? count(attrs.get("intentHandoverCarries")) : 0;
            }
        }
        return s;
    }

    // ── Settling (readout _settle) ──────────────────────────────────────────────────────────────────────────

    /** The decision, the deciding policy, any hold and what was sent, from the step's own records, in chain order. */
    public static void settle(Step step, List<GatewayAuditLog> chain) {
        List<GatewayAuditLog> holds = new ArrayList<>();
        boolean answered = false;
        boolean otherSideFailed = false;
        boolean notSent = false;
        boolean withheld = false;
        boolean wouldWithhold = false;
        for (GatewayAuditLog r : chain) {
            AuditEventType event = r.getEventType();
            if (event == AuditEventType.PDP_DECISION_RENDERED) {
                String decision = decision(r.getPdpDecision());
                if (decision != null) {
                    step.decision = decision;
                }
                String raw = hasPolicy(r.getPdpPolicyId()) ? r.getPdpPolicyId() : null;
                if (raw == null) {
                    String decidedBy = decidedBy(r.getResponsePayload());
                    raw = hasPolicy(decidedBy) ? decidedBy : null;
                }
                if (raw != null) {
                    step.rawPolicy = raw;
                }
                Would would = would(r);
                if (would != null) {
                    step.would = would;
                }
            } else if (event != null && HOLD_EVENTS.containsKey(event)) {
                holds.add(r);
            } else if (event == AuditEventType.CLIENT_TOOL_INVOCATION) {
                step.sentTo.add(new SentTo(first(name(r.getServerName()), "unknown", null),
                        first(name(r.getCapabilityName()), "unknown", null), r.getStatus() == AuditStatus.SUCCESS));
            } else if (event == AuditEventType.ORCHESTRATION_RESPONSE_RETURNED) {
                answered = true; // the call came back; for a tool, its own tool-call record says where it went
                otherSideFailed |= downstreamFailed(r.getResponsePayload());
                wouldWithhold |= wouldWithholdAnswer(r.getResponsePayload());
            } else if (event == AuditEventType.ORCHESTRATION_ERROR && r.getErrorCode() != null) {
                step.errorCode = r.getErrorCode();
                notSent |= notSent(r.getResponsePayload());
                withheld |= r.getErrorCode() == GatewayErrorCode.ANSWER_WITHHELD.getCode();
            } else if (event == AuditEventType.STS_TOKEN_MINTED) {
                step.receipt = true;
            } else if (event == AuditEventType.INTENT_HOLD_EXPIRED) {
                step.holdEnd = "expired";
            } else if (event == AuditEventType.INTENT_HOLD_WITHDRAWN) {
                step.holdEnd = withdrawnEnd(r.getRequestPayload());
            }
        }
        if (!holds.isEmpty()) {
            step.hold = hold(holds.get(holds.size() - 1));
            step.holdId = holdId(holds.get(holds.size() - 1));
            step.addIds.addAll(addIds(holds.get(holds.size() - 1)));
            earlier(step, holds.get(holds.size() - 1));
        }
        if (step.hold != null && "served".equals(step.hold.event())) {
            // Build order step 71: answered from the approved call's kept result; nothing left the gateway.
            JsonNode p = holds.get(holds.size() - 1).getRequestPayload();
            boolean toolError = p != null && p.isObject() && p.path("toolError").asBoolean(false);
            step.sentTo.clear();
            step.outcome = toolError ? SERVED_TOOL_FAILURE : SERVED;
        } else if (notSent) {
            // The gateway knows nothing left it (the server couldn't be reached, or the session was gone before the
            // send): the failed attempt's tool-call record doesn't make it sent (found in build order step 69's live
            // check, where such a step read "Sent").
            step.sentTo.clear();
            step.outcome = "not sent";
        } else if (!step.sentTo.isEmpty()) {
            step.sent = true;
            boolean ok = step.sentTo.stream().allMatch(SentTo::ok);
            // A failed call whose answer came back is the tool's own failure; with no answer at all (a time-out), it
            // was sent and may have run, but no clear answer came back. Build order step 96: an answer that didn't
            // match the tool's shape was withheld in On, or let through by Watch only, which On would have withheld.
            step.outcome = withheld ? WITHHELD : !ok ? answered ? "sent, the tool reported a failure"
                    : "sent, no clear answer came back" : wouldWithhold ? WOULD_WITHHOLD : "sent";
        } else if (answered) {
            step.sent = true;
            step.outcome = withheld ? WITHHELD : "tool".equals(step.kind) ? "sent (its tool-call record is missing)"
                    : "skill".equals(step.kind) && otherSideFailed ? "sent, the other agent reported a problem" : "sent";
        } else if (step.hold != null) {
            step.outcome = step.hold.code() != null && step.hold.code() == WAITING ? "held" : "refused";
        } else if (step.decision == null) {
            step.outcome = "no decision recorded";
        } else {
            step.outcome = "not sent";
        }
    }

    // ── The shared contract ─────────────────────────────────────────────────────────────────────────────────

    /**
     * The step as the read-out compares it ({@code contract_step} in readout.py): plain values only, policies as lists
     * of ids, in a fixed key order.
     */
    public static Map<String, Object> contract(Step s) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("correlation", s.correlation);
        out.put("agent", s.agent);
        out.put("resource", s.resource);
        out.put("kind", s.kind);
        out.put("server", s.server);
        out.put("approvedRun", s.approvedRun);
        out.put("state", s.state);
        out.put("modeVersion", s.modeVersion);
        out.put("effect", s.effect);
        out.put("decision", s.decision);
        out.put("policy", policyIds(s.rawPolicy));
        out.put("wouldDecision", s.would != null ? s.would.decision() : null);
        out.put("wouldPolicy", s.would != null ? policyIds(s.would.rawPolicy()) : null);
        out.put("outcome", s.outcome);
        out.put("sent", s.sent);
        List<Map<String, Object>> sentTo = new ArrayList<>();
        for (SentTo t : s.sentTo) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("server", t.server());
            m.put("tool", t.tool());
            m.put("ok", t.ok());
            sentTo.add(m);
        }
        out.put("sentTo", sentTo);
        out.put("holdEvent", s.hold != null ? s.hold.event() : null);
        out.put("holdCode", s.hold != null ? s.hold.code() : null);
        out.put("holdOutcome", s.hold != null ? s.hold.outcome() : null);
        out.put("errorCode", s.errorCode);
        return out;
    }

    /** Policy ids as a list: comma-separated pieces, trimmed, empty ones dropped; an id of another shape is
     *  {@value #OTHER_POLICY}. The once-only check stays as it is. Null when there are none. */
    public static List<String> policyIds(String raw) {
        if (raw == null) {
            return null;
        }
        if (ONCE_ONLY.equals(raw)) {
            return List.of(ONCE_ONLY);
        }
        List<String> out = new ArrayList<>();
        for (String piece : raw.split(",", -1)) {
            String p = piece.strip();
            if (!p.isEmpty()) {
                out.add(NAME.matcher(p).matches() ? p : OTHER_POLICY);
            }
        }
        return out.isEmpty() ? null : out;
    }

    // ── Pieces ──────────────────────────────────────────────────────────────────────────────────────────────

    /** On, watch, off, or unknown for a record without a state (written before states were recorded). */
    public static String state(String value) {
        return value == null ? "unknown" : STATES.getOrDefault(value.strip().toUpperCase(Locale.ROOT), "unknown");
    }

    static String decision(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        String word = value.strip().toUpperCase(Locale.ROOT);
        return DECISIONS.contains(word) ? word : wordText(word);
    }

    private static boolean hasPolicy(String value) {
        if (value == null || value.isBlank()) {
            return false;
        }
        for (String piece : value.split(",", -1)) {
            if (!piece.strip().isEmpty()) {
                return true;
            }
        }
        return false;
    }

    /** The deciding policy from a stored evaluation result, as PolicyEvaluationResult.decidedBy names it. */
    /**
     * Whether a skill's returned-call record says the other agent itself reported a problem: a task it didn't complete
     * (M2 Stage 8, {@code "downstreamFailed": true} in its payload).
     */
    /** Whether an error record says the gateway knows the call never left it ({@code {"sent": false}}). */
    static boolean notSent(JsonNode payload) {
        return payload != null && payload.isObject() && payload.path("sent").isBoolean()
                && !payload.get("sent").booleanValue();
    }

    /** Build order step 96: the mark of an answer Watch only let through that On would have withheld. */
    static boolean wouldWithholdAnswer(JsonNode payload) {
        return payload != null && payload.isObject() && payload.path("wouldWithholdAnswer").isBoolean()
                && payload.get("wouldWithholdAnswer").booleanValue();
    }

    static boolean downstreamFailed(JsonNode payload) {
        return payload != null && payload.isObject() && payload.path("downstreamFailed").isBoolean()
                && payload.get("downstreamFailed").booleanValue();
    }

    static String decidedBy(JsonNode result) {
        if (result == null || !result.isObject() || !result.path("decision").isTextual()) {
            return null;
        }
        JsonNode matched = result.get("matchedPolicies");
        if (matched != null && matched.isArray() && !matched.isEmpty()) {
            List<String> ids = new ArrayList<>();
            matched.forEach(m -> ids.add(m.isTextual() ? m.asText() : m.toString()));
            return String.join(",", ids);
        }
        JsonNode basis = result.get("decisionBasis");
        if (basis != null && basis.isTextual() && !basis.asText().isBlank()) {
            return basis.asText();
        }
        return result.path("hasErrors").isBoolean() && result.path("hasErrors").booleanValue()
                ? "EVAL_ERROR" : "DEFAULT_DENY";
    }

    private static Would would(GatewayAuditLog row) {
        String value = row.getWouldDecision();
        if (value == null) {
            return null;
        }
        String word = value.strip().toUpperCase(Locale.ROOT);
        String decision = DECISIONS.contains(word) || "ERROR".equals(word) ? word : wordText(value);
        Long added = row.getWouldDurationUs() != null && row.getWouldDurationUs() >= 0
                ? Long.valueOf(row.getWouldDurationUs()) : null;
        String raw = row.getWouldPolicyId();
        return new Would(decision != null ? decision : NOT_SHOWN, raw != null && hasPolicy(raw) ? raw : null,
                wordText(row.getWouldHold()), wordText(row.getWouldCard()), added);
    }

    /**
     * The person's answer to the card a step was held on, as how the step ended (build order step 68). A step that isn't
     * waiting, or whose card already ended another way (expired, withdrawn), keeps its end; an answer of another shape
     * is ignored.
     */
    public static void answered(Step step, String answer) {
        String end = answer == null ? null : waitsOnPlan(step) ? PLAN_ENDS.get(answer) : ANSWER_ENDS.get(answer);
        if (end != null && "held".equals(step.outcome) && step.holdEnd == null) {
            step.holdEnd = end;
        }
    }

    /**
     * How a withdrawn card ended its held step (build order step 72): replaced by the person's newer request, closed as
     * no longer needed after their newer message, or withdrawn for another reason (checks off, an administrator).
     */
    static String withdrawnEnd(JsonNode payload) {
        String why = payload != null && payload.isObject() ? payload.path("why").asText("") : "";
        return switch (why) {
            case StoredHold.WITHDRAWN_REPLACED -> REPLACED;
            case StoredHold.WITHDRAWN_NO_LONGER_NEEDED -> NO_LONGER_NEEDED;
            default -> "withdrawn";
        };
    }

    /** Whether a held step's card was answered by the person. */
    public static boolean answeredEnd(String holdEnd) {
        return holdEnd != null && (ANSWER_ENDS.containsValue(holdEnd) || ADDED.equals(holdEnd)
                || NOT_ADDED.equals(holdEnd) || ADDED_NOT_RUN.equals(holdEnd) || PLAN_ENDS.containsValue(holdEnd));
    }

    /** Whether a step was held until the person confirms its request's plan (build order step 114). */
    private static boolean waitsOnPlan(Step step) {
        return step.hold != null && HoldKind.PLAN.name().equals(step.hold.kind());
    }

    /** Whether a step was held until the person added the values it reads (build order step 69). */
    public static boolean waitsOnAdds(Step step) {
        return step.hold != null && HoldKind.ADD.name().equals(step.hold.kind()) && !step.addIds.isEmpty();
    }

    /**
     * How a step held until the person added the values it reads ended (build order step 69), from the person's last
     * answer about each value: added once every one was added (a step whose call wasn't kept was still not run), not
     * added as soon as one wasn't. Still waiting otherwise; a step that isn't waiting, or that already ended another
     * way, keeps its end.
     */
    public static void addAnswered(Step step, Map<String, String> answerByCard) {
        if (!waitsOnAdds(step) || !"held".equals(step.outcome) || step.holdEnd != null) {
            return;
        }
        boolean all = true;
        for (String id : step.addIds) {
            String answer = answerByCard.get(id);
            if ("REJECT".equals(answer)) {
                step.holdEnd = NOT_ADDED;
                return;
            }
            all &= "APPROVE".equals(answer);
        }
        if (all) {
            step.holdEnd = keptCall(step.hold, step.kind) ? ADDED : ADDED_NOT_RUN;
        }
    }

    /**
     * Whether a step held until values are added had its call kept, to run once they all are (build order step 69):
     * only a tool call that asked about a value nobody had asked about yet. A step that only waited on values already
     * asked about, or that isn't a tool call, wasn't kept.
     */
    static boolean keptCall(Hold hold, String kind) {
        return hold != null && "ADD_ASKED".equals(hold.outcome()) && "tool".equals(kind);
    }

    /**
     * Build order step 113: which earlier values a hold's record says its step used, by place, and whether its card asked
     * which one the person meant. Only whole places a request's list can have; anything else in the record is ignored.
     */
    private static void earlier(Step step, GatewayAuditLog row) {
        JsonNode payload = row.getRequestPayload() != null && row.getRequestPayload().isObject()
                ? row.getRequestPayload() : null;
        JsonNode e = payload != null ? payload.get("earlier") : null;
        if (e == null || !e.isObject()) {
            return;
        }
        for (JsonNode p : e.path("places")) {
            if (p.isIntegralNumber() && p.canConvertToInt() && p.asInt() >= 0 && p.asInt() < EARLIER_PLACES
                    && !step.earlierPlaces.contains(p.asInt())) {
                step.earlierPlaces.add(p.asInt());
            }
        }
        step.earlierAsked = e.path("asks").isBoolean() && e.get("asks").booleanValue();
    }

    /** More places than any request's list of earlier values has (build order step 113). */
    private static final int EARLIER_PLACES = 100;

    /** The full references of the cards of the values a hold record says its step waits on. */
    private static List<String> addIds(GatewayAuditLog row) {
        JsonNode payload = row.getRequestPayload() != null && row.getRequestPayload().isObject()
                ? row.getRequestPayload() : null;
        JsonNode adds = payload != null ? payload.get("adds") : null;
        List<String> out = new ArrayList<>();
        if (adds == null || !adds.isArray()) {
            return out;
        }
        for (JsonNode item : adds) {
            String id = item.path("holdId").isTextual() ? item.get("holdId").asText() : null;
            if (id != null && REF.matcher(id).matches() && !out.contains(id)) {
                out.add(id);
            }
        }
        return out;
    }

    private static String holdId(GatewayAuditLog row) {
        JsonNode payload = row.getRequestPayload() != null && row.getRequestPayload().isObject()
                ? row.getRequestPayload() : null;
        String id = payload != null && payload.path("holdId").isTextual() ? payload.get("holdId").asText() : null;
        return id != null && REF.matcher(id).matches() ? id : null;
    }

    private static Hold hold(GatewayAuditLog row) {
        JsonNode payload = row.getRequestPayload() != null && row.getRequestPayload().isObject()
                ? row.getRequestPayload() : null;
        String ref = payload != null && payload.path("holdId").isTextual() ? payload.get("holdId").asText() : null;
        return new Hold(HOLD_EVENTS.get(row.getEventType()), row.getErrorCode(),
                ref != null && REF.matcher(ref).matches() ? ref.substring(0, Math.min(8, ref.length())) : null,
                word(payload != null ? payload.get("outcome") : null), word(payload != null ? payload.get("kind") : null));
    }

    /** A plain name as it is (trimmed), or null. */
    static String name(JsonNode value) {
        return value != null && value.isTextual() ? name(value.asText()) : null;
    }

    static String name(String value) {
        if (value == null) {
            return null;
        }
        String v = value.strip();
        return NAME.matcher(v).matches() ? v : null;
    }

    /** The audit row's own agent name, without the version the client sent (" v1.0.0"). */
    static String agentColumn(String value) {
        if (value == null) {
            return null;
        }
        int cut = value.indexOf(" v");
        return name(cut > 0 ? value.substring(0, cut) : value);
    }

    /**
     * What a step does as its records say it (build order step 17): its own column, written in every state, or else
     * On's effect fact on records from before the column. Only READ, WRITE, SEND, HANDOVER or UNKNOWN, ignoring case
     * and spaces; anything else says nothing.
     */
    static String effect(String value) {
        if (value == null) {
            return null;
        }
        String v = value.strip().toUpperCase(Locale.ROOT);
        return EFFECTS.contains(v) ? v : null;
    }

    /** A count the records hold, from 0 up to the most a request lists; 0 for anything else. */
    private static int count(JsonNode n) {
        return n != null && n.canConvertToInt() && n.isIntegralNumber() && n.intValue() >= 0 && n.intValue() <= 64
                ? n.intValue() : 0;
    }

    /** What a step may be recorded as doing. */
    static final Set<String> EFFECTS = Set.of("READ", "WRITE", "SEND", "HANDOVER", "UNKNOWN");

    /** A short word as it is, "(not shown)" for one of another shape, null when absent. */
    static String word(JsonNode value) {
        if (value == null || value.isNull() || value.isMissingNode()) {
            return null;
        }
        return value.isTextual() ? wordText(value.asText()) : NOT_SHOWN;
    }

    static String wordText(String value) {
        if (value == null) {
            return null;
        }
        String v = value.strip();
        return WORD.matcher(v).matches() ? v : NOT_SHOWN;
    }

    private static String upper(JsonNode value) {
        return value != null && value.isTextual() ? value.asText().toUpperCase(Locale.ROOT) : "";
    }

    private static String text(JsonNode payload, String field) {
        return payload != null && payload.isObject() && payload.path(field).isTextual() ? payload.get(field).asText()
                : null;
    }

    private static String textOf(JsonNode value) {
        return value != null && value.isTextual() ? value.asText() : null;
    }

    private static String cut(String value, int max) {
        return value == null ? null : value.length() <= max ? value : value.substring(0, max);
    }

    private static String first(String a, String b, String fallback) {
        return a != null ? a : b != null ? b : fallback;
    }
}
