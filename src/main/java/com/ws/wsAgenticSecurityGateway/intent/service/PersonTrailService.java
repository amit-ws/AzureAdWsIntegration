package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.intent.wording.Reason;
import com.ws.wsAgenticSecurityGateway.intent.wording.ReasonCode;
import com.ws.wsAgenticSecurityGateway.intent.wording.Wording;
import com.ws.wsAgenticSecurityGateway.intent.wording.WordingRenderer;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayHumanUserEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.repository.GatewayHumanUserRepository;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType;
import com.ws.wsAgenticSecurityGateway.audit.entity.GatewayAuditLog;
import com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode;
import com.ws.wsAgenticSecurityGateway.audit.service.AuditQueryService;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldOutcome;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentFacts;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentRules;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskStep;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationResult;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * The person's own governance trail for one chat turn (the console's "Show governance trail"): the gateway's records
 * under the turn's trace id that belong to this person, cut down to what the trail shows. The console used to read
 * the admin audit API for this, which a deployment may (and the cloud does) keep behind the product's own sign-in.
 *
 * <p>Any caller that knows a trace id can file records under it, so a record is returned only when it shows it is the
 * person's own: a policy check or an issued token counts only when its delegation chain starts at this person (a
 * human root with their subject, and their issuer when the root names one; a root the gateway couldn't fully verify
 * still names them, so it stays, as the trail has always shown it); a policy decision counts when its check does
 * (same correlation id). A refusal by an agent's setup comes before any check or chain, so nothing on
 * it names a chain: it is kept only as the fact that one happened (no agent, tool or reason, the way the console
 * already shows it), and dropped when the gateway filed it for someone else. A skill the gateway didn't run because
 * its agent's card hasn't been read yet or failed its signature check (engine plan, build order step 40) is answered
 * before any check too, so it is kept the same way, with only the gateway's own code for which of the two it was.
 *
 * <p>A step that needed the person's approval says what became of that (plan section 19, Step 1): whether a card waits
 * for them, or else why the step wasn't run, in the step list's own words ({@link StepWords}). Only a step in On is
 * ever held (HoldService), so an ask in Off or Watch only always says it wasn't held, and an ask in On whose hold isn't
 * written yet is counted as pending, like a decision ahead of its check.
 *
 * <p>Privacy: a decision carries only its outcome and, for the gateway's own task rules, the rule id the console turns
 * into fixed words. An administrator's policy id becomes {@value #ACCESS_RULE}; policy reasons, diagnostics, argument
 * values, error text and holds' references never leave the gateway.
 */
@Slf4j
@Service
public class PersonTrailService {

    static final String NOT_FOUND = "This trail wasn't found.";
    /** Stands in for an administrator's policy id: the trail says an access rule decided, never which one. */
    static final String ACCESS_RULE = "access-rule";

    /** A W3C trace id, the kind the console makes for each chat turn. */
    private static final Pattern TRACE_ID = Pattern.compile("[0-9a-f]{32}");
    /** What a decision may name instead of a policy (see PolicyEvaluationResult.decidedBy). */
    private static final Set<String> BASIS_MARKERS = Set.of("DEFAULT_DENY", "NO_POLICIES", "EVAL_ERROR");
    private static final Pattern MARKER = Pattern.compile("[A-Z_]{1,40}");
    private static final Pattern TASK_RULE = Pattern.compile("[a-z0-9-]{1,64}");
    /** What the gateway's hold step records for a step it looked at (HoldService): held, the same hold, or refused. */
    /** The gateway's answers for a skill whose agent's card can't be used yet (build order step 40). */
    private static final Set<Integer> CARD_CODES = Set.of(GatewayErrorCode.AGENT_CARD_NOT_READ.getCode(),
            GatewayErrorCode.AGENT_CARD_SIGNATURE_BAD.getCode());
    private static final Set<AuditEventType> HOLD_EVENTS = Set.of(AuditEventType.INTENT_HOLD_CREATED,
            AuditEventType.INTENT_HOLD_REUSED, AuditEventType.INTENT_HOLD_REFUSED,
            AuditEventType.INTENT_HOLD_SERVED); // build order step 71: a step that got an approved call's kept answer
    private static final ObjectMapper JSON = new ObjectMapper();

    private final AuditQueryService audit;
    private final GatewayHumanUserRepository humans;

    /** The words of the app the person reads the trail in (build order step 52): neutral until it is set. */
    private volatile WordingRenderer wording = WordingRenderer.NEUTRAL;

    public PersonTrailService(AuditQueryService audit, GatewayHumanUserRepository humans) {
        this.audit = audit;
        this.humans = humans;
    }

    /** Where the trail's words come from: the config pack of the app the person signed in to. */
    @Autowired(required = false)
    public void setWording(WordingRenderer wording) {
        this.wording = wording != null ? wording : WordingRenderer.NEUTRAL;
    }

    /**
     * The person's own records under a trace: 200 with {@code rows} (in the trail's order) and {@code pending}, the
     * number of decisions whose check isn't written yet (records are written in the background, so the console reads
     * again while it isn't zero). 404 for anything that isn't a trace id.
     */
    public ApprovalService.Reply forTrace(ApprovalGuard.Person p, String traceId) {
        if (p == null || p.sub() == null || traceId == null || !TRACE_ID.matcher(traceId).matches()) {
            return ApprovalService.error(404, NOT_FOUND);
        }
        List<GatewayAuditLog> rows = audit.getTraceChain(traceId);

        Set<String> checked = new HashSet<>();
        Set<String> decided = new HashSet<>();
        Set<String> mine = new HashSet<>();
        Map<String, JsonNode> factsByCorr = new HashMap<>(); // the gateway's own facts on each of the person's checks
        for (GatewayAuditLog r : rows) {
            String corr = r.getCorrelationId();
            if (corr == null) {
                continue;
            }
            if (r.getEventType() == AuditEventType.PDP_EVALUATION_REQUESTED) {
                checked.add(corr);
                if (startsAt(root(r.getRequestPayload(), "actChain"), p)) {
                    mine.add(corr);
                    JsonNode o = object(r.getRequestPayload());
                    JsonNode facts = o != null ? o.get("customAttributes") : null;
                    if (facts != null && facts.isObject()) {
                        factsByCorr.putIfAbsent(corr, facts);
                    }
                }
            } else if (r.getEventType() == AuditEventType.PDP_DECISION_RENDERED) {
                decided.add(corr);
            }
        }

        // What a hold made of each of the person's steps that went to one, filed by the gateway under the step's own
        // correlation id (a step goes to at most one hold; the first record stands).
        Map<String, GatewayAuditLog> holdByCorr = new HashMap<>();
        for (GatewayAuditLog r : rows) {
            String corr = r.getCorrelationId();
            if (HOLD_EVENTS.contains(r.getEventType()) && corr != null && mine.contains(corr)) {
                holdByCorr.putIfAbsent(corr, r);
            }
        }

        Wording words = wording.forApp(p.tenant(), p.client());
        String me = null;
        boolean looked = false;
        int holdsNotWritten = 0;
        List<Map<String, Object>> out = new ArrayList<>();
        for (GatewayAuditLog r : rows) {
            AuditEventType type = r.getEventType();
            String corr = r.getCorrelationId();
            if (type == AuditEventType.PDP_EVALUATION_REQUESTED && corr != null && mine.contains(corr)) {
                out.add(checkRow(r, p));
            } else if (type == AuditEventType.PDP_DECISION_RENDERED && corr != null && mine.contains(corr)) {
                Map<String, Object> row = decisionRow(r);
                @SuppressWarnings("unchecked")
                Map<String, Object> outcome = (Map<String, Object>) row.get("responsePayload");
                GatewayAuditLog hold = holdByCorr.get(corr);
                Map<String, Object> approval = approval(r, outcome, hold, words);
                if (approval != null) {
                    outcome.put("approval", approval);
                } else if (awaitsHold(r, outcome)) {
                    holdsNotWritten++;
                }
                // What the person's screens say about the step, and who decided it (build order step 53): the same
                // words their step list and the Audit page use, so the app shows them as they are.
                StepReasons.Said said = said(r, factsByCorr.get(corr), hold, words);
                if (said != null) {
                    outcome.put("reason", said.reason().text());
                    outcome.put("reasonCode", said.reason().code().name());
                    outcome.put("ruleKind", said.kind() != null ? said.kind().name() : null);
                }
                out.add(row);
            } else if (type == AuditEventType.STS_TOKEN_MINTED
                    && startsAt(root(r.getResponsePayload(), "act_chain"), p)) {
                out.add(mintRow(r));
            } else if (type == AuditEventType.CAPABILITY_ACCESS_DENIED
                    || (type == AuditEventType.ORCHESTRATION_ERROR && CARD_CODES.contains(r.getErrorCode()))) {
                String filedFor = r.getHumanUserId();
                if (filedFor != null && !looked) {
                    me = personId(p);
                    looked = true;
                }
                if (filedFor == null || filedFor.equalsIgnoreCase(me)) {
                    Map<String, Object> row = base(r);
                    if (type == AuditEventType.ORCHESTRATION_ERROR) {
                        row.put("errorCode", r.getErrorCode());
                    }
                    out.add(row);
                }
            }
        }
        decided.removeAll(checked);

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("rows", out);
        body.put("pending", decided.size() + holdsNotWritten);
        return new ApprovalService.Reply(200, body, null);
    }

    /** Whether a delegation chain's first link is this person: a human with their subject (and issuer, if named). */
    static boolean startsAt(JsonNode root, ApprovalGuard.Person p) {
        if (root == null || !root.isObject() || p == null || p.sub() == null) {
            return false;
        }
        if (!"human".equals(text(root, "type")) || !p.sub().equals(text(root, "id"))) {
            return false;
        }
        String idp = text(root, "idp");
        return idp == null || sameIssuer(idp, p.iss());
    }

    /** The deciding ids the trail may know: the gateway's own task rules and basis markers by name, others hidden. */
    static List<String> deciders(JsonNode decision) {
        Set<String> ids = new LinkedHashSet<>();
        JsonNode matched = decision != null ? decision.get("matchedPolicies") : null;
        if (matched != null && matched.isArray()) {
            for (JsonNode n : matched) {
                String id = n.asText("");
                if (id.isBlank()) {
                    continue;
                }
                boolean ours = IntentRules.isIntentRule(id) && TASK_RULE.matcher(id).matches();
                ids.add(ours || BASIS_MARKERS.contains(id) ? id : ACCESS_RULE);
            }
        }
        return new ArrayList<>(ids);
    }

    /**
     * Why one of the person's steps was refused, as their step list says it, with its code (build order step 52): an
     * administrator's rule or none in fixed words that never name the rule, else the gateway's own reason from the
     * step's facts, which the gateway wrote at the check (its code decides). Null for a step that wasn't refused.
     *
     * @param r     the decision's record
     * @param facts the facts the gateway wrote on the step's check, or null
     * @param words the words of the person's app
     */
    static Reason refusal(GatewayAuditLog r, JsonNode facts, Wording words) {
        JsonNode d = decisionOf(r);
        if (!"DENY".equalsIgnoreCase(decisionWord(r, d))) {
            return null;
        }
        StepReasons.Said said = said(r, facts, null, words);
        return said != null ? said.reason() : null;
    }

    /**
     * What the screens say about one of the person's decided steps, and who decided it (build order step 53): a
     * refusal as {@link #refusal} says it; an ask, why the person is asked while its card waits, else why it wasn't
     * run; an allowed step its hold kept from running, why. Null for a step nothing stopped, and for the re-check of an
     * action the person approved (its card already showed).
     *
     * @param r     the decision's record
     * @param facts the facts the gateway wrote on the step's check, or null
     * @param hold  the hold step's record for the same step, or null
     * @param words the words of the person's app
     */
    static StepReasons.Said said(GatewayAuditLog r, JsonNode facts, GatewayAuditLog hold, Wording words) {
        JsonNode d = decisionOf(r);
        if (d != null && d.path("answeredByApproval").asBoolean(false)) {
            return null;
        }
        JsonNode h = hold != null ? object(hold.getRequestPayload()) : null;
        HoldOutcome.Result held = hold != null ? resultOf(h != null ? text(h, "outcome") : null) : null;
        CapabilityType type = typeOf(hold != null && hold.getCapabilityType() != null ? hold.getCapabilityType()
                : r.getCapabilityType());
        return StepReasons.of(decisionWord(r, d), decidingIds(d), factsOf(facts), held,
                notEnforced(r.getIntentMode()), type, words);
    }

    /** The facts a check's record carries, as the gateway wrote them; null when it carries none. */
    static JsonNode checkFacts(GatewayAuditLog check) {
        JsonNode o = check != null ? object(check.getRequestPayload()) : null;
        JsonNode f = o != null ? o.get("customAttributes") : null;
        return f != null && f.isObject() ? f : null;
    }

    /**
     * Why a hold kept a step from running, from the hold step's record, in a door's words (build order step 53); null
     * when the record says the step was held or went to the same card.
     */
    static Reason heldReason(GatewayAuditLog hold, Wording words) {
        JsonNode h = hold != null ? object(hold.getRequestPayload()) : null;
        if (h == null) {
            return null;
        }
        StepWords.Outcome o = StepWords.held(new HoldOutcome(resultOf(text(h, "outcome")), null, false, null),
                typeOf(hold.getCapabilityType()), words);
        return o.status() == TaskStep.Status.WAITING ? null : o.reason();
    }

    /** A decision's own record: its answer, or the request part of one restored from the policy ledger. */
    private static JsonNode decisionOf(GatewayAuditLog r) {
        JsonNode d = object(r.getResponsePayload());
        return d != null ? d : object(r.getRequestPayload()); // a decision restored from the ledger keeps it here
    }

    private static String decisionWord(GatewayAuditLog r, JsonNode d) {
        return d != null && d.hasNonNull("decision") ? d.get("decision").asText() : r.getPdpDecision();
    }

    /** The ids that decided: the rules that matched, else the basis (or EVAL_ERROR, or DEFAULT_DENY). */
    private static List<String> decidingIds(JsonNode d) {
        List<String> ids = new ArrayList<>();
        JsonNode matched = d != null ? d.get("matchedPolicies") : null;
        if (matched != null && matched.isArray()) {
            matched.forEach(n -> {
                if (!n.asText("").isBlank()) {
                    ids.add(n.asText().strip());
                }
            });
        }
        if (ids.isEmpty()) {
            String basis = d != null ? text(d, "decisionBasis") : null;
            ids.add(basis != null && MARKER.matcher(basis).matches() ? basis
                    : d != null && d.path("hasErrors").asBoolean(false) ? "EVAL_ERROR" : "DEFAULT_DENY");
        }
        return ids;
    }

    /**
     * The facts a step's reason reads ({@link StepWords#blocked}'s, and whether it repeated the same call), as the
     * gateway wrote them; never anything else from the record.
     */
    private static Map<String, Object> factsOf(JsonNode facts) {
        Map<String, Object> f = new HashMap<>();
        if (facts == null || !facts.isObject()) {
            return f;
        }
        for (String key : List.of(IntentFacts.WORDS_WRONG_PLACE, IntentFacts.TASK_VALID, IntentFacts.LOOP)) {
            JsonNode v = facts.get(key);
            if (v != null && v.isBoolean()) {
                f.put(key, v.booleanValue());
            }
        }
        for (String key : List.of(IntentFacts.REASON, IntentFacts.REASON_CODE, IntentFacts.TASK_STATUS)) {
            JsonNode v = facts.get(key);
            if (v != null && v.isTextual()) {
                f.put(key, v.asText());
            }
        }
        return f;
    }

    /** A policy check: only who it ran for (the person, already proven), which is all the trail reads from it. */
    private static Map<String, Object> checkRow(GatewayAuditLog r, ApprovalGuard.Person p) {
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("type", "human");
        root.put("id", p.sub());
        Map<String, Object> request = new LinkedHashMap<>();
        request.put("actChain", List.of(root));
        Map<String, Object> row = base(r);
        row.put("requestPayload", request);
        return row;
    }

    /** A policy decision on one of the person's steps: where it happened and its outcome, never the policy's words. */
    private static Map<String, Object> decisionRow(GatewayAuditLog r) {
        JsonNode d = object(r.getResponsePayload());
        if (d == null) {
            d = object(r.getRequestPayload()); // a decision restored from the policy ledger keeps it here
        }
        String decision = d != null && d.hasNonNull("decision") ? d.get("decision").asText() : r.getPdpDecision();
        Map<String, Object> outcome = new LinkedHashMap<>();
        outcome.put("decision", decision);
        outcome.put("denied", "DENY".equalsIgnoreCase(decision));
        if (d != null && d.hasNonNull("answeredByApproval")) {
            outcome.put("answeredByApproval", true);
        }
        String basis = d != null ? text(d, "decisionBasis") : null;
        if (basis != null && MARKER.matcher(basis).matches()) {
            outcome.put("decisionBasis", basis);
        }
        outcome.put("hasErrors", d != null && d.path("hasErrors").asBoolean(false));
        outcome.put("matchedPolicies", deciders(d));
        // The step's tool changed since it was reviewed (build order step 41), or a handover was refused for what its
        // message carries (build order step 63): only those fixed words are passed on.
        String notice = d != null ? text(d, "notice") : null;
        if (notice != null && PolicyEvaluationResult.NOTICES.contains(notice)) {
            outcome.put("notice", notice);
        }

        Map<String, Object> row = base(r);
        row.put("agentName", r.getAgentName());
        row.put("capabilityName", r.getCapabilityName());
        row.put("protocol", protocolOf(r));
        row.put("pdpDecision", decision);
        row.put("responsePayload", outcome);
        return row;
    }

    /**
     * The step's kind as the person reads it: work handed to another agent is A2A, a tool call MCP. A decision is
     * recorded on the gateway's own MCP spine whatever the step was, so its recorded method says which it was; a row
     * without one keeps the protocol it was recorded with.
     */
    static String protocolOf(GatewayAuditLog r) {
        String method = r.getProtocolMethod();
        if ("skillInvocation".equals(method)) {
            return "A2A";
        }
        if ("toolCall".equals(method)) {
            return "MCP";
        }
        return r.getProtocol();
    }

    /**
     * What became of a step that needed the person's approval: {@code waiting} when a card waits for them, else
     * {@code waiting: false} and the step list's words for why it wasn't run. Null when no hold was looked at, or not
     * yet known (an ask in On whose hold isn't written yet; a decision whose state wasn't recorded).
     *
     * @param decision the decision's record
     * @param outcome  the decision's outcome as the trail returns it
     * @param hold     the hold step's record for the same step, or null
     */
    static Map<String, Object> approval(GatewayAuditLog decision, Map<String, Object> outcome, GatewayAuditLog hold) {
        return approval(decision, outcome, hold, Wording.NEUTRAL);
    }

    /** As {@link #approval(GatewayAuditLog, Map, GatewayAuditLog)}, in the words of the person's app. */
    static Map<String, Object> approval(GatewayAuditLog decision, Map<String, Object> outcome, GatewayAuditLog hold,
                                        Wording words) {
        if (Boolean.TRUE.equals(outcome.get("answeredByApproval"))) {
            return null; // the re-check of an action the person approved: its card already showed
        }
        if (hold != null) {
            JsonNode payload = object(hold.getRequestPayload());
            StepWords.Outcome o = StepWords.held(new HoldOutcome(resultOf(payload != null
                    ? text(payload, "outcome") : null), null, false, null), typeOf(hold.getCapabilityType()),
                    words);
            return approvalWords(o.status() == TaskStep.Status.WAITING, o.reason());
        }
        if (isAsk(outcome) && notEnforced(decision.getIntentMode())) {
            return approvalWords(false, words.reason(ReasonCode.NOT_HELD)); // only a step in On is ever held
        }
        return null;
    }

    /** An ask in On with no hold record yet: the hold step writes one for every ask it sees, right after the decision. */
    private static boolean awaitsHold(GatewayAuditLog decision, Map<String, Object> outcome) {
        return isAsk(outcome) && !Boolean.TRUE.equals(outcome.get("answeredByApproval"))
                && "ON".equalsIgnoreCase(trimmed(decision.getIntentMode()));
    }

    private static Map<String, Object> approvalWords(boolean waiting, Reason reason) {
        Map<String, Object> a = new LinkedHashMap<>();
        a.put("waiting", waiting);
        if (!waiting) {
            Reason why = reason != null ? reason : Wording.NEUTRAL.reason(ReasonCode.NOT_HELD);
            a.put("reason", why.text());
            a.put("reasonCode", why.code().name()); // build order step 53
        }
        return a;
    }

    private static boolean isAsk(Map<String, Object> outcome) {
        return "REQUIRE_APPROVAL".equalsIgnoreCase(String.valueOf(outcome.get("decision")));
    }

    /** Off or Watch only, as written on the step's own records: the hold step is never asked. */
    private static boolean notEnforced(String mode) {
        String m = trimmed(mode);
        return "OFF".equalsIgnoreCase(m) || "WATCH".equalsIgnoreCase(m);
    }

    /** A hold's recorded outcome; one this gateway doesn't know reads as "couldn't be held". */
    private static HoldOutcome.Result resultOf(String name) {
        if (name == null) {
            return HoldOutcome.Result.NOT_HELD;
        }
        try {
            return HoldOutcome.Result.valueOf(name.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            return HoldOutcome.Result.NOT_HELD;
        }
    }

    private static CapabilityType typeOf(String name) {
        if (name == null) {
            return null;
        }
        try {
            return CapabilityType.valueOf(name.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static String trimmed(String s) {
        return s != null ? s.trim() : null;
    }

    /** A token issued for one of the person's steps: its receipt, which is what the trail shows. */
    private static Map<String, Object> mintRow(GatewayAuditLog r) {
        Map<String, Object> row = base(r);
        row.put("responsePayload", object(r.getResponsePayload()));
        return row;
    }

    private static Map<String, Object> base(GatewayAuditLog r) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("eventType", r.getEventType() != null ? r.getEventType().name() : null);
        row.put("correlationId", r.getCorrelationId());
        row.put("timestamp", r.getTimestamp() != null ? r.getTimestamp().toString() : null);
        return row;
    }

    /** The gateway's own id for the person (what it files on the records it writes for them), or null. */
    private String personId(ApprovalGuard.Person p) {
        try {
            return humans.findByIdpSubject(p.sub())
                    .filter(h -> h.getIdpIssuer() == null || sameIssuer(h.getIdpIssuer(), p.iss()))
                    .map(GatewayHumanUserEntity::getId)
                    .map(Object::toString)
                    .orElse(null);
        } catch (RuntimeException e) {
            log.warn("Trail: the person's record couldn't be read ({})", e.getClass().getSimpleName());
            return null;
        }
    }

    private static JsonNode root(JsonNode payload, String chainKey) {
        JsonNode o = object(payload);
        JsonNode chain = o != null ? o.get(chainKey) : null;
        return chain != null && chain.isArray() && !chain.isEmpty() ? chain.get(0) : null;
    }

    /** A stored payload as an object: jsonb, or JSON kept as text. */
    private static JsonNode object(JsonNode n) {
        if (n == null || n.isNull() || n.isMissingNode()) {
            return null;
        }
        if (n.isTextual()) {
            try {
                n = JSON.readTree(n.asText());
            } catch (Exception e) {
                return null;
            }
        }
        return n != null && n.isObject() ? n : null;
    }

    private static String text(JsonNode node, String field) {
        JsonNode v = node.get(field);
        return v != null && v.isValueNode() && !v.isNull() ? v.asText() : null;
    }

    private static boolean sameIssuer(String a, String b) {
        return a != null && b != null && strip(a).equals(strip(b));
    }

    private static String strip(String iss) {
        String s = iss.trim();
        return s.endsWith("/") ? s.substring(0, s.length() - 1) : s;
    }
}
