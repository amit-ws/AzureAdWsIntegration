package com.ws.wsAgenticSecurityGateway.intent.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType;
import com.ws.wsAgenticSecurityGateway.audit.entity.GatewayAuditLog;
import com.ws.wsAgenticSecurityGateway.intent.model.RuleKind;
import com.ws.wsAgenticSecurityGateway.intent.wording.Reason;
import com.ws.wsAgenticSecurityGateway.intent.wording.Wording;
import com.ws.wsAgenticSecurityGateway.intent.wording.WordingRenderer;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * The Audit page's words for each step (build order step 53): on every decision in a trace, why the step was refused,
 * held or not run, and on every hold's refusal, why the step wasn't run, worked out as the trace is read, from the
 * gateway's own records only, in the words of the door each step came through. They are the words the person's own
 * screens use for the same step, so the Audit page keeps no words of its own. The row recording the person's request
 * gets the request in one line too (build order step 54), as every other screen shows it.
 */
@Slf4j
@Component
public class AuditStepReasons {

    private static final Set<AuditEventType> HOLD_EVENTS = Set.of(AuditEventType.INTENT_HOLD_CREATED,
            AuditEventType.INTENT_HOLD_REUSED, AuditEventType.INTENT_HOLD_REFUSED,
            AuditEventType.INTENT_HOLD_SERVED); // build order step 71: a step that got an approved call's kept answer

    private final WordingRenderer wording;

    public AuditStepReasons(WordingRenderer wording) {
        this.wording = wording;
    }

    /**
     * Puts {@link GatewayAuditLog#getStepReason() the step's reason} on each decision and hold refusal of a trace's
     * rows, in place (a field that is never stored). The facts are the step's own check's (same correlation id); a
     * hold, the first the hold step recorded for the step. Never throws: a trace whose words can't be worked out is
     * returned as it was read.
     */
    public void fill(List<GatewayAuditLog> rows) {
        if (rows == null || rows.isEmpty()) {
            return;
        }
        try {
            Map<String, JsonNode> facts = new HashMap<>();
            Map<String, GatewayAuditLog> holds = new HashMap<>();
            for (GatewayAuditLog r : rows) {
                String corr = r.getCorrelationId();
                if (corr == null) {
                    continue;
                }
                if (r.getEventType() == AuditEventType.PDP_EVALUATION_REQUESTED) {
                    JsonNode f = PersonTrailService.checkFacts(r);
                    if (f != null) {
                        facts.putIfAbsent(corr, f);
                    }
                } else if (HOLD_EVENTS.contains(r.getEventType())) {
                    holds.putIfAbsent(corr, r);
                }
            }
            Map<String, RuleKind> kinds = new HashMap<>();
            Map<String, String> doors = new HashMap<>();
            String firstDoor = null;
            for (GatewayAuditLog r : rows) {
                String corr = r.getCorrelationId();
                if (r.getEventType() != AuditEventType.PDP_DECISION_RENDERED || corr == null) {
                    continue;
                }
                if (r.getIntentDoor() != null) {
                    doors.putIfAbsent(corr, r.getIntentDoor());
                    firstDoor = firstDoor != null ? firstDoor : r.getIntentDoor();
                }
                StepReasons.Said said = PersonTrailService.said(r, facts.get(corr), holds.get(corr), words(r, doors));
                if (said != null) {
                    r.setStepReason(said.toMap());
                    if (said.kind() != null) {
                        kinds.putIfAbsent(corr, said.kind());
                    }
                }
            }
            for (GatewayAuditLog r : rows) {
                if (r.getEventType() != AuditEventType.INTENT_HOLD_REFUSED) {
                    continue;
                }
                Reason why = PersonTrailService.heldReason(r, words(r, doors));
                if (why != null) {
                    r.setStepReason(new StepReasons.Said(why, kinds.get(r.getCorrelationId()), false).toMap());
                }
            }
            // The person's request in one line (build order step 54), in the words of the door its steps came through.
            for (GatewayAuditLog r : rows) {
                if (r.getEventType() != AuditEventType.INTENT_TASK_CREATED || r.getRequestPayload() == null) {
                    continue;
                }
                String door = r.getIntentDoor() != null ? r.getIntentDoor()
                        : r.getCorrelationId() != null && doors.containsKey(r.getCorrelationId())
                        ? doors.get(r.getCorrelationId()) : firstDoor;
                r.setRequestLine(RequestLines.of(r.getRequestPayload(), wording.forApp(r.getWsTenantName(), door)));
            }
        } catch (RuntimeException e) {
            log.warn("Audit: the steps' words couldn't be worked out for a trace ({})", e.getClass().getSimpleName());
        }
    }

    /** The words of the door a row's step came through: its own, its decision's, else the tenant's default door. */
    private Wording words(GatewayAuditLog r, Map<String, String> doors) {
        String door = r.getIntentDoor() != null ? r.getIntentDoor()
                : r.getCorrelationId() != null ? doors.get(r.getCorrelationId()) : null;
        return wording.forApp(r.getWsTenantName(), door);
    }
}
