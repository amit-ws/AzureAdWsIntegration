package com.ws.wsAgenticSecurityGateway.audit.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.databind.node.TextNode;
import com.ws.wsAgenticSecurityGateway.audit.entity.GatewayAuditLog;
import com.ws.wsAgenticSecurityGateway.audit.entity.PdpAuditLog;

import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Fits a record's values to the columns they're saved in, just before it's saved (M1 review). A value longer than its
 * column, or one holding a character the database can't store (a NUL, in text or in a JSON payload), made the save
 * fail and the record was lost. Much of a record comes from the request (its id, method, session header, tool name),
 * so a sender could keep their own requests out of the records that way. Each value is cut to its column and each NUL
 * replaced. What a cut value said in full (up to {@value #KEPT} characters) is kept in the record's own JSON, under
 * {@value #CUT_KEY}.
 */
final class AuditColumns {

    /** Where a record's JSON keeps the values that were cut to fit, by column. */
    static final String CUT_KEY = "valuesCutToFit";
    /**
     * Where a record's JSON keeps a top-level {@value #CUT_KEY} its sender wrote, so it's never taken for the
     * gateway's (the first of {@code valuesCutToFit(sent)}, {@code valuesCutToFit(sent 2)}, ... that's free).
     */
    static final String SENT_CUT_KEY = "valuesCutToFit(sent)";
    /** Where a record's JSON that isn't an object is kept whole, beside the values that were cut. */
    static final String PAYLOAD_KEY = "payload";
    /** How much of a cut value the record's JSON keeps. */
    static final int KEPT = 2048;
    /** A column with no length set: the database's default for text of a set length. */
    private static final int DEFAULT_LENGTH = 255;
    private static final char NUL = '\u0000';
    private static final char REPLACEMENT = '�';

    private AuditColumns() {
    }

    /** Fits a gateway record (its column lengths are those of {@link GatewayAuditLog}). */
    static void fit(GatewayAuditLog row) {
        Map<String, String> cut = new LinkedHashMap<>();
        row.setWsTenantName(fit("ws_tenant_name", row.getWsTenantName(), DEFAULT_LENGTH, cut));
        row.setProtocol(fit("protocol", row.getProtocol(), 20, cut));
        row.setCorrelationId(fit("correlation_id", row.getCorrelationId(), 64, cut));
        row.setTraceId(fit("trace_id", row.getTraceId(), 64, cut));
        row.setSessionId(fit("session_id", row.getSessionId(), 128, cut));
        row.setRequestId(fit("request_id", row.getRequestId(), 64, cut));
        row.setAgentName(fit("agent_name", row.getAgentName(), 256, cut));
        row.setAuthMethod(fit("auth_method", row.getAuthMethod(), 32, cut));
        row.setAuthIdentity(fit("auth_identity", row.getAuthIdentity(), 256, cut));
        row.setUserIdentity(fit("user_identity", row.getUserIdentity(), 256, cut));
        row.setTokenType(fit("token_type", row.getTokenType(), 32, cut));
        row.setAgentClientId(fit("agent_client_id", row.getAgentClientId(), 256, cut));
        row.setHumanUserId(fit("human_user_id", row.getHumanUserId(), 64, cut));
        row.setNhiId(fit("nhi_id", row.getNhiId(), 64, cut));
        row.setSourceIp(fit("source_ip", row.getSourceIp(), 64, cut));
        row.setPdpDecision(fit("pdp_decision", row.getPdpDecision(), 16, cut));
        row.setServerName(fit("server_name", row.getServerName(), 128, cut));
        row.setCapabilityName(fit("capability_name", row.getCapabilityName(), 256, cut));
        row.setCapabilityType(fit("capability_type", row.getCapabilityType(), 20, cut));
        row.setProtocolMethod(fit("protocol_method", row.getProtocolMethod(), 128, cut));
        row.setProtocolVersion(fit("protocol_version", row.getProtocolVersion(), 20, cut));
        row.setIntentMode(fit("intent_mode", row.getIntentMode(), 8, cut));
        row.setModeSource(fit("mode_source", row.getModeSource(), 16, cut));
        row.setIntentDoor(fit("intent_door", row.getIntentDoor(), 128, cut));
        row.setWouldDecision(fit("would_decision", row.getWouldDecision(), 20, cut));
        row.setStepEffect(fit("step_effect", row.getStepEffect(), 8, cut));
        row.setSchemaVersion(fit("schema_version", row.getSchemaVersion(), 10, cut));
        row.setComment(clean(row.getComment()));
        row.setErrorMessage(clean(row.getErrorMessage()));
        row.setAgentRoles(clean(row.getAgentRoles()));
        row.setResponsePayload(clean(row.getResponsePayload()));
        row.setErrorData(clean(row.getErrorData()));
        row.setRequestPayload(keeping(clean(row.getRequestPayload()), cut));
    }

    /** Fits a decision-ledger record (its column lengths are those of {@link PdpAuditLog}). */
    static void fit(PdpAuditLog row) {
        Map<String, String> cut = new LinkedHashMap<>();
        row.setWsTenantName(fit("ws_tenant_name", row.getWsTenantName(), DEFAULT_LENGTH, cut));
        row.setCorrelationId(fit("correlation_id", row.getCorrelationId(), 64, cut));
        row.setPdpSubject(fit("pdp_subject", row.getPdpSubject(), 256, cut));
        row.setPdpResource(fit("pdp_resource", row.getPdpResource(), 256, cut));
        row.setPdpAction(fit("pdp_action", row.getPdpAction(), 128, cut));
        row.setPdpDecision(fit("pdp_decision", row.getPdpDecision(), 20, cut));
        row.setPdpPolicyId(fit("pdp_policy_id", row.getPdpPolicyId(), 512, cut));
        row.setPdpReason(fit("pdp_reason", row.getPdpReason(), 1024, cut));
        row.setIntentMode(fit("intent_mode", row.getIntentMode(), 8, cut));
        row.setModeSource(fit("mode_source", row.getModeSource(), 16, cut));
        row.setIntentDoor(fit("intent_door", row.getIntentDoor(), 128, cut));
        row.setWouldDecision(fit("would_decision", row.getWouldDecision(), 20, cut));
        row.setWouldPolicyId(fit("would_policy_id", row.getWouldPolicyId(), 512, cut));
        row.setWouldReason(fit("would_reason", row.getWouldReason(), 1024, cut));
        row.setWouldHold(fit("would_hold", row.getWouldHold(), 20, cut));
        row.setWouldCard(fit("would_card", row.getWouldCard(), 32, cut));
        row.setStepEffect(fit("step_effect", row.getStepEffect(), 8, cut));
        row.setSchemaVersion(fit("schema_version", row.getSchemaVersion(), 10, cut));
        row.setErrorMessage(clean(row.getErrorMessage()));
        row.setPdpContext(keeping(clean(row.getPdpContext()), cut));
    }

    /** {@code value} without NULs, cut to {@code max} characters; what it said in full is noted in {@code cut}. */
    static String fit(String column, String value, int max, Map<String, String> cut) {
        String clean = clean(value);
        if (clean == null || clean.length() <= max || clean.codePointCount(0, clean.length()) <= max) {
            return clean;
        }
        cut.put(column, clean.substring(0, clean.offsetByCodePoints(0, Math.min(KEPT, clean.codePointCount(0,
                clean.length())))));
        return clean.substring(0, clean.offsetByCodePoints(0, max));
    }

    /** {@code value} with each NUL replaced (the database can't store one). */
    static String clean(String value) {
        return value == null || value.indexOf(NUL) < 0 ? value : value.replace(NUL, REPLACEMENT);
    }

    private static List<String> clean(List<String> values) {
        if (values == null || values.stream().noneMatch(v -> v != null && v.indexOf(NUL) >= 0)) {
            return values;
        }
        return values.stream().map(AuditColumns::clean).toList();
    }

    /** {@code node} with each NUL in its text and names replaced; the same node when it holds none. */
    static JsonNode clean(JsonNode node) {
        return node == null || !holdsNul(node) ? node : cleaned(node);
    }

    private static boolean holdsNul(JsonNode node) {
        if (node.isTextual()) {
            return node.textValue().indexOf(NUL) >= 0;
        }
        if (node.isObject()) {
            for (Iterator<Map.Entry<String, JsonNode>> fields = node.fields(); fields.hasNext(); ) {
                Map.Entry<String, JsonNode> field = fields.next();
                if (field.getKey().indexOf(NUL) >= 0 || holdsNul(field.getValue())) {
                    return true;
                }
            }
            return false;
        }
        if (node.isArray()) {
            for (JsonNode element : node) {
                if (holdsNul(element)) {
                    return true;
                }
            }
        }
        return false;
    }

    private static JsonNode cleaned(JsonNode node) {
        if (node.isTextual()) {
            return TextNode.valueOf(clean(node.textValue()));
        }
        if (node.isObject()) {
            ObjectNode copy = JsonNodeFactory.instance.objectNode();
            node.fields().forEachRemaining(field -> copy.set(clean(field.getKey()), cleaned(field.getValue())));
            return copy;
        }
        if (node.isArray()) {
            ArrayNode copy = JsonNodeFactory.instance.arrayNode();
            node.forEach(element -> copy.add(cleaned(element)));
            return copy;
        }
        return node;
    }

    /**
     * {@code json} with the values that were cut kept in it, under {@value #CUT_KEY}: added to a JSON object (a copy,
     * so a request's own reading is never changed), as a new object when there was none, or beside JSON of another
     * shape, kept whole under {@value #PAYLOAD_KEY} (M1 final review: those values were lost). A top-level
     * {@value #CUT_KEY} the sender wrote is moved aside, cut or not, so the marker is only ever the gateway's (M1 final
     * review: a request could carry one and pass off values it never sent as the ones it did).
     */
    private static JsonNode keeping(JsonNode json, Map<String, String> cut) {
        JsonNode own = json != null && json.isObject() && json.has(CUT_KEY) ? movedAside((ObjectNode) json) : json;
        if (cut.isEmpty()) {
            return own;
        }
        ObjectNode kept = JsonNodeFactory.instance.objectNode();
        cut.forEach(kept::put);
        if (own == null || own.isNull()) {
            ObjectNode created = JsonNodeFactory.instance.objectNode();
            created.set(CUT_KEY, kept);
            return created;
        }
        if (own.isObject()) {
            ObjectNode copy = own == json ? ((ObjectNode) json).deepCopy() : (ObjectNode) own;
            copy.set(CUT_KEY, kept);
            return copy;
        }
        ObjectNode beside = JsonNodeFactory.instance.objectNode();
        beside.set(PAYLOAD_KEY, own);
        beside.set(CUT_KEY, kept);
        return beside;
    }

    /** A copy of {@code json} with its sender's own {@value #CUT_KEY} under the first free name for it. */
    private static ObjectNode movedAside(ObjectNode json) {
        ObjectNode copy = json.deepCopy();
        JsonNode sent = copy.remove(CUT_KEY);
        String name = SENT_CUT_KEY;
        for (int n = 2; copy.has(name); n++) {
            name = "valuesCutToFit(sent " + n + ")";
        }
        copy.set(name, sent);
        return copy;
    }
}
