package com.ws.wsAgenticSecurityGateway.audit.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.ws.wsAgenticSecurityGateway.audit.entity.GatewayAuditLog;
import com.ws.wsAgenticSecurityGateway.audit.entity.PdpAuditLog;
import com.ws.wsAgenticSecurityGateway.audit.repository.GatewayAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.audit.repository.PdpAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import com.ws.wsAgenticSecurityGateway.common.crypto.SecretCryptoService;
import com.ws.wsAgenticSecurityGateway.common.crypto.TestCrypto;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.slf4j.MDC;

import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

/**
 * A call's inputs are hidden in the records (build order step 58): each input keeps its name and becomes a marker
 * saying what it was, with a keyed match that only says whether two values were the same; nothing stores the value.
 */
class RecordInputsTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final RecordInputs.Matcher FIXED = (tenant, value) -> "dk-test:" + "B".repeat(22);

    @AfterEach
    void clear() {
        TenantContext.clear();
        MDC.clear();
    }

    private static ObjectNode args() {
        ObjectNode a = JSON.createObjectNode();
        a.put("symbol", "MSFT");
        a.put("quantity", 10);
        a.put("to", "someone@example.org");
        a.put("confirm", true);
        a.putNull("memo");
        a.putArray("tickers").add("A").add("B").add("C");
        a.putObject("params").put("full", "yes").put("depth", 2);
        return a;
    }

    @Test
    @DisplayName("each input keeps its name and becomes a marker: what it was and its size; no value is kept")
    void markers() {
        JsonNode m = RecordInputs.maskInputs(args(), null, null);
        assertThat(m.toString()).doesNotContain("MSFT", "someone", "example.org", "\"A\"", "yes");
        assertThat(m.get("symbol")).isEqualTo(JSON.createObjectNode().put("hidden", "text").put("size", 4));
        assertThat(m.get("quantity")).isEqualTo(JSON.createObjectNode().put("hidden", "number"));
        assertThat(m.get("to").get("size").asInt()).isEqualTo(19);
        assertThat(m.get("confirm")).isEqualTo(JSON.createObjectNode().put("hidden", "true-false"));
        assertThat(m.get("memo")).isEqualTo(JSON.createObjectNode().put("hidden", "empty"));
        assertThat(m.get("tickers")).isEqualTo(JSON.createObjectNode().put("hidden", "list").put("size", 3));
        assertThat(m.get("params")).isEqualTo(JSON.createObjectNode().put("hidden", "object").put("size", 2));
        m.fields().forEachRemaining(f -> assertThat(RecordInputs.isMarker(f.getValue())).as(f.getKey()).isTrue());
    }

    @Test
    @DisplayName("a number's size isn't kept (its digits would tell an amount's size); a text's size counts characters")
    void sizes() {
        ObjectNode a = JSON.createObjectNode();
        a.put("amount", 1_000_000);
        a.put("name", "Zoë 😀");
        JsonNode m = RecordInputs.maskInputs(a, null, null);
        assertThat(m.get("amount").has("size")).isFalse();
        assertThat(m.get("name").get("size").asInt()).isEqualTo(5);
    }

    @Test
    @DisplayName("a match is made for every value that isn't empty; equal values under one key match")
    void matches() {
        SecretCryptoService crypto = TestCrypto.crypto();
        RecordValueMatcher matcher = new RecordValueMatcher(crypto);
        ObjectNode one = JSON.createObjectNode().put("to", "someone@example.org").put("qty", 10).putNull("memo");
        ObjectNode two = JSON.createObjectNode().put("recipient", "someone@example.org").put("qty", "10")
                .put("price", 10.0);
        JsonNode a = RecordInputs.maskInputs(one, "acme", matcher);
        JsonNode b = RecordInputs.maskInputs(two, "acme", matcher);
        String match = a.get("to").get("match").asText();
        assertThat(match).startsWith(crypto.activeKeyId("acme") + ":").matches("[A-Za-z0-9._-]+:[A-Za-z0-9_-]{22}");
        assertThat(b.get("recipient").get("match").asText()).isEqualTo(match);
        assertThat(b.get("qty").get("match").asText()).isEqualTo(a.get("qty").get("match").asText()); // 10 = "10"
        assertThat(b.get("price").get("match").asText()).isEqualTo(a.get("qty").get("match").asText()); // 10.0 = 10
        JsonNode text = RecordInputs.maskInputs(JSON.createObjectNode().put("qty", "10.0"), "acme", matcher);
        assertThat(text.get("qty").get("match").asText()).isNotEqualTo(a.get("qty").get("match").asText()); // as typed
        assertThat(a.get("memo").has("match")).isFalse();
        assertThat(match).doesNotContain("someone");
        // Another tenant's key makes another match for the same value.
        JsonNode other = RecordInputs.maskInputs(one, "globex", matcher);
        assertThat(other.get("to").get("match").asText()).isNotEqualTo(match);
        // A different value never matches.
        JsonNode third = RecordInputs.maskInputs(JSON.createObjectNode().put("to", "someone@example.com"), "acme",
                matcher);
        assertThat(third.get("to").get("match").asText()).isNotEqualTo(match);
    }

    @Test
    @DisplayName("when a match can't be made the value is hidden all the same, without one")
    void noMatchStillHidden() {
        RecordInputs.Matcher broken = (tenant, value) -> {
            throw new IllegalStateException("no key");
        };
        JsonNode m = RecordInputs.maskInputs(args(), "acme", broken);
        assertThat(m.get("symbol")).isEqualTo(JSON.createObjectNode().put("hidden", "text").put("size", 4));
        RecordValueMatcher noKeys = new RecordValueMatcher(mock(SecretCryptoService.class, invocation -> {
            throw new IllegalStateException("keys down");
        }));
        assertThat(noKeys.match("acme", "x".getBytes(StandardCharsets.UTF_8))).isNull();
        assertThat(RecordInputs.maskInputs(args(), "acme", noKeys).get("symbol").has("match")).isFalse();
    }

    @Test
    @DisplayName("inputs are found at the top of a payload and under params (a protocol request kept whole); the rest "
            + "of the payload is kept as it was")
    void wherever() {
        ObjectNode payload = JSON.createObjectNode().put("toolName", "place_order");
        payload.set("arguments", args());
        payload.putObject("customAttributes").put("intentReason", "kept");
        JsonNode top = RecordInputs.mask(payload, "acme", FIXED);
        assertThat(top.get("toolName").asText()).isEqualTo("place_order");
        assertThat(top.get("customAttributes").get("intentReason").asText()).isEqualTo("kept");
        assertThat(top.get("arguments").get("symbol").get("match").asText()).isEqualTo("dk-test:" + "B".repeat(22));
        assertThat(payload.get("arguments").get("symbol").asText()).isEqualTo("MSFT"); // the caller's node isn't changed

        ObjectNode request = JSON.createObjectNode().put("jsonrpc", "2.0").put("method", "tools/call").put("id", 7);
        request.putObject("params").put("name", "place_order").set("arguments", args());
        JsonNode nested = RecordInputs.mask(request, "acme", null);
        assertThat(nested.get("params").get("name").asText()).isEqualTo("place_order");
        assertThat(nested.toString()).doesNotContain("MSFT", "someone");

        JsonNode none = JSON.createObjectNode().put("serverName", "alpha");
        assertThat(RecordInputs.mask(none, "acme", FIXED)).isSameAs(none);
        assertThat(RecordInputs.mask(null, "acme", FIXED)).isNull();
        JsonNode text = JSON.getNodeFactory().textNode("not an object");
        assertThat(RecordInputs.mask(text, "acme", FIXED)).isSameAs(text);
    }

    @Test
    @DisplayName("inputs that aren't an object become one marker; hiding twice changes nothing")
    void oneMarkerAndIdempotent() {
        ObjectNode payload = JSON.createObjectNode();
        payload.putArray("arguments").add("secret words");
        JsonNode once = RecordInputs.mask(payload, "acme", FIXED);
        assertThat(once.get("arguments")).isEqualTo(JSON.createObjectNode().put("hidden", "list").put("size", 1)
                .put("match", "dk-test:" + "B".repeat(22)));
        assertThat(RecordInputs.mask(once, "acme", (t, v) -> "dk-other:" + "C".repeat(22))).isSameAs(once);

        ObjectNode p2 = JSON.createObjectNode();
        p2.set("arguments", args());
        JsonNode first = RecordInputs.mask(p2, "acme", FIXED);
        assertThat(RecordInputs.mask(first, "acme", (t, v) -> "dk-other:" + "C".repeat(22))).isSameAs(first);
        assertThat(RecordInputs.mask(first, null, null)).isSameAs(first); // an admin page reads it as it is
    }

    @Test
    @DisplayName("a value made to look like a marker is hidden like any other unless it is exactly one the gateway "
            + "could have written")
    void lookAlikes() {
        ObjectNode a = JSON.createObjectNode();
        a.putObject("fake").put("hidden", "text").put("match", "someone@example.org leaked");
        a.putObject("extra").put("hidden", "text").put("note", "MSFT");
        a.putObject("kind").put("hidden", "password");
        JsonNode m = RecordInputs.maskInputs(a, null, null);
        assertThat(m.toString()).doesNotContain("someone", "MSFT", "password");
        assertThat(m.get("fake")).isEqualTo(JSON.createObjectNode().put("hidden", "object").put("size", 2));
    }

    @Test
    @DisplayName("a name that isn't a plain one is kept as \"input N\", so a value can't ride in as a name")
    void names() {
        ObjectNode a = new ObjectMapper().createObjectNode();
        a.put("someone@example.org", 1);
        a.put("symbol", "MSFT");
        a.put("input 1", "taken");
        a.put("x".repeat(65), "long");
        JsonNode m = RecordInputs.maskInputs(a, null, null);
        List<String> names = new java.util.ArrayList<>();
        m.fieldNames().forEachRemaining(names::add);
        assertThat(names).containsExactly("input 1 (2)", "symbol", "input 3", "input 4");
        assertThat(m.toString()).doesNotContain("someone", "taken", "xxxx");
    }

    @Test
    @DisplayName("inputs held as Java values (a call running now) are hidden the same way, without a match")
    void javaValues() {
        Map<String, Object> a = new LinkedHashMap<>();
        a.put("symbol", "MSFT");
        a.put("tickers", List.of("A", "B"));
        Map<String, Object> m = RecordInputs.maskInputs(a);
        assertThat(m).containsOnlyKeys("symbol", "tickers");
        assertThat(m.get("symbol")).isEqualTo(Map.of("hidden", "text", "size", 4));
        assertThat(m.get("tickers")).isEqualTo(Map.of("hidden", "list", "size", 2));
        assertThat(RecordInputs.maskInputs((Map<String, ?>) null)).isNull();
    }

    @Test
    @DisplayName("records are saved with their inputs hidden: a tool call (ok and failed), a decision's check on both "
            + "ledgers, and a refused request kept whole; the matches use the record's tenant")
    void savedHidden() {
        GatewayAuditLogRepository repository = mock(GatewayAuditLogRepository.class);
        PdpAuditLogRepository ledger = mock(PdpAuditLogRepository.class);
        GatewayAuditService audit = new GatewayAuditService(repository, ledger);
        SecretCryptoService crypto = TestCrypto.crypto();
        audit.setInputMatcher(new RecordValueMatcher(crypto));
        TenantContext.set("acme");

        Map<String, Object> callArgs = Map.of("symbol", "MSFT", "to", "someone@example.org");
        audit.auditClientToolInvocation("s1", "c1", "alpha", "place_order", callArgs,
                JSON.valueToTree(List.of(Map.of("type", "text", "text", "done"))), false, null, 5L,
                LocalDateTime.now(), 1);
        audit.auditClientToolInvocationFailed("s1", "c2", "alpha", "place_order", callArgs, "boom", null, 5L,
                LocalDateTime.now(), 2);
        Map<String, Object> context = new LinkedHashMap<>();
        context.put("resourceName", "place_order");
        context.put("arguments", callArgs);
        audit.auditPdpEvaluationRequested("c3", "s1", "advisor", "place_order", "tools/call", "alpha", context,
                "r1", "advisor", LocalDateTime.now(), 3);
        ObjectNode request = JSON.createObjectNode().put("jsonrpc", "2.0").put("id", 9).put("method", "tools/call");
        request.putObject("params").put("name", "place_order").set("arguments", JSON.valueToTree(callArgs));
        audit.auditServerRequestRejected("s1", "advisor", request, "timed out", null);

        ArgumentCaptor<GatewayAuditLog> rows = ArgumentCaptor.forClass(GatewayAuditLog.class);
        verify(repository, atLeastOnce()).save(rows.capture());
        ArgumentCaptor<PdpAuditLog> decisions = ArgumentCaptor.forClass(PdpAuditLog.class);
        verify(ledger, atLeastOnce()).save(decisions.capture());
        String keyId = crypto.activeKeyId("acme");
        assertThat(rows.getAllValues()).hasSizeGreaterThanOrEqualTo(3);
        for (GatewayAuditLog row : rows.getAllValues()) {
            assertThat(String.valueOf(row.getRequestPayload())).as(String.valueOf(row.getEventType()))
                    .doesNotContain("MSFT", "someone@example.org");
        }
        for (PdpAuditLog row : decisions.getAllValues()) {
            assertThat(String.valueOf(row.getPdpContext())).doesNotContain("MSFT", "someone@example.org");
            assertThat(row.getPdpContext().get("arguments").get("symbol").get("match").asText())
                    .startsWith(keyId + ":");
            assertThat(row.getPdpContext().get("resourceName").asText()).isEqualTo("place_order");
        }
        GatewayAuditLog call = rows.getAllValues().get(0);
        assertThat(call.getRequestPayload().get("toolName").asText()).isEqualTo("place_order");
        assertThat(call.getRequestPayload().get("arguments").get("to").get("hidden").asText()).isEqualTo("text");
        assertThat(call.getResponsePayload().toString()).contains("done"); // a tool's answer is kept, as before
    }

    @Test
    @DisplayName("an admin page reads a record kept before step 58 with its inputs hidden, without changing the row")
    void adminReadsOlderRecords() throws Exception {
        ObjectNode stored = JSON.createObjectNode().put("toolName", "place_order");
        stored.set("arguments", args());
        GatewayAuditLog row = GatewayAuditLog.builder().requestPayload(stored)
                .responsePayload(JSON.createObjectNode().put("text", "MSFT bought")).build();
        ObjectMapper web = new ObjectMapper().findAndRegisterModules();
        JsonNode shown = web.readTree(web.writeValueAsString(row));
        assertThat(shown.get("requestPayload").toString()).doesNotContain("MSFT", "someone");
        assertThat(shown.get("requestPayload").get("arguments").get("symbol").get("hidden").asText())
                .isEqualTo("text");
        assertThat(shown.get("responsePayload").get("text").asText()).isEqualTo("MSFT bought"); // answers as before
        assertThat(row.getRequestPayload().get("arguments").get("symbol").asText()).isEqualTo("MSFT"); // row unchanged

        ObjectNode context = JSON.createObjectNode().put("resourceName", "place_order");
        context.set("arguments", args());
        PdpAuditLog decision = PdpAuditLog.builder().pdpContext(context).build();
        JsonNode shownDecision = web.readTree(web.writeValueAsString(decision));
        assertThat(shownDecision.get("pdpContext").toString()).doesNotContain("MSFT", "someone");
    }
}
