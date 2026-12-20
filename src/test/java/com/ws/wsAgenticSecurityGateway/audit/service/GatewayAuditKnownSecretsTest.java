package com.ws.wsAgenticSecurityGateway.audit.service;

import com.ws.wsAgenticSecurityGateway.audit.entity.GatewayAuditLog;
import com.ws.wsAgenticSecurityGateway.audit.entity.PdpAuditLog;
import com.ws.wsAgenticSecurityGateway.audit.repository.GatewayAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.audit.repository.PdpAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import com.ws.wsAgenticSecurityGateway.common.crypto.KnownSecrets;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.slf4j.MDC;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

/**
 * A tool server's own key never lands in a record (M2 Decision 37, V12, NEW-7): every text and JSON field is masked
 * before the columns are fitted, so the full values kept beside a cut column are masked too. A record holding no known
 * value is stored exactly as before.
 */
class GatewayAuditKnownSecretsTest {

    private static final String KEY = "Ga-AuditKey-24680";
    private static final String MARKER = "[credential removed]";

    private final GatewayAuditLogRepository repository = mock(GatewayAuditLogRepository.class);
    private final PdpAuditLogRepository ledger = mock(PdpAuditLogRepository.class);
    private final GatewayAuditService audit = new GatewayAuditService(repository, ledger);
    private static final com.fasterxml.jackson.databind.ObjectMapper JSON = new com.fasterxml.jackson.databind.ObjectMapper();

    @BeforeEach
    void learn() {
        KnownSecrets.learn("https://www.alphavantage.co/mcp?apikey=" + KEY, Map.of(), null);
    }

    @AfterEach
    void clear() {
        KnownSecrets.forgetAllForTests();
        TenantContext.clear();
        MDC.clear();
    }

    private GatewayAuditLog saved() {
        ArgumentCaptor<GatewayAuditLog> row = ArgumentCaptor.forClass(GatewayAuditLog.class);
        verify(repository, atLeastOnce()).save(row.capture());
        return row.getValue();
    }

    private PdpAuditLog savedDecision() {
        ArgumentCaptor<PdpAuditLog> row = ArgumentCaptor.forClass(PdpAuditLog.class);
        verify(ledger, atLeastOnce()).save(row.capture());
        return row.getValue();
    }

    private static String all(GatewayAuditLog row) {
        return row.getCapabilityName() + "|" + row.getErrorMessage() + "|" + row.getRequestPayload() + "|"
                + row.getResponsePayload() + "|" + row.getErrorData() + "|" + row.getAgentRoles();
    }

    @Test
    @DisplayName("a rate-limit reply repeating the key, in content and in a structured part, is stored with the marker")
    void rateLimitReply() {
        String reply = "We have detected your API key as " + KEY + " and our standard API rate limit is 25 requests per day.";
        // A structured part the text doesn't carry is stored too (M2 Stage 6), so both copies are masked.
        audit.auditClientToolInvocation("s1", "c1", "alpha", "GLOBAL_QUOTE", Map.of("symbol", "IBM"),
                JSON.valueToTree(List.of(Map.of("type", "text", "text", reply))), false,
                JSON.valueToTree(Map.of("Information", reply, "limit", 25)), 10L, LocalDateTime.now(), 1);
        String stored = saved().getResponsePayload().toString();
        assertThat(stored).doesNotContain(KEY);
        assertThat(stored.split(java.util.regex.Pattern.quote(MARKER), -1)).hasSize(3);
    }

    @Test
    @DisplayName("an error message holding the full address with its key is stored with the marker")
    void errorMessage() {
        audit.auditClientSessionInitFailed(null, "alpha",
                "Failed to connect to https://www.alphavantage.co/mcp?apikey=" + KEY, 5L);
        GatewayAuditLog row = saved();
        assertThat(row.getErrorMessage()).isEqualTo("Failed to connect to https://www.alphavantage.co/mcp?apikey=" + MARKER);
    }

    @Test
    @DisplayName("a skill's reply repeating the key, and a decision context holding it, are stored with the marker; the "
            + "call's inputs in the context are hidden altogether (build order step 58)")
    void skillMarkerAndDecisionContext() {
        audit.auditOrchestrationCallForwarded("c2", "s2", "market-data", "quote", 3L, "r2", "advisor",
                LocalDateTime.now(), 2, "SKILL", "The provider said: key " + KEY + " is over its limit");
        assertThat(all(saved())).doesNotContain(KEY).contains(MARKER);

        audit.auditPdpDecisionRendered("c3", "s3", "advisor", "market-data/quote", "tools/call", "ALLOW", "policy",
                "allowed", "market-data", Map.of("arguments", Map.of("note", "use " + KEY), "agentNote", "use " + KEY),
                4L, "r3", "advisor", LocalDateTime.now(), 3);
        PdpAuditLog decision = savedDecision();
        assertThat(String.valueOf(decision.getPdpContext())).doesNotContain(KEY).contains(MARKER);
        assertThat(decision.getPdpContext().get("arguments").get("note").get("hidden").asText()).isEqualTo("text");
    }

    @Test
    @DisplayName("a resource address over 256 characters holding the key: the column and the full copy beside it are masked")
    void longResourceAddress() {
        String uri = "https://files.example.test/data?apikey=" + KEY + "&page=" + "a".repeat(300);
        audit.auditClientResourceRead("s4", "c4", "files", uri, Map.of("text", "ok"), 2L, LocalDateTime.now(), 4);
        GatewayAuditLog row = saved();
        assertThat(row.getCapabilityName()).hasSize(256).contains(MARKER).doesNotContain(KEY);
        assertThat(row.getRequestPayload().get(AuditColumns.CUT_KEY).get("capability_name").asText())
                .startsWith("https://files.example.test/data?apikey=" + MARKER + "&page=aaa");
        assertThat(all(row)).doesNotContain(KEY);
    }

    @Test
    @DisplayName("a decision whose cut resource holds the key: the resource and the copy in its context are masked")
    void cutDecisionResource() {
        String resource = "files/read?apikey=" + KEY + "&q=" + "b".repeat(300);
        audit.auditPdpDecisionRendered("c5", "s5", "advisor", resource, "resources/read", "DENY", "policy", "denied",
                "files", Map.of("k", "v"), 1L, "r5", "advisor", LocalDateTime.now(), 5);
        PdpAuditLog decision = savedDecision();
        assertThat(decision.getPdpResource()).contains(MARKER).doesNotContain(KEY);
        assertThat(decision.getPdpContext().get(AuditColumns.CUT_KEY).get("pdp_resource").asText())
                .startsWith("files/read?apikey=" + MARKER);
        assertThat(decision.getPdpContext().toString()).doesNotContain(KEY);
    }

    @Test
    @DisplayName("a record holding no known value is stored exactly as it would be with nothing learned")
    void cleanRecordUnchanged() {
        Runnable call = () -> audit.auditClientToolInvocation("s6", "c6", "alpha", "GLOBAL_QUOTE",
                Map.of("symbol", "IBM"), JSON.valueToTree(List.of(Map.of("type", "text", "text", "price 101.5"))),
                false, null, 10L, LocalDateTime.of(2026, 12, 14, 1, 2), 6);
        call.run();
        String withKeyLearned = all(saved());
        KnownSecrets.forgetAllForTests();
        call.run();
        String withNothingLearned = all(saved());
        assertThat(withKeyLearned).isEqualTo(withNothingLearned);
    }
}
