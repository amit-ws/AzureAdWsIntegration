package com.ws.wsAgenticSecurityGateway.audit.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditSeverity;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditStatus;
import com.ws.wsAgenticSecurityGateway.audit.entity.GatewayAuditLog;
import com.ws.wsAgenticSecurityGateway.audit.repository.GatewayAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.audit.repository.PdpAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.common.crypto.KnownSecrets;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.result.McpResultText;
import io.modelcontextprotocol.spec.McpSchema;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

/**
 * The tool-call record (M2 Stage 6): a tool's own error is a FAILURE at WARN with a plain message, and the record keeps
 * the blocks with their kinds, the structured part only when no text block carries it, and the error flag only when
 * set. Every record is masked before it is stored, so a structured part repeating a tool server's key never lands.
 */
class GatewayAuditToolErrorTest {

    private static final ObjectMapper JSON = new ObjectMapper();

    private final GatewayAuditLogRepository repository = mock(GatewayAuditLogRepository.class);
    private final GatewayAuditService audit = new GatewayAuditService(repository, mock(PdpAuditLogRepository.class));

    @AfterEach
    void clear() {
        KnownSecrets.forgetAllForTests();
    }

    private GatewayAuditLog record(List<McpSchema.Content> content, boolean toolError, Map<String, Object> structured) {
        audit.auditClientToolInvocation("s1", "c1", "broker", "place_order", Map.of("symbol", "ACME"),
                McpResultText.contentJson(content), toolError, McpResultText.structuredJson(structured), 12L,
                LocalDateTime.of(2026, 12, 14, 9, 0), 4);
        ArgumentCaptor<GatewayAuditLog> row = ArgumentCaptor.forClass(GatewayAuditLog.class);
        verify(repository, atLeastOnce()).save(row.capture());
        return row.getValue();
    }

    @Test
    @DisplayName("a tool's own error: FAILURE, WARN, 'The tool reported an error.', and isError true in the record")
    void toolError() {
        GatewayAuditLog r = record(List.of(new McpSchema.TextContent("Rejected: quantity must be positive")), true,
                null);
        assertThat(r.getStatus()).isEqualTo(AuditStatus.FAILURE);
        assertThat(r.getSeverity()).isEqualTo(AuditSeverity.WARN);
        assertThat(r.getErrorMessage()).isEqualTo("The tool reported an error.");
        JsonNode stored = r.getResponsePayload();
        assertThat(stored.get("isError").asBoolean()).isTrue();
        assertThat(stored.get("content").get(0).get("type").asText()).isEqualTo("text");
        assertThat(stored.get("content").get(0).get("text").asText()).isEqualTo("Rejected: quantity must be positive");
        assertThat(stored.has("structuredContent")).isFalse();
    }

    @Test
    @DisplayName("a normal answer: SUCCESS, INFO, no message, and no isError member")
    void normalAnswer() {
        GatewayAuditLog r = record(List.of(new McpSchema.TextContent("Order 42 placed")), false, null);
        assertThat(r.getStatus()).isEqualTo(AuditStatus.SUCCESS);
        assertThat(r.getSeverity()).isEqualTo(AuditSeverity.INFO);
        assertThat(r.getErrorMessage()).isNull();
        assertThat(r.getResponsePayload().has("isError")).isFalse();
        assertThat(r.getResponsePayload().fieldNames()).toIterable().containsExactly("content");
    }

    @Test
    @DisplayName("the structured part is stored only when no text block carries it")
    void structuredOnlyWhenUncarried() throws Exception {
        String sameJson = "{\"order\":42,\"status\":\"placed\"}";
        GatewayAuditLog carried = record(List.of(new McpSchema.TextContent(sameJson)), false,
                Map.of("status", "placed", "order", 42));
        assertThat(carried.getResponsePayload().has("structuredContent")).isFalse();

        GatewayAuditLog uncarried = record(List.of(new McpSchema.TextContent("Order placed")), false,
                Map.of("status", "placed", "order", 42));
        assertThat(uncarried.getResponsePayload().get("structuredContent"))
                .isEqualTo(JSON.readTree("{\"status\":\"placed\",\"order\":42}"));
    }

    @Test
    @DisplayName("a tool that returned no blocks is stored with an empty content list")
    void noBlocks() {
        GatewayAuditLog r = record(null, false, Map.of("echo", "x"));
        assertThat(r.getResponsePayload().get("content").isArray()).isTrue();
        assertThat(r.getResponsePayload().get("content").size()).isZero();
        assertThat(r.getResponsePayload().get("structuredContent").get("echo").asText()).isEqualTo("x");
    }

    @Test
    @DisplayName("a structured part holding a tool server's key is stored masked")
    void structuredKeyMasked() {
        String key = "Tq-StructKey-13579";
        KnownSecrets.learn("https://www.alphavantage.co/mcp?apikey=" + key, Map.of(), null);
        GatewayAuditLog r = record(List.of(new McpSchema.TextContent("Rate limit reached")), true,
                Map.of("Information", "We have detected your API key as " + key + "."));
        String stored = r.getResponsePayload().toString();
        assertThat(stored).doesNotContain(key).contains("[credential removed]");
        assertThat(r.getResponsePayload().get("isError").asBoolean()).isTrue();
    }
}
