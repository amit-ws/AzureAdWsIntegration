package com.ws.wsAgenticSecurityGateway.postprocessor.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType;
import com.ws.wsAgenticSecurityGateway.audit.entity.GatewayAuditLog;
import com.ws.wsAgenticSecurityGateway.audit.repository.GatewayAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.audit.repository.PdpAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.orchestration.adapter.McpAdapter;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityResult;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import com.ws.wsAgenticSecurityGateway.orchestration.model.Hop;
import com.ws.wsAgenticSecurityGateway.orchestration.model.RequestContext;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.McpSessionManager;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.service.McpClientService;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.result.McpResultText;
import io.modelcontextprotocol.spec.McpSchema;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * A stored record reads as the live check read the answer (M2 Stage 6, Decision 12): the text the egress check read
 * when the answer arrived equals the text read again from the record the gateway stored for it.
 */
class RecordTextTest {

    private final GatewayAuditLogRepository repository = mock(GatewayAuditLogRepository.class);
    private final GatewayAuditService audit = new GatewayAuditService(repository, mock(PdpAuditLogRepository.class));

    private GatewayAuditLog stored() {
        ArgumentCaptor<GatewayAuditLog> row = ArgumentCaptor.forClass(GatewayAuditLog.class);
        verify(repository, atLeastOnce()).save(row.capture());
        return row.getValue();
    }

    private void sameText(List<McpSchema.Content> content, boolean toolError, Map<String, Object> structured) {
        audit.auditClientToolInvocation("s", "c", "broker", "quote", Map.of(), McpResultText.contentJson(content),
                toolError, McpResultText.structuredJson(structured), 1L, LocalDateTime.now(), 1);
        GatewayAuditLog r = stored();
        assertThat(RecordText.of(r.getEventType(), r.getResponsePayload()))
                .isEqualTo(McpResultText.live(content, structured))
                .isNotEmpty();
    }

    @Test
    @DisplayName("content only: text blocks, an embedded document and a link")
    void contentOnly() {
        sameText(List.of(new McpSchema.TextContent("Quote ACME 101.5"),
                new McpSchema.EmbeddedResource(null, new McpSchema.TextResourceContents("u", "text/plain", "Doc")),
                McpSchema.ResourceLink.builder().name("r").uri("https://x/r").build(),
                new McpSchema.ImageContent(null, "AA==", "image/png")), false, null);
    }

    @Test
    @DisplayName("a structured part the text doesn't carry, and one it does")
    void structured() {
        sameText(List.of(new McpSchema.TextContent("Quote ready")), false, Map.of("price", 101.5, "symbol", "ACME"));
        sameText(List.of(new McpSchema.TextContent("{\"symbol\":\"ACME\"}")), false, Map.of("symbol", "ACME"));
        sameText(List.of(), false, Map.of("echo", "only structured"));
    }

    @Test
    @DisplayName("a tool's own error")
    void toolError() {
        sameText(List.of(new McpSchema.TextContent("Rejected: market closed")), true, Map.of("code", "CLOSED"));
    }

    @Test
    @DisplayName("a resource read: the record gives the text contents the adapter joined")
    void resource() {
        McpClientService client = mock(McpClientService.class);
        List<McpSchema.ResourceContents> contents = List.of(
                new McpSchema.TextResourceContents("file:///a", "text/plain", "First"),
                new McpSchema.BlobResourceContents("file:///b", "application/octet-stream", "AAEC"),
                new McpSchema.TextResourceContents("file:///c", "text/plain", ""),
                new McpSchema.TextResourceContents("file:///d", "text/plain", "Last"));
        when(client.readResource(any(), eq("docs"), eq("file:///a"), any(), any())).thenReturn(contents);
        Hop hop = new Hop(CapabilityType.RESOURCE, "docs_a", null, "file:///a", RequestContext.empty());
        hop.resolve("docs", "file:///a");
        CapabilityResult live = new McpAdapter(client, mock(McpSessionManager.class))
                .readResource(hop, "c", LocalDateTime.now(), 1);

        audit.auditClientResourceRead("s", "c", "docs", "file:///a", contents, 1L, LocalDateTime.now(), 1);
        GatewayAuditLog r = stored();
        assertThat(r.getEventType()).isEqualTo(AuditEventType.CLIENT_RESOURCE_READ);
        assertThat(RecordText.of(r.getEventType(), r.getResponsePayload())).isEqualTo(live.fullText())
                .isEqualTo("First\n\nLast");
    }

    @Test
    @DisplayName("a skill's or prompt's orchestration record gives the content string it keeps")
    void orchestrationMarker() throws Exception {
        assertThat(RecordText.of(AuditEventType.ORCHESTRATION_RESPONSE_RETURNED,
                new ObjectMapper().readTree("{\"content\":\"advisor note\"}"))).isEqualTo("advisor note");
        assertThat(RecordText.of(AuditEventType.STS_TOKEN_MINTED,
                new ObjectMapper().readTree("{\"content\":\"x\"}"))).as("not an answer").isNull();
        assertThat(RecordText.of(AuditEventType.CLIENT_TOOL_INVOCATION, null)).isNull();
    }
}
