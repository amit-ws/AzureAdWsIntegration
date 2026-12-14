package com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.McpSession;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.McpSessionManager;
import io.modelcontextprotocol.client.McpSyncClient;
import io.modelcontextprotocol.spec.McpSchema;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * A tool that returns no content blocks (M2 Stage 6): the answer gets an empty block list with the same error flag,
 * structured part and metadata, and is audited as an answer. It used to end as an internal error.
 */
class McpClientServiceNullContentTest {

    private final McpSessionManager sessions = mock(McpSessionManager.class);
    private final GatewayAuditService audit = mock(GatewayAuditService.class);
    private final McpSyncClient client = mock(McpSyncClient.class);
    private final McpSession session = mock(McpSession.class);
    private McpClientService mcp;
    private JsonNode args;

    @BeforeEach
    void setUp() {
        mcp = new McpClientService(sessions, audit);
        when(sessions.getSession("broker")).thenReturn(session);
        when(session.getClient()).thenReturn(client);
        when(session.getSessionId()).thenReturn("downstream-1");
        args = new ObjectMapper().createObjectNode().put("symbol", "ACME");
    }

    @Test
    @DisplayName("no blocks: an empty list, the same flag, structured part and metadata; audited, never failed")
    void noBlocks() {
        Map<String, Object> structured = Map.of("status", "queued");
        Map<String, Object> meta = Map.of("trace", "t-1");
        when(client.callTool(any())).thenReturn(new McpSchema.CallToolResult(null, true, structured, meta));

        McpSchema.CallToolResult answer = mcp.callToolResult("corr-1", "broker", "place_order", args,
                LocalDateTime.now(), 2);

        assertThat(answer.content()).isEmpty();
        assertThat(answer.isError()).isTrue();
        assertThat(answer.structuredContent()).isEqualTo(structured);
        assertThat(answer.meta()).isEqualTo(meta);
        ArgumentCaptor<JsonNode> content = ArgumentCaptor.forClass(JsonNode.class);
        ArgumentCaptor<JsonNode> stored = ArgumentCaptor.forClass(JsonNode.class);
        verify(audit).auditClientToolInvocation(eq("downstream-1"), eq("corr-1"), eq("broker"), eq("place_order"),
                eq(Map.of("symbol", "ACME")), content.capture(), eq(true), stored.capture(), anyLong(), any(), eq(2));
        assertThat(content.getValue().isArray()).isTrue();
        assertThat(content.getValue().size()).isZero();
        assertThat(stored.getValue().get("status").asText()).isEqualTo("queued");
        verify(audit, never()).auditClientToolInvocationFailed(any(), any(), any(), any(), any(), any(), any(),
                anyLong(), any(), any());
        assertThat(mcp.callTool("corr-2", "broker", "place_order", args, LocalDateTime.now(), 3)).isEmpty();
    }

    @Test
    @DisplayName("an answer with blocks is returned as it came")
    void withBlocks() {
        McpSchema.CallToolResult original = new McpSchema.CallToolResult(
                List.of(new McpSchema.TextContent("ok")), false);
        when(client.callTool(any())).thenReturn(original);
        assertThat(mcp.callToolResult("corr-1", "broker", "quote", args, LocalDateTime.now(), 1)).isSameAs(original);
    }
}
