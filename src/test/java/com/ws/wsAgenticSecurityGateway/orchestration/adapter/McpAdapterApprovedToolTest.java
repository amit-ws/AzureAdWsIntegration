package com.ws.wsAgenticSecurityGateway.orchestration.adapter;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityResult;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import com.ws.wsAgenticSecurityGateway.orchestration.model.Hop;
import com.ws.wsAgenticSecurityGateway.orchestration.model.RequestContext;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.McpSession;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.McpSessionManager;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.service.McpClientService;
import io.modelcontextprotocol.client.McpSyncClient;
import io.modelcontextprotocol.spec.McpSchema;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * An approved call through the MCP adapter (intent-authZ MVP, piece 9): the tool's own error ({@code isError}) is an ok
 * result marked as the tool's failure, carrying its text (M2 Stage 6), so an approval is never reported done when the
 * tool refused. {@code callTool} still returns the content.
 */
class McpAdapterApprovedToolTest {

    private final McpSessionManager sessions = mock(McpSessionManager.class);
    private final GatewayAuditService audit = mock(GatewayAuditService.class);
    private final McpSyncClient client = mock(McpSyncClient.class);
    private final McpSession session = mock(McpSession.class);
    private McpClientService mcp;
    private McpAdapter adapter;
    private Hop hop;
    private ObjectNode args;

    @BeforeEach
    void setUp() {
        mcp = new McpClientService(sessions, audit);
        adapter = new McpAdapter(mcp, sessions);
        when(sessions.isConnected("alphavantage")).thenReturn(true);
        when(sessions.getSession("alphavantage")).thenReturn(session);
        when(session.getClient()).thenReturn(client);
        when(session.getSessionId()).thenReturn("downstream-1");
        hop = new Hop(CapabilityType.TOOL, "alphavantage_GLOBAL_QUOTE", Map.of("symbol", "TSLA"), null,
                RequestContext.empty());
        hop.resolve("alphavantage", "GLOBAL_QUOTE");
        args = new ObjectMapper().createObjectNode().put("symbol", "TSLA");
    }

    private void answers(Boolean isError, String text) {
        when(client.callTool(any())).thenReturn(
                new McpSchema.CallToolResult(List.of(new McpSchema.TextContent(text)), isError));
    }

    @Test
    @DisplayName("the tool's own error is an ok result marked as its failure, carrying the tool's text (M2 Stage 6)")
    void toolErrorIsMarkedFailed() {
        answers(true, "Invalid API call. Please retry or visit the documentation.");
        CapabilityResult r = adapter.callApprovedTool(hop, args, "corr-1", LocalDateTime.now(), 3);
        assertThat(r.error()).isFalse();
        assertThat(r.downstreamFailed()).isTrue();
        assertThat(r.summary()).isEqualTo("Invalid API call. Please retry or visit the documentation.");
        assertThat(r.fullText()).isEqualTo("Invalid API call. Please retry or visit the documentation.");
    }

    @Test
    @DisplayName("a normal answer (isError false or absent) is the same ok result callTool gives")
    void okAnswer() {
        for (Boolean isError : new Boolean[]{false, null}) {
            answers(isError, "Global Quote: TSLA 251.10");
            CapabilityResult approved = adapter.callApprovedTool(hop, args, "corr-1", LocalDateTime.now(), 3);
            CapabilityResult normal = adapter.callTool(hop, args, "corr-2", LocalDateTime.now(), 4);
            assertThat(approved.error()).isFalse();
            assertThat(approved.fullText()).isEqualTo("Global Quote: TSLA 251.10").isEqualTo(normal.fullText());
            assertThat(approved.summary()).isEqualTo(normal.summary());
            assertThat(approved.itemCount()).isEqualTo(1).isEqualTo(normal.itemCount());
            assertThat(approved.itemTypes()).isEqualTo("TEXT");
        }
    }

    @Test
    @DisplayName("a server that isn't connected: NotSentException, and nothing is called")
    void notConnectedIsNotSent() {
        when(sessions.isConnected("alphavantage")).thenReturn(false);
        assertThatThrownBy(() -> adapter.callApprovedTool(hop, args, "corr-1", LocalDateTime.now(), 3))
                .isInstanceOf(NotSentException.class);
        verify(client, never()).callTool(any());
    }

    @Test
    @DisplayName("callTool returns the content; one audit with the blocks as written, the tool's error flag and no "
            + "structured part; a failure audits and "
            + "rethrows")
    void callToolUnchanged() {
        McpSchema.TextContent text = new McpSchema.TextContent("Global Quote");
        when(client.callTool(any())).thenReturn(new McpSchema.CallToolResult(List.of(text), true));
        List<McpSchema.Content> content = mcp.callTool("corr-1", "alphavantage", "GLOBAL_QUOTE", args,
                LocalDateTime.now(), 3);
        assertThat(content).containsExactly(text);
        verify(audit).auditClientToolInvocation(eq("downstream-1"), eq("corr-1"), eq("alphavantage"),
                eq("GLOBAL_QUOTE"), eq(Map.of("symbol", "TSLA")),
                eq(new ObjectMapper().valueToTree(List.of(Map.of("type", "text", "text", "Global Quote")))), eq(true),
                isNull(), anyLong(), any(), eq(3));

        RuntimeException boom = new RuntimeException("read timed out");
        when(client.callTool(any())).thenThrow(boom);
        assertThatThrownBy(() -> mcp.callTool("corr-2", "alphavantage", "GLOBAL_QUOTE", args, LocalDateTime.now(), 4))
                .isSameAs(boom);
        verify(audit).auditClientToolInvocationFailed(eq("downstream-1"), eq("corr-2"), eq("alphavantage"),
                eq("GLOBAL_QUOTE"), eq(Map.of("symbol", "TSLA")), eq("read timed out"),
                eq(GatewayErrorCode.INTERNAL_ERROR), anyLong(), any(), eq(4));
    }
}
