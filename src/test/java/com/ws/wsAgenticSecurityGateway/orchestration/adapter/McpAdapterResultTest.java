package com.ws.wsAgenticSecurityGateway.orchestration.adapter;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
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
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * A tool's whole answer through the MCP adapter (M2 Stage 6): the blocks, the structured part and the tool's own error
 * flag reach the spine; the egress text reads all of them; a tool that returns no blocks works.
 */
class McpAdapterResultTest {

    private final McpSessionManager sessions = mock(McpSessionManager.class);
    private final McpSyncClient client = mock(McpSyncClient.class);
    private final McpSession session = mock(McpSession.class);
    private McpAdapter adapter;
    private Hop hop;
    private ObjectNode args;

    @BeforeEach
    void setUp() {
        adapter = new McpAdapter(new McpClientService(sessions, mock(GatewayAuditService.class)), sessions);
        when(sessions.isConnected("broker")).thenReturn(true);
        when(sessions.getSession("broker")).thenReturn(session);
        when(session.getClient()).thenReturn(client);
        when(session.getSessionId()).thenReturn("downstream-1");
        hop = new Hop(CapabilityType.TOOL, "broker_quote", Map.of("symbol", "ACME"), null, RequestContext.empty());
        hop.resolve("broker", "quote");
        args = new ObjectMapper().createObjectNode().put("symbol", "ACME");
    }

    private CapabilityResult call(McpSchema.CallToolResult answer) {
        when(client.callTool(any())).thenReturn(answer);
        return adapter.callTool(hop, args, "corr-1", LocalDateTime.now(), 1);
    }

    @Test
    @DisplayName("blocks, structured part and text: the payload is the blocks, the structured part rides along")
    void wholeAnswer() {
        McpSchema.ResourceLink link = McpSchema.ResourceLink.builder().name("chart").uri("https://x/chart").build();
        List<McpSchema.Content> content = List.of(new McpSchema.TextContent("Quote ready"), link);
        Map<String, Object> structured = Map.of("price", 101.5);
        CapabilityResult r = call(new McpSchema.CallToolResult(content, false, structured, null));

        assertThat(r.error()).isFalse();
        assertThat(r.downstreamFailed()).isFalse();
        assertThat(r.payload()).isEqualTo(content);
        assertThat(r.structured()).isEqualTo(structured);
        assertThat(r.summary()).isEqualTo("Quote ready");
        assertThat(r.fullText()).isEqualTo("Quote ready\nchart https://x/chart\n{\"price\":101.5}");
        assertThat(r.itemCount()).isEqualTo(2);
        assertThat(r.itemTypes()).isEqualTo("TEXT,RESOURCE_LINK");
    }

    @Test
    @DisplayName("the tool's own error: an ok result marked as its failure, with its text for the egress check")
    void toolError() {
        CapabilityResult r = call(new McpSchema.CallToolResult(
                List.of(new McpSchema.TextContent("Rejected: market closed")), true));
        assertThat(r.error()).isFalse();
        assertThat(r.downstreamFailed()).isTrue();
        assertThat(r.fullText()).isEqualTo("Rejected: market closed");
        assertThat(r.structured()).isNull();
    }

    @Test
    @DisplayName("a structured-only answer has an empty block list and the structured text")
    void structuredOnly() {
        CapabilityResult r = call(new McpSchema.CallToolResult(null, null, Map.of("echo", "hi"), null));
        assertThat(r.payload()).isEqualTo(List.of());
        assertThat(r.itemCount()).isZero();
        assertThat(r.summary()).isEmpty();
        assertThat(r.fullText()).isEqualTo("{\"echo\":\"hi\"}");
        assertThat(r.structured()).containsEntry("echo", "hi");
    }
}
