package com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.McpSession;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.McpSessionManager;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.SessionMissingException;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.ToolServerReconnector;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.ToolServerSessionLostException;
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
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * A call whose tool server forgot the gateway's session is sent once more on a new session (engine plan section 19,
 * Step 50). By the MCP specification such a server runs nothing and answers 404, so sending again can't run the call
 * twice. Only that refusal is retried, only once, and the call's record names the session the answer came from.
 */
class McpClientServiceSessionRenewTest {

    private final McpSessionManager sessions = mock(McpSessionManager.class);
    private final GatewayAuditService audit = mock(GatewayAuditService.class);
    private final ToolServerReconnector reconnector = mock(ToolServerReconnector.class);
    private final McpSyncClient oldClient = mock(McpSyncClient.class);
    private final McpSyncClient newClient = mock(McpSyncClient.class);
    private final McpSession oldSession = mock(McpSession.class);
    private final McpSession newSession = mock(McpSession.class);
    private final McpSchema.CallToolResult answer =
            new McpSchema.CallToolResult(List.of(new McpSchema.TextContent("42")), false, null);
    private McpClientService mcp;
    private JsonNode args;

    /** As the MCP library hands back the transport's refusal: wrapped. */
    private static RuntimeException sessionLost() {
        return new RuntimeException("request failed", new ToolServerSessionLostException(
                "HTTP 404: the tool server no longer knows this session"));
    }

    @BeforeEach
    void setUp() {
        mcp = new McpClientService(sessions, audit);
        mcp.setReconnector(reconnector);
        when(sessions.getSession("broker")).thenReturn(oldSession);
        when(oldSession.getClient()).thenReturn(oldClient);
        when(oldSession.getSessionId()).thenReturn("downstream-old");
        when(newSession.getClient()).thenReturn(newClient);
        when(newSession.getSessionId()).thenReturn("downstream-new");
        when(reconnector.renewNow("broker", oldSession)).thenReturn(newSession);
        args = new ObjectMapper().createObjectNode().put("symbol", "IBM");
    }

    private McpSchema.CallToolResult call() {
        return mcp.callToolResult("c1", "broker", "GLOBAL_QUOTE", args, LocalDateTime.now(), 1);
    }

    @Test
    @DisplayName("a call the server refused for a forgotten session is sent once more on the new session")
    void sentOnceMoreOnTheNewSession() {
        when(oldClient.callTool(any())).thenThrow(sessionLost());
        when(newClient.callTool(any())).thenReturn(answer);

        assertThat(call()).isSameAs(answer);
        verify(oldClient, times(1)).callTool(any());
        verify(newClient, times(1)).callTool(any());
        verify(audit).auditClientToolInvocation(eq("downstream-new"), eq("c1"), eq("broker"), eq("GLOBAL_QUOTE"),
                any(), any(), eq(false), any(), anyLong(), any(), eq(1));
    }

    @Test
    @DisplayName("a second refusal on the new session isn't sent a third time")
    void neverAThirdTime() {
        when(oldClient.callTool(any())).thenThrow(sessionLost());
        when(newClient.callTool(any())).thenThrow(sessionLost());

        assertThatThrownBy(this::call).isInstanceOf(RuntimeException.class);
        verify(newClient, times(1)).callTool(any());
        verify(reconnector, times(1)).renewNow(anyString(), any());
    }

    @Test
    @DisplayName("no new session in time: the call is answered as not sent, and recorded on the session it tried")
    void notSent() {
        when(oldClient.callTool(any())).thenThrow(sessionLost());
        when(reconnector.renewNow("broker", oldSession)).thenThrow(new SessionMissingException("not sent"));

        assertThatThrownBy(this::call).isInstanceOf(SessionMissingException.class);
        verify(audit).auditClientToolInvocationFailed(eq("downstream-old"), eq("c1"), eq("broker"), eq("GLOBAL_QUOTE"),
                any(), eq("not sent"), any(), anyLong(), any(), eq(1));
    }

    @Test
    @DisplayName("any other failure (a tool error, a timeout) is never sent again")
    void otherFailuresAreNotRetried() {
        when(oldClient.callTool(any())).thenThrow(new RuntimeException("HTTP 500: rate limited"));

        assertThatThrownBy(this::call).hasMessageContaining("rate limited");
        verify(reconnector, never()).renewNow(anyString(), any());
        verify(oldClient, times(1)).callTool(any());
    }

    @Test
    @DisplayName("listing, prompts and resources get the same one retry")
    void listsToo() {
        when(oldSession.getTools()).thenReturn(null); // not listed yet, so it is fetched
        when(oldClient.listTools()).thenThrow(sessionLost());
        when(newClient.listTools()).thenReturn(new McpSchema.ListToolsResult(List.of(), null));
        when(oldClient.getPrompt(any())).thenThrow(sessionLost());
        when(newClient.getPrompt(any())).thenReturn(new McpSchema.GetPromptResult("p", List.of()));

        mcp.listTools("broker");
        mcp.getPrompt("broker", "summary", Map.of());

        verify(newClient).listTools();
        verify(newClient).getPrompt(any());
        verify(reconnector, times(2)).renewNow("broker", oldSession);
    }

    @Test
    @DisplayName("without a reconnector, a refusal fails as before")
    void withoutAReconnector() {
        McpClientService plain = new McpClientService(sessions, audit);
        when(oldClient.callTool(any())).thenThrow(sessionLost());

        assertThatThrownBy(() -> plain.callToolResult("c1", "broker", "GLOBAL_QUOTE", args, null, null))
                .isInstanceOf(RuntimeException.class);
        verify(newClient, never()).callTool(any());
        verify(audit, never()).auditClientToolInvocation(any(), any(), any(), any(), any(), any(), eq(false), any(),
                anyLong(), isNull(), isNull());
    }
}
