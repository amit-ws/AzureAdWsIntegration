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

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * The tool client tells its observer of every answer that arrives, with the tool as the session lists it (engine M2,
 * design 5.9), and nothing the observer does changes what the caller gets.
 */
class McpClientServiceObserverTest {

    private final McpSessionManager sessions = mock(McpSessionManager.class);
    private final GatewayAuditService audit = mock(GatewayAuditService.class);
    private final McpSyncClient client = mock(McpSyncClient.class);
    private final McpSession session = mock(McpSession.class);
    private final ToolResultObserver observer = mock(ToolResultObserver.class);
    private final McpSchema.Tool echo = new McpSchema.Tool("echo", null, "Echoes.", null,
            Map.of("type", "object"), null, null);
    private McpClientService mcp;
    private JsonNode args;

    @BeforeEach
    void setUp() {
        mcp = new McpClientService(sessions, audit);
        when(sessions.getSession("broker")).thenReturn(session);
        when(session.getClient()).thenReturn(client);
        when(session.getSessionId()).thenReturn("downstream-1");
        when(session.getWsTenantName()).thenReturn("tenant-a");
        when(session.getServerName()).thenReturn("broker");
        when(session.getTools()).thenReturn(List.of(echo));
        args = new ObjectMapper().createObjectNode().put("text", "hi");
    }

    @Test
    @DisplayName("an answer that arrives is passed on with the tenant, server and listed tool")
    void told() {
        McpSchema.CallToolResult answer = new McpSchema.CallToolResult(List.of(new McpSchema.TextContent("hi")),
                false, Map.of("echo", "hi"));
        when(client.callTool(any())).thenReturn(answer);
        mcp.setToolResultObserver(observer);

        assertThat(mcp.callToolResult("c1", "broker", "echo", args, LocalDateTime.now(), 1)).isSameAs(answer);
        verify(observer).toolAnswered("tenant-a", "broker", echo, answer);
    }

    @Test
    @DisplayName("a tool the session doesn't list is passed on as unknown; of two under one name, the last counts")
    void listedTool() {
        McpSchema.Tool later = new McpSchema.Tool("echo", null, "Echoes again.", null, Map.of("type", "object"),
                null, null);
        List<McpSchema.Tool> twice = new ArrayList<>();
        twice.add(echo);
        twice.add(null);
        twice.add(later);
        when(session.getTools()).thenReturn(twice);
        assertThat(McpClientService.listed(session, "echo")).isSameAs(later);
        assertThat(McpClientService.listed(session, "other")).isNull();
        assertThat(McpClientService.listed(session, null)).isNull();
        when(session.getTools()).thenReturn(null);
        assertThat(McpClientService.listed(session, "echo")).isNull();
    }

    @Test
    @DisplayName("a call that throws is never passed on")
    void thrownNotTold() {
        when(client.callTool(any())).thenThrow(new IllegalStateException("transport down"));
        mcp.setToolResultObserver(observer);
        assertThatThrownBy(() -> mcp.callToolResult("c1", "broker", "echo", args, LocalDateTime.now(), 1))
                .isInstanceOf(IllegalStateException.class);
        verifyNoInteractions(observer);
    }

    @Test
    @DisplayName("an observer that fails changes nothing for the caller")
    void observerFailure() {
        McpSchema.CallToolResult answer = new McpSchema.CallToolResult(List.of(new McpSchema.TextContent("hi")),
                false);
        when(client.callTool(any())).thenReturn(answer);
        doThrow(new IllegalStateException("observer broke")).when(observer).toolAnswered(any(), any(), any(), any());
        mcp.setToolResultObserver(observer);
        assertThat(mcp.callToolResult("c1", "broker", "echo", args, LocalDateTime.now(), 1)).isSameAs(answer);
    }

    @Test
    @DisplayName("with no observer set, or one set back to none, answers are returned as before")
    void none() {
        McpSchema.CallToolResult answer = new McpSchema.CallToolResult(List.of(new McpSchema.TextContent("hi")),
                false);
        when(client.callTool(any())).thenReturn(answer);
        assertThat(mcp.callToolResult("c1", "broker", "echo", args, LocalDateTime.now(), 1)).isSameAs(answer);
        mcp.setToolResultObserver(observer);
        mcp.setToolResultObserver(null);
        assertThat(mcp.callToolResult("c2", "broker", "echo", args, LocalDateTime.now(), 2)).isSameAs(answer);
        verifyNoInteractions(observer);
    }
}
