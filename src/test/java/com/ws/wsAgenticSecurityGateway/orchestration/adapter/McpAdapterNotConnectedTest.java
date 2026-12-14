package com.ws.wsAgenticSecurityGateway.orchestration.adapter;

import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.LinkProblem;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.McpSessionManager;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import com.ws.wsAgenticSecurityGateway.orchestration.model.Hop;
import com.ws.wsAgenticSecurityGateway.orchestration.model.RequestContext;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.ToolServerLink;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.ToolServerNotReachedException;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.ToolServerReconnector;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.service.McpClientService;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.net.ConnectException;
import java.time.Instant;
import java.time.LocalDateTime;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * A call to a tool server that isn't connected says why in plain words (engine plan section 19, Step 50): that the
 * gateway is reconnecting it by itself, so trying again in a moment works, or that it needs an administrator and why.
 */
class McpAdapterNotConnectedTest {

    private final ToolServerReconnector reconnector = mock(ToolServerReconnector.class);
    private final McpClientService mcp = mock(McpClientService.class);
    private final McpSessionManager sessions = mock(McpSessionManager.class);
    private final McpAdapter adapter = new McpAdapter(mcp, sessions);

    private static Hop hop() {
        Hop hop = new Hop(CapabilityType.TOOL, "broker_news_sentiment", Map.of(), null, RequestContext.empty());
        hop.resolve("broker", "news_sentiment");
        return hop;
    }

    private void unreachable() {
        when(mcp.callToolResult(any(), any(), any(), any(), any(), any())).thenThrow(new RuntimeException(
                new ToolServerNotReachedException(LinkProblem.UNREACHABLE, new ConnectException("Connection refused"))));
    }

    private static ToolServerLink link(String state, LinkProblem problem) {
        return new ToolServerLink(state, 1, Instant.now(), problem.words(), Instant.now(), null, null, null);
    }

    @Test
    @DisplayName("a server the gateway is reconnecting: try again in a moment")
    void reconnecting() {
        adapter.setReconnector(reconnector);
        when(reconnector.view("broker")).thenReturn(link(ToolServerLink.RECONNECTING, LinkProblem.SESSION_ENDED));
        assertThat(adapter.notConnectedReason("broker")).isEqualTo("Server 'broker' is not connected right now; the "
                + "gateway is reconnecting it by itself, try again in a moment");
    }

    @Test
    @DisplayName("a server that waits for an administrator says so, with what went wrong")
    void needsAnAdmin() {
        adapter.setReconnector(reconnector);
        when(reconnector.view("broker")).thenReturn(link(ToolServerLink.NEEDS_ATTENTION, LinkProblem.SIGN_IN_REFUSED));
        assertThat(adapter.notConnectedReason("broker")).isEqualTo("Server 'broker' is not connected and needs an "
                + "administrator: " + LinkProblem.SIGN_IN_REFUSED.words());
    }

    @Test
    @DisplayName("a call the server couldn't be reached for was never sent, and says so; with the gateway reconnecting "
            + "it, that trying again in a moment works (Step 50 live check)")
    void aServerThatCouldntBeReachedWasNotSent() {
        unreachable();
        assertThatThrownBy(() -> adapter.callTool(hop(), null, "corr-1", LocalDateTime.now(), 1))
                .isInstanceOf(NotSentException.class)
                .hasMessage("Nothing was sent to server 'broker': the tool server couldn't be reached");

        adapter.setReconnector(reconnector);
        when(reconnector.view("broker")).thenReturn(link(ToolServerLink.RECONNECTING, LinkProblem.UNREACHABLE));
        assertThatThrownBy(() -> adapter.callTool(hop(), null, "corr-1", LocalDateTime.now(), 1))
                .isInstanceOf(NotSentException.class)
                .hasMessage("Nothing was sent to server 'broker': the tool server couldn't be reached; the gateway is "
                        + "reconnecting it by itself, try again in a moment");

        when(sessions.isConnected("broker")).thenReturn(true);
        assertThatThrownBy(() -> adapter.callApprovedTool(hop(), null, "corr-1", LocalDateTime.now(), 1))
                .as("an approved call too").isInstanceOf(NotSentException.class);
    }

    @Test
    @DisplayName("any other failure may have run, so it goes on as it was")
    void otherFailuresMayHaveRun() {
        RuntimeException timedOut = new RuntimeException("read timed out");
        when(mcp.callToolResult(any(), any(), any(), any(), any(), any())).thenThrow(timedOut);
        assertThatThrownBy(() -> adapter.callTool(hop(), null, "corr-1", LocalDateTime.now(), 1)).isSameAs(timedOut);
    }

    @Test
    @DisplayName("otherwise, and without a reconnector, the answer stays as it was")
    void asBefore() {
        assertThat(adapter.notConnectedReason("broker")).isEqualTo("Server 'broker' is not connected");
        adapter.setReconnector(reconnector);
        when(reconnector.view("broker")).thenReturn(ToolServerLink.NONE);
        assertThat(adapter.notConnectedReason("broker")).isEqualTo("Server 'broker' is not connected");
    }
}
