package com.ws.wsAgenticSecurityGateway.orchestration.adapter;

import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import com.ws.wsAgenticSecurityGateway.orchestration.model.Hop;
import com.ws.wsAgenticSecurityGateway.orchestration.model.RequestContext;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.McpSessionManager;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.service.McpClientService;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.session.ClientSession;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.session.SessionManager;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Whether an agent's session brings its own credentials for a tool server (intent-authZ piece 8 records it on a hold,
 * so piece 9 never runs an approved call with different credentials). Unknown counts as yes.
 */
class McpAdapterCallerCredentialsTest {

    private final Hop hop = new Hop(CapabilityType.TOOL, "t", Map.of(), null, RequestContext.empty());

    @Test
    @DisplayName("the same tokens applyCredentials would send count; none, or tokens it ignores, don't; can't tell = yes")
    void callerCredentials() {
        McpAdapter adapter = new McpAdapter(mock(McpClientService.class), mock(McpSessionManager.class));
        assertThat(adapter.carriesCallerCredentials(hop)).as("no session manager").isFalse();

        SessionManager sessions = mock(SessionManager.class);
        ClientSession session = mock(ClientSession.class);
        adapter.setSessionManager(sessions);
        when(sessions.getCurrentSession()).thenReturn(session);
        when(session.hasTokens()).thenReturn(true);
        when(session.getTokens()).thenReturn(Map.of("apiKey", "k"));
        assertThat(adapter.carriesCallerCredentials(hop)).isTrue();
        when(session.getTokens()).thenReturn(Map.of("other", "v"));
        assertThat(adapter.carriesCallerCredentials(hop)).as("a token it wouldn't send").isFalse();
        when(session.hasTokens()).thenReturn(false);
        assertThat(adapter.carriesCallerCredentials(hop)).isFalse();

        when(sessions.getCurrentSession()).thenThrow(new IllegalStateException("no request"));
        assertThat(adapter.carriesCallerCredentials(hop)).as("can't tell").isTrue();
    }
}
