package com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.health;

import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.HttpMcpTransport;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.LinkProblem;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.McpSession;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.McpSessionManager;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.ToolServerReconnector;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.ToolServerSessionLostException;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.repository.GatewayMcpServerSessionRepository;
import io.modelcontextprotocol.client.McpSyncClient;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * The regular check of the tool servers (engine plan section 19, Step 50). A server quiet for a whole interval gets the
 * protocol's own ping, never a tool call; one busy within the interval isn't pinged. Only a server that can't be reached,
 * doesn't answer in time, or forgot the gateway's session counts as not answering: an error answer means it is there.
 * A ping that doesn't answer never holds up the check, and no second ping is sent while one waits. A connection found
 * closed goes to the reconnector.
 */
class WsClientHealthCheckServiceTest {

    private final McpSessionManager sessions = mock(McpSessionManager.class);
    private final GatewayMcpServerSessionRepository records = mock(GatewayMcpServerSessionRepository.class);
    private final GatewayAuditService audit = mock(GatewayAuditService.class);
    private final ToolServerReconnector reconnector = mock(ToolServerReconnector.class);
    private final WsClientHealthProperties properties = new WsClientHealthProperties();
    private final McpSyncClient client = mock(McpSyncClient.class);
    private final HttpMcpTransport transport = mock(HttpMcpTransport.class);
    private final McpSession session = mock(McpSession.class);
    private final CountDownLatch pingMayAnswer = new CountDownLatch(1);
    private WsClientHealthCheckService health;

    @BeforeEach
    void setUp() {
        properties.setPingTimeoutSeconds(1);
        health = new WsClientHealthCheckService(sessions, records, audit, properties);
        health.setReconnector(reconnector);
        when(session.isActive()).thenReturn(true);
        when(session.getTransport()).thenReturn(transport);
        when(session.getClient()).thenReturn(client);
        when(session.getSessionId()).thenReturn("downstream-1");
        when(session.getWsTenantName()).thenReturn("amitdev.local");
        when(transport.isConnected()).thenReturn(true);
        when(transport.lastSuccessAt()).thenReturn(0L); // quiet since it connected
    }

    @AfterEach
    void tearDown() {
        pingMayAnswer.countDown();
        health.stop();
    }

    @Test
    @DisplayName("a quiet server that answers the ping is healthy, and nothing is recorded as failed")
    void quietServerAnswers() {
        health.checkServerHealth("broker", session);

        verify(client).ping();
        verify(records).updateHealthCheck("broker", "HEALTHY", 0);
        verify(audit, never()).auditClientHealthCheckFailed(anyString(), anyString(), anyInt(), anyString());
    }

    @Test
    @DisplayName("a server that answered within the interval isn't pinged")
    void busyServerIsNotPinged() {
        when(transport.lastSuccessAt()).thenReturn(System.currentTimeMillis());
        health.checkServerHealth("broker", session);
        verify(client, never()).ping();
        verify(records).updateHealthCheck("broker", "HEALTHY", 0);
    }

    @Test
    @DisplayName("a ping that doesn't answer in time fails the check without holding it, and isn't sent twice")
    void pingTimesOut() {
        doAnswer(inv -> {
            pingMayAnswer.await(30, TimeUnit.SECONDS);
            return null;
        }).when(client).ping();

        long started = System.nanoTime();
        health.checkServerHealth("broker", session);
        org.assertj.core.api.Assertions.assertThat(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started))
                .isLessThan(5_000L);
        verify(audit).auditClientHealthCheckFailed("downstream-1", "broker", 1,
                "The tool server didn't answer the gateway's ping in time");

        health.checkServerHealth("broker", session);
        verify(client, times(1)).ping();
        verify(audit).auditClientHealthCheckFailed("downstream-1", "broker", 2,
                "The tool server hasn't answered the gateway's last ping yet");
        verify(records).updateHealthCheck("broker", "UNHEALTHY", 2);
    }

    @Test
    @DisplayName("a server that forgot the gateway's session fails the check, and the closed connection goes to the "
            + "reconnector")
    void sessionLost() {
        doThrow(new RuntimeException("ping failed", new ToolServerSessionLostException("HTTP 404"))).when(client).ping();
        when(transport.isConnected()).thenReturn(true, false); // the connection reports the loss as the ping fails

        health.checkServerHealth("broker", session);

        verify(audit).auditClientHealthCheckFailed("downstream-1", "broker", 1, LinkProblem.SESSION_ENDED.words());
        verify(reconnector).foundClosed("amitdev.local", "broker");
    }

    @Test
    @DisplayName("an error answer to the ping (a server without ping, a refusal) means the server is there")
    void anErrorAnswerIsAnAnswer() {
        doThrow(new RuntimeException("HTTP 405: method not allowed")).when(client).ping();
        health.checkServerHealth("broker", session);
        verify(records).updateHealthCheck("broker", "HEALTHY", 0);
        verify(reconnector, never()).foundClosed(anyString(), anyString());
    }

    @Test
    @DisplayName("a server that can't be reached fails the check")
    void unreachable() {
        doThrow(new RuntimeException("send failed", new java.net.ConnectException("Connection refused")))
                .when(client).ping();
        health.checkServerHealth("broker", session);
        verify(audit).auditClientHealthCheckFailed("downstream-1", "broker", 1, LinkProblem.UNREACHABLE.words());
    }

    @Test
    @DisplayName("a connection found closed is handed to the reconnector, without a ping")
    void closedConnection() {
        when(transport.isConnected()).thenReturn(false);
        health.checkServerHealth("broker", session);
        verify(client, never()).ping();
        verify(reconnector).foundClosed("amitdev.local", "broker");
        verify(records).updateHealthCheck("broker", "UNHEALTHY", 1);
    }

    @Test
    @DisplayName("a server that answers again starts its count over")
    void recovery() {
        when(transport.isConnected()).thenReturn(false);
        health.checkServerHealth("broker", session);
        health.checkServerHealth("broker", session);
        when(transport.isConnected()).thenReturn(true);
        health.checkServerHealth("broker", session);
        when(transport.isConnected()).thenReturn(false);
        health.checkServerHealth("broker", session);
        verify(records, times(2)).updateHealthCheck("broker", "UNHEALTHY", 1);
        verify(records).updateHealthCheck("broker", "HEALTHY", 0);
    }

    @Test
    @DisplayName("with pings turned off, only the connection's own state is checked")
    void pingsOff() {
        properties.setPingWhenIdle(false);
        health.checkServerHealth("broker", session);
        verify(client, never()).ping();
        verify(records).updateHealthCheck(eq("broker"), eq("HEALTHY"), eq(0));
    }
}
