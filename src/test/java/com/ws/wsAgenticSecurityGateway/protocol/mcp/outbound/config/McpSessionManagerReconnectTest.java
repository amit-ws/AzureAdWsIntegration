package com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config;

import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.CapabilityRegistryChangedEvent;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.CapabilitySyncEvent;
import com.ws.wsAgenticSecurityGateway.common.crypto.KnownSecrets;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.capability.service.McpCapabilityRegistrar;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.repository.GatewayMcpServerSessionRepository;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.repository.GatewayServerConfigRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.InOrder;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * How the session manager connects a tool server again (engine plan section 19, Step 50). The gateway's own reconnect
 * keeps the lost session listed until the new one is ready, then replaces it (its record is closed, the registry and
 * the change history name it a reconnect); it leaves a working session alone. An admin's connect closes the old
 * session first. Each server has its own lock, so one server's connect never waits on another's. A loss, a connect,
 * a failed connect and an admin's disconnect are each told to the reconnector.
 */
class McpSessionManagerReconnectTest {

    private static final String URL = "http://localhost:11010/mcp/";

    private final GatewayAuditService audit = mock(GatewayAuditService.class);
    private final GatewayMcpServerSessionRepository records = mock(GatewayMcpServerSessionRepository.class);
    private final ApplicationEventPublisher events = mock(ApplicationEventPublisher.class);
    private final McpSessionManager manager = new McpSessionManager(audit, mock(McpCapabilityRegistrar.class),
            records, events, mock(GatewayServerConfigRepository.class));

    @AfterEach
    void forget() {
        KnownSecrets.forgetAllForTests();
    }

    private static McpServerConfig config() {
        McpServerConfig config = new McpServerConfig();
        config.setUrl(URL);
        config.setHeaders(Map.of());
        return config;
    }

    private List<Object> published() {
        ArgumentCaptor<Object> all = ArgumentCaptor.forClass(Object.class);
        verify(events, atLeastOnce()).publishEvent(all.capture());
        return all.getAllValues();
    }

    private List<ToolServerLinkEvent> linkEvents() {
        return published().stream().filter(ToolServerLinkEvent.class::isInstance).map(ToolServerLinkEvent.class::cast)
                .toList();
    }

    private static void markConnected(McpSession session, boolean up) {
        ((AtomicBoolean) ReflectionTestUtils.getField(session.getTransport(), "connected")).set(up);
    }

    @Test
    @DisplayName("the gateway's own reconnect replaces the lost session once the new one is ready, as a reconnect")
    void automaticReplacesTheLostSession() throws Exception {
        try (StubbedMcpClient server = new StubbedMcpClient(List.of(StubbedMcpClient.tool("GET_QUOTE", Map.of())))) {
            manager.connect("broker", config(), "amitdev.local");
            McpSession lost = manager.findSession("broker").orElseThrow();

            manager.connect("broker", config(), "amitdev.local", McpSessionManager.ConnectKind.AUTOMATIC);

            McpSession now = manager.findSession("broker").orElseThrow();
            assertThat(now).isNotSameAs(lost);
            assertThat((Boolean) ReflectionTestUtils.getField(lost.getTransport(), "closed"))
                    .as("the lost session is closed").isTrue();
        }
        InOrder order = inOrder(records);
        order.verify(records).markDisconnected("broker"); // the lost session's record
        order.verify(records).save(any());
        verify(audit, never()).auditClientSessionDisconnected(any(), any());
        assertThat(published()).anyMatch(e -> e instanceof CapabilityRegistryChangedEvent c
                && "SERVER_RECONNECTED".equals(c.getReason()));
        assertThat(published()).anyMatch(e -> e instanceof CapabilitySyncEvent s
                && s.trigger() == CapabilitySyncEvent.Trigger.RECONNECT);
        assertThat(linkEvents()).extracting(ToolServerLinkEvent::kind, ToolServerLinkEvent::how)
                .containsExactly(
                        org.assertj.core.groups.Tuple.tuple(ToolServerLinkEvent.Kind.UP,
                                McpSessionManager.ConnectKind.REQUESTED),
                        org.assertj.core.groups.Tuple.tuple(ToolServerLinkEvent.Kind.UP,
                                McpSessionManager.ConnectKind.AUTOMATIC));
    }

    @Test
    @DisplayName("the gateway's own reconnect leaves a working session alone")
    void automaticLeavesAWorkingSession() throws Exception {
        try (StubbedMcpClient server = new StubbedMcpClient(List.of())) {
            manager.connect("broker", config(), "amitdev.local");
            McpSession working = manager.findSession("broker").orElseThrow();
            markConnected(working, true);

            manager.connect("broker", config(), "amitdev.local", McpSessionManager.ConnectKind.AUTOMATIC);

            assertThat(manager.findSession("broker").orElseThrow()).isSameAs(working);
            verify(server.spec, times(1)).build();
        }
    }

    @Test
    @DisplayName("an admin's connect closes the old session first, without telling the reconnector it was released")
    void requestedClosesFirst() throws Exception {
        try (StubbedMcpClient server = new StubbedMcpClient(List.of())) {
            manager.connect("broker", config(), "amitdev.local");
            manager.connect("broker", config(), "amitdev.local");
        }
        // Build order step 56: written in the background, never while the server's lock waits on the records table.
        verify(audit).auditClientSessionDisconnected(any(), any());
        verify(audit, never()).auditClientSessionDisconnectedSync(any(), any());
        assertThat(linkEvents()).extracting(ToolServerLinkEvent::kind)
                .containsExactly(ToolServerLinkEvent.Kind.UP, ToolServerLinkEvent.Kind.UP);
    }

    @Test
    @DisplayName("a lost connection is recorded and told to the reconnector, once; an admin's disconnect is a release")
    void lossAndRelease() throws Exception {
        try (StubbedMcpClient server = new StubbedMcpClient(List.of())) {
            manager.connect("broker", config(), "amitdev.local");
        }
        McpSession session = manager.findSession("broker").orElseThrow();
        markConnected(session, true);
        ReflectionTestUtils.invokeMethod(session.getTransport(), "lose", LinkProblem.SESSION_ENDED);
        ReflectionTestUtils.invokeMethod(session.getTransport(), "lose", LinkProblem.SESSION_ENDED);

        verify(audit, times(1)).auditClientSessionLost(session.getSessionId(), "broker",
                LinkProblem.SESSION_ENDED.words());
        verify(records, times(1)).markDisconnected("broker"); // its record says so at once (Step 50 live check)
        manager.disconnect("broker");
        assertThat(linkEvents()).extracting(ToolServerLinkEvent::kind).containsExactly(ToolServerLinkEvent.Kind.UP,
                ToolServerLinkEvent.Kind.LOST, ToolServerLinkEvent.Kind.RELEASED);
        assertThat(linkEvents().get(1).problem()).isEqualTo(LinkProblem.SESSION_ENDED);
        assertThat(linkEvents().get(1).tenant()).isEqualTo("amitdev.local");
    }

    @Test
    @DisplayName("a failed admin connect is told to the reconnector with what went wrong; the gateway's own isn't")
    void failedConnects() throws Exception {
        try (StubbedMcpClient server = new StubbedMcpClient(List.of())) {
            when(server.client.initialize()).thenThrow(new RuntimeException("send failed",
                    new java.net.ConnectException("Connection refused")));
            assertThatThrownBy(() -> manager.connect("broker", config(), "amitdev.local"))
                    .isInstanceOf(RuntimeException.class);
            assertThatThrownBy(() -> manager.connect("broker", config(), "amitdev.local",
                    McpSessionManager.ConnectKind.AUTOMATIC)).isInstanceOf(RuntimeException.class);
            verify(server.client, times(2)).close(); // nothing half-built is left behind
        }
        assertThat(linkEvents()).hasSize(1);
        assertThat(linkEvents().get(0).kind()).isEqualTo(ToolServerLinkEvent.Kind.CONNECT_FAILED);
        assertThat(linkEvents().get(0).problem()).isEqualTo(LinkProblem.UNREACHABLE);
        assertThat(manager.findSession("broker")).isEmpty();
    }

    @Test
    @DisplayName("settings that aren't valid fail as such, so the reconnector waits for an admin")
    void invalidSettings() {
        McpServerConfig bad = new McpServerConfig();
        bad.setHeaders(Map.of());
        assertThatThrownBy(() -> manager.connect("broker", bad, "amitdev.local"))
                .isInstanceOf(ToolServerSettingsInvalidException.class);
        assertThat(linkEvents()).singleElement().satisfies(e -> {
            assertThat(e.kind()).isEqualTo(ToolServerLinkEvent.Kind.CONNECT_FAILED);
            assertThat(e.problem()).isEqualTo(LinkProblem.INVALID_SETTINGS);
        });
    }

    @Test
    @DisplayName("each server has its own lock: one server held doesn't hold another's connect")
    void perServerLocks() throws Exception {
        CountDownLatch held = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        AtomicReference<Throwable> failure = new AtomicReference<>();
        Thread holder = new Thread(() -> {
            try {
                manager.underServerLock("broker", () -> {
                    held.countDown();
                    try {
                        release.await(10, TimeUnit.SECONDS);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                });
            } catch (Throwable t) {
                failure.set(t);
            }
        });
        holder.start();
        assertThat(held.await(5, TimeUnit.SECONDS)).isTrue();
        try (StubbedMcpClient server = new StubbedMcpClient(List.of())) {
            manager.connect("alpha", config(), "amitdev.local"); // not held up by broker's lock
        }
        assertThat(manager.findSession("alpha")).isPresent();
        assertThat(manager.tryLockServer("broker", 100)).as("broker's lock is still held").isFalse();
        release.countDown();
        holder.join(5_000);
        assertThat(manager.tryLockServer("broker", 1_000)).isTrue();
        manager.unlockServer("broker");
        assertThat(failure.get()).isNull();
    }
}
