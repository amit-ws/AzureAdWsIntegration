package com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config;

import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.health.WsClientHealthProperties;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * The gateway keeps every tool server that should be connected, connected (engine plan section 19, Step 50): it tries a
 * lost server again by itself, at once when the server forgot the session, otherwise after a wait that doubles after
 * each failure with equal jitter up to a most; it stops for an admin only when trying again can't help; an admin's
 * disconnect stops it and an admin's connect replaces it. Tries are run by hand here, so nothing waits on a clock.
 */
class ToolServerReconnectorTest {

    /** Keeps each planned try with its delay; the test runs them. */
    private static final class HandPlanner implements ToolServerReconnector.Planner {
        final List<Long> delays = new ArrayList<>();
        final List<Runnable> tasks = new ArrayList<>();
        final List<CompletableFuture<Void>> futures = new ArrayList<>();

        @Override
        public Future<?> plan(Runnable task, long delayMillis) {
            delays.add(delayMillis);
            tasks.add(task);
            CompletableFuture<Void> f = new CompletableFuture<>();
            futures.add(f);
            return f;
        }

        /** Runs the last planned try, unless it was cancelled. */
        void runLast() {
            int i = tasks.size() - 1;
            if (!futures.get(i).isCancelled()) {
                tasks.get(i).run();
            }
        }

        boolean lastCancelled() {
            return futures.get(futures.size() - 1).isCancelled();
        }
    }

    /** Answers each try as the test says: connected, failed, or no longer wanted. */
    private final class FakeConnector implements ToolServerConnector {
        final List<String> tries = new ArrayList<>();
        Exception failWith;
        boolean wanted = true;

        @Override
        public boolean reconnect(String tenant, String serverName) throws Exception {
            tries.add(tenant + "/" + serverName);
            if (failWith != null) {
                throw failWith;
            }
            if (wanted) {
                // The manager publishes UP after an automatic connect.
                session.set(fresh);
                reconnector.onLinkEvent(ToolServerLinkEvent.up(serverName, tenant,
                        McpSessionManager.ConnectKind.AUTOMATIC));
            }
            return wanted;
        }
    }

    private final McpSessionManager sessions = mock(McpSessionManager.class);
    private final GatewayAuditService audit = mock(GatewayAuditService.class);
    private final WsClientHealthProperties properties = new WsClientHealthProperties();
    private final HandPlanner planner = new HandPlanner();
    private final FakeConnector connector = new FakeConnector();
    private final Clock clock = Clock.fixed(Instant.parse("2026-12-15T08:00:00Z"), ZoneOffset.UTC);
    private double random = 1.0;
    private final AtomicReference<McpSession> session = new AtomicReference<>();
    private final McpSession broken = sessionWith(false);
    private final McpSession fresh = sessionWith(true);
    private ToolServerReconnector reconnector;

    private static McpSession sessionWith(boolean connected) {
        HttpMcpTransport transport = mock(HttpMcpTransport.class);
        when(transport.isConnected()).thenReturn(connected);
        return new McpSession("broker", null, transport, "amitdev.local");
    }

    @BeforeEach
    void setUp() throws Exception {
        reconnector = new ToolServerReconnector(sessions, () -> connector, properties, audit, clock, planner,
                () -> random);
        session.set(broken);
        when(sessions.findSession("broker")).thenAnswer(inv -> Optional.ofNullable(session.get()));
        when(sessions.tryLockServer(eq("broker"), anyLong())).thenReturn(true);
        when(sessions.isConnected("broker")).thenAnswer(inv -> session.get() == fresh);
    }

    private void lose(LinkProblem problem) {
        reconnector.onLinkEvent(ToolServerLinkEvent.lost("broker", "amitdev.local", problem));
    }

    @Test
    @DisplayName("a server that forgot the session is tried at once, and the reconnect is recorded as automatic")
    void sessionEndedIsTriedAtOnce() {
        lose(LinkProblem.SESSION_ENDED);
        assertThat(planner.delays).containsExactly(0L);
        assertThat(reconnector.view("broker").state()).isEqualTo(ToolServerLink.RECONNECTING);

        planner.runLast();

        assertThat(connector.tries).containsExactly("amitdev.local/broker");
        assertThat(reconnector.isWatching("broker")).isFalse();
        ToolServerLink view = reconnector.view("broker");
        assertThat(view.state()).isNull();
        assertThat(view.lastReconnectBy()).isEqualTo(ToolServerLink.BY_GATEWAY);
        assertThat(view.lastReconnectTries()).isEqualTo(1);
        assertThat(view.lastReconnectAt()).isEqualTo(clock.instant());
        verify(audit).auditClientSessionReconnected(fresh.getSessionId(), "broker", 1, 0L);
    }

    @Test
    @DisplayName("an unreachable server waits, and the wait doubles after each failure, half fixed and half random")
    void waitsDoubleWithEqualJitter() {
        connector.failWith = new RuntimeException("refused", new java.net.ConnectException("Connection refused"));
        lose(LinkProblem.UNREACHABLE);
        assertThat(planner.delays).containsExactly(2000L);

        random = 1.0;
        planner.runLast(); // fails once: base 2 s
        random = 0.0;
        planner.runLast(); // fails twice: base 4 s, the lowest is half
        random = 1.0;
        planner.runLast(); // fails three times: base 8 s
        assertThat(planner.delays).containsExactly(2000L, 2000L, 2000L, 8000L);

        ToolServerLink view = reconnector.view("broker");
        assertThat(view.state()).isEqualTo(ToolServerLink.RECONNECTING);
        assertThat(view.failedTries()).isEqualTo(3);
        assertThat(view.problem()).isEqualTo(LinkProblem.UNREACHABLE.words());
        assertThat(view.nextTryAt()).isEqualTo(clock.instant().plusMillis(8000));
    }

    @Test
    @DisplayName("the wait never passes the most, however many tries failed")
    void waitIsCapped() {
        random = 1.0;
        assertThat(reconnector.backoffMillis(1)).isEqualTo(2_000);
        assertThat(reconnector.backoffMillis(9)).isEqualTo(300_000);
        assertThat(reconnector.backoffMillis(500)).isEqualTo(300_000);
        random = 0.0;
        assertThat(reconnector.backoffMillis(500)).isEqualTo(150_000);
    }

    @Test
    @DisplayName("a refused sign-in waits for an admin: no more tries are planned")
    void refusedSignInNeedsAnAdmin() {
        connector.failWith = new RuntimeException("HTTP 401: unauthorized");
        lose(LinkProblem.UNREACHABLE);
        planner.runLast();

        assertThat(planner.delays).hasSize(1);
        ToolServerLink view = reconnector.view("broker");
        assertThat(view.state()).isEqualTo(ToolServerLink.NEEDS_ATTENTION);
        assertThat(view.problem()).isEqualTo(LinkProblem.SIGN_IN_REFUSED.words());
    }

    @Test
    @DisplayName("settings that aren't valid wait for an admin, from the first report")
    void invalidSettingsNeedAnAdmin() {
        reconnector.onLinkEvent(ToolServerLinkEvent.connectFailed("broker", "amitdev.local",
                LinkProblem.INVALID_SETTINGS, McpSessionManager.ConnectKind.REQUESTED));
        assertThat(planner.delays).isEmpty();
        assertThat(reconnector.view("broker").state()).isEqualTo(ToolServerLink.NEEDS_ATTENTION);

        connector.failWith = new ToolServerSettingsInvalidException("Invalid configuration for server 'broker': x",
                new IllegalArgumentException("x"));
        lose(LinkProblem.UNREACHABLE);
        planner.runLast();
        assertThat(reconnector.view("broker").state()).isEqualTo(ToolServerLink.NEEDS_ATTENTION);
    }

    @Test
    @DisplayName("an admin's disconnect stops the tries, and a try that was planned does nothing")
    void releaseStopsTheTries() {
        lose(LinkProblem.UNREACHABLE);
        reconnector.onLinkEvent(ToolServerLinkEvent.released("broker"));

        assertThat(planner.lastCancelled()).isTrue();
        planner.tasks.get(0).run(); // even if it ran anyway
        assertThat(connector.tries).isEmpty();
        assertThat(reconnector.isWatching("broker")).isFalse();
        assertThat(reconnector.view("broker")).isEqualTo(ToolServerLink.NONE);
    }

    @Test
    @DisplayName("a server removed or disabled since it was lost is no longer tried")
    void noLongerWanted() {
        connector.wanted = false;
        lose(LinkProblem.UNREACHABLE);
        planner.runLast();
        assertThat(connector.tries).hasSize(1);
        assertThat(planner.delays).hasSize(1);
        assertThat(reconnector.isWatching("broker")).isFalse();
    }

    @Test
    @DisplayName("an admin's connect ends the tries and is recorded as the admin's")
    void adminConnectReplacesTheTries() {
        lose(LinkProblem.UNREACHABLE);
        reconnector.onLinkEvent(ToolServerLinkEvent.up("broker", "amitdev.local",
                McpSessionManager.ConnectKind.REQUESTED));

        assertThat(planner.lastCancelled()).isTrue();
        ToolServerLink view = reconnector.view("broker");
        assertThat(view.lastReconnectBy()).isEqualTo(ToolServerLink.BY_ADMIN);
        assertThat(view.lastReconnectTries()).isNull();
        verify(audit, never()).auditClientSessionReconnected(org.mockito.ArgumentMatchers.any(), anyString(),
                org.mockito.ArgumentMatchers.anyInt(), anyLong());
    }

    @Test
    @DisplayName("two reports of the same loss plan one try, never two chains")
    void oneChainPerServer() {
        lose(LinkProblem.UNREACHABLE);
        lose(LinkProblem.TIMED_OUT);
        assertThat(planner.delays).hasSize(1);
        assertThat(reconnector.view("broker").problem()).isEqualTo(LinkProblem.TIMED_OUT.words());
    }

    @Test
    @DisplayName("with a most set, the server waits for an admin after that many failed tries")
    void mostTries() {
        properties.setMaxReconnectAttempts(2);
        connector.failWith = new RuntimeException("timed out");
        lose(LinkProblem.UNREACHABLE);
        planner.runLast();
        planner.runLast();
        assertThat(reconnector.view("broker").state()).isEqualTo(ToolServerLink.NEEDS_ATTENTION);
        assertThat(planner.delays).hasSize(2);
    }

    @Test
    @DisplayName("with reconnecting turned off, a lost server waits for an admin")
    void turnedOff() {
        properties.setAutoReconnect(false);
        lose(LinkProblem.SESSION_ENDED);
        assertThat(planner.delays).isEmpty();
        assertThat(reconnector.view("broker").state()).isEqualTo(ToolServerLink.NEEDS_ATTENTION);
    }

    @Test
    @DisplayName("while the gateway shuts down, a loss plans nothing")
    void shuttingDown() {
        when(sessions.isShuttingDown()).thenReturn(true);
        lose(LinkProblem.SESSION_ENDED);
        assertThat(planner.delays).isEmpty();
        assertThat(reconnector.isWatching("broker")).isFalse();
    }

    @Test
    @DisplayName("a call whose session was lost gets the new session, made here at once")
    void renewNowReconnectsHere() {
        McpSession renewed = reconnector.renewNow("broker", broken);
        assertThat(renewed).isSameAs(fresh);
        assertThat(connector.tries).containsExactly("amitdev.local/broker");
        verify(sessions).unlockServer("broker");
        assertThat(reconnector.isWatching("broker")).isFalse();
    }

    @Test
    @DisplayName("a call that finds a working session already made by another call uses it without reconnecting")
    void renewNowUsesAWorkingSession() {
        session.set(fresh);
        assertThat(reconnector.renewNow("broker", broken)).isSameAs(fresh);
        assertThat(connector.tries).isEmpty();
    }

    @Test
    @DisplayName("a call that can't get a new session in time is told it wasn't sent, and the gateway keeps trying")
    void renewNowNotSent() throws Exception {
        when(sessions.tryLockServer(eq("broker"), anyLong())).thenReturn(false);
        assertThatThrownBy(() -> reconnector.renewNow("broker", broken))
                .isInstanceOf(SessionMissingException.class).hasMessageContaining("wasn't sent");

        when(sessions.tryLockServer(eq("broker"), anyLong())).thenReturn(true);
        connector.failWith = new RuntimeException("refused", new java.net.ConnectException("refused"));
        assertThatThrownBy(() -> reconnector.renewNow("broker", broken))
                .isInstanceOf(SessionMissingException.class);
        assertThat(reconnector.view("broker").state()).isEqualTo(ToolServerLink.RECONNECTING);
        assertThat(planner.delays).hasSize(1); // the next try is planned
    }

    @Test
    @DisplayName("a call on a server that waits for an admin isn't sent and doesn't try")
    void renewNowNeedsAttention() {
        reconnector.onLinkEvent(ToolServerLinkEvent.connectFailed("broker", "amitdev.local",
                LinkProblem.SIGN_IN_REFUSED, McpSessionManager.ConnectKind.REQUESTED));
        assertThatThrownBy(() -> reconnector.renewNow("broker", broken)).isInstanceOf(SessionMissingException.class);
        assertThat(connector.tries).isEmpty();
    }

    @Test
    @DisplayName("the regular check's closed connection is tried again, once")
    void foundClosed() {
        reconnector.foundClosed("amitdev.local", "broker");
        reconnector.foundClosed("amitdev.local", "broker");
        assertThat(planner.delays).containsExactly(2000L);
        assertThat(reconnector.view("broker").problem()).isEqualTo(LinkProblem.FOUND_CLOSED.words());
    }
}
