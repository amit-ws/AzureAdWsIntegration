package com.ws.wsAgenticSecurityGateway.protocol.mcp.transport;

import com.ws.wsAgenticSecurityGateway.protocol.mcp.session.SessionLifecycleProperties;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

/**
 * The door forgets the sessions the gateway never registered with the session reaper's idle limit, and not at all
 * when the reaper is turned off (M1 final review).
 */
class HttpSessionEndListenerTest {

    @Test
    @DisplayName("unregistered sessions are forgotten with the reaper's idle limit")
    void theSweepUsesTheReapersIdleLimit() {
        HttpMcpAuditFilter door = mock(HttpMcpAuditFilter.class);
        SessionLifecycleProperties sessions = new SessionLifecycleProperties();
        sessions.setIdleTimeoutMinutes(10);

        new HttpSessionEndListener(door, sessions).forgetIdleUnregisteredSessions();

        verify(door).forgetIdleUnregistered(Duration.ofMinutes(10));
    }

    @Test
    @DisplayName("the regular check ends the door's record of sessions the library dropped (Step 50)")
    void theLibraryCheckRuns() {
        HttpMcpAuditFilter door = mock(HttpMcpAuditFilter.class);

        new HttpSessionEndListener(door, new SessionLifecycleProperties()).endSessionsTheLibraryDropped();

        verify(door).forgetSessionsTheLibraryDropped();
    }

    @Test
    @DisplayName("once the gateway shuts down, the door no longer takes a missing session as dropped (Step 50)")
    void shutdownStopsTheLibraryCheck() {
        HttpMcpAuditFilter door = mock(HttpMcpAuditFilter.class);

        new HttpSessionEndListener(door, new SessionLifecycleProperties()).onShutdown();

        verify(door).stopping();
    }

    @Test
    @DisplayName("with the reaper turned off, no session is forgotten for being idle")
    void noSweepWhenTheReaperIsOff() {
        HttpMcpAuditFilter door = mock(HttpMcpAuditFilter.class);
        SessionLifecycleProperties sessions = new SessionLifecycleProperties();
        sessions.setReaperEnabled(false);

        new HttpSessionEndListener(door, sessions).forgetIdleUnregisteredSessions();

        verifyNoInteractions(door);
    }
}
