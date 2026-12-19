package com.ws.wsAgenticSecurityGateway.security;

import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.audit.service.SignInPeople;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

/**
 * A verified sign-in's record (Step 51). An opening's record names the session the gateway opened and the person or
 * service identity it registered (it had named whatever session the client's header said, and a person's very first
 * sign-in named no one); an opening refused before a session was opened names no session; a request on a session is
 * recorded once for that session; and the record keeps the time the pass was checked, however late it's written.
 */
class SignInRecordTest {

    private static final LocalDateTime CHECKED = LocalDateTime.of(2026, 12, 19, 9, 30, 0);

    private final GatewayAuditService audit = mock(GatewayAuditService.class);
    private final SignInRecord.Sessions sessions = new SignInRecord.Sessions();

    /** A person's sign-in through the console, with the session its header named ({@code null}: none). */
    private SignInRecord signIn(String sessionHeader) {
        return new SignInRecord(audit, sessions, sessionHeader, "console", "alice-sub", List.of("user"),
                "HUMAN_DELEGATED", "alice", Map.of("iss", "http://localhost:8180/realms/ws-gateway"),
                "amitdev.local", "203.0.113.9", CHECKED);
    }

    private void verifyWritten(String session, String kind, SignInPeople.Ids registered) {
        verify(audit).auditOAuth2AuthSuccess(eq(session), eq("console"), eq("alice-sub"), eq(List.of("user")),
                eq(kind), eq("alice"), eq(Map.of("iss", "http://localhost:8180/realms/ws-gateway")), isNull(),
                eq("amitdev.local"), eq("203.0.113.9"), eq(CHECKED), eq(registered));
    }

    private void verifyWrittenTimes(int times) {
        verify(audit, times(times)).auditOAuth2AuthSuccess(any(), any(), any(), any(), any(), any(), any(), any(),
                any(), any(), any(), any());
    }

    @Test
    @DisplayName("an opening's record names the session the gateway opened and the person it registered, never the "
            + "session the client's header named, at the time the pass was checked")
    void anOpeningNamesTheOpenedSessionAndThePerson() {
        SignInRecord record = signIn("s-named-by-the-client");
        record.opening();

        record.writeOpened("s-opened", "HUMAN_DELEGATED", "person-1", null);
        record.finish();   // the sign-in filter lets the request go: nothing more is written

        verifyWritten("s-opened", "HUMAN_DELEGATED", new SignInPeople.Ids("person-1", null));
        verifyWrittenTimes(1);
        assertThat(record.done()).isTrue();
    }

    @Test
    @DisplayName("an opening's record says the kind the gateway settled on and the service identity it registered")
    void anOpeningSaysTheSettledKind() {
        SignInRecord record = signIn(null);
        record.opening();

        record.writeOpened("s-opened", "AUTOMATED_AGENT", null, "nhi-1");

        verifyWritten("s-opened", "AUTOMATED_AGENT", new SignInPeople.Ids(null, "nhi-1"));
    }

    @Test
    @DisplayName("an opened session the gateway registered no one for is recorded as the pass was read, and its "
            + "person is then found by the sign-in's subject")
    void anOpeningWithNoOneRegisteredIsLookedUp() {
        SignInRecord record = signIn(null);
        record.opening();

        record.writeOpened("s-opened", null, null, null);

        verifyWritten("s-opened", "HUMAN_DELEGATED", null);
    }

    @Test
    @DisplayName("an opening refused before a session was opened is recorded with no session, never the one its "
            + "header named")
    void aRefusedOpeningNamesNoSession() {
        SignInRecord record = signIn("s-alice");
        record.opening();

        record.finish();

        verifyWritten(null, "HUMAN_DELEGATED", null);
        verify(audit, never()).auditOAuth2AuthSuccess(eq("s-alice"), any(), any(), any(), any(), any(), any(), any(),
                any(), any(), any(), any());
    }

    @Test
    @DisplayName("requests on a session are recorded once for that session; another session gets its own record")
    void onceASession() {
        signIn("s-1").finish();
        signIn("s-1").finish();
        signIn("s-1").finish();
        signIn("s-2").finish();

        verifyWritten("s-1", "HUMAN_DELEGATED", null);
        verifyWritten("s-2", "HUMAN_DELEGATED", null);
        verifyWrittenTimes(2);
    }

    @Test
    @DisplayName("a session the gateway opened writes no second record for its later requests")
    void theOpenedSessionIsRecorded() {
        SignInRecord opening = signIn(null);
        opening.opening();
        opening.writeOpened("s-opened", "HUMAN_DELEGATED", "person-1", null);

        SignInRecord next = signIn("s-opened");
        next.finish();

        verifyWrittenTimes(1);
        assertThat(next.done()).as("needed no record").isTrue();
    }

    @Test
    @DisplayName("a request on no session is recorded every time (a blank header is no session)")
    void noSessionIsRecordedEveryTime() {
        signIn(null).finish();
        signIn("  ").finish();

        verify(audit, times(2)).auditOAuth2AuthSuccess(isNull(), any(), any(), any(), any(), any(), any(), any(),
                any(), any(), eq(CHECKED), isNull());
    }

    @Test
    @DisplayName("a record is written once, whichever of the door and the sign-in filter comes first")
    void writtenOnce() {
        SignInRecord first = signIn(null);
        first.finish();
        first.finish();
        first.writeOpened("s-late", "HUMAN_DELEGATED", "person-1", null);

        SignInRecord second = signIn(null);
        second.opening();
        second.writeOpened("s-opened", null, null, null);
        second.writeOpened("s-other", null, null, null);
        second.finish();

        verifyWrittenTimes(2);
        verify(audit, never()).auditOAuth2AuthSuccess(eq("s-late"), any(), any(), any(), any(), any(), any(), any(),
                any(), any(), any(), any());
        verify(audit, never()).auditOAuth2AuthSuccess(eq("s-other"), any(), any(), any(), any(), any(), any(), any(),
                any(), any(), any(), any());
    }

    @Test
    @DisplayName("no session opened means nothing written yet: the record is still written when the request is done")
    void noOpenedSessionWaitsForTheEnd() {
        SignInRecord record = signIn(null);
        record.opening();

        record.writeOpened(null, "HUMAN_DELEGATED", "person-1", null);
        verifyNoInteractions(audit);
        assertThat(record.done()).isFalse();

        record.finish();
        verifyWritten(null, "HUMAN_DELEGATED", null);
    }

    @Test
    @DisplayName("a record that can't be handed over never fails the request it belongs to")
    void aFailedRecordNeverFailsTheRequest() {
        doThrow(new IllegalStateException("queue full")).when(audit).auditOAuth2AuthSuccess(any(), any(), anyString(),
                any(), any(), any(), any(), any(), any(), any(), any(), any());
        SignInRecord record = signIn(null);

        assertThatCode(record::finish).doesNotThrowAnyException();
        assertThat(record.done()).isTrue();
    }

    @Test
    @DisplayName("the record is found on the request it was left on, and nowhere else")
    void foundOnItsRequest() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        assertThat(SignInRecord.on(request)).isNull();
        assertThat(SignInRecord.on(null)).isNull();

        request.setAttribute(SignInRecord.ATTR, "not a record");
        assertThat(SignInRecord.on(request)).isNull();

        SignInRecord record = signIn(null);
        request.setAttribute(SignInRecord.ATTR, record);
        assertThat(SignInRecord.on(request)).isSameAs(record);
    }

    @Test
    @DisplayName("past very many sessions the recorded ones are forgotten in full, so memory stays bounded")
    void sessionsAreBounded() {
        assertThat(sessions.first("s-a")).isTrue();
        assertThat(sessions.first("s-a")).isFalse();
        for (int i = 0; i < 8192; i++) {
            sessions.first("s-" + i);
        }

        assertThat(sessions.first("s-a")).as("forgotten once there were too many").isTrue();
        assertThat(sessions.first("s-a")).isFalse();
    }
}
