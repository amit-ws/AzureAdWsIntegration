package com.ws.wsAgenticSecurityGateway.audit.service;

import com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditModule;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditSeverity;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditStatus;
import com.ws.wsAgenticSecurityGateway.audit.entity.GatewayAuditLog;
import com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode;
import com.ws.wsAgenticSecurityGateway.audit.repository.GatewayAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.audit.repository.PdpAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.slf4j.MDC;

import java.time.Instant;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * Refusals and sign-ins are recorded as who sent them (Step 51). A refusal carries the code it was answered with (a
 * revoked pass had been recorded as a blocked agent). A refused request on the sender's own session carries the
 * request's own address, with the rest from the session (the address had been the one the session opened from). A
 * refused opening, or a request on no session of the sender's, is filed under the sender's own tenant and names their
 * person or service identity (it had named no one and was filed under "system"). A sign-in record names the person the
 * gateway registered for the session it opened, at the time the pass was checked.
 */
class GatewayAuditServiceRefusalSenderTest {

    private static final String SESSION = "s-alice";
    private static final String ALICE = "11111111-1111-1111-1111-111111111111";
    private static final String BOB = "33333333-3333-3333-3333-333333333333";
    private static final String BOT = "44444444-4444-4444-4444-444444444444";

    private final GatewayAuditLogRepository repository = mock(GatewayAuditLogRepository.class);
    private final PdpAuditLogRepository ledger = mock(PdpAuditLogRepository.class);
    private final GatewayAuditService audit = new GatewayAuditService(repository, ledger);
    private final SignInPeople people = mock(SignInPeople.class);

    @AfterEach
    void clear() {
        TenantContext.clear();
        MDC.clear();
    }

    private GatewayAuditLog saved() {
        ArgumentCaptor<GatewayAuditLog> row = ArgumentCaptor.forClass(GatewayAuditLog.class);
        verify(repository).save(row.capture());
        return row.getValue();
    }

    /** Bob's sign-in to the console, as the door read it, from tenant.b. */
    private static GatewayAuditService.AuditIdentityContext bob() {
        return new GatewayAuditService.AuditIdentityContext("HUMAN_DELEGATED", "bob", null, "OAUTH2", "bob-sub",
                "console", List.of("user"), null, "198.51.100.7", "tenant.b");
    }

    private void openAlicesSession() {
        audit.registerSessionIdentity(SESSION, new GatewayAuditService.AuditIdentityContext("HUMAN_DELEGATED",
                "alice", ALICE, "OAUTH2", "alice-sub", "console", List.of("user"), null, "10.0.0.5",
                "amitdev.local"));
    }

    @Test
    @DisplayName("a refusal carries the code it was answered with")
    void theRefusalsOwnCode() {
        audit.auditAgentConnectionRejected(null, "1", "market-data", null, "tools/call", "HTTP",
                "An administrator revoked this token", GatewayErrorCode.TOKEN_REVOKED);
        assertThat(saved().getErrorCode()).isEqualTo(GatewayErrorCode.TOKEN_REVOKED.getCode());
    }

    @Test
    @DisplayName("a refusal on the sender's own session carries the request's own address, the rest from the session")
    void onTheSendersSessionItsOwnAddress() {
        openAlicesSession();

        audit.auditAgentConnectionRejected(SESSION, "7", "market-data", null, "tools/call", "HTTP",
                "An administrator revoked this token", GatewayErrorCode.TOKEN_REVOKED,
                GatewayAuditService.AuditIdentityContext.addressOnly("203.0.113.50"));
        GatewayAuditLog row = saved();

        assertThat(row.getSourceIp()).as("the request's own, not the opening's").isEqualTo("203.0.113.50");
        assertThat(row.getHumanUserId()).isEqualTo(ALICE);
        assertThat(row.getUserIdentity()).isEqualTo("alice");
        assertThat(row.getWsTenantName()).isEqualTo("amitdev.local");
        assertThat(row.getErrorCode()).isEqualTo(GatewayErrorCode.TOKEN_REVOKED.getCode());
    }

    @Test
    @DisplayName("a refused opening is filed under the sender's own tenant and names their person, found by the "
            + "sign-in's subject there")
    void aRefusedOpeningNamesTheSender() {
        audit.setSignInPeople(people);
        when(people.find("bob-sub", "HUMAN_DELEGATED", "tenant.b")).thenReturn(new SignInPeople.Ids(BOB, null));
        MDC.put("wsTenant", "amitdev.local");   // whatever else is about: the sender's tenant wins

        audit.auditHumanConnectionRejected(null, "1", "bob", "bob-sub", "console", "initialize",
                "Human user 'bob' is BLOCKED", GatewayErrorCode.HUMAN_BLOCKED, bob());
        GatewayAuditLog row = saved();

        assertThat(row.getWsTenantName()).isEqualTo("tenant.b");
        assertThat(row.getHumanUserId()).isEqualTo(BOB);
        assertThat(row.getNhiId()).isNull();
        assertThat(row.getAuthIdentity()).isEqualTo("bob-sub");
        assertThat(row.getAgentClientId()).isEqualTo("console");
        assertThat(row.getSourceIp()).isEqualTo("198.51.100.7");
        assertThat(row.getTokenType()).isEqualTo("HUMAN_DELEGATED");
        assertThat(row.getErrorCode()).isEqualTo(GatewayErrorCode.HUMAN_BLOCKED.getCode());
    }

    @Test
    @DisplayName("a sign-in read as a person but registered as a service identity is named as the service identity")
    void theSettledKindIsRecorded() {
        audit.setSignInPeople(people);
        when(people.find("bob-sub", "HUMAN_DELEGATED", "tenant.b")).thenReturn(new SignInPeople.Ids(null, BOT));

        audit.auditAgentConnectionRejected(null, "1", "console", null, "initialize", "HTTP",
                "Agent 'console' is BLOCKED", GatewayErrorCode.AGENT_BLOCKED, bob());
        GatewayAuditLog row = saved();

        assertThat(row.getNhiId()).isEqualTo(BOT);
        assertThat(row.getHumanUserId()).isNull();
        assertThat(row.getTokenType()).isEqualTo("AUTOMATED_AGENT");
    }

    @Test
    @DisplayName("a lookup that fails still saves the refusal, under the sender's tenant, naming no one")
    void aFailedLookupStillSaves() {
        audit.setSignInPeople(people);
        when(people.find(any(), any(), any())).thenThrow(new IllegalStateException("db down"));

        audit.auditNhiConnectionRejected(null, "1", "market-data", "market-data", "bot-sub", "market-data",
                "initialize", "Service identity 'market-data' is BLOCKED", GatewayErrorCode.NHI_BLOCKED,
                new GatewayAuditService.AuditIdentityContext("AUTOMATED_AGENT", null, null, "OAUTH2", "bot-sub",
                        "market-data", List.of(), null, "198.51.100.8", "tenant.b"));
        GatewayAuditLog row = saved();

        assertThat(row.getWsTenantName()).isEqualTo("tenant.b");
        assertThat(row.getNhiId()).isNull();
        assertThat(row.getHumanUserId()).isNull();
        assertThat(row.getErrorCode()).isEqualTo(GatewayErrorCode.NHI_BLOCKED.getCode());
    }

    @Test
    @DisplayName("a sender too long for its columns is cut to fit, so the refusal still saves")
    void anOverlongSenderIsCut() {
        audit.auditAgentConnectionRejected(null, "1", "console", null, "initialize", "HTTP", "blocked",
                GatewayErrorCode.AGENT_BLOCKED, GatewayAuditService.AuditIdentityContext.addressOnly("9".repeat(400)));
        assertThat(saved().getSourceIp()).hasSize(64);
    }

    @Test
    @DisplayName("an opening's sign-in record names the person the gateway registered, without a lookup, at the "
            + "time the pass was checked")
    void theOpeningsSignInNamesTheRegisteredPerson() {
        audit.setSignInPeople(people);
        LocalDateTime checked = LocalDateTime.of(2026, 12, 19, 9, 30, 0);

        audit.auditOAuth2AuthSuccess("s-opened", "console", "bob-sub", List.of("user"), "HUMAN_DELEGATED", "bob",
                Map.of("iss", "x"), null, "tenant.b", "198.51.100.7", checked, new SignInPeople.Ids(BOB, null));
        GatewayAuditLog row = saved();

        assertThat(row.getSessionId()).isEqualTo("s-opened");
        assertThat(row.getHumanUserId()).isEqualTo(BOB);
        assertThat(row.getTimestamp()).isEqualTo(checked);
        assertThat(row.getTokenType()).isEqualTo("HUMAN_DELEGATED");
        verifyNoInteractions(people);
    }

    @Test
    @DisplayName("with no one registered, the sign-in record looks the person up, under the other kind too")
    void withNoOneRegisteredItLooksUp() {
        audit.setSignInPeople(people);
        when(people.find("bot-sub", "HUMAN_DELEGATED", "tenant.b")).thenReturn(new SignInPeople.Ids(null, BOT));

        audit.auditOAuth2AuthSuccess(null, "market-data", "bot-sub", List.of(), "HUMAN_DELEGATED", null,
                Map.of("iss", "x"), null, "tenant.b", "198.51.100.8", null, SignInPeople.Ids.NONE);
        GatewayAuditLog row = saved();

        assertThat(row.getNhiId()).isEqualTo(BOT);
        assertThat(row.getTokenType()).as("the kind the gateway settled on").isEqualTo("AUTOMATED_AGENT");
        assertThat(row.getTimestamp()).as("now, when no check time is given").isNotNull();
    }

    @Test
    @DisplayName("the per-minute summary of refused dashboard calls: one record with the count, the minute and a few "
            + "of the tools asked for, filed under the caller's tenant")
    void theSummaryRecord() {
        audit.auditIntentSideDoorRepeats("amitdev.local", "TOOL", "tools/call", "203.0.113.9",
                Instant.parse("2026-12-19T09:30:00Z"), 12, List.of("broker/place_order", "broker/cancel_order"));
        GatewayAuditLog row = saved();

        assertThat(row.getEventType()).isEqualTo(AuditEventType.INTENT_SIDE_DOOR_REFUSED);
        assertThat(row.getModule()).isEqualTo(AuditModule.INTENT);
        assertThat(row.getStatus()).isEqualTo(AuditStatus.DENIED);
        assertThat(row.getSeverity()).isEqualTo(AuditSeverity.WARN);
        assertThat(row.getWsTenantName()).isEqualTo("amitdev.local");
        assertThat(row.getSourceIp()).isEqualTo("203.0.113.9");
        assertThat(row.getCapabilityType()).isEqualTo("TOOL");
        assertThat(row.getIntentMode()).isEqualTo("ON");
        assertThat(row.getRequestPayload().path("count").asInt()).isEqualTo(12);
        assertThat(row.getRequestPayload().path("minute").asText()).isEqualTo("2026-12-19T09:30:00Z");
        assertThat(row.getRequestPayload().path("examples").size()).isEqualTo(2);
        assertThat(row.getComment()).isEqualTo("12 more direct tool runs from the dashboard were refused from this "
                + "address in the same minute (task checks are on), among them broker/place_order, "
                + "broker/cancel_order");
        verifyNoInteractions(ledger);
    }

    @Test
    @DisplayName("a summary of one, of resource reads, says so in the singular")
    void aSummaryOfOne() {
        audit.auditIntentSideDoorRepeats("amitdev.local", "RESOURCE", "resources/read", "203.0.113.9",
                Instant.parse("2026-12-19T09:30:00Z"), 1, List.of());
        assertThat(saved().getComment()).isEqualTo("1 more direct resource read from the dashboard was refused from "
                + "this address in the same minute (task checks are on)");
    }

    @Test
    @DisplayName("a request on another sign-in's session names the sender's own service identity, never the owner's")
    void aMismatchNamesTheSendersOwnIdentity() {
        audit.setSignInPeople(people);
        openAlicesSession();
        when(people.find("bot-sub", "AUTOMATED_AGENT", "amitdev.local")).thenReturn(new SignInPeople.Ids(null, BOT));

        audit.auditSessionIdentityMismatch(SESSION, "market-data", "amitdev.local", "iss", "alice-sub", "console",
                "iss", "bot-sub", "market-data", "service-account-market-data", null, "AUTOMATED_AGENT",
                List.of("agent"), "10.0.0.9", "test", "5");
        GatewayAuditLog row = saved();

        assertThat(row.getNhiId()).isEqualTo(BOT);
        assertThat(row.getHumanUserId()).as("not Alice's, who didn't send it").isNull();
        assertThat(row.getUserIdentity()).isEqualTo("service-account-market-data");
        assertThat(row.getWsTenantName()).isEqualTo("amitdev.local");
        assertThat(row.getSourceIp()).isEqualTo("10.0.0.9");
        assertThat(row.getErrorCode()).isEqualTo(GatewayErrorCode.REQUEST_TIMEOUT.getCode());
    }

    @Test
    @DisplayName("with no tenant given, the sender is looked up in the session's recorded tenant")
    void aMismatchLooksUpInTheSessionsTenant() {
        audit.setSignInPeople(people);
        openAlicesSession();
        when(people.find("bob-sub", "HUMAN_DELEGATED", "amitdev.local")).thenReturn(new SignInPeople.Ids(BOB, null));

        audit.auditSessionIdentityMismatch(SESSION, "advisor", null, "iss", "alice-sub", "console", "iss",
                "bob-sub", "console", "bob", null, "HUMAN_DELEGATED", List.of("user"), "10.0.0.9", "test", "6");
        GatewayAuditLog row = saved();

        assertThat(row.getHumanUserId()).isEqualTo(BOB);
        assertThat(row.getWsTenantName()).isEqualTo("amitdev.local");
    }

    @Test
    @DisplayName("a failed lookup of the sender still saves the mismatch, naming no registered person")
    void aMismatchIsSavedWhenTheLookupFails() {
        audit.setSignInPeople(people);
        openAlicesSession();
        when(people.find(any(), any(), any())).thenThrow(new IllegalStateException("registry down"));

        audit.auditSessionIdentityMismatch(SESSION, "advisor", "amitdev.local", "iss", "alice-sub", "console", "iss",
                "bob-sub", "console", "bob", null, "HUMAN_DELEGATED", List.of("user"), "10.0.0.9", "test", "7");
        GatewayAuditLog row = saved();

        assertThat(row.getHumanUserId()).isNull();
        assertThat(row.getNhiId()).isNull();
        assertThat(row.getAuthIdentity()).isEqualTo("bob-sub");
    }

    @Test
    @DisplayName("a refusal at the agent-to-agent door is recorded as A2A; one at a tool door stays MCP (Step 48)")
    void eachDoorsOwnProtocol() {
        audit.auditAgentConnectionRejected(null, "1", "advisor", null, "message/send", "A2A",
                "An administrator revoked this pass", GatewayErrorCode.TOKEN_REVOKED);
        audit.auditAgentConnectionRejected(null, "2", "market-data", null, "tools/call", "HTTP",
                "An administrator revoked this token", GatewayErrorCode.TOKEN_REVOKED);
        audit.auditAgentConnectionRejected(null, "3", "market-data", null, "stateless/mcp", "HTTP-STATELESS",
                "An administrator revoked this token", GatewayErrorCode.TOKEN_REVOKED);
        audit.auditHumanConnectionRejected(null, "4", "amit", "sub-9", "advisor", "message/send",
                "Human user 'amit' is BLOCKED", GatewayErrorCode.HUMAN_BLOCKED, null, GatewayAuditService.PROTOCOL_A2A);
        audit.auditHumanConnectionRejected(null, "5", "amit", "sub-9", "news", "tools/call",
                "Human user 'amit' is BLOCKED", GatewayErrorCode.HUMAN_BLOCKED, null);
        audit.auditNhiConnectionRejected(null, "6", "market-data", "market-data", "sa-1", "advisor", "message/send",
                "Service identity 'market-data' is BLOCKED", GatewayErrorCode.NHI_BLOCKED, null,
                GatewayAuditService.PROTOCOL_A2A);
        audit.auditNhiConnectionRejected(null, "7", "market-data", "market-data", "sa-1", "news", "tools/call",
                "Service identity 'market-data' is BLOCKED", GatewayErrorCode.NHI_BLOCKED, null);

        ArgumentCaptor<GatewayAuditLog> rows = ArgumentCaptor.forClass(GatewayAuditLog.class);
        verify(repository, times(7)).save(rows.capture());
        assertThat(rows.getAllValues()).extracting(GatewayAuditLog::getRequestId, GatewayAuditLog::getProtocol)
                .containsExactly(tuple("1", "A2A"), tuple("2", "MCP"), tuple("3", "MCP"), tuple("4", "A2A"),
                        tuple("5", "MCP"), tuple("6", "A2A"), tuple("7", "MCP"));
    }
}
