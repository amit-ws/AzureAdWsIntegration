package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.security.AgentAssertionVerifier;
import com.ws.wsAgenticSecurityGateway.sts.service.StsRevocationService;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * The side doors' checks (intent-authZ MVP, piece 14; build order step 48 for the agent door): the pass, the sender of a
 * bound token, the person's status and the service identity's. (The tenant comes from the sign-in on every door since M0b step 4: TenantResolverTest.) Each refusal is the door's blocked-at-the-door answer in plain
 * words, with the same record as on {@code /mcp}.
 */
class DoorChecksTest {

    private final AgentAssertionVerifier verifier = mock(AgentAssertionVerifier.class);
    private final AgentRegistryService registry = mock(AgentRegistryService.class);
    private final GatewayAuditService audit = mock(GatewayAuditService.class);
    private final StsRevocationService revocations = mock(StsRevocationService.class);
    private final DoorChecks checks = new DoorChecks(verifier, registry, audit, revocations);
    private final GatewayAuditService.AuditIdentityContext sender = new GatewayAuditService.AuditIdentityContext(
            "HUMAN_DELEGATED", "amit", null, "OAUTH2", "sub-9", "agent-console", List.of(), null, "10.0.0.7",
            "amitdev.local");

    private static Map<String, Object> claims(Object... kv) {
        Map<String, Object> m = new HashMap<>();
        for (int i = 0; i < kv.length; i += 2) {
            m.put((String) kv[i], kv[i + 1]);
        }
        return m;
    }

    private static Map<String, Object> bound(String agent) {
        return claims("ws_tenant", "amitdev.local", "cnf", Map.of("workload_id", agent));
    }

    // ── Sender ─────────────────────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("sender: a token bound to no agent (a person's own sign-in) passes without asking the verifier")
    void unbound_passes_withoutAskingTheVerifier() {
        assertThatCode(() -> checks.requireBoundPresenter(claims("ws_tenant", "amitdev.local"),
                Map.of(), "stateless-1", "agent-console")).doesNotThrowAnyException();
        assertThatCode(() -> checks.requireBoundPresenter(null, null, "stateless-1", null)).doesNotThrowAnyException();
        verifyNoInteractions(verifier, audit);
    }

    @Test
    @DisplayName("sender: a blank binding counts as no binding")
    void blankWorkloadId_isUnbound() {
        assertThatCode(() -> checks.requireBoundPresenter(claims("cnf", Map.of("workload_id", " ")), Map.of(),
                "stateless-1", "news")).doesNotThrowAnyException();
        assertThatCode(() -> checks.requireBoundPresenter(claims("cnf", "news"), Map.of(), "stateless-1", "news"))
                .doesNotThrowAnyException();
        verifyNoInteractions(verifier, audit);
    }

    @Test
    @DisplayName("sender: the bound agent's own credential passes, whatever case the header name was sent in")
    void matchingAssertion_passes_anyHeaderCase() {
        when(verifier.verifyHeaderValue("Bearer own")).thenReturn(
                new AgentAssertionVerifier.VerifiedAgent("news", List.of(), List.of()));
        for (String name : new String[]{"X-Agent-Assertion", "x-agent-assertion", "X-AGENT-ASSERTION"}) {
            assertThatCode(() -> checks.requireBoundPresenter(bound("news"), Map.of(name, "Bearer own"),
                    "stateless-1", "news")).as(name).doesNotThrowAnyException();
        }
        verifyNoInteractions(audit);
    }

    @Test
    @DisplayName("sender: a bound token with no credential, or no headers at all, is refused and recorded as 'none'")
    void noHeaderOrNoHeaders_refused_recordSaysNone() {
        for (Object headers : new Object[]{Map.of(), null, "not a map"}) {
            assertThatThrownBy(() -> checks.requireBoundPresenter(bound("news"), headers, "stateless-2", "news"))
                    .isInstanceOf(AgentRegistryService.AgentBlockedException.class)
                    .hasMessage(DoorChecks.NOT_THE_BOUND_AGENT);
        }
        verify(audit, org.mockito.Mockito.times(3)).auditAgentConnectionRejected(eq("stateless-2"), isNull(),
                eq("news"), isNull(), eq("stateless/mcp"), eq("HTTP-STATELESS"),
                eq("Sender-constraint violation: token bound to 'news', presenter proved 'none'"),
                eq(GatewayErrorCode.SENDER_CONSTRAINT_VIOLATION));
    }

    @Test
    @DisplayName("sender: another agent's credential is refused, and the record names who presented it")
    void otherAgentsAssertion_refused_recordNamesIt() {
        when(verifier.verifyHeaderValue("Bearer theirs")).thenReturn(
                new AgentAssertionVerifier.VerifiedAgent("market-data", List.of(), List.of()));
        assertThatThrownBy(() -> checks.requireBoundPresenter(bound("news"),
                Map.of("X-Agent-Assertion", "Bearer theirs"), "stateless-3", "news"))
                .isInstanceOf(AgentRegistryService.AgentBlockedException.class)
                .hasMessage(DoorChecks.NOT_THE_BOUND_AGENT);
        verify(audit).auditAgentConnectionRejected(eq("stateless-3"), isNull(), eq("news"), isNull(),
                eq("stateless/mcp"), eq("HTTP-STATELESS"),
                eq("Sender-constraint violation: token bound to 'news', presenter proved 'market-data'"),
                eq(GatewayErrorCode.SENDER_CONSTRAINT_VIOLATION));
    }

    @Test
    @DisplayName("sender: a credential that doesn't verify is refused")
    void unverifiableAssertion_refused() {
        when(verifier.verifyHeaderValue(anyString())).thenReturn(null);
        assertThatThrownBy(() -> checks.requireBoundPresenter(bound("news"),
                Map.of("X-Agent-Assertion", "Bearer forged"), "stateless-4", "news"))
                .isInstanceOf(AgentRegistryService.AgentBlockedException.class);
        verify(audit).auditAgentConnectionRejected(any(), any(), any(), any(), any(), any(),
                contains("presenter proved 'none'"), eq(GatewayErrorCode.SENDER_CONSTRAINT_VIOLATION));
    }

    // ── Person ─────────────────────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("person: an active or unknown person (or an agent's own identity) passes")
    void activeOrUnknown_passes() {
        when(registry.getHumanStatus("active-sub")).thenReturn("ACTIVE");
        when(registry.getHumanStatus("unknown-sub")).thenReturn(null);
        assertThatCode(() -> checks.requireActivePerson("active-sub", "amit", "s", "news")).doesNotThrowAnyException();
        assertThatCode(() -> checks.requireActivePerson("unknown-sub", null, "s", "news")).doesNotThrowAnyException();
        verifyNoInteractions(audit);
    }

    @Test
    @DisplayName("person: a blocked person is refused, with the same record as on /mcp")
    void blocked_refused_withRecord() {
        when(registry.getHumanStatus("sub-1")).thenReturn("BLOCKED");
        assertThatThrownBy(() -> checks.requireActivePerson("sub-1", "amit", "stateless-5", "news"))
                .isInstanceOf(AgentRegistryService.AgentBlockedException.class)
                .hasMessage(DoorChecks.PERSON_BLOCKED);
        verify(audit).auditHumanConnectionRejected("stateless-5", null, "amit", "sub-1", "news", "stateless/mcp",
                "Human user 'amit' is BLOCKED", GatewayErrorCode.HUMAN_BLOCKED, null, "MCP");
    }

    @Test
    @DisplayName("person: a person waiting for an administrator's approval is refused, with the /mcp record")
    void pending_refused_withRecord() {
        when(registry.getHumanStatus("sub-2")).thenReturn("PENDING");
        assertThatThrownBy(() -> checks.requireActivePerson("sub-2", "amit", "stateless-6", "news"))
                .isInstanceOf(AgentRegistryService.AgentBlockedException.class)
                .hasMessage(DoorChecks.PERSON_PENDING);
        verify(audit).auditHumanConnectionRejected("stateless-6", null, "amit", "sub-2", "news", "stateless/mcp",
                "Human user 'amit' is PENDING admin approval", GatewayErrorCode.HUMAN_PENDING_APPROVAL, null, "MCP");
    }

    @Test
    @DisplayName("person: no subject, no lookup")
    void noSubject_noLookup() {
        assertThatCode(() -> checks.requireActivePerson(null, "amit", "s", "news")).doesNotThrowAnyException();
        verify(registry, never()).getHumanStatus(any());
    }

    @Test
    @DisplayName("person: with no display name, the record names the subject")
    void displayNameFallsBackToSubject() {
        when(registry.getHumanStatus("sub-3")).thenReturn("BLOCKED");
        assertThatThrownBy(() -> checks.requireActivePerson("sub-3", null, "stateless-7", "news"))
                .isInstanceOf(AgentRegistryService.AgentBlockedException.class);
        verify(audit).auditHumanConnectionRejected("stateless-7", null, "sub-3", "sub-3", "news", "stateless/mcp",
                "Human user 'sub-3' is BLOCKED", GatewayErrorCode.HUMAN_BLOCKED, null, "MCP");
    }

    // ── Person, for a list (M1, as on /mcp) ──────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("list: a blocked person is refused, with the same record as a call")
    void list_blocked_refused_withRecord() {
        when(registry.getHumanStatus("sub-5")).thenReturn("BLOCKED");
        assertThatThrownBy(() -> checks.requireUnblockedPerson("sub-5", "amit", "stateless-8", "news"))
                .isInstanceOf(AgentRegistryService.AgentBlockedException.class)
                .hasMessage(DoorChecks.PERSON_BLOCKED);
        verify(audit).auditHumanConnectionRejected("stateless-8", null, "amit", "sub-5", "news", "stateless/mcp",
                "Human user 'amit' is BLOCKED", GatewayErrorCode.HUMAN_BLOCKED, null, "MCP");
    }

    @Test
    @DisplayName("list: a person waiting for approval may list, as on /mcp, but still can't call")
    void list_pending_passes_callStillRefused() {
        when(registry.getHumanStatus("sub-6")).thenReturn("PENDING");
        assertThatCode(() -> checks.requireUnblockedPerson("sub-6", "amit", "s", "news")).doesNotThrowAnyException();
        verifyNoInteractions(audit);
        assertThatThrownBy(() -> checks.requireActivePerson("sub-6", "amit", "s", "news"))
                .isInstanceOf(AgentRegistryService.AgentBlockedException.class)
                .hasMessage(DoorChecks.PERSON_PENDING);
    }

    @Test
    @DisplayName("list: an active or unknown person, or no subject, passes")
    void list_activeUnknownOrNone_passes() {
        when(registry.getHumanStatus("active-sub")).thenReturn("ACTIVE");
        assertThatCode(() -> checks.requireUnblockedPerson("active-sub", "amit", "s", "news"))
                .doesNotThrowAnyException();
        assertThatCode(() -> checks.requireUnblockedPerson("unknown-sub", null, "s", "news"))
                .doesNotThrowAnyException();
        assertThatCode(() -> checks.requireUnblockedPerson(null, "amit", "s", "news")).doesNotThrowAnyException();
        verifyNoInteractions(audit);
    }

    // ── Service identity (M1 review) ───────────────────────────────────────────────────────────────────────────

    private static final String SERVICE_BLOCKED = "Service identity 'market-data' has been blocked by an "
            + "administrator. Contact your gateway administrator to request access restoration.";

    @Test
    @DisplayName("service identity: a blocked one is refused with the session door's words and record, on calls and "
            + "lists alike; one waiting for approval only on calls, as on the session door")
    void serviceIdentity_blockedRefused_pendingRefusedOnlyOnCalls() {
        when(registry.getNhiStatus("sa-1")).thenReturn("BLOCKED");
        when(registry.getNhiStatus("sa-2")).thenReturn("PENDING");

        assertThatThrownBy(() -> checks.requireActiveServiceIdentity("sa-1", "market-data", "stateless-1"))
                .isInstanceOf(AgentRegistryService.AgentBlockedException.class).hasMessage(SERVICE_BLOCKED);
        assertThatThrownBy(() -> checks.requireUnblockedServiceIdentity("sa-1", "market-data", "stateless-2"))
                .isInstanceOf(AgentRegistryService.AgentBlockedException.class).hasMessage(SERVICE_BLOCKED);
        verify(audit).auditNhiConnectionRejected("stateless-1", null, "market-data", "market-data", "sa-1",
                "market-data", "stateless/mcp", "Service identity 'market-data' is BLOCKED",
                GatewayErrorCode.NHI_BLOCKED, null, "MCP");
        verify(audit).auditNhiConnectionRejected("stateless-2", null, "market-data", "market-data", "sa-1",
                "market-data", "stateless/mcp", "Service identity 'market-data' is BLOCKED",
                GatewayErrorCode.NHI_BLOCKED, null, "MCP");

        assertThatThrownBy(() -> checks.requireActiveServiceIdentity("sa-2", "market-data", "stateless-3"))
                .isInstanceOf(AgentRegistryService.AgentBlockedException.class)
                .hasMessage("Service identity 'market-data' is pending admin approval. An administrator must approve "
                        + "this identity before it can execute operations through this gateway.");
        verify(audit).auditNhiConnectionRejected("stateless-3", null, "market-data", "market-data", "sa-2",
                "market-data", "stateless/mcp", "Service identity 'market-data' is PENDING admin approval",
                GatewayErrorCode.NHI_PENDING_APPROVAL, null, "MCP");
        assertThatCode(() -> checks.requireUnblockedServiceIdentity("sa-2", "market-data", "stateless-4"))
                .doesNotThrowAnyException();
    }

    @Test
    @DisplayName("service identity: no subject, a subject that's no service identity, or an approved one passes; with "
            + "no client id the refusal names the subject")
    void serviceIdentity_othersPass_subjectNamesItWithoutAClientId() {
        when(registry.getNhiStatus("sa-3")).thenReturn("APPROVED");
        when(registry.getNhiStatus("sa-4")).thenReturn("BLOCKED");

        assertThatCode(() -> checks.requireActiveServiceIdentity(null, "market-data", "s")).doesNotThrowAnyException();
        assertThatCode(() -> checks.requireActiveServiceIdentity("person-1", "market-data", "s"))
                .doesNotThrowAnyException();
        assertThatCode(() -> checks.requireActiveServiceIdentity("sa-3", "market-data", "s"))
                .doesNotThrowAnyException();
        assertThatThrownBy(() -> checks.requireActiveServiceIdentity("sa-4", null, "s"))
                .hasMessageStartingWith("Service identity 'sa-4' has been blocked");
        verify(registry, never()).getNhiStatus(isNull());
    }

    // ── Pass, and the agent door (build order step 48) ────────────────────────────────────────────────────────

    @Test
    @DisplayName("pass: one an administrator revoked is refused with the revoked-pass code and the session door's "
            + "record, under the door that refused it")
    void revokedPass_refused_withRecord() {
        when(revocations.isRevoked("jti-1")).thenReturn(true);
        assertThatThrownBy(() -> checks.requirePass("jti-1", DoorChecks.AGENT, "7", "market-data", sender))
                .isInstanceOf(AgentRegistryService.AgentBlockedException.class)
                .hasMessage(DoorChecks.PASS_REVOKED)
                .extracting(e -> ((AgentRegistryService.AgentBlockedException) e).code())
                .isEqualTo(GatewayErrorCode.TOKEN_REVOKED);
        verify(audit).auditAgentConnectionRejected(null, "7", "market-data", null, "message/send", "A2A",
                "An administrator revoked this pass", GatewayErrorCode.TOKEN_REVOKED, sender);
    }

    @Test
    @DisplayName("pass: one not revoked, or no pass id, passes without a record; no revocation list means no check")
    void pass_notRevoked_passes() {
        when(revocations.isRevoked("jti-2")).thenReturn(false);
        assertThatCode(() -> checks.requirePass("jti-2", DoorChecks.AGENT, "7", "news", sender))
                .doesNotThrowAnyException();
        assertThatCode(() -> checks.requirePass(null, DoorChecks.AGENT, "7", "news", sender))
                .doesNotThrowAnyException();
        verify(revocations, never()).isRevoked(isNull());
        assertThatCode(() -> new DoorChecks(verifier, registry, audit, null).requirePass("jti-1", DoorChecks.AGENT,
                "7", "news", sender)).doesNotThrowAnyException();
        verifyNoInteractions(audit);
    }

    @Test
    @DisplayName("agent door: a blocked person, or one waiting for approval, is refused with their own codes, and the "
            + "record names the agent door, the request and its sender")
    void agentDoor_person_refusedWithCodesAndRecords() {
        when(registry.getHumanStatus("sub-9")).thenReturn("BLOCKED");
        when(registry.getHumanStatus("sub-10")).thenReturn("PENDING");
        assertThatThrownBy(() -> checks.requireActivePerson("sub-9", "amit", DoorChecks.AGENT, "7", "agent-console",
                sender)).isInstanceOf(AgentRegistryService.AgentBlockedException.class)
                .hasMessage(DoorChecks.PERSON_BLOCKED)
                .extracting(e -> ((AgentRegistryService.AgentBlockedException) e).code())
                .isEqualTo(GatewayErrorCode.HUMAN_BLOCKED);
        verify(audit).auditHumanConnectionRejected(null, "7", "amit", "sub-9", "agent-console", "message/send",
                "Human user 'amit' is BLOCKED", GatewayErrorCode.HUMAN_BLOCKED, sender, "A2A");
        assertThatThrownBy(() -> checks.requireActivePerson("sub-10", null, DoorChecks.AGENT, "8", "advisor",
                sender)).hasMessage(DoorChecks.PERSON_PENDING)
                .extracting(e -> ((AgentRegistryService.AgentBlockedException) e).code())
                .isEqualTo(GatewayErrorCode.HUMAN_PENDING_APPROVAL);
        verify(audit).auditHumanConnectionRejected(null, "8", "sub-10", "sub-10", "advisor", "message/send",
                "Human user 'sub-10' is PENDING admin approval", GatewayErrorCode.HUMAN_PENDING_APPROVAL, sender,
                "A2A");
    }

    @Test
    @DisplayName("agent door: a blocked service identity, or one waiting for approval, is refused with its own code "
            + "and a record naming the calling agent")
    void agentDoor_serviceIdentity_refusedWithCodesAndRecords() {
        when(registry.getNhiStatus("sa-1")).thenReturn("BLOCKED");
        when(registry.getNhiStatus("sa-2")).thenReturn("PENDING");
        assertThatThrownBy(() -> checks.requireActiveServiceIdentity("sa-1", "market-data", DoorChecks.AGENT, "7",
                "advisor", sender)).hasMessage(SERVICE_BLOCKED)
                .extracting(e -> ((AgentRegistryService.AgentBlockedException) e).code())
                .isEqualTo(GatewayErrorCode.NHI_BLOCKED);
        verify(audit).auditNhiConnectionRejected(null, "7", "market-data", "market-data", "sa-1", "advisor",
                "message/send", "Service identity 'market-data' is BLOCKED", GatewayErrorCode.NHI_BLOCKED, sender, "A2A");
        assertThatThrownBy(() -> checks.requireActiveServiceIdentity("sa-2", "market-data", DoorChecks.AGENT, "8",
                "advisor", sender)).extracting(e -> ((AgentRegistryService.AgentBlockedException) e).code())
                .isEqualTo(GatewayErrorCode.NHI_PENDING_APPROVAL);
    }

    @Test
    @DisplayName("every refusal carries its own code, so a door answers with it: the stateless door's are unchanged")
    void statelessRefusals_carryTheirCodes() {
        when(registry.getHumanStatus("sub-1")).thenReturn("BLOCKED");
        when(registry.getNhiStatus("sa-1")).thenReturn("BLOCKED");
        assertThatThrownBy(() -> checks.requireBoundPresenter(bound("news"), Map.of(), "s", "news"))
                .extracting(e -> ((AgentRegistryService.AgentBlockedException) e).code())
                .isEqualTo(GatewayErrorCode.SENDER_CONSTRAINT_VIOLATION);
        assertThatThrownBy(() -> checks.requireActivePerson("sub-1", "amit", "s", "news"))
                .extracting(e -> ((AgentRegistryService.AgentBlockedException) e).code())
                .isEqualTo(GatewayErrorCode.HUMAN_BLOCKED);
        assertThatThrownBy(() -> checks.requireUnblockedServiceIdentity("sa-1", "market-data", "s"))
                .extracting(e -> ((AgentRegistryService.AgentBlockedException) e).code())
                .isEqualTo(GatewayErrorCode.NHI_BLOCKED);
        verify(audit).auditHumanConnectionRejected("s", null, "amit", "sub-1", "news", "stateless/mcp",
                "Human user 'amit' is BLOCKED", GatewayErrorCode.HUMAN_BLOCKED, null, "MCP");
    }

    // ── General ────────────────────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("a record that fails to write never turns a refusal into an error")
    void aFailedRecord_stillRefuses() {
        doThrow(new IllegalStateException("db down")).when(audit).auditAgentConnectionRejected(any(), any(), any(),
                any(), any(), any(), any(), any());
        doThrow(new IllegalStateException("db down")).when(audit).auditHumanConnectionRejected(any(), any(), any(),
                any(), any(), any(), any(), any(), any(), any());
        when(registry.getHumanStatus("sub-4")).thenReturn("BLOCKED");
        assertThatThrownBy(() -> checks.requireBoundPresenter(bound("news"), Map.of(), "s", "news"))
                .isInstanceOf(AgentRegistryService.AgentBlockedException.class)
                .hasMessage(DoorChecks.NOT_THE_BOUND_AGENT);
        assertThatThrownBy(() -> checks.requireActivePerson("sub-4", "amit", "s", "news"))
                .isInstanceOf(AgentRegistryService.AgentBlockedException.class)
                .hasMessage(DoorChecks.PERSON_BLOCKED);
    }

    @Test
    @DisplayName("the refusal texts are plain words: no internal names, headers or codes")
    void texts_arePlain() {
        for (String text : new String[]{DoorChecks.NOT_THE_BOUND_AGENT, DoorChecks.PERSON_BLOCKED,
                DoorChecks.PERSON_PENDING, DoorChecks.PASS_REVOKED}) {
            assertThat(text.toLowerCase()).doesNotContain("intent").doesNotContain("pdp").doesNotContain("policy")
                    .doesNotContain("cnf").doesNotContain("x-").doesNotContain("assertion").doesNotContain("jwt")
                    .doesNotContain("workload");
        }
    }
}
