package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.security.AgentAssertionVerifier;
import com.ws.wsAgenticSecurityGateway.security.StsJwtDecoder;
import com.ws.wsAgenticSecurityGateway.sts.service.StsKeyService;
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
 * The stateless MCP door's checks while intent is on (intent-authZ MVP, piece 14): a gateway token's own tenant, the
 * sender of a bound token, and the person's status. Each refusal is the door's blocked-at-the-door answer in plain
 * words, with the same record as on {@code /mcp}.
 */
class StatelessDoorChecksTest {

    private static final String BASE = "https://gateway.local";
    private static final String GATEWAY_ISSUER = BASE + "/sts/amitdev.local";

    private final StsJwtDecoder sts = new StsJwtDecoder(mock(StsKeyService.class), BASE);
    private final AgentAssertionVerifier verifier = mock(AgentAssertionVerifier.class);
    private final AgentRegistryService registry = mock(AgentRegistryService.class);
    private final GatewayAuditService audit = mock(GatewayAuditService.class);
    private final StatelessDoorChecks checks = new StatelessDoorChecks(sts, verifier, registry, audit);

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

    // ── Tenant ─────────────────────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("tenant: a gateway token gives its signed tenant")
    void gatewayToken_givesItsClaim() {
        assertThat(checks.sealedTenant(GATEWAY_ISSUER, claims("ws_tenant", "amitdev.local"))).isEqualTo("amitdev.local");
    }

    @Test
    @DisplayName("tenant: a claim naming another tenant than the token's issuer is ignored")
    void claimDisagreeingWithIssuer_isNull() {
        assertThat(checks.sealedTenant(GATEWAY_ISSUER, claims("ws_tenant", "other.tenant"))).isNull();
    }

    @Test
    @DisplayName("tenant: an identity provider's token never chooses its tenant by claim")
    void identityProviderToken_isNull() {
        assertThat(checks.sealedTenant("http://localhost:8180/realms/ws-gateway",
                claims("ws_tenant", "amitdev.local"))).isNull();
        assertThat(checks.sealedTenant("https://gateway.local.evil/sts/amitdev.local",
                claims("ws_tenant", "amitdev.local"))).isNull();
    }

    @Test
    @DisplayName("tenant: a missing, blank or non-text claim gives nothing")
    void missingBlankOrNonString_isNull() {
        assertThat(checks.sealedTenant(GATEWAY_ISSUER, claims())).isNull();
        assertThat(checks.sealedTenant(GATEWAY_ISSUER, claims("ws_tenant", " "))).isNull();
        assertThat(checks.sealedTenant(GATEWAY_ISSUER, claims("ws_tenant", 42))).isNull();
        assertThat(checks.sealedTenant(BASE + "/sts/", claims("ws_tenant", ""))).isNull();
    }

    @Test
    @DisplayName("tenant: no issuer or no claims gives nothing")
    void nullIssuerOrClaims_isNull() {
        assertThat(checks.sealedTenant(null, claims("ws_tenant", "amitdev.local"))).isNull();
        assertThat(checks.sealedTenant(GATEWAY_ISSUER, null)).isNull();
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
                    .hasMessage(StatelessDoorChecks.NOT_THE_BOUND_AGENT);
        }
        verify(audit, org.mockito.Mockito.times(3)).auditAgentConnectionRejected(eq("stateless-2"), isNull(),
                eq("news"), isNull(), eq("stateless/mcp"), eq("HTTP-STATELESS"),
                eq("Sender-constraint violation: token bound to 'news', presenter proved 'none'"));
    }

    @Test
    @DisplayName("sender: another agent's credential is refused, and the record names who presented it")
    void otherAgentsAssertion_refused_recordNamesIt() {
        when(verifier.verifyHeaderValue("Bearer theirs")).thenReturn(
                new AgentAssertionVerifier.VerifiedAgent("market-data", List.of(), List.of()));
        assertThatThrownBy(() -> checks.requireBoundPresenter(bound("news"),
                Map.of("X-Agent-Assertion", "Bearer theirs"), "stateless-3", "news"))
                .isInstanceOf(AgentRegistryService.AgentBlockedException.class)
                .hasMessage(StatelessDoorChecks.NOT_THE_BOUND_AGENT);
        verify(audit).auditAgentConnectionRejected(eq("stateless-3"), isNull(), eq("news"), isNull(),
                eq("stateless/mcp"), eq("HTTP-STATELESS"),
                eq("Sender-constraint violation: token bound to 'news', presenter proved 'market-data'"));
    }

    @Test
    @DisplayName("sender: a credential that doesn't verify is refused")
    void unverifiableAssertion_refused() {
        when(verifier.verifyHeaderValue(anyString())).thenReturn(null);
        assertThatThrownBy(() -> checks.requireBoundPresenter(bound("news"),
                Map.of("X-Agent-Assertion", "Bearer forged"), "stateless-4", "news"))
                .isInstanceOf(AgentRegistryService.AgentBlockedException.class);
        verify(audit).auditAgentConnectionRejected(any(), any(), any(), any(), any(), any(),
                contains("presenter proved 'none'"));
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
                .hasMessage(StatelessDoorChecks.PERSON_BLOCKED);
        verify(audit).auditHumanConnectionRejected("stateless-5", null, "amit", "sub-1", "news", "stateless/mcp",
                "Human user 'amit' is BLOCKED");
    }

    @Test
    @DisplayName("person: a person waiting for an administrator's approval is refused, with the /mcp record")
    void pending_refused_withRecord() {
        when(registry.getHumanStatus("sub-2")).thenReturn("PENDING");
        assertThatThrownBy(() -> checks.requireActivePerson("sub-2", "amit", "stateless-6", "news"))
                .isInstanceOf(AgentRegistryService.AgentBlockedException.class)
                .hasMessage(StatelessDoorChecks.PERSON_PENDING);
        verify(audit).auditHumanConnectionRejected("stateless-6", null, "amit", "sub-2", "news", "stateless/mcp",
                "Human user 'amit' is PENDING admin approval");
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
                "Human user 'sub-3' is BLOCKED");
    }

    // ── General ────────────────────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("a record that fails to write never turns a refusal into an error")
    void aFailedRecord_stillRefuses() {
        doThrow(new IllegalStateException("db down")).when(audit).auditAgentConnectionRejected(any(), any(), any(),
                any(), any(), any(), any());
        doThrow(new IllegalStateException("db down")).when(audit).auditHumanConnectionRejected(any(), any(), any(),
                any(), any(), any(), any());
        when(registry.getHumanStatus("sub-4")).thenReturn("BLOCKED");
        assertThatThrownBy(() -> checks.requireBoundPresenter(bound("news"), Map.of(), "s", "news"))
                .isInstanceOf(AgentRegistryService.AgentBlockedException.class)
                .hasMessage(StatelessDoorChecks.NOT_THE_BOUND_AGENT);
        assertThatThrownBy(() -> checks.requireActivePerson("sub-4", "amit", "s", "news"))
                .isInstanceOf(AgentRegistryService.AgentBlockedException.class)
                .hasMessage(StatelessDoorChecks.PERSON_BLOCKED);
    }

    @Test
    @DisplayName("the refusal texts are plain words: no internal names, headers or codes")
    void texts_arePlain() {
        for (String text : new String[]{StatelessDoorChecks.NOT_THE_BOUND_AGENT, StatelessDoorChecks.PERSON_BLOCKED,
                StatelessDoorChecks.PERSON_PENDING}) {
            assertThat(text.toLowerCase()).doesNotContain("intent").doesNotContain("pdp").doesNotContain("policy")
                    .doesNotContain("cnf").doesNotContain("x-").doesNotContain("assertion").doesNotContain("jwt")
                    .doesNotContain("workload");
        }
    }
}
