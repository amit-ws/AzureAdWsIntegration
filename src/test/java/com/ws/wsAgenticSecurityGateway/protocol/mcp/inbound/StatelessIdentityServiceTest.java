package com.ws.wsAgenticSecurityGateway.protocol.mcp.inbound;

import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayAgentEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayHumanUserEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode;
import com.ws.wsAgenticSecurityGateway.authConfig.service.AuthConfigService;
import com.ws.wsAgenticSecurityGateway.security.IssuerTenants;
import com.ws.wsAgenticSecurityGateway.security.StsJwtDecoder;
import com.ws.wsAgenticSecurityGateway.security.TenantResolver;
import com.ws.wsAgenticSecurityGateway.sts.service.StsKeyService;
import com.ws.wsAgenticSecurityGateway.sts.service.StsRevocationService;
import io.modelcontextprotocol.common.McpTransportContext;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests the stateless per-request identity bootstrap (Delta 2): resolve agent/human/tenant from the JWT on
 * the transport context, link it in-memory (no DB session), and refuse blocked agents at the door.
 */
class StatelessIdentityServiceTest {

    private final AgentRegistryService agentRegistry = mock(AgentRegistryService.class);
    private final GatewayAuditService auditService = mock(GatewayAuditService.class);
    // The one tenant rule (M0b, step 4): sign-in on, the identity provider's issuer linked to one tenant.
    private final AuthConfigService authConfig = mock(AuthConfigService.class);
    private final IssuerTenants issuerTenants = mock(IssuerTenants.class);
    private final TenantResolver tenantResolver = new TenantResolver(authConfig, issuerTenants,
            new StsJwtDecoder(mock(StsKeyService.class), "https://gateway.local"));
    // Nothing revoked by default (mock returns false) — these tests cover the identity-bootstrap paths.
    private final StsRevocationService revocationService = mock(StsRevocationService.class);

    /**
     * bootstrap puts the tenant in the thread's logging context, and only cleanup takes it out. A test that leaves it
     * there hands its tenant to the next test on the thread, which a step then takes as its own.
     */
    @BeforeEach
    void signInOn() {
        when(authConfig.getEffectiveMode()).thenReturn("oauth2");
        when(issuerTenants.lookup(any())).thenReturn(new IssuerTenants.Lookup(null, IssuerTenants.Outcome.NONE));
        when(issuerTenants.lookup("https://kc/realms/ws"))
                .thenReturn(new IssuerTenants.Lookup("amitdev.local", IssuerTenants.Outcome.ONE));
        when(issuerTenants.lookup(IDP_ISSUER))
                .thenReturn(new IssuerTenants.Lookup("idp.tenant", IssuerTenants.Outcome.ONE));
        when(agentRegistry.listStanding(any(), any())).thenReturn(
                AgentRegistryService.ListStanding.nothing("No agent is known by this client id in the tenant"));
    }

    @AfterEach
    void clearTenant() {
        org.slf4j.MDC.remove("wsTenant");
    }

    private final StatelessIdentityService service =
            new StatelessIdentityService(agentRegistry, auditService, tenantResolver, revocationService);

    @Test
    void bootstrap_resolvesJwtIdentity_linksInMemory_withTenantFromTheSignIn_headerAgreeing() {
        UUID agentId = UUID.randomUUID();
        UUID humanId = UUID.randomUUID();
        when(agentRegistry.discoverAgent(any(), any(), any(), any(), any(), any(), any()))
                .thenReturn(GatewayAgentEntity.builder().id(agentId).build());
        when(agentRegistry.discoverHumanUser(any(), any(), any(), any(), any(), any(), any(), any(),
                any(), any(), any(), any(), any(), any()))
                .thenReturn(GatewayHumanUserEntity.builder().id(humanId).build());

        McpTransportContext ctx = McpTransportContext.create(Map.of(
                "jwtSubject", "sarah@acme.com",
                "agentClientId", "claude-desktop",
                "tokenType", "HUMAN_DELEGATED",
                "idpIssuer", "https://kc/realms/ws",
                "_httpHeaders", Map.of("X-WS-Tenant", "amitdev.local")));

        service.bootstrap(ctx, "stateless-1");

        // agent + human resolved from the JWT, linked in-memory (no DB session), authIdentity = subject
        verify(agentRegistry).linkSessionIdentity("stateless-1", agentId, humanId, null, "sarah@acme.com");
        // tenant (the sign-in's, which the X-WS-Tenant header agrees with) cached for STS/audit resolution
        verify(auditService).registerSessionIdentity(org.mockito.ArgumentMatchers.eq("stateless-1"),
                org.mockito.ArgumentMatchers.argThat(id -> "amitdev.local".equals(id.wsTenantName())));
    }

    @Test
    void cleanup_dropsPerRequestIdentity() {
        service.cleanup("stateless-1");
        // Agent-map link drops immediately (only synchronous readers).
        verify(agentRegistry).unlinkSession("stateless-1");
        // Audit identity is evicted after a grace window (0s in unit tests) so async audit rows keep their
        // attribution — verify it lands, but allow for the deferred scheduling.
        verify(auditService, org.mockito.Mockito.timeout(2000)).evictSessionIdentity("stateless-1");
    }

    @Test
    void bootstrap_propagatesBlockedAgent_soTheRequestIsRefused() {
        when(agentRegistry.discoverAgent(any(), any(), any(), any(), any(), any(), any()))
                .thenThrow(new AgentRegistryService.AgentBlockedException("blocked"));

        McpTransportContext ctx = McpTransportContext.create(Map.of(
                "agentClientId", "rogue-agent", "tokenType", "AUTOMATED_AGENT", "idpIssuer", IDP_ISSUER));

        assertThatThrownBy(() -> service.bootstrap(ctx, "stateless-2"))
                .isInstanceOf(AgentRegistryService.AgentBlockedException.class)
                .hasMessage("blocked");
    }

    // ── Piece 14 (intent-authZ MVP): the door's checks while intent is on ─────────────────────────────────────────

    private static final String GATEWAY_ISSUER = "https://gateway.local/sts/amitdev.local";
    private static final String IDP_ISSUER = "http://localhost:8180/realms/ws-gateway";

    private final com.ws.wsAgenticSecurityGateway.security.AgentAssertionVerifier verifier =
            mock(com.ws.wsAgenticSecurityGateway.security.AgentAssertionVerifier.class);

    /** The door as it runs with intent on: the real checks, the real issuer test, a stand-in credential verifier. */
    private StatelessIdentityService withChecks() {
        StatelessIdentityService door =
                new StatelessIdentityService(agentRegistry, auditService, tenantResolver, revocationService);
        door.setDoorChecks(new com.ws.wsAgenticSecurityGateway.intent.service.DoorChecks(
                verifier, agentRegistry, auditService, null));
        return door;
    }

    /** An agent's step with a token the gateway issued for "news" (bound to it), with or without its own credential. */
    private static McpTransportContext gatewayStep(boolean ownCredential, Map<String, Object> extraHeaders) {
        Map<String, Object> headers = new java.util.HashMap<>(extraHeaders);
        if (ownCredential) headers.put("x-agent-assertion", "Bearer own");
        return McpTransportContext.create(Map.of(
                "jwtSubject", "person-sub",
                "agentClientId", "news",
                "tokenType", "HUMAN_DELEGATED",
                "userIdentity", "amit",
                "idpIssuer", GATEWAY_ISSUER,
                "rawJwtClaims", Map.of("ws_tenant", "amitdev.local", "cnf", Map.of("workload_id", "news"),
                        "jti", "jti-1"),
                "_httpHeaders", headers));
    }

    private void agentAndPersonFound() {
        when(agentRegistry.discoverAgent(any(), any(), any(), any(), any(), any(), any()))
                .thenReturn(GatewayAgentEntity.builder().id(UUID.randomUUID()).build());
        when(agentRegistry.discoverHumanUser(any(), any(), any(), any(), any(), any(), any(), any(),
                any(), any(), any(), any(), any(), any()))
                .thenReturn(GatewayHumanUserEntity.builder().id(UUID.randomUUID()).build());
        when(verifier.verifyHeaderValue("Bearer own")).thenReturn(
                new com.ws.wsAgenticSecurityGateway.security.AgentAssertionVerifier.VerifiedAgent(
                        "news", java.util.List.of(), java.util.List.of()));
    }

    private String tenantGivenToTheRegistry() {
        org.mockito.ArgumentCaptor<String> tenant = org.mockito.ArgumentCaptor.forClass(String.class);
        verify(agentRegistry).discoverAgent(any(), any(), any(), any(), any(), any(), tenant.capture());
        return tenant.getValue();
    }

    /** M0b step 4: the tenant comes from the sign-in in every state, so without the checks too (no "default"). */
    @Test
    void noChecks_gatewayTokenWithoutHeader_usesItsSigningTenant() {
        agentAndPersonFound();
        service.bootstrap(gatewayStep(false, Map.of()), "stateless-3"); // no credential, no sender refusal: as before
        assertThat(tenantGivenToTheRegistry()).isEqualTo("amitdev.local");
        org.mockito.Mockito.verifyNoInteractions(verifier);
        service.cleanup("stateless-3");
    }

    @Test
    void checks_gatewayToken_usesItsSignedTenant() {
        agentAndPersonFound();
        withChecks().bootstrap(gatewayStep(true, Map.of()), "stateless-4");
        assertThat(tenantGivenToTheRegistry()).isEqualTo("amitdev.local");
        verify(auditService).registerSessionIdentity(org.mockito.ArgumentMatchers.eq("stateless-4"),
                org.mockito.ArgumentMatchers.argThat(id -> "amitdev.local".equals(id.wsTenantName())));
        org.slf4j.MDC.remove("wsTenant");
    }

    /** M0b step 4: a tenant header may only agree with the sign-in; one that differs is refused before any write. */
    @Test
    void aHeaderNamingAnotherTenant_isRefused_withARecord_beforeAnyRegistryWrite() {
        agentAndPersonFound();
        for (StatelessIdentityService door : new StatelessIdentityService[] {service, withChecks()}) {
            assertThatThrownBy(() -> door.bootstrap(gatewayStep(true, Map.of("X-WS-Tenant", "other.tenant")),
                    "stateless-5"))
                    .isInstanceOf(AgentRegistryService.AgentBlockedException.class)
                    .hasMessage("This sign-in doesn't match the tenant the request names.");
            assertThat(org.slf4j.MDC.get("wsTenant")).isNull();
        }
        verify(auditService, org.mockito.Mockito.times(2)).auditTenantRefused(eq("stateless-5"), isNull(), eq("news"),
                eq("stateless/mcp"), eq("HTTP-STATELESS"), eq(GatewayErrorCode.TENANT_MISMATCH), any(),
                eq("amitdev.local"));
        verify(agentRegistry, never()).discoverAgent(any(), any(), any(), any(), any(), any(), any());
        verify(auditService, never()).registerSessionIdentity(any(), any());
    }

    /** M0b step 4: an identity provider's issuer that no tenant names is refused, never put in "default". */
    @Test
    void anIssuerNoTenantNames_isRefused_neverDefault() {
        agentAndPersonFound();
        McpTransportContext ctx = McpTransportContext.create(Map.of(
                "jwtSubject", "person-sub", "agentClientId", "agent-console", "tokenType", "HUMAN_DELEGATED",
                "idpIssuer", "https://unknown.example/realms/x"));
        assertThatThrownBy(() -> service.bootstrap(ctx, "stateless-12"))
                .isInstanceOf(AgentRegistryService.AgentBlockedException.class)
                .hasMessage("The gateway doesn't know which tenant this sign-in belongs to.");
        verify(auditService).auditTenantRefused(eq("stateless-12"), isNull(), eq("agent-console"), eq("stateless/mcp"),
                eq("HTTP-STATELESS"), eq(GatewayErrorCode.TENANT_UNKNOWN), any(), isNull());
        verify(agentRegistry, never()).discoverAgent(any(), any(), any(), any(), any(), any(), any());
    }

    /** With sign-in off on the gateway (mode none), nothing changes: the header, else "default". */
    @Test
    void signInOff_headerElseDefault_asBefore() {
        when(authConfig.getEffectiveMode()).thenReturn("none");
        agentAndPersonFound();
        service.bootstrap(McpTransportContext.create(Map.of("agentClientId", "news",
                "_httpHeaders", Map.of("X-WS-Tenant", "named.tenant"))), "stateless-13");
        service.bootstrap(McpTransportContext.create(Map.of("agentClientId", "news")), "stateless-14");
        org.mockito.ArgumentCaptor<String> tenant = org.mockito.ArgumentCaptor.forClass(String.class);
        verify(agentRegistry, org.mockito.Mockito.times(2))
                .discoverAgent(any(), any(), any(), any(), any(), any(), tenant.capture());
        assertThat(tenant.getAllValues()).containsExactly("named.tenant", "default");
        service.cleanup("stateless-13");
        service.cleanup("stateless-14");
    }

    @Test
    void checks_identityProviderTokenWithWsTenantClaim_usesIssuer() {
        agentAndPersonFound();
        McpTransportContext ctx = McpTransportContext.create(Map.of(
                "jwtSubject", "person-sub", "agentClientId", "agent-console", "tokenType", "HUMAN_DELEGATED",
                "idpIssuer", IDP_ISSUER, "rawJwtClaims", Map.of("ws_tenant", "chosen.by.claim")));
        withChecks().bootstrap(ctx, "stateless-6");
        assertThat(tenantGivenToTheRegistry()).isEqualTo("idp.tenant");
        org.slf4j.MDC.remove("wsTenant");
    }

    @Test
    void checks_senderRefused_beforeAnyRegistryWrite() {
        agentAndPersonFound();
        String[] tenantAtRecord = new String[1];
        org.mockito.Mockito.doAnswer(inv -> {
            tenantAtRecord[0] = org.slf4j.MDC.get("wsTenant");
            return null;
        }).when(auditService).auditAgentConnectionRejected(any(), any(), any(), any(), any(), any(), any(), any());

        assertThatThrownBy(() -> withChecks().bootstrap(gatewayStep(false, Map.of()), "stateless-7"))
                .isInstanceOf(AgentRegistryService.AgentBlockedException.class)
                .hasMessage("This delegation can only be used by the agent it was issued to, presented with that "
                        + "agent's own credential.");
        verify(agentRegistry, never()).discoverAgent(any(), any(), any(), any(), any(), any(), any());
        verify(agentRegistry, never()).discoverHumanUser(any(), any(), any(), any(), any(), any(), any(), any(),
                any(), any(), any(), any(), any(), any());
        verify(agentRegistry, never()).linkSessionIdentity(any(), any(), any(), any(), any());
        verify(auditService, never()).registerSessionIdentity(any(), any());
        assertThat(tenantAtRecord[0]).isEqualTo("amitdev.local"); // the record lands under the token's tenant
        org.slf4j.MDC.remove("wsTenant");
    }

    @Test
    void checks_personCheckedAfterDiscovery_pendingRefused_nothingLinked() {
        agentAndPersonFound();
        when(agentRegistry.getHumanStatus("person-sub")).thenReturn("PENDING");
        assertThatThrownBy(() -> withChecks().bootstrap(gatewayStep(true, Map.of()), "stateless-8"))
                .isInstanceOf(AgentRegistryService.AgentBlockedException.class)
                .hasMessage("The person this request acts for is waiting for an administrator's approval.");
        org.mockito.InOrder order = org.mockito.Mockito.inOrder(agentRegistry);
        order.verify(agentRegistry).discoverHumanUser(any(), any(), any(), any(), any(), any(), any(), any(),
                any(), any(), any(), any(), any(), any());
        order.verify(agentRegistry).getHumanStatus("person-sub");
        verify(agentRegistry, never()).linkSessionIdentity(any(), any(), any(), any(), any());
        verify(auditService, never()).registerSessionIdentity(any(), any());
        verify(auditService).auditHumanConnectionRejected("stateless-8", null, "amit", "person-sub", "news",
                "stateless/mcp", "Human user 'amit' is PENDING admin approval",
                GatewayErrorCode.HUMAN_PENDING_APPROVAL, null, "MCP");
        org.slf4j.MDC.remove("wsTenant");
    }

    @Test
    void checks_blockedPerson_refused() {
        agentAndPersonFound();
        when(agentRegistry.getHumanStatus("person-sub")).thenReturn("BLOCKED");
        assertThatThrownBy(() -> withChecks().bootstrap(gatewayStep(true, Map.of()), "stateless-9"))
                .isInstanceOf(AgentRegistryService.AgentBlockedException.class)
                .hasMessage("The person this request acts for has been blocked by an administrator.");
        org.slf4j.MDC.remove("wsTenant");
    }

    /** A revoked delegation is still refused first, in the same words, and now leaves a record (M0b). */
    @Test
    void checks_revokedStillRefusedFirst_textUnchanged() {
        when(revocationService.isRevoked("jti-1")).thenReturn(true);
        String[] tenantAtRecord = new String[1];
        org.mockito.Mockito.doAnswer(inv -> {
            tenantAtRecord[0] = org.slf4j.MDC.get("wsTenant");
            return null;
        }).when(auditService).auditAgentConnectionRejected(any(), any(), any(), any(), any(), any(), any(), any());
        try {
            assertThatThrownBy(() -> withChecks().bootstrap(gatewayStep(false, Map.of()), "stateless-10"))
                    .isInstanceOf(AgentRegistryService.AgentBlockedException.class)
                    .hasMessage("This delegation has been revoked by an administrator.");
            org.mockito.Mockito.verifyNoInteractions(verifier);
            verify(auditService).auditAgentConnectionRejected(eq("stateless-10"), isNull(), any(), isNull(),
                    eq("stateless/mcp"), eq("HTTP-STATELESS"),
                    eq("Delegation revoked by an administrator (session or token on the revocation list)"),
                    eq(GatewayErrorCode.TOKEN_REVOKED));
            assertThat(tenantAtRecord[0]).as("the record lands under the token's tenant").isEqualTo("amitdev.local");
        } finally {
            org.slf4j.MDC.remove("wsTenant");
        }
    }

    /**
     * A deprovisioned or blocked agent's call gets the words its lists get and a record, before anything is written to
     * the registry (M1 review: calls had other words, naming the version "stateless", and no record).
     */
    @Test
    void deprovisionedOrBlockedAgentsCallIsRefusedWithTheListsWordsAndARecord() {
        when(agentRegistry.listStanding("rogue-agent", "idp.tenant")).thenReturn(
                AgentRegistryService.ListStanding.refused(GatewayErrorCode.AGENT_BLOCKED,
                        "Agent 'rogue-agent' is blocked by admin. Contact your gateway administrator.",
                        "Agent 'rogue-agent' is BLOCKED"));
        McpTransportContext ctx = McpTransportContext.create(Map.of(
                "agentClientId", "rogue-agent", "tokenType", "AUTOMATED_AGENT", "idpIssuer", IDP_ISSUER));

        assertThatThrownBy(() -> withChecks().bootstrap(ctx, "stateless-12"))
                .isInstanceOf(AgentRegistryService.AgentBlockedException.class)
                .hasMessage("Agent 'rogue-agent' is blocked by admin. Contact your gateway administrator.");

        verify(auditService).auditAgentConnectionRejected("stateless-12", null, "rogue-agent", null, "stateless/mcp",
                "HTTP-STATELESS", "Agent 'rogue-agent' is BLOCKED", GatewayErrorCode.AGENT_BLOCKED);
        verify(agentRegistry, never()).discoverAgent(any(), any(), any(), any(), any(), any(), any());
        verify(agentRegistry, never()).linkSessionIdentity(any(), any(), any(), any(), any());
    }

    /** A blocked service identity's call is refused, and one waiting for approval too, as on the session door. */
    @Test
    void serviceIdentityStatusIsCheckedOnCalls() {
        when(agentRegistry.discoverAgent(any(), any(), any(), any(), any(), any(), any()))
                .thenReturn(GatewayAgentEntity.builder().id(UUID.randomUUID()).build());
        when(agentRegistry.getNhiStatus("sa-1")).thenReturn("BLOCKED");
        when(agentRegistry.getNhiStatus("sa-2")).thenReturn("PENDING");
        StatelessIdentityService door = withChecks();

        for (String[] identity : new String[][] {{"sa-1", "has been blocked"}, {"sa-2", "is pending admin approval"}}) {
            McpTransportContext ctx = McpTransportContext.create(Map.of("jwtSubject", identity[0],
                    "agentClientId", "market-data", "tokenType", "AUTOMATED_AGENT", "idpIssuer", IDP_ISSUER));

            assertThatThrownBy(() -> door.bootstrap(ctx, "stateless-13"))
                    .isInstanceOf(AgentRegistryService.AgentBlockedException.class)
                    .hasMessageStartingWith("Service identity 'market-data' " + identity[1]);
        }
        verify(agentRegistry, never()).linkSessionIdentity(any(), any(), any(), any(), any());
    }

    /** A record that can't be written never turns the refusal into an error. */
    @Test
    void revokedRecordFailureStillRefuses() {
        when(revocationService.isRevoked("jti-1")).thenReturn(true);
        org.mockito.Mockito.doThrow(new IllegalStateException("audit down")).when(auditService)
                .auditAgentConnectionRejected(any(), any(), any(), any(), any(), any(), any(), any());
        try {
            assertThatThrownBy(() -> withChecks().bootstrap(gatewayStep(false, Map.of()), "stateless-11"))
                    .isInstanceOf(AgentRegistryService.AgentBlockedException.class)
                    .hasMessage("This delegation has been revoked by an administrator.");
        } finally {
            org.slf4j.MDC.remove("wsTenant");
        }
    }

    /**
     * A blocked person or service identity is refused before anything is written to the registry, as on the session
     * door (M1 re-review: the call rewrote the agent's row first). One waiting for approval is still recorded first,
     * and then refused, as before.
     */
    @Test
    void blockedPersonOrServiceIdentityIsRefusedBeforeAnythingIsWritten() {
        agentAndPersonFound();
        when(agentRegistry.getHumanStatus("person-sub")).thenReturn("BLOCKED");
        assertThatThrownBy(() -> withChecks().bootstrap(gatewayStep(true, Map.of()), "stateless-14"))
                .isInstanceOf(AgentRegistryService.AgentBlockedException.class)
                .hasMessage("The person this request acts for has been blocked by an administrator.");

        when(agentRegistry.getNhiStatus("sa-1")).thenReturn("BLOCKED");
        McpTransportContext service = McpTransportContext.create(Map.of("jwtSubject", "sa-1",
                "agentClientId", "market-data", "tokenType", "AUTOMATED_AGENT", "idpIssuer", IDP_ISSUER));
        assertThatThrownBy(() -> withChecks().bootstrap(service, "stateless-15"))
                .isInstanceOf(AgentRegistryService.AgentBlockedException.class)
                .hasMessageStartingWith("Service identity 'market-data' has been blocked");

        verify(agentRegistry, never()).discoverAgent(any(), any(), any(), any(), any(), any(), any());
        verify(agentRegistry, never()).discoverHumanUser(any(), any(), any(), any(), any(), any(), any(), any(),
                any(), any(), any(), any(), any(), any());
        org.slf4j.MDC.remove("wsTenant");
    }

    /**
     * An agent an administrator blocks while its call is being checked is refused with the words its lists get and a
     * record (M1 re-review: the call got the old words, naming the version "stateless", and no record).
     */
    @Test
    void anAgentBlockedWhileItsCallIsCheckedIsRefusedWithTheListsWordsAndARecord() {
        when(agentRegistry.listStanding("market-data", "idp.tenant")).thenReturn(
                AgentRegistryService.ListStanding.usable(UUID.randomUUID()),
                AgentRegistryService.ListStanding.refused(GatewayErrorCode.AGENT_BLOCKED,
                        "Agent 'market-data' is blocked by admin. Contact your gateway administrator.",
                        "Agent 'market-data' is BLOCKED"));
        when(agentRegistry.discoverAgent(any(), any(), any(), any(), any(), any(), any())).thenThrow(
                new AgentRegistryService.AgentBlockedException(
                        "Agent 'market-data' vstateless is blocked by admin. Contact your gateway administrator."));
        McpTransportContext ctx = McpTransportContext.create(Map.of(
                "agentClientId", "market-data", "tokenType", "AUTOMATED_AGENT", "idpIssuer", IDP_ISSUER));

        assertThatThrownBy(() -> withChecks().bootstrap(ctx, "stateless-16"))
                .isInstanceOf(AgentRegistryService.AgentBlockedException.class)
                .hasMessage("Agent 'market-data' is blocked by admin. Contact your gateway administrator.");

        verify(auditService).auditAgentConnectionRejected("stateless-16", null, "market-data", null, "stateless/mcp",
                "HTTP-STATELESS", "Agent 'market-data' is BLOCKED", GatewayErrorCode.AGENT_BLOCKED);
        verify(agentRegistry, never()).linkSessionIdentity(any(), any(), any(), any(), any());
    }
}
