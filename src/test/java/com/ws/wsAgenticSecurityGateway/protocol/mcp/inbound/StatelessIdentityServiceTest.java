package com.ws.wsAgenticSecurityGateway.protocol.mcp.inbound;

import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayAgentEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayHumanUserEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.authConfig.repository.GatewayAuthConfigRepository;
import com.ws.wsAgenticSecurityGateway.sts.service.StsRevocationService;
import io.modelcontextprotocol.common.McpTransportContext;
import org.junit.jupiter.api.AfterEach;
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
    private final GatewayAuthConfigRepository authConfigRepository = mock(GatewayAuthConfigRepository.class);
    // Nothing revoked by default (mock returns false) — these tests cover the identity-bootstrap paths.
    private final StsRevocationService revocationService = mock(StsRevocationService.class);

    /**
     * bootstrap puts the tenant in the thread's logging context, and only cleanup takes it out. A test that leaves it
     * there hands its tenant to the next test on the thread, which a step then takes as its own.
     */
    @AfterEach
    void clearTenant() {
        org.slf4j.MDC.remove("wsTenant");
    }

    private final StatelessIdentityService service =
            new StatelessIdentityService(agentRegistry, auditService, authConfigRepository, revocationService);

    @Test
    void bootstrap_resolvesJwtIdentity_linksInMemory_withTenantFromHeader() {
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
        // tenant (from the X-WS-Tenant header) cached for STS/audit resolution
        verify(auditService).registerSessionIdentity(org.mockito.ArgumentMatchers.eq("stateless-1"), any());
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
                "agentClientId", "rogue-agent", "tokenType", "AUTOMATED_AGENT"));

        assertThatThrownBy(() -> service.bootstrap(ctx, "stateless-2"))
                .isInstanceOf(AgentRegistryService.AgentBlockedException.class);
    }

    // ── Piece 14 (intent-authZ MVP): the door's checks while intent is on ─────────────────────────────────────────

    private static final String GATEWAY_ISSUER = "https://gateway.local/sts/amitdev.local";
    private static final String IDP_ISSUER = "http://localhost:8180/realms/ws-gateway";

    private final com.ws.wsAgenticSecurityGateway.security.AgentAssertionVerifier verifier =
            mock(com.ws.wsAgenticSecurityGateway.security.AgentAssertionVerifier.class);

    /** The door as it runs with intent on: the real checks, the real issuer test, a stand-in credential verifier. */
    private StatelessIdentityService withChecks() {
        StatelessIdentityService door =
                new StatelessIdentityService(agentRegistry, auditService, authConfigRepository, revocationService);
        door.setDoorChecks(new com.ws.wsAgenticSecurityGateway.intent.service.StatelessDoorChecks(
                new com.ws.wsAgenticSecurityGateway.security.StsJwtDecoder(
                        mock(com.ws.wsAgenticSecurityGateway.sts.service.StsKeyService.class), "https://gateway.local"),
                verifier, agentRegistry, auditService));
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

    @Test
    void noChecks_gatewayTokenWithoutHeader_staysInDefault_asBefore() {
        agentAndPersonFound();
        service.bootstrap(gatewayStep(false, Map.of()), "stateless-3"); // no credential, no refusal: as before
        assertThat(tenantGivenToTheRegistry()).isEqualTo("default");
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

    @Test
    void checks_headerStillWins() {
        agentAndPersonFound();
        withChecks().bootstrap(gatewayStep(true, Map.of("X-WS-Tenant", "other.tenant")), "stateless-5");
        assertThat(tenantGivenToTheRegistry()).isEqualTo("other.tenant");
        org.slf4j.MDC.remove("wsTenant");
    }

    @Test
    void checks_identityProviderTokenWithWsTenantClaim_usesIssuer() {
        agentAndPersonFound();
        when(authConfigRepository.findFirstByIssuerUri(IDP_ISSUER)).thenReturn(java.util.Optional.of(
                com.ws.wsAgenticSecurityGateway.authConfig.entity.GatewayAuthConfigEntity.builder()
                        .wsTenantName("idp.tenant").build()));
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
        }).when(auditService).auditAgentConnectionRejected(any(), any(), any(), any(), any(), any(), any());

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
                "stateless/mcp", "Human user 'amit' is PENDING admin approval");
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
        }).when(auditService).auditAgentConnectionRejected(any(), any(), any(), any(), any(), any(), any());
        try {
            assertThatThrownBy(() -> withChecks().bootstrap(gatewayStep(false, Map.of()), "stateless-10"))
                    .isInstanceOf(AgentRegistryService.AgentBlockedException.class)
                    .hasMessage("This delegation has been revoked by an administrator.");
            org.mockito.Mockito.verifyNoInteractions(verifier);
            verify(auditService).auditAgentConnectionRejected(eq("stateless-10"), isNull(), any(), isNull(),
                    eq("stateless/mcp"), eq("HTTP-STATELESS"),
                    eq("Delegation revoked by an administrator (session or token on the revocation list)"));
            assertThat(tenantAtRecord[0]).as("the record lands under the token's tenant").isEqualTo("amitdev.local");
        } finally {
            org.slf4j.MDC.remove("wsTenant");
        }
    }

    /** A record that can't be written never turns the refusal into an error. */
    @Test
    void revokedRecordFailureStillRefuses() {
        when(revocationService.isRevoked("jti-1")).thenReturn(true);
        org.mockito.Mockito.doThrow(new IllegalStateException("audit down")).when(auditService)
                .auditAgentConnectionRejected(any(), any(), any(), any(), any(), any(), any());
        try {
            assertThatThrownBy(() -> withChecks().bootstrap(gatewayStep(false, Map.of()), "stateless-11"))
                    .isInstanceOf(AgentRegistryService.AgentBlockedException.class)
                    .hasMessage("This delegation has been revoked by an administrator.");
        } finally {
            org.slf4j.MDC.remove("wsTenant");
        }
    }
}
