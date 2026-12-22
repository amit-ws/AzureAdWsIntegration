package com.ws.wsAgenticSecurityGateway.sts.service;

import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskRef;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import com.ws.wsAgenticSecurityGateway.orchestration.model.Hop;
import com.ws.wsAgenticSecurityGateway.sts.model.ActChain;
import com.ws.wsAgenticSecurityGateway.sts.model.MintRequest;
import com.ws.wsAgenticSecurityGateway.sts.model.MintedToken;
import com.ws.wsAgenticSecurityGateway.sts.model.Principal;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class HopTokenMinterTest {

    private final ScopeDeriver scopeDeriver = mock(ScopeDeriver.class);
    private final StsService stsService = mock(StsService.class);
    private final GatewayAuditService auditService = mock(GatewayAuditService.class);
    // Not revoked by default (mock returns false) — these tests cover the happy/open-mode paths.
    private final StsRevocationService revocationService = mock(StsRevocationService.class);

    private final HopTokenMinter minter =
            new HopTokenMinter(scopeDeriver, stsService, auditService, revocationService);

    private Hop hop;
    private ActChain chain;

    @BeforeEach
    void setUp() {
        hop = new Hop(CapabilityType.TOOL, "github_get_me", Map.of(), null, null);
        hop.resolve("github", "get_me");
        hop.setProtocol("MCP"); // set by the spine at dispatch; the minter reads it for the scope prefix
        chain = new ActChain(List.of(
                Principal.human("sarah", null, null, true),
                Principal.agent("agent-uuid", "client", "KEYCLOAK", true)));
    }

    @Test
    void skipsMinting_whenNoTenantResolved() {
        when(auditService.resolveTenant("s")).thenReturn("unknown");

        MintedToken result = minter.mintForHop(hop, "s", chain, "rid", "corr", 1);

        assertThat(result).isNull();
        verify(stsService, never()).mint(any());
        verify(auditService, never()).auditStsTokenMinted(any(), any(), any(), any(), any(), any(),
                any(), anyLong(), any(), any(), any(), any(), any());
    }

    @Test
    void mintsAndAudits_whenTenantResolved() {
        when(auditService.resolveTenant("s")).thenReturn("amitdev.local");
        when(scopeDeriver.derive("MCP", "github", "github_get_me", "TOOL"))
                .thenReturn("mcp:tool:github:github_get_me");
        MintedToken token = new MintedToken("jwt", "jti-1", "kid", "RS256",
                "https://gateway.local/sts/amitdev.local", "sarah", "github",
                "mcp:tool:github:github_get_me", Instant.now(), Instant.now().plusSeconds(120),
                java.util.Map.of());
        when(stsService.mint(any())).thenReturn(token);

        MintedToken result = minter.mintForHop(hop, "s", chain, "rid", "corr", 1);

        assertThat(result).isSameAs(token);
        verify(stsService).mint(any());
        verify(auditService).auditStsTokenMinted(eq("corr"), eq("s"), eq("amitdev.local"), eq("github"),
                eq("github_get_me"), eq("TOOL"), eq(token), eq(120L),
                any(), eq("rid"), any(), eq(1), isNull()); // no task on the hop -> no task on the receipt
    }

    @Test
    void sealsHopTask_intoMintRequestAndReceipt() {
        UUID taskId = UUID.randomUUID();
        String s256 = "A".repeat(43);
        hop.setTaskRef(new TaskRef(taskId, s256));
        when(auditService.resolveTenant("s")).thenReturn("amitdev.local");
        when(scopeDeriver.derive(any(), any(), any(), any())).thenReturn("mcp:tool:github:github_get_me");
        when(stsService.mint(any())).thenReturn(token());

        minter.mintForHop(hop, "s", chain, "rid", "corr", 1);

        ArgumentCaptor<MintRequest> request = ArgumentCaptor.forClass(MintRequest.class);
        verify(stsService).mint(request.capture());
        assertThat(request.getValue().taskId()).isEqualTo(taskId);
        assertThat(request.getValue().taskS256()).isEqualTo(s256);
        verify(auditService).auditStsTokenMinted(any(), any(), any(), any(), any(), any(), any(), anyLong(),
                any(), any(), any(), any(), eq(Map.of("id", taskId.toString(), "s256", s256)));
    }

    /**
     * One token lifetime (build order step 62): each hop's token asks for the gateway's one token lifetime, two
     * minutes, and its receipt records the same; a request's state is kept that long after it ends, so a token minted
     * at its last moment still finds it.
     */
    @Test
    void oneTokenLifetime_askedForAndRecorded() {
        when(auditService.resolveTenant("s")).thenReturn("amitdev.local");
        when(scopeDeriver.derive(any(), any(), any(), any())).thenReturn("mcp:tool:github:github_get_me");
        when(stsService.mint(any())).thenReturn(token());

        minter.mintForHop(hop, "s", chain, "rid", "corr", 1);

        assertThat(StsService.TOKEN_SECONDS).isEqualTo(120L);
        ArgumentCaptor<MintRequest> request = ArgumentCaptor.forClass(MintRequest.class);
        verify(stsService).mint(request.capture());
        assertThat(request.getValue().ttlSeconds()).isEqualTo(StsService.TOKEN_SECONDS);
        verify(auditService).auditStsTokenMinted(any(), any(), any(), any(), any(), any(), any(),
                eq(StsService.TOKEN_SECONDS), any(), any(), any(), any(), any());
    }

    @Test
    void noTaskOnHop_mintRequestCarriesNone() {
        when(auditService.resolveTenant("s")).thenReturn("amitdev.local");
        when(scopeDeriver.derive(any(), any(), any(), any())).thenReturn("scope");
        when(stsService.mint(any())).thenReturn(token());

        minter.mintForHop(hop, "s", chain, "rid", "corr", 1);

        ArgumentCaptor<MintRequest> request = ArgumentCaptor.forClass(MintRequest.class);
        verify(stsService).mint(request.capture());
        assertThat(request.getValue().taskId()).isNull();
        assertThat(request.getValue().taskS256()).isNull();
        assertThat(request.getValue().taskRefClaim()).isNull();
        assertThat(request.getValue().runId()).isNull();
    }

    @Test
    void hopRun_intoMintRequest() {
        UUID runId = UUID.randomUUID();
        hop.setRun(runId, com.ws.wsAgenticSecurityGateway.intent.run.RunOrigin.CONSOLE);
        when(auditService.resolveTenant("s")).thenReturn("amitdev.local");
        when(scopeDeriver.derive(any(), any(), any(), any())).thenReturn("scope");
        when(stsService.mint(any())).thenReturn(token());

        minter.mintForHop(hop, "s", chain, "rid", "corr", 1);

        ArgumentCaptor<MintRequest> request = ArgumentCaptor.forClass(MintRequest.class);
        verify(stsService).mint(request.capture());
        assertThat(request.getValue().runId()).isEqualTo(runId);
    }

    @Test
    void handedOut_intoMintRequest() {
        when(auditService.resolveTenant("s")).thenReturn("amitdev.local");
        when(scopeDeriver.derive(any(), any(), any(), any())).thenReturn("scope");
        when(stsService.mint(any())).thenReturn(token());
        ArgumentCaptor<MintRequest> request = ArgumentCaptor.forClass(MintRequest.class);

        minter.mintForHop(hop, "s", chain, "rid", "corr", 1);
        hop.setHandedOut(new com.ws.wsAgenticSecurityGateway.sts.model.HandedClaim.Value(3, List.of(2, 0)));
        minter.mintForHop(hop, "s", chain, "rid", "corr", 2);

        verify(stsService, org.mockito.Mockito.times(2)).mint(request.capture());
        assertThat(request.getAllValues().get(0).handed()).as("work handed on names nothing to carry").isNull();
        assertThat(request.getAllValues().get(1).handed())
                .isEqualTo(new com.ws.wsAgenticSecurityGateway.sts.model.HandedClaim.Value(3, List.of(0, 2)));
    }

    private static MintedToken token() {
        return new MintedToken("jwt", "jti-1", "kid", "RS256", "https://gateway.local/sts/amitdev.local", "sarah",
                "github", "scope", Instant.now(), Instant.now().plusSeconds(120), Map.of());
    }

    @Test
    void failClosed_propagatesStsMintException() {
        when(auditService.resolveTenant("s")).thenReturn("amitdev.local");
        when(scopeDeriver.derive(any(), any(), any(), any())).thenReturn("scope");
        when(stsService.mint(any())).thenThrow(new StsMintException("boom"));

        assertThatThrownBy(() -> minter.mintForHop(hop, "s", chain, "rid", "corr", 1))
                .isInstanceOf(StsMintException.class);
    }
}
