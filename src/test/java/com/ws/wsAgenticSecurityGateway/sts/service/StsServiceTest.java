package com.ws.wsAgenticSecurityGateway.sts.service;

import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.ws.wsAgenticSecurityGateway.sts.model.ActChain;
import com.ws.wsAgenticSecurityGateway.sts.model.ApprovalClaim;
import com.ws.wsAgenticSecurityGateway.sts.model.HandedClaim;
import com.ws.wsAgenticSecurityGateway.sts.model.MintRequest;
import com.ws.wsAgenticSecurityGateway.sts.model.MintedToken;
import com.ws.wsAgenticSecurityGateway.sts.model.Principal;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link StsService} — real Nimbus signing key, mocked key service. Proves the minted
 * token carries the locked claim set, verifies against the signing key, and that mint is fail-closed.
 */
class StsServiceTest {

    private final StsKeyService keyService = mock(StsKeyService.class);
    private StsService sts;
    private RSAKey signingKey;
    private final UUID agentUuid = UUID.randomUUID();

    @BeforeEach
    void setUp() throws Exception {
        signingKey = new RSAKeyGenerator(2048).keyID("kid-1").generate();
        sts = new StsService(keyService, "https://gateway.local");
    }

    private MintRequest req() {
        ActChain chain = new ActChain(List.of(
                Principal.human("sarah@acme.com", "sarah", "https://kc", true),
                Principal.agent(agentUuid.toString(), "agent-client", "KEYCLOAK", true)));
        return new MintRequest("acme", chain, "github",
                "mcp:tool:github:github_get_me", "trace-abc", "corr-1", 120);
    }

    @Test
    void mint_producesLockedClaims_thatVerifyAgainstSigningKey() throws Exception {
        when(keyService.activeSigningKey("acme")).thenReturn(signingKey);

        MintedToken minted = sts.mint(req());
        assertThat(minted.jti()).isNotBlank();
        assertThat(minted.kid()).isEqualTo("kid-1");
        assertThat(minted.expiresAt()).isAfter(Instant.now());

        // Enriched receipt: the returned MintedToken mirrors exactly what the signed JWT carries.
        assertThat(minted.alg()).isEqualTo("RS256");
        assertThat(minted.issuer()).isEqualTo("https://gateway.local/sts/acme");
        assertThat(minted.subject()).isEqualTo("sarah@acme.com");
        assertThat(minted.audience()).isEqualTo("github");
        assertThat(minted.scope()).isEqualTo("mcp:tool:github:github_get_me");
        assertThat(minted.issuedAt()).isBeforeOrEqualTo(Instant.now());

        SignedJWT jwt = SignedJWT.parse(minted.token());
        assertThat(jwt.verify(new RSASSAVerifier(signingKey.toPublicJWK()))).isTrue();
        assertThat(jwt.getHeader().getKeyID()).isEqualTo("kid-1");

        JWTClaimsSet c = jwt.getJWTClaimsSet();
        assertThat(c.getIssuer()).isEqualTo("https://gateway.local/sts/acme");
        assertThat(c.getSubject()).isEqualTo("sarah@acme.com");
        assertThat(c.getAudience()).containsExactly("github");
        assertThat(c.getJWTID()).isEqualTo(minted.jti());
        assertThat(c.getStringClaim("scope")).isEqualTo("mcp:tool:github:github_get_me");
        assertThat(c.getStringClaim("trace_id")).isEqualTo("trace-abc");
        assertThat(c.getStringClaim("corr_id")).isEqualTo("corr-1");
        assertThat(c.getStringClaim("ws_tenant")).isEqualTo("acme");
        assertThat(c.getExpirationTime()).isNotNull();

        List<?> actChain = (List<?>) c.getClaim("act_chain");
        assertThat(actChain).hasSize(2);

        // RFC 8693 nested actor claim: the current actor is the token's act.sub; single-hop has no nested act.
        Map<String, Object> act = c.getJSONObjectClaim("act");
        assertThat(act).containsEntry("sub", agentUuid.toString());
        assertThat(act).doesNotContainKey("act");
    }

    // ── Intent (piece 6): the person's task sealed into the token ────────────────────────────────────

    private static final String S256 = "Abc_-0123456789abcdefghijklmnopqrstuvwxyzAB";

    private MintRequest req(UUID taskId, String taskS256) {
        MintRequest r = req();
        return new MintRequest(r.tenant(), r.actChain(), r.targetServer(), r.scope(), r.traceId(),
                r.correlationId(), r.ttlSeconds(), taskId, taskS256);
    }

    @Test
    void mint_withTask_sealsExactlyIdAndS256_andStillVerifies() throws Exception {
        when(keyService.activeSigningKey("acme")).thenReturn(signingKey);
        UUID taskId = UUID.randomUUID();

        SignedJWT jwt = SignedJWT.parse(sts.mint(req(taskId, S256)).token());

        assertThat(jwt.verify(new RSASSAVerifier(signingKey.toPublicJWK()))).isTrue();
        assertThat(jwt.getJWTClaimsSet().getJSONObjectClaim("task_ref"))
                .isEqualTo(Map.of("id", taskId.toString(), "s256", S256));
    }

    @Test
    void mint_withoutTask_claimSetIsExactlyAsBefore() throws Exception {
        when(keyService.activeSigningKey("acme")).thenReturn(signingKey);

        JWTClaimsSet c = SignedJWT.parse(sts.mint(req()).token()).getJWTClaimsSet();

        // Pins "a step without a task or a run mints the same token as before": no task_ref, no run_id, and no
        // other claim added or lost.
        assertThat(c.getClaims().keySet()).containsExactlyInAnyOrder("iss", "sub", "aud", "iat", "nbf", "exp", "jti",
                "act_chain", "scope", "trace_id", "corr_id", "ws_tenant", "obo_invariants", "act");
    }

    private MintRequest req(UUID taskId, String taskS256, UUID runId) {
        MintRequest r = req();
        return new MintRequest(r.tenant(), r.actChain(), r.targetServer(), r.scope(), r.traceId(),
                r.correlationId(), r.ttlSeconds(), taskId, taskS256, runId);
    }

    @Test
    void mint_withRun_addsOnlyRunId() throws Exception {
        when(keyService.activeSigningKey("acme")).thenReturn(signingKey);
        UUID runId = UUID.randomUUID();

        SignedJWT jwt = SignedJWT.parse(sts.mint(req(null, null, runId)).token());

        assertThat(jwt.verify(new RSASSAVerifier(signingKey.toPublicJWK()))).isTrue();
        JWTClaimsSet c = jwt.getJWTClaimsSet();
        assertThat(c.getStringClaim("run_id")).isEqualTo(runId.toString());
        assertThat(c.getClaims().keySet()).containsExactlyInAnyOrder("iss", "sub", "aud", "iat", "nbf", "exp", "jti",
                "act_chain", "scope", "trace_id", "corr_id", "ws_tenant", "obo_invariants", "act", "run_id");
    }

    @Test
    void mint_withDoor_addsOnlyDoor() throws Exception {
        // Build order step 44: the door the person's request came through, so the next agent's steps use its setting
        when(keyService.activeSigningKey("acme")).thenReturn(signingKey);
        UUID runId = UUID.randomUUID();
        MintRequest r = req();
        MintRequest withDoor = new MintRequest(r.tenant(), r.actChain(), r.targetServer(), r.scope(), r.traceId(),
                r.correlationId(), r.ttlSeconds(), null, null, runId, "agent-console");

        JWTClaimsSet c = SignedJWT.parse(sts.mint(withDoor).token()).getJWTClaimsSet();

        assertThat(c.getStringClaim("ws_door")).isEqualTo("agent-console");
        assertThat(c.getClaims().keySet()).containsExactlyInAnyOrder("iss", "sub", "aud", "iat", "nbf", "exp", "jti",
                "act_chain", "scope", "trace_id", "corr_id", "ws_tenant", "obo_invariants", "act", "run_id",
                "ws_door");
        // a blank door is never sealed
        MintRequest blank = new MintRequest(r.tenant(), r.actChain(), r.targetServer(), r.scope(), r.traceId(),
                r.correlationId(), r.ttlSeconds(), null, null, runId, " ");
        assertThat(SignedJWT.parse(sts.mint(blank).token()).getJWTClaimsSet().getClaims()).doesNotContainKey("ws_door");
    }

    @Test
    void mint_withTaskAndRun_addsBoth() throws Exception {
        when(keyService.activeSigningKey("acme")).thenReturn(signingKey);
        UUID taskId = UUID.randomUUID();
        UUID runId = UUID.randomUUID();

        JWTClaimsSet c = SignedJWT.parse(sts.mint(req(taskId, S256, runId)).token()).getJWTClaimsSet();

        assertThat(c.getJSONObjectClaim("task_ref")).isEqualTo(Map.of("id", taskId.toString(), "s256", S256));
        assertThat(c.getStringClaim("run_id")).isEqualTo(runId.toString());
    }

    /** Build order step 89: a request that carries the approval its steps run under. */
    private MintRequest withApproval(ApprovalClaim.Value approval) {
        MintRequest r = req();
        return new MintRequest(r.tenant(), r.actChain(), r.targetServer(), r.scope(), r.traceId(), r.correlationId(),
                r.ttlSeconds(), null, null, null, null, approval);
    }

    @Test
    void mint_withApproval_sealsIt_andEndsWithTheApprovedRun() throws Exception {
        // Build order step 89: the approval travels with the token, and the token ends no later than the approved run
        when(keyService.activeSigningKey("acme")).thenReturn(signingKey);
        UUID card = UUID.randomUUID();
        long until = Instant.now().plusSeconds(40).getEpochSecond();

        MintedToken minted = sts.mint(withApproval(new ApprovalClaim.Value(card, S256, until)));
        SignedJWT jwt = SignedJWT.parse(minted.token());

        assertThat(jwt.verify(new RSASSAVerifier(signingKey.toPublicJWK()))).isTrue();
        JWTClaimsSet c = jwt.getJWTClaimsSet();
        assertThat(c.getJSONObjectClaim("ws_approval"))
                .isEqualTo(Map.of("ref", card.toString(), "call", S256, "until", until));
        assertThat(c.getExpirationTime().toInstant()).isEqualTo(Instant.ofEpochSecond(until));
        assertThat(minted.expiresAt()).isEqualTo(Instant.ofEpochSecond(until));
        assertThat(c.getClaims().keySet()).containsExactlyInAnyOrder("iss", "sub", "aud", "iat", "nbf", "exp", "jti",
                "act_chain", "scope", "trace_id", "corr_id", "ws_tenant", "obo_invariants", "act", "ws_approval");
    }

    @Test
    void mint_withHanded_sealsWhatTheWorkCarries() throws Exception {
        // Build order step 90: work handed to another agent carries the places of the request's values it names
        when(keyService.activeSigningKey("acme")).thenReturn(signingKey);
        MintRequest r = req();
        MintedToken minted = sts.mint(new MintRequest(r.tenant(), r.actChain(), r.targetServer(), r.scope(),
                r.traceId(), r.correlationId(), r.ttlSeconds(), null, null, null, null, null,
                new HandedClaim.Value(3, List.of(2, 0))));
        JWTClaimsSet c = SignedJWT.parse(minted.token()).getJWTClaimsSet();
        assertThat(c.getJSONObjectClaim("ws_handed")).isEqualTo(Map.of("of", 3L, "ids", List.of(0L, 2L)));
        assertThat(HandedClaim.fromClaim(c.getJSONObjectClaim("ws_handed")))
                .contains(new HandedClaim.Value(3, List.of(0, 2)));

        MintedToken readsOnly = sts.mint(new MintRequest(r.tenant(), r.actChain(), r.targetServer(), r.scope(),
                r.traceId(), r.correlationId(), r.ttlSeconds(), null, null, null, null, null,
                HandedClaim.Value.READS_ONLY));
        assertThat(SignedJWT.parse(readsOnly.token()).getJWTClaimsSet().getJSONObjectClaim("ws_handed"))
                .isEqualTo(Map.of("of", 0L, "ids", List.of()));
        assertThat(SignedJWT.parse(sts.mint(req()).token()).getJWTClaimsSet().getClaims()).doesNotContainKey(
                "ws_handed");
    }

    @Test
    void mint_withApprovalEndingLater_keepsItsOwnLifetime() throws Exception {
        // a run that ends after the token's own two minutes doesn't lengthen the token
        when(keyService.activeSigningKey("acme")).thenReturn(signingKey);
        long until = Instant.now().plusSeconds(3600).getEpochSecond();

        MintedToken minted = sts.mint(withApproval(new ApprovalClaim.Value(UUID.randomUUID(), S256, until)));

        assertThat(minted.expiresAt()).isBefore(Instant.now().plusSeconds(121))
                .isEqualTo(minted.issuedAt().plusSeconds(120));
    }

    @Test
    void mint_withApprovalThatEnded_isRefused() {
        // no token is minted for a step of an approved run that is over, so nothing it causes can run
        when(keyService.activeSigningKey("acme")).thenReturn(signingKey);
        long ended = Instant.now().minusSeconds(1).getEpochSecond();

        assertThatThrownBy(() -> sts.mint(withApproval(new ApprovalClaim.Value(UUID.randomUUID(), S256, ended))))
                .isInstanceOf(StsMintException.class);
    }

    @Test
    void mint_withMalformedTask_mintsWithoutSeal_neverFails() throws Exception {
        when(keyService.activeSigningKey("acme")).thenReturn(signingKey);

        MintedToken minted = sts.mint(req(UUID.randomUUID(), "too-short"));

        assertThat(SignedJWT.parse(minted.token()).getJWTClaimsSet().getClaim("task_ref")).isNull();
    }

    @Test
    void mint_isFailClosed_whenSigningKeyUnavailable() {
        when(keyService.activeSigningKey("acme")).thenThrow(new IllegalStateException("no key"));
        assertThatThrownBy(() -> sts.mint(req())).isInstanceOf(StsMintException.class);
    }

    /** A token for an agent-to-agent hop: bound to the agent that receives it, carrying the person's request. */
    private MintRequest handOff(UUID taskId, String scope) {
        MintRequest r = req();
        return new MintRequest(r.tenant(), r.actChain(), "market-data", scope, r.traceId(), r.correlationId(),
                r.ttlSeconds(), taskId, taskId == null ? null : S256);
    }

    @Test
    @org.junit.jupiter.api.DisplayName("step 73: a token bound to the agent that receives it and carrying a request is "
            + "a hand-off of that request to that agent, recorded before the token leaves; a hand-off that can't be "
            + "recorded isn't made")
    void handOffs() throws Exception {
        when(keyService.activeSigningKey("acme")).thenReturn(signingKey);
        List<Object[]> heard = new java.util.ArrayList<>();
        sts.setHandOffListener((tenant, sub, idp, agent, taskId, jti, at) ->
                heard.add(new Object[]{tenant, sub, idp, agent, taskId, jti, at}));
        UUID taskId = UUID.randomUUID();

        MintedToken minted = sts.mint(handOff(taskId, "a2a:skill:market-data:quote"));
        assertThat(heard).hasSize(1);
        assertThat(heard.get(0)).containsExactly("acme", "sarah@acme.com", "https://kc", "market-data", taskId,
                minted.jti(), minted.issuedAt());
        JWTClaimsSet c = SignedJWT.parse(minted.token()).getJWTClaimsSet();
        assertThat(c.getJSONObjectClaim("cnf")).isEqualTo(Map.of("workload_id", "market-data"));

        sts.mint(handOff(taskId, "mcp:tool:market-data:quote"));
        sts.mint(handOff(null, "a2a:skill:market-data:quote"));
        MintRequest r = req();
        sts.mint(new MintRequest(r.tenant(), r.actChain(), "market-data", "a2a:skill:market-data:quote", r.traceId(),
                r.correlationId(), r.ttlSeconds(), UUID.randomUUID(), "too-short"));
        assertThat(heard).as("a tool token, a token with no request or a malformed one hands nothing").hasSize(1);

        sts.setHandOffListener((tenant, sub, idp, agent, t, jti, at) -> {
            throw new IllegalStateException("full");
        });
        assertThatThrownBy(() -> sts.mint(handOff(taskId, "a2a:skill:market-data:quote")))
                .isInstanceOf(StsMintException.class);
        sts.mint(handOff(taskId, "mcp:tool:market-data:quote")); // a tool token isn't a hand-off: still minted
    }
}
