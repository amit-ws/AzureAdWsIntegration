package com.ws.wsAgenticSecurityGateway.intent.service;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.authConfig.service.AuthConfigService;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.capture.IntentCaptureService;
import com.ws.wsAgenticSecurityGateway.intent.kind.TestKinds;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode;
import com.ws.wsAgenticSecurityGateway.intent.model.SealOutcome;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskRef;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import com.ws.wsAgenticSecurityGateway.orchestration.model.Hop;
import com.ws.wsAgenticSecurityGateway.orchestration.model.RequestAttributeKeys;
import com.ws.wsAgenticSecurityGateway.orchestration.model.RequestContext;
import com.ws.wsAgenticSecurityGateway.security.StsJwtDecoder;
import com.ws.wsAgenticSecurityGateway.sts.model.ActChain;
import com.ws.wsAgenticSecurityGateway.sts.model.MintRequest;
import com.ws.wsAgenticSecurityGateway.sts.model.MintedToken;
import com.ws.wsAgenticSecurityGateway.sts.model.Principal;
import com.ws.wsAgenticSecurityGateway.sts.service.HopTokenMinter;
import com.ws.wsAgenticSecurityGateway.sts.service.ScopeDeriver;
import com.ws.wsAgenticSecurityGateway.sts.service.StsKeyService;
import com.ws.wsAgenticSecurityGateway.sts.service.StsRevocationService;
import com.ws.wsAgenticSecurityGateway.sts.service.StsService;
import com.ws.wsAgenticSecurityGateway.support.Steps;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtException;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * The seal end to end (intent-authZ MVP, piece 6), with real signing and real verification: the task on hop 1 is
 * sealed into the token the gateway issues, the agent presents that token back, the gateway reads the task from it and
 * seals the same task into the next token. Only the database, the model and the audit writer are stand-ins.
 */
class TaskSealRoundTripTest {

    private static final String TENANT = "amitdev.local";
    private static final String ISSUER_BASE = "https://gateway.local";

    private RSAKey key;
    private StsKeyService keyService;
    private GatewayAuditService audit;
    private IntentProperties props;
    private HopTokenMinter minter;
    private StsJwtDecoder decoder;
    private FrontDoorTaskBinder binder;
    private ActChain chain;

    @BeforeEach
    void setUp() throws Exception {
        key = new RSAKeyGenerator(2048).keyID("k1").generate();
        keyService = mock(StsKeyService.class);
        when(keyService.activeSigningKey(TENANT)).thenReturn(key);
        when(keyService.jwks(TENANT)).thenReturn(new JWKSet(key.toPublicJWK()));

        audit = mock(GatewayAuditService.class);
        when(audit.resolveTenant(anyString())).thenReturn(TENANT);
        ScopeDeriver scopes = mock(ScopeDeriver.class);
        when(scopes.derive(any(), any(), any(), any())).thenAnswer(inv -> "a2a:skill:" + inv.getArgument(1)
                + ":" + inv.getArgument(2));
        minter = new HopTokenMinter(scopes, new StsService(keyService, ISSUER_BASE), audit,
                mock(StsRevocationService.class));

        decoder = new StsJwtDecoder(keyService, ISSUER_BASE);
        props = new IntentProperties();
        binder = new FrontDoorTaskBinder(props, mock(TaskStore.class), mock(IntentCaptureService.class), decoder,
                mock(AuthConfigService.class));

        chain = new ActChain(List.of(
                Principal.human("person-sub", "person", "http://localhost:8180/realms/ws-gateway", true),
                Principal.agent(UUID.randomUUID().toString(), "agent-console", "KEYCLOAK", true)));
    }

    private Hop hop(String publicName, String server, Map<String, Object> attrs) {
        Hop h = new Hop(CapabilityType.SKILL, publicName, Map.of(), null,
                attrs != null ? new RequestContext(null, null, attrs::get) : RequestContext.empty());
        h.resolve(server, publicName.substring(publicName.indexOf('.') + 1));
        h.setProtocol("A2A");
        h.setTraceId("trace-1");
        return h;
    }

    /** What the gateway's sign-in filter puts in the request for a verified token (GatewayOAuth2Filter). */
    private static Map<String, Object> attrsFrom(Jwt jwt) {
        Map<String, Object> a = new HashMap<>();
        a.put(RequestAttributeKeys.IDP_ISSUER, jwt.getIssuer() != null ? jwt.getIssuer().toString() : null);
        a.put(RequestAttributeKeys.RAW_JWT_CLAIMS, new HashMap<>(jwt.getClaims()));
        a.put(RequestAttributeKeys.JWT_SUBJECT, jwt.getSubject());
        return a;
    }

    private static TaskRef ref() {
        return new TaskRef(UUID.randomUUID(), CanonicalJson.s256("the task's canonical bytes"));
    }

    @Test
    @DisplayName("the task survives the hops: sealed, presented back, read, and sealed again into the next token")
    void sealSurvivesHops() {
        TaskRef ref = ref();
        Hop first = hop("advisor.analyze", "advisor", null);
        first.setTaskRef(ref); // what the front door sets on the console's call
        MintedToken t1 = minter.mintForHop(first, "s1", chain, "r1", "c1", 1);

        Jwt presented = decoder.decode(t1.token()); // the advisor presents its token back
        Map<String, Object> claim = presented.getClaim("task_ref");
        assertThat(claim).isEqualTo(Map.of("id", ref.id().toString(), "s256", ref.s256()));

        Hop second = hop("news.sentiment", "news", attrsFrom(presented));
        binder.bind(second, chain, TENANT);
        assertThat(second.sealOutcome().outcome()).isEqualTo(SealOutcome.Outcome.CARRIED);
        assertThat(second.taskRef()).isEqualTo(ref);

        MintedToken t2 = minter.mintForHop(second, "s2", chain, "r2", "c2", 2);
        Jwt next = decoder.decode(t2.token());
        assertThat((Map<String, Object>) next.getClaim("task_ref")).isEqualTo(claim);
        assertThat(next.getId()).isNotEqualTo(presented.getId());

        verify(audit, times(2)).auditStsTokenMinted(any(), any(), any(), any(), any(), any(), any(), anyLong(),
                any(), any(), any(), any(), eq(claim));
    }

    @Test
    @DisplayName("piece 7: on an agent's step the task owner is the person carried in the token's chain, so the "
            + "task checks out; the token's own issuer would not")
    void ownerCheckOnAgentStep() {
        TaskRef ref = ref();
        Hop first = hop("advisor.analyze", "advisor", null);
        first.setTaskRef(ref);
        Jwt presented = decoder.decode(minter.mintForHop(first, "s1", chain, "r1", "c1", 1).token());

        ActChain carried = ActChain.fromClaim(presented.getClaim("act_chain"));
        Principal root = carried.root();
        assertThat(root.type()).isEqualTo(Principal.PrincipalType.HUMAN);
        assertThat(root.verified()).isTrue();
        assertThat(root.id()).isEqualTo("person-sub");
        assertThat(root.idp()).isEqualTo("http://localhost:8180/realms/ws-gateway");

        // The task store answers VALID only for the person who owns the task.
        TaskStore store = org.mockito.Mockito.mock(TaskStore.class);
        long exp = java.time.Instant.now().getEpochSecond() + 900;
        com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec spec = com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures.spec(
                com.ws.wsAgenticSecurityGateway.intent.model.TaskMode.READ, true, List.of(), null, null, false, null,
                new com.ws.wsAgenticSecurityGateway.intent.model.CaptureInfo(
                        com.ws.wsAgenticSecurityGateway.intent.model.CaptureMethod.MODEL, null, "m", "h", "p", "v"));
        when(store.check(eq(ref.id()), eq(ref.s256()), eq("person-sub"), eq("http://localhost:8180/realms/ws-gateway"),
                eq(TENANT), any(), org.mockito.ArgumentMatchers.anyBoolean()))
                .thenReturn(new com.ws.wsAgenticSecurityGateway.intent.model.TaskCheck(
                        com.ws.wsAgenticSecurityGateway.intent.model.TaskCheck.Result.VALID,
                        new com.ws.wsAgenticSecurityGateway.intent.model.StoredTask(ref.id(),
                                new com.ws.wsAgenticSecurityGateway.intent.model.TaskEnvelope(1, ref.id().toString(), TENANT,
                                        new com.ws.wsAgenticSecurityGateway.intent.model.TaskEnvelope.Owner("person-sub",
                                                "http://localhost:8180/realms/ws-gateway", "agent-console", null),
                                        "turn", "w", spec, exp - 900, exp), "ACTIVE", "t")));
        IntentFactsService facts = new IntentFactsService(props, store, new TaskStateRegistry(props),
                org.mockito.Mockito.mock(ToolLabelCatalog.class));
        facts.setKinds(TestKinds.financeEverywhere());

        Hop second = hop("news.sentiment", "news", attrsFrom(presented));
        binder.bind(second, carried, TENANT);
        com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationRequest request =
                com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationRequest.builder().build();
        facts.apply(second, carried, TENANT, request, null);
        assertThat(request.getCustomAttributes()).containsEntry("intentTaskValid", true);

        // Control: taking the owner from the token's issuer (the gateway's STS) would never match.
        ActChain byIssuer = new ActChain(List.of(Principal.human("person-sub", "person",
                presented.getIssuer().toString(), true)));
        com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationRequest wrong =
                com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationRequest.builder().build();
        facts.apply(second, byIssuer, TENANT, wrong, null);
        assertThat(wrong.getCustomAttributes()).containsEntry("intentTaskValid", false);
    }

    @Test
    @DisplayName("a step in Off: nothing is read back, so the next token carries no task")
    void intentOff_nextTokenUnsealed() {
        Hop first = hop("advisor.analyze", "advisor", null);
        first.setTaskRef(ref());
        Jwt presented = decoder.decode(minter.mintForHop(first, "s1", chain, "r1", "c1", 1).token());

        Hop second = Steps.stamp(hop("news.sentiment", "news", attrsFrom(presented)), IntentMode.OFF);
        binder.bind(second, chain, TENANT);
        assertThat(second.taskRef()).isNull();
        assertThat(second.sealOutcome()).isNull();

        Jwt next = decoder.decode(minter.mintForHop(second, "s2", chain, "r2", "c2", 2).token());
        assertThat(next.hasClaim("task_ref")).isFalse();
    }

    @Test
    @DisplayName("a token claiming to be the gateway's but signed by another key never gets as far as the read-back")
    void forgedToken_rejectedBeforeReadBack() throws Exception {
        RSAKey other = new RSAKeyGenerator(2048).keyID("k1").generate();
        StsKeyService otherKeys = mock(StsKeyService.class);
        when(otherKeys.activeSigningKey(TENANT)).thenReturn(other);
        MintedToken forged = new StsService(otherKeys, ISSUER_BASE).mint(new MintRequest(TENANT, chain, "news",
                "a2a:skill:news:news.sentiment", "t", "c", 120, ref().id(), ref().s256()));

        assertThatThrownBy(() -> decoder.decode(forged.token())).isInstanceOf(JwtException.class);
    }

    @Test
    @DisplayName("a seal presented on a call for another tenant is not carried, so the next token has no task")
    void crossTenant_notCarried() {
        Hop first = hop("advisor.analyze", "advisor", null);
        first.setTaskRef(ref());
        Jwt presented = decoder.decode(minter.mintForHop(first, "s1", chain, "r1", "c1", 1).token());

        Hop second = hop("news.sentiment", "news", attrsFrom(presented));
        binder.bind(second, chain, "other.tenant");
        assertThat(second.sealOutcome().outcome()).isEqualTo(SealOutcome.Outcome.WRONG_TENANT);
        assertThat(second.taskRef()).isNull();

        Jwt next = decoder.decode(minter.mintForHop(second, "s2", chain, "r2", "c2", 2).token());
        assertThat(next.hasClaim("task_ref")).isFalse();
    }

    // ── Piece 14: the stateless MCP door ─────────────────────────────────────────────────────────────────────────

    /** The stateless door's view of a presented token, as the transport puts it (McpGatewayContextExtractor). */
    private static io.modelcontextprotocol.common.McpTransportContext statelessStep(Jwt presented) {
        return io.modelcontextprotocol.common.McpTransportContext.create(Map.of(
                "jwtSubject", presented.getSubject(),
                "agentClientId", "news",
                "idpIssuer", presented.getIssuer().toString(),
                "rawJwtClaims", new HashMap<>(presented.getClaims()),
                "_httpHeaders", Map.of("X-Agent-Assertion", "Bearer news-own-credential")));
    }

    /** The tenant the stateless door decided for a presented token, with or without piece 14's checks. */
    private String statelessTenant(Jwt presented, boolean withChecks) {
        com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService registry =
                mock(com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService.class);
        when(registry.discoverAgent(any(), any(), any(), any(), any(), any(), any())).thenReturn(
                com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayAgentEntity.builder()
                        .id(UUID.randomUUID()).build());
        when(registry.listStanding(any(), any())).thenReturn(
                com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService.ListStanding
                        .usable(UUID.randomUUID()));
        com.ws.wsAgenticSecurityGateway.protocol.mcp.inbound.StatelessIdentityService door =
                new com.ws.wsAgenticSecurityGateway.protocol.mcp.inbound.StatelessIdentityService(registry, audit,
                        new com.ws.wsAgenticSecurityGateway.security.TenantResolver(signInOn(),
                                mock(com.ws.wsAgenticSecurityGateway.security.IssuerTenants.class), decoder),
                        mock(StsRevocationService.class));
        if (withChecks) {
            com.ws.wsAgenticSecurityGateway.security.AgentAssertionVerifier verifier =
                    mock(com.ws.wsAgenticSecurityGateway.security.AgentAssertionVerifier.class);
            when(verifier.verifyHeaderValue("Bearer news-own-credential")).thenReturn(
                    new com.ws.wsAgenticSecurityGateway.security.AgentAssertionVerifier.VerifiedAgent(
                            "news", List.of(), List.of()));
            door.setDoorChecks(new DoorChecks(verifier, registry, audit, null));
        }
        door.bootstrap(statelessStep(presented), "stateless-1");
        door.cleanup("stateless-1");
        org.mockito.ArgumentCaptor<String> tenant = org.mockito.ArgumentCaptor.forClass(String.class);
        verify(registry).discoverAgent(eq("news"), eq("stateless"), any(), any(), eq("news"), any(), tenant.capture());
        return tenant.getValue();
    }

    /** Sign-in is on (mode oauth2), as on every door that sees a pass. */
    private static com.ws.wsAgenticSecurityGateway.authConfig.service.AuthConfigService signInOn() {
        com.ws.wsAgenticSecurityGateway.authConfig.service.AuthConfigService auth =
                mock(com.ws.wsAgenticSecurityGateway.authConfig.service.AuthConfigService.class);
        when(auth.getEffectiveMode()).thenReturn("oauth2");
        return auth;
    }

    private static Hop statelessToolHop(Map<String, Object> attrs) {
        Hop h = new Hop(CapabilityType.TOOL, "alphavantage_GLOBAL_QUOTE", Map.of(), null,
                new RequestContext(null, null, attrs::get));
        h.resolve("alphavantage", "GLOBAL_QUOTE");
        h.setProtocol("MCP");
        h.setTraceId("trace-1");
        return h;
    }

    @Test
    @DisplayName("piece 14: on the stateless door the agent's sealed pass gives its own tenant, so the task is carried")
    void statelessDoor_carriesTheSeal() {
        TaskRef ref = ref();
        Hop toNews = hop("news.sentiment", "news", null);
        toNews.setTaskRef(ref);
        Jwt presented = decoder.decode(minter.mintForHop(toNews, "s1", chain, "r1", "c1", 1).token());
        assertThat((Map<String, Object>) presented.getClaim("cnf")).containsEntry("workload_id", "news");

        String tenant = statelessTenant(presented, true);
        assertThat(tenant).isEqualTo(TENANT);

        Hop step = statelessToolHop(attrsFrom(presented));
        binder.bind(step, chain, tenant);
        assertThat(step.sealOutcome().outcome()).isEqualTo(SealOutcome.Outcome.CARRIED);
        assertThat(step.taskRef()).isEqualTo(ref);
    }

    @Test
    @DisplayName("M0b step 4: without the door's checks the same pass still gives its own signing tenant (the tenant "
            + "comes from the sign-in in every state, no longer the fallback), so the task is carried")
    void statelessDoor_withoutChecks_stillGivesItsOwnTenant() {
        TaskRef ref = ref();
        Hop toNews = hop("news.sentiment", "news", null);
        toNews.setTaskRef(ref);
        Jwt presented = decoder.decode(minter.mintForHop(toNews, "s1", chain, "r1", "c1", 1).token());

        String tenant = statelessTenant(presented, false);
        assertThat(tenant).isEqualTo(TENANT);

        Hop step = statelessToolHop(attrsFrom(presented));
        binder.bind(step, chain, tenant);
        assertThat(step.sealOutcome().outcome()).isEqualTo(SealOutcome.Outcome.CARRIED);
        assertThat(step.taskRef()).isEqualTo(ref);
    }
}
