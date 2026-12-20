package com.ws.wsAgenticSecurityGateway.intent.service;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.authConfig.service.AuthConfigService;
import com.ws.wsAgenticSecurityGateway.authConfig.service.DelegatingJwtDecoder;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.door.DoorRegistry;
import com.ws.wsAgenticSecurityGateway.security.StsJwtDecoder;
import com.ws.wsAgenticSecurityGateway.security.TokenClassificationProperties;
import com.ws.wsAgenticSecurityGateway.security.TokenClassificationService;
import com.ws.wsAgenticSecurityGateway.sts.service.StsKeyService;
import com.ws.wsAgenticSecurityGateway.sts.service.StsRevocationService;
import com.ws.wsAgenticSecurityGateway.security.IssuerTenants;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;

import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Who may answer an approval (intent-authZ MVP, piece 9): only the person, with their own console sign-in. Tokens are
 * really signed and verified: the identity provider is a decoder over a test key, so a token the gateway issued (signed
 * by its own keys) can't verify, exactly as in the running gateway.
 */
class ApprovalGuardTest {

    private static final String ISS = "http://localhost:8180/realms/ws-gateway";
    private static final String STS_BASE = "https://gateway.local";
    private static final String SUB = "8e1b0c2a-person";
    private static final String TENANT = "amitdev.local";

    private RSAKey idpKey;
    private RSAKey otherKey;
    private AuthConfigService authConfig;
    private AgentRegistryService registry;
    private StsRevocationService revocation;
    private IssuerTenants issuerTenants;
    private IntentProperties props;
    private ApprovalGuard guard;
    private Instant now;
    private ListAppender<ILoggingEvent> logs;

    @BeforeEach
    void setUp() throws Exception {
        idpKey = new RSAKeyGenerator(2048).keyID("idp").generate();
        otherKey = new RSAKeyGenerator(2048).keyID("sts").generate();
        DelegatingJwtDecoder idp = new DelegatingJwtDecoder(
                NimbusJwtDecoder.withPublicKey(idpKey.toRSAPublicKey()).build());
        authConfig = mock(AuthConfigService.class);
        when(authConfig.getEffectiveMode()).thenReturn("oauth2");
        registry = mock(AgentRegistryService.class);
        when(registry.getHumanStatus(SUB)).thenReturn("ACTIVE");
        revocation = mock(StsRevocationService.class);
        issuerTenants = mock(IssuerTenants.class);
        when(issuerTenants.lookup(any())).thenReturn(new IssuerTenants.Lookup(null, IssuerTenants.Outcome.NONE));
        when(issuerTenants.lookup(ISS)).thenReturn(new IssuerTenants.Lookup(TENANT, IssuerTenants.Outcome.ONE));
        props = new IntentProperties();
        guard = new ApprovalGuard(idp, new StsJwtDecoder(mock(StsKeyService.class), STS_BASE), authConfig, props,
                new TokenClassificationService(new TokenClassificationProperties()), registry, revocation,
                issuerTenants);
        now = Instant.now();

        logs = new ListAppender<>();
        logs.start();
        ((Logger) LoggerFactory.getLogger(ApprovalGuard.class)).addAppender(logs);
    }

    @AfterEach
    void tearDown() {
        ((Logger) LoggerFactory.getLogger(ApprovalGuard.class)).detachAppender(logs);
    }

    // ── Builders ───────────────────────────────────────────────────────────────────────────────────────────

    /** The console's access token for the person, as Keycloak issues it, signed in {@code signedInAgo} ago. */
    private Map<String, Object> consoleClaims(Duration signedInAgo) {
        Map<String, Object> c = new LinkedHashMap<>();
        c.put("iss", ISS);
        c.put("sub", SUB);
        c.put("typ", "Bearer");
        c.put("azp", "agent-console");
        c.put("auth_time", now.minus(signedInAgo).getEpochSecond());
        c.put("scope", "openid email profile");
        c.put("preferred_username", "amit");
        c.put("email", "amit@ws.com");
        c.put("sid", "session-1");
        c.put("jti", "jti-1");
        c.put("iat", now.minusSeconds(30).getEpochSecond());
        c.put("exp", now.plusSeconds(300).getEpochSecond());
        return c;
    }

    private Map<String, Object> consoleClaims() {
        return consoleClaims(Duration.ofSeconds(60));
    }

    private String sign(Map<String, Object> claims, RSAKey key) throws Exception {
        JWTClaimsSet.Builder b = new JWTClaimsSet.Builder();
        claims.forEach((k, v) -> {
            if (("iat".equals(k) || "exp".equals(k)) && v instanceof Long seconds) {
                b.claim(k, new Date(seconds * 1000));
            } else {
                b.claim(k, v);
            }
        });
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(key.getKeyID()).build(),
                b.build());
        jwt.sign(new RSASSASigner(key));
        return jwt.serialize();
    }

    private MockHttpServletRequest request(String token) {
        MockHttpServletRequest r = new MockHttpServletRequest("POST", "/api/approvals/x/approve");
        if (token != null) {
            r.addHeader("Authorization", "Bearer " + token);
        }
        return r;
    }

    private ApprovalGuard.Result check(Map<String, Object> claims, boolean answering) throws Exception {
        return guard.check(request(sign(claims, idpKey)), answering, now);
    }

    private ApprovalGuard.Result with(Consumer<Map<String, Object>> change, boolean answering) throws Exception {
        Map<String, Object> c = consoleClaims();
        change.accept(c);
        return check(c, answering);
    }

    private static void refused(ApprovalGuard.Result r, int status, String why) {
        assertThat(r.ok()).as("refused").isFalse();
        assertThat(r.refusal().status()).isEqualTo(status);
        assertThat(r.refusal().why()).isEqualTo(why);
    }

    // ── The person ─────────────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("the person's own console sign-in passes, with the tenant from the issuer's settings")
    void personPasses() throws Exception {
        ApprovalGuard.Result r = check(consoleClaims(), true);
        assertThat(r.ok()).isTrue();
        assertThat(r.person().sub()).isEqualTo(SUB);
        assertThat(r.person().iss()).isEqualTo(ISS);
        assertThat(r.person().tenant()).isEqualTo(TENANT);
        assertThat(r.person().username()).isEqualTo("amit");
        assertThat(r.person().client()).isEqualTo("agent-console");
        assertThat(r.person().authTime()).isEqualTo(Instant.ofEpochSecond(now.minusSeconds(60).getEpochSecond()));
        assertThat(ApprovalGuard.signedInSecondsAgo(r.person(), now)).isBetween(59L, 61L);
    }

    @Test
    @DisplayName("the tenant is the one the issuer is linked to (M0b step 4): none or more than one is refused, never "
            + "\"default\"; a tenant header is never read, it's refused")
    void tenant() throws Exception {
        assertThat(check(consoleClaims(), false).person().tenant()).isEqualTo(TENANT);

        when(issuerTenants.lookup(ISS)).thenReturn(new IssuerTenants.Lookup(null, IssuerTenants.Outcome.NONE));
        refused(guard.check(request(sign(consoleClaims(), idpKey)), false, now), 403, "TENANT_UNKNOWN");
        when(issuerTenants.lookup(ISS)).thenReturn(new IssuerTenants.Lookup(null, IssuerTenants.Outcome.AMBIGUOUS));
        ApprovalGuard.Result ambiguous = guard.check(request(sign(consoleClaims(), idpKey)), false, now);
        refused(ambiguous, 403, "TENANT_UNKNOWN");
        assertThat(ambiguous.refusal().message()).isEqualTo(ApprovalGuard.NO_TENANT);

        MockHttpServletRequest withHeader = request(sign(consoleClaims(), idpKey));
        withHeader.addHeader("X-WS-Tenant", TENANT);
        refused(guard.check(withHeader, false, now), 400, "TENANT_HEADER");
    }

    @Test
    @DisplayName("the sign-in settings never read: approvals answer 503, in plain words")
    void signInSettingsUnavailable() throws Exception {
        when(issuerTenants.lookup(ISS)).thenReturn(new IssuerTenants.Lookup(null, IssuerTenants.Outcome.UNAVAILABLE));
        ApprovalGuard.Result r = guard.check(request(sign(consoleClaims(), idpKey)), false, now);
        refused(r, 503, "SIGN_IN_SETTINGS_UNAVAILABLE");
        assertThat(r.refusal().message()).isEqualTo("Approvals aren't available right now.");
    }

    @Test
    @DisplayName("an agent assertion header, or sign-in being off, refuses before any token is read")
    void headersAndMode() throws Exception {
        MockHttpServletRequest r = request(sign(consoleClaims(), idpKey));
        r.addHeader("X-Agent-Assertion", "x");
        refused(guard.check(r, false, now), 403, "AGENT_HEADER");

        for (String mode : new String[]{"none", "apikey", null}) {
            when(authConfig.getEffectiveMode()).thenReturn(mode);
            refused(check(consoleClaims(), false), 403, "SIGN_IN_OFF");
        }
    }

    // ── The token ──────────────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("no bearer, two of them, another scheme, garbage, an expired token or another key's signature: 401")
    void badTokens() throws Exception {
        ApprovalGuard.Result none = guard.check(request(null), false, now);
        refused(none, 401, "NO_TOKEN");
        assertThat(none.refusal().wwwAuthenticate()).isEqualTo("Bearer");

        MockHttpServletRequest two = request(sign(consoleClaims(), idpKey));
        two.addHeader("Authorization", "Bearer " + sign(consoleClaims(), idpKey));
        refused(guard.check(two, false, now), 401, "NO_TOKEN");

        MockHttpServletRequest basic = new MockHttpServletRequest();
        basic.addHeader("Authorization", "Basic dXNlcjpwYXNz");
        refused(guard.check(basic, false, now), 401, "NO_TOKEN");

        ApprovalGuard.Result garbage = guard.check(request("not.a.token"), false, now);
        refused(garbage, 401, "BAD_TOKEN");
        assertThat(garbage.refusal().wwwAuthenticate()).isEqualTo("Bearer error=\"invalid_token\"");

        Map<String, Object> expired = consoleClaims();
        expired.put("exp", now.minusSeconds(120).getEpochSecond());
        refused(check(expired, false), 401, "BAD_TOKEN");

        refused(guard.check(request(sign(consoleClaims(), otherKey)), false, now), 401, "BAD_TOKEN");
    }

    @Test
    @DisplayName("a token the gateway issued to an agent for the same person never verifies here (other keys)")
    void gatewayIssuedTokenForTheSamePerson() throws Exception {
        Map<String, Object> sts = new LinkedHashMap<>();
        sts.put("iss", STS_BASE + "/sts/" + TENANT);
        sts.put("sub", SUB);
        sts.put("aud", "alphavantage");
        sts.put("act", Map.of("sub", "advisor"));
        sts.put("act_chain", List.of(Map.of("id", SUB, "type", "human", "verified", true)));
        sts.put("ws_tenant", TENANT);
        sts.put("exp", now.plusSeconds(120).getEpochSecond());
        refused(guard.check(request(sign(sts, otherKey)), true, now), 401, "BAD_TOKEN");
    }

    @Test
    @DisplayName("an identity-provider token carrying the gateway's own issuer, in any case, is refused")
    void gatewayIssuer() throws Exception {
        refused(with(c -> c.put("iss", STS_BASE + "/sts/" + TENANT), false), 403, "NOT_A_PERSON");
        refused(with(c -> c.put("iss", "HTTPS://gateway.local/sts/" + TENANT), false), 403, "NOT_A_PERSON");
        refused(with(c -> c.remove("iss"), false), 403, "NOT_A_PERSON");
    }

    @Test
    @DisplayName("any delegation or gateway claim refuses: an agent's token for the person carries them")
    void delegationClaims() throws Exception {
        for (String claim : ApprovalGuard.DELEGATION_CLAIMS) {
            refused(with(c -> c.put(claim, Map.of("sub", "advisor")), false), 403, "NOT_A_PERSON");
        }
    }

    @Test
    @DisplayName("an ID token (typ ID, or an at_hash) is refused; a typ of 'bearer' in any case passes")
    void accessTokenOnly() throws Exception {
        refused(with(c -> c.put("typ", "ID"), false), 403, "NOT_A_PERSON");
        refused(with(c -> c.put("at_hash", "abc"), false), 403, "NOT_A_PERSON");
        assertThat(with(c -> c.put("typ", "bearer"), false).ok()).isTrue();
        assertThat(with(c -> c.remove("typ"), false).ok()).isTrue();
    }

    @Test
    @DisplayName("doors (step 44): any of the tenant's apps for people passes and is named on the person; others refuse")
    void doorApps() throws Exception {
        DoorRegistry doors = mock(DoorRegistry.class);
        when(doors.personApp(TENANT, "agent-console")).thenReturn(true);
        when(doors.personApp(TENANT, "support-portal")).thenReturn(true);
        guard.setDoorRegistry(doors);
        ApprovalGuard.Result console = check(consoleClaims(), true);
        assertThat(console.ok()).isTrue();
        assertThat(console.person().client()).isEqualTo("agent-console");
        ApprovalGuard.Result portal = with(c -> c.put("azp", "support-portal"), true);
        assertThat(portal.ok()).isTrue();
        assertThat(portal.person().client()).isEqualTo("support-portal");
        // an app that is no door taking words and answers no door's approvals is refused, as before
        refused(with(c -> c.put("azp", "mcp-client-stateful"), false), 403, "NOT_A_PERSON");
        refused(with(c -> c.put("azp", "advisor"), false), 403, "NOT_A_PERSON");
        refused(with(c -> c.remove("azp"), false), 403, "NOT_A_PERSON");
    }

    @Test
    @DisplayName("only the console's own client: no azp, another client, or client_id = the console all refuse")
    void consoleClientOnly() throws Exception {
        refused(with(c -> c.remove("azp"), false), 403, "NOT_A_PERSON");
        refused(with(c -> c.put("azp", "advisor"), false), 403, "NOT_A_PERSON");
        refused(with(c -> {
            c.remove("azp");
            c.put("client_id", "agent-console");
        }, false), 403, "NOT_A_PERSON");
        props.setFrontDoorAzp(" ");
        refused(check(consoleClaims(), false), 403, "NOT_A_PERSON");
    }

    @Test
    @DisplayName("a machine is refused: a service account, client markers, a client-credentials grant, or a token the "
            + "classifier finds isn't a person's (a self-set token type doesn't help)")
    void machines() throws Exception {
        refused(with(c -> c.put("preferred_username", "service-account-advisor"), false), 403, "NOT_A_PERSON");
        for (String claim : ApprovalGuard.CLIENT_CLAIMS) {
            refused(with(c -> c.put(claim, "x"), false), 403, "NOT_A_PERSON");
        }
        refused(with(c -> c.put("gty", "client_credentials"), false), 403, "NOT_A_PERSON");
        refused(with(c -> c.put("grant_type", "CLIENT_CREDENTIALS"), false), 403, "NOT_A_PERSON");

        Map<String, Object> machine = new LinkedHashMap<>();
        machine.put("iss", ISS);
        machine.put("sub", "machine-sub");
        machine.put("azp", "agent-console");
        machine.put("typ", "Bearer");
        machine.put("ws_gateway_token_type", "HUMAN_DELEGATED");
        machine.put("exp", now.plusSeconds(300).getEpochSecond());
        refused(check(machine, false), 403, "NOT_A_PERSON");
    }

    @Test
    @DisplayName("the start of a machine account's user name comes from the tenant's sign-in settings (build order "
            + "step 53): the default, another provider's, or none")
    void machineAccountPrefixFromSignInSettings() throws Exception {
        // The default, when the settings name none (or can't be read): Keycloak's service-account names.
        when(authConfig.machineAccountPrefix(TENANT)).thenReturn(AuthConfigService.DEFAULT_MACHINE_ACCOUNT_PREFIX);
        refused(with(c -> c.put("preferred_username", "Service-Account-Reports"), false), 403, "NOT_A_PERSON");
        assertThat(with(c -> c.put("preferred_username", "svc-reports"), false).ok()).isTrue();

        // Another provider's machine accounts: theirs are refused, whatever the case.
        when(authConfig.machineAccountPrefix(TENANT)).thenReturn("svc-");
        refused(with(c -> c.put("preferred_username", "svc-reports"), false), 403, "NOT_A_PERSON");
        refused(with(c -> c.put("preferred_username", "SVC-Reports"), false), 403, "NOT_A_PERSON");
        assertThat(with(c -> c.put("preferred_username", "amit"), false).ok()).isTrue();

        // A provider that names none: the name alone refuses nobody; the other machine markers still do.
        when(authConfig.machineAccountPrefix(TENANT)).thenReturn("");
        assertThat(with(c -> c.put("preferred_username", "svc-reports"), false).ok()).isTrue();
        refused(with(c -> c.put("gty", "client_credentials"), false), 403, "NOT_A_PERSON");
        refused(with(c -> c.put("client_id", "x"), false), 403, "NOT_A_PERSON");

        // The refusal names no app; the setting was read for the person's own tenant.
        ApprovalGuard.Result r = with(c -> c.put("gty", "client_credentials"), false);
        assertThat(r.refusal().message()).isEqualTo(ApprovalGuard.NOT_A_PERSON).doesNotContainIgnoringCase("console");
        org.mockito.Mockito.verify(authConfig, org.mockito.Mockito.atLeastOnce()).machineAccountPrefix(TENANT);
    }

    @Test
    @DisplayName("the person must be known and ACTIVE, with a usable id, and the token not revoked")
    void personStatusAndRevocation() throws Exception {
        // Said as it is, for whichever of the person's reads asked (Step 48), with which way for their app to word.
        String[][] ways = {
                {null, "inactive", "Your account isn't active on the gateway. Contact your administrator."},
                {"PENDING", "waiting", "Your account is waiting for an administrator's approval."},
                {"BLOCKED", "blocked",
                        "Your account is blocked by an administrator. Contact your administrator to have access restored."},
                {"SUSPENDED", "inactive", "Your account isn't active on the gateway. Contact your administrator."}};
        for (String[] way : ways) {
            when(registry.getHumanStatus(SUB)).thenReturn(way[0]);
            ApprovalGuard.Result r = check(consoleClaims(), false);
            refused(r, 403, "NOT_ACTIVE");
            assertThat(r.refusal().account()).as(way[0]).isEqualTo(way[1]);
            assertThat(r.refusal().message()).as(way[0]).isEqualTo(way[2]);
            assertThat(r.refusal().wwwAuthenticate()).isNull();
        }
        when(registry.getHumanStatus(SUB)).thenReturn("ACTIVE");

        assertThat(with(c -> c.put("sub", " "), false).refusal().account()).as("only a not-active account").isNull();
        refused(with(c -> c.put("sub", " "), false), 403, "NOT_A_PERSON");
        refused(with(c -> c.put("sub", "x".repeat(257)), false), 403, "NOT_A_PERSON");

        when(revocation.isRevoked("jti-1")).thenReturn(true);
        ApprovalGuard.Result revoked = check(consoleClaims(), false);
        refused(revoked, 401, "REVOKED");
        assertThat(revoked.refusal().seen().sub()).isEqualTo(SUB);
    }

    // ── A recent sign-in, to approve ───────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("approving needs a sign-in at most the setting old (RFC 9470 step-up otherwise); other calls don't")
    void recentSignIn() throws Exception {
        assertThat(check(consoleClaims(Duration.ofSeconds(299)), true).ok()).isTrue();

        ApprovalGuard.Result stale = check(consoleClaims(Duration.ofSeconds(301)), true);
        refused(stale, 401, "STALE_SIGN_IN");
        assertThat(stale.refusal().wwwAuthenticate()).isEqualTo("Bearer error=\"insufficient_user_authentication\", "
                + "error_description=\"A more recent sign-in is required\", max_age=\"300\"");
        assertThat(stale.refusal().seen().sub()).isEqualTo(SUB);
        assertThat(stale.refusal().message()).isEqualTo("Please sign in again to approve: approving needs a recent "
                + "sign-in.");
        assertThat(check(consoleClaims(Duration.ofSeconds(301)), false).ok()).as("reading, or saying no").isTrue();
        assertThat(check(consoleClaims(Duration.ofHours(2)), false).ok()).as("an old sign-in still says no").isTrue();
        // Engine plan step 14: only Approve, the answer that lets an action run, asks for the recent sign-in.
        assertThat(ApprovalGuard.RECENT_SIGN_IN_FOR).containsExactly("approve");

        refused(check(consoleClaims(Duration.ofSeconds(-120)), true), 401, "STALE_SIGN_IN");
        assertThat(check(consoleClaims(Duration.ofSeconds(-30)), true).ok()).as("small clock skew").isTrue();

        props.setApprovalLoginMaxAge(Duration.ofMinutes(15));
        assertThat(check(consoleClaims(Duration.ofMinutes(14)), true).ok()).isTrue();
        ApprovalGuard.Result older = check(consoleClaims(Duration.ofMinutes(16)), true);
        assertThat(older.refusal().wwwAuthenticate()).endsWith("max_age=\"900\"");
    }

    @Test
    @DisplayName("no sign-in time: approving is refused, with one warning naming the fix; reading and saying no work")
    void noSignInTime() throws Exception {
        Map<String, Object> c = consoleClaims();
        c.remove("auth_time");
        refused(check(c, true), 401, "NO_SIGN_IN_TIME");
        refused(check(c, true), 401, "NO_SIGN_IN_TIME");
        assertThat(check(c, false).ok()).isTrue();
        assertThat(logs.list).filteredOn(e -> e.getFormattedMessage().contains("basic")).hasSize(1);
    }

    @Test
    @DisplayName("refusals log a reason code only: never the token or its claims' values")
    void logsNoSecrets() throws Exception {
        String token = sign(consoleClaims(Duration.ofSeconds(400)), idpKey);
        guard.check(request(token), true, now);
        Map<String, Object> agent = consoleClaims();
        agent.put("azp", "advisor");
        guard.check(request(sign(agent, idpKey)), true, now);
        assertThat(logs.list).isNotEmpty();
        assertThat(logs.list).noneMatch(e -> e.getFormattedMessage().contains(token)
                || e.getFormattedMessage().contains(SUB) || e.getFormattedMessage().contains("amit@ws.com")
                || e.getFormattedMessage().contains("advisor"));
    }

    @Test
    @DisplayName("the decoder used is the identity provider's only: a token verifies here only with its keys")
    void identityProviderDecoderOnly() throws Exception {
        DelegatingJwtDecoder idp = mock(DelegatingJwtDecoder.class);
        when(idp.decode(anyString())).thenThrow(new org.springframework.security.oauth2.jwt.BadJwtException("x"));
        ApprovalGuard g = new ApprovalGuard(idp, new StsJwtDecoder(mock(StsKeyService.class), STS_BASE), authConfig,
                props, new TokenClassificationService(new TokenClassificationProperties()), registry, revocation,
                issuerTenants);
        refused(g.check(request(sign(consoleClaims(), idpKey)), false, now), 401, "BAD_TOKEN");
    }
}
