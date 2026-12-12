package com.ws.wsAgenticSecurityGateway.security;

import com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode;
import com.ws.wsAgenticSecurityGateway.authConfig.entity.GatewayAuthConfigEntity;
import com.ws.wsAgenticSecurityGateway.authConfig.repository.GatewayAuthConfigRepository;
import com.ws.wsAgenticSecurityGateway.authConfig.service.AuthConfigService;
import com.ws.wsAgenticSecurityGateway.sts.service.StsKeyService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * The one tenant rule for every door (M0b, step 4). A signed-in request's tenant comes from its verified sign-in: a
 * gateway token's signing tenant, or the one tenant an identity provider's issuer is linked to. A tenant header or a
 * gateway token's tenant claim may only agree. Nothing unknown falls back to "default". With sign-in off on the gateway,
 * nothing changes. The rule reads only the sign-in, never the intent state, so Off decides the tenant like On.
 */
class TenantResolverTest {

    private static final String BASE = "https://gateway.local";
    private static final String GATEWAY_ISSUER = BASE + "/sts/amitdev.local";
    private static final String KC = "http://localhost:8180/realms/ws-gateway";
    private static final String NEW_KC = "https://login.example.com/realms/ws-gateway";

    private final AuthConfigService authConfig = mock(AuthConfigService.class);
    private final GatewayAuthConfigRepository repository = mock(GatewayAuthConfigRepository.class);
    private final IssuerTenantsTest.MutableClock clock =
            new IssuerTenantsTest.MutableClock(Instant.parse("2026-12-12T10:00:00Z"));
    private final List<GatewayAuthConfigEntity> rows = new ArrayList<>();
    private IssuerTenants issuerTenants;
    private TenantResolver resolver;

    @BeforeEach
    void setUp() {
        when(authConfig.getEffectiveMode()).thenReturn("oauth2");
        when(repository.findByEnabledTrueAndAuthMode("oauth2")).thenAnswer(inv -> List.copyOf(rows));
        rows.add(row("amitdev.local", KC));
        issuerTenants = new IssuerTenants(repository, clock);
        issuerTenants.loadAtStartup();
        resolver = new TenantResolver(authConfig, issuerTenants, new StsJwtDecoder(mock(StsKeyService.class), BASE));
    }

    private static GatewayAuthConfigEntity row(String tenant, String issuer) {
        return GatewayAuthConfigEntity.builder().id(UUID.randomUUID()).wsTenantName(tenant).issuerUri(issuer)
                .enabled(true).authMode("oauth2").build();
    }

    private static Map<String, Object> claims(Object... kv) {
        Map<String, Object> m = new HashMap<>();
        for (int i = 0; i < kv.length; i += 2) {
            m.put((String) kv[i], kv[i + 1]);
        }
        return m;
    }

    private static void allowed(TenantResolver.Decision d, String tenant, TenantResolver.Source source) {
        assertThat(d.refused()).as("allowed: %s", d).isFalse();
        assertThat(d.tenant()).isEqualTo(tenant);
        assertThat(d.source()).isEqualTo(source);
        assertThat(d.message()).isNull();
    }

    private static void refused(TenantResolver.Decision d, GatewayErrorCode code, String signInTenant) {
        assertThat(d.refused()).as("refused: %s", d).isTrue();
        assertThat(d.code()).isEqualTo(code);
        assertThat(d.tenant()).as("the sign-in's own tenant, to file the refusal under").isEqualTo(signInTenant);
        assertThat(d.message()).isEqualTo(code.getMessage());
        assertThat(d.why()).isNotBlank();
    }

    // ── Sign-in off: unchanged ───────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("sign-in off: the header, else \"default\"; a token isn't read")
    void signInOff() {
        when(authConfig.getEffectiveMode()).thenReturn("none");
        allowed(resolver.decide(null, null, "acme"), "acme", TenantResolver.Source.HEADER);
        allowed(resolver.decide(null, null, "  acme "), "acme", TenantResolver.Source.HEADER);
        allowed(resolver.decide(null, null, " "), "default", TenantResolver.Source.DEFAULT);
        allowed(resolver.decide(GATEWAY_ISSUER, claims("ws_tenant", "amitdev.local"), null), "default",
                TenantResolver.Source.DEFAULT);
        allowed(resolver.decide("https://unknown.example", null, "acme"), "acme", TenantResolver.Source.HEADER);
        assertThat(resolver.decide(null, null, null).fromSignIn()).isFalse();
    }

    // ── A token the gateway issued ───────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("a gateway token: the tenant whose keys signed it, with or without a tenant claim that agrees")
    void gatewayToken() {
        allowed(resolver.decide(GATEWAY_ISSUER, claims("ws_tenant", "amitdev.local"), null), "amitdev.local",
                TenantResolver.Source.GATEWAY_TOKEN);
        allowed(resolver.decide(GATEWAY_ISSUER, claims(), null), "amitdev.local",
                TenantResolver.Source.GATEWAY_TOKEN);
        allowed(resolver.decide(GATEWAY_ISSUER, null, null), "amitdev.local", TenantResolver.Source.GATEWAY_TOKEN);
        assertThat(resolver.decide(GATEWAY_ISSUER, null, null).fromSignIn()).isTrue();
    }

    @Test
    @DisplayName("a gateway token whose tenant claim names another tenant, or a blank or non-text one, is refused")
    void gatewayTokenClaimDisagrees() {
        refused(resolver.decide(GATEWAY_ISSUER, claims("ws_tenant", "other.tenant"), null),
                GatewayErrorCode.TENANT_MISMATCH, "amitdev.local");
        refused(resolver.decide(GATEWAY_ISSUER, claims("ws_tenant", " "), null), GatewayErrorCode.TENANT_MISMATCH,
                "amitdev.local");
        refused(resolver.decide(GATEWAY_ISSUER, claims("ws_tenant", 42), null), GatewayErrorCode.TENANT_MISMATCH,
                "amitdev.local");
    }

    @Test
    @DisplayName("a look-alike of the gateway's issuer is an unknown issuer; the gateway's issuer naming no tenant too")
    void lookAlikeIssuers() {
        refused(resolver.decide("https://gateway.local.evil/sts/amitdev.local", claims("ws_tenant", "amitdev.local"),
                null), GatewayErrorCode.TENANT_UNKNOWN, null);
        refused(resolver.decide(BASE + "/sts/", claims("ws_tenant", "amitdev.local"), null),
                GatewayErrorCode.TENANT_UNKNOWN, null);
    }

    // ── An identity provider's token ─────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("an identity provider's token: the tenant its issuer is linked to; its own tenant claim is ignored")
    void identityProviderToken() {
        allowed(resolver.decide(KC, claims(), null), "amitdev.local", TenantResolver.Source.SIGN_IN);
        allowed(resolver.decide(KC, claims("ws_tenant", "chosen.by.claim"), null), "amitdev.local",
                TenantResolver.Source.SIGN_IN);
    }

    @Test
    @DisplayName("an issuer no tenant names, two tenants name, or settings never read: refused, never \"default\"")
    void identityProviderIssuerNotLinked() {
        refused(resolver.decide("https://unknown.example/realms/x", claims(), null), GatewayErrorCode.TENANT_UNKNOWN,
                null);

        rows.add(row("tenant.b", KC));
        issuerTenants.invalidate();
        TenantResolver.Decision ambiguous = resolver.decide(KC, claims(), "amitdev.local");
        refused(ambiguous, GatewayErrorCode.TENANT_UNKNOWN, null);
        assertThat(ambiguous.why()).contains("more than one tenant");

        IssuerTenants neverRead = mock(IssuerTenants.class);
        when(neverRead.lookup(KC)).thenReturn(new IssuerTenants.Lookup(null, IssuerTenants.Outcome.UNAVAILABLE));
        TenantResolver.Decision unavailable = new TenantResolver(authConfig, neverRead,
                new StsJwtDecoder(mock(StsKeyService.class), BASE)).decide(KC, claims(), null);
        refused(unavailable, GatewayErrorCode.TENANT_UNKNOWN, null);
        assertThat(unavailable.why()).contains("couldn't be read");
    }

    @Test
    @DisplayName("sign-in on but no verified sign-in on the request: refused")
    void noSignIn() {
        refused(resolver.decide(null, null, "amitdev.local"), GatewayErrorCode.TENANT_UNKNOWN, null);
        refused(resolver.decide(" ", null, null), GatewayErrorCode.TENANT_UNKNOWN, null);
    }

    // ── The tenant header ────────────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("a tenant header may only agree with the sign-in; one naming another tenant is refused")
    void header() {
        allowed(resolver.decide(KC, claims(), "amitdev.local"), "amitdev.local", TenantResolver.Source.SIGN_IN);
        allowed(resolver.decide(KC, claims(), "  amitdev.local "), "amitdev.local", TenantResolver.Source.SIGN_IN);
        allowed(resolver.decide(GATEWAY_ISSUER, claims(), "amitdev.local"), "amitdev.local",
                TenantResolver.Source.GATEWAY_TOKEN);
        refused(resolver.decide(KC, claims(), "other.tenant"), GatewayErrorCode.TENANT_MISMATCH, "amitdev.local");
        refused(resolver.decide(GATEWAY_ISSUER, claims("ws_tenant", "amitdev.local"), "other.tenant"),
                GatewayErrorCode.TENANT_MISMATCH, "amitdev.local");
        allowed(resolver.decide(KC, claims(), " "), "amitdev.local", TenantResolver.Source.SIGN_IN);
    }

    // ── A session ────────────────────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("a session opened under one tenant can't be used with another tenant's sign-in")
    void sessionReuse() {
        TenantResolver.Decision fromSignIn = resolver.decide(KC, claims(), null);
        assertThat(TenantResolver.onSession(fromSignIn, "amitdev.local")).isSameAs(fromSignIn);
        assertThat(TenantResolver.onSession(fromSignIn, null)).as("no session tenant known yet").isSameAs(fromSignIn);
        // Refused, and filed under the session's own tenant: the record is filled in from the session's details.
        refused(TenantResolver.onSession(fromSignIn, "tenant.a"), GatewayErrorCode.TENANT_MISMATCH, "tenant.a");

        TenantResolver.Decision refusedAlready = resolver.decide(KC, claims(), "other.tenant");
        assertThat(TenantResolver.onSession(refusedAlready, "amitdev.local")).isSameAs(refusedAlready);

        when(authConfig.getEffectiveMode()).thenReturn("none");
        TenantResolver.Decision header = resolver.decide(null, null, "acme");
        assertThat(TenantResolver.onSession(header, "default")).as("sign-in off: as before").isSameAs(header);
    }

    // ── An issuer change's grace window ──────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("after a tenant's issuer changes, sign-ins from the old issuer keep the tenant until the window ends")
    void graceWindow() {
        rows.clear();
        rows.add(row("amitdev.local", NEW_KC));
        issuerTenants.invalidate();
        issuerTenants.holdRetiredIssuer(KC, "amitdev.local", clock.instant().plus(Duration.ofMinutes(30)));

        allowed(resolver.decide(KC, claims(), null), "amitdev.local", TenantResolver.Source.SIGN_IN);
        allowed(resolver.decide(NEW_KC, claims(), null), "amitdev.local", TenantResolver.Source.SIGN_IN);

        clock.advance(Duration.ofMinutes(31));
        refused(resolver.decide(KC, claims(), null), GatewayErrorCode.TENANT_UNKNOWN, null);
        allowed(resolver.decide(NEW_KC, claims(), null), "amitdev.local", TenantResolver.Source.SIGN_IN);
    }

    // ── On a servlet request ─────────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("on a request: read from the verified sign-in's attributes, decided once, and put on the request")
    void onARequest() {
        MockHttpServletRequest req = new MockHttpServletRequest("POST", "/mcp");
        req.setAttribute(GatewayOAuth2Filter.ATTR_ISSUER, KC);
        req.setAttribute(GatewayOAuth2Filter.ATTR_RAW_CLAIMS, claims("ws_tenant", "chosen.by.claim"));
        req.addHeader("X-WS-Tenant", "amitdev.local");

        TenantResolver.Decision first = resolver.decide(req);
        allowed(first, "amitdev.local", TenantResolver.Source.SIGN_IN);
        assertThat(req.getAttribute(TenantResolver.ATTR_TENANT)).isEqualTo("amitdev.local");

        req.setAttribute(GatewayOAuth2Filter.ATTR_ISSUER, "https://unknown.example");
        assertThat(resolver.decide(req)).as("decided once per request").isSameAs(first);
        assertThat(resolver.resolve(req)).isEqualTo("amitdev.local");
    }

    @Test
    @DisplayName("a refused request gets no tenant on it, and resolve() gives none")
    void refusedRequest() {
        MockHttpServletRequest req = new MockHttpServletRequest("POST", "/a2a");
        req.setAttribute(GatewayOAuth2Filter.ATTR_ISSUER, KC);
        req.addHeader("X-WS-Tenant", "other.tenant");

        refused(resolver.decide(req), GatewayErrorCode.TENANT_MISMATCH, "amitdev.local");
        assertThat(req.getAttribute(TenantResolver.ATTR_TENANT)).isNull();
        assertThat(resolver.resolve(req)).isNull();
        refused(resolver.decide((jakarta.servlet.http.HttpServletRequest) null), GatewayErrorCode.TENANT_UNKNOWN, null);
    }

    @Test
    @DisplayName("what the caller is told is plain words, with no internal names")
    void plainWords() {
        for (GatewayErrorCode code : List.of(GatewayErrorCode.TENANT_MISMATCH, GatewayErrorCode.TENANT_UNKNOWN)) {
            assertThat(code.getMessage()).doesNotContain("ws_tenant").doesNotContain("iss").doesNotContain("X-WS")
                    .doesNotContain("header").endsWith(".");
        }
        assertThat(GatewayErrorCode.TENANT_MISMATCH.getCode()).isEqualTo(-33017);
        assertThat(GatewayErrorCode.TENANT_UNKNOWN.getCode()).isEqualTo(-33018);
    }
}
