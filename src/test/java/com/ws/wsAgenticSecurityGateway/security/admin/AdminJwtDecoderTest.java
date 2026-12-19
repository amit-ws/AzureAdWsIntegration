package com.ws.wsAgenticSecurityGateway.security.admin;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jwt.JWTClaimsSet;
import com.ws.wsAgenticSecurityGateway.security.IssuerTenants;
import com.ws.wsAgenticSecurityGateway.sts.service.StsRevocationService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * The admin token check (M0b, step 8): a token that fails any one of the ten checks is refused for that reason, and
 * the signing method and the issuer are checked before any key is fetched.
 */
class AdminJwtDecoderTest {

    private final Instant now = Instant.parse("2026-12-13T00:00:00Z");
    private IssuerTenants issuers;
    private StsRevocationService revocations;
    private final AtomicInteger keyAsks = new AtomicInteger();
    private Function<String, JwtDecoder> verifiers;
    private AdminJwtDecoder decoder;

    @BeforeEach
    void setUp() {
        issuers = mock(IssuerTenants.class);
        when(issuers.tenantOf(TestTokens.ISSUER)).thenReturn(TestTokens.TENANT);
        revocations = mock(StsRevocationService.class);
        verifiers = issuer -> {
            keyAsks.incrementAndGet();
            return TestTokens.verifier(TestTokens.KEY);
        };
        decoder = decoder(verifiers);
    }

    private AdminJwtDecoder decoder(Function<String, JwtDecoder> v) {
        return new AdminJwtDecoder(new AdminProperties(), issuers, v, revocations, Clock.fixed(now, ZoneOffset.UTC));
    }

    private AdminRefusal refusal(String token) {
        return refusal(decoder, token);
    }

    private static AdminRefusal refusal(AdminJwtDecoder d, String token) {
        Throwable t = catchThrowable(() -> d.decode(token));
        assertThat(t).as("refused").isInstanceOf(AdminTokenRefusedException.class).isInstanceOf(BadJwtException.class);
        return ((AdminTokenRefusedException) t).reason();
    }

    private String token(JWTClaimsSet.Builder claims) {
        return TestTokens.sign(claims);
    }

    @Test
    @DisplayName("a machine client in the settings is accepted; its sign-in time is when its pass was issued")
    void machineClient() {
        Jwt jwt = decoder.decode(token(TestTokens.admin(now).claim("azp", "ws-demo-tools").claim("auth_time", null)));
        assertThat(AdminJwtDecoder.isMachine(jwt, new AdminProperties())).isTrue();
        assertThat(AdminJwtDecoder.signInTime(jwt, new AdminProperties())).isEqualTo(now.minusSeconds(10));
        assertThat(refusal(token(TestTokens.admin(now).claim("azp", "other-machine").claim("auth_time", null))))
                .isEqualTo(AdminRefusal.WRONG_CLIENT);
        assertThat(refusal(token(TestTokens.admin(now).claim("azp", "ws-demo-tools").claim("auth_time", null)
                .claim("realm_access", Map.of("roles", List.of("default-roles-ws-gateway"))))))
                .isEqualTo(AdminRefusal.NOT_ADMIN);
        assertThat(refusal(token(TestTokens.admin(now).claim("azp", "ws-demo-tools").claim("auth_time", null)
                .audience(List.of("account"))))).isEqualTo(AdminRefusal.WRONG_AUDIENCE);
        // a person's dashboard pass still has to say when they signed in
        assertThat(refusal(token(TestTokens.admin(now).claim("auth_time", null)))).isEqualTo(AdminRefusal.MISSING_SUBJECT);
    }

    @Test
    @DisplayName("with no machine clients set a machine pass is refused, and the dashboard's client is never a machine")
    void machineClientsFromTheSettings() {
        AdminProperties none = new AdminProperties();
        none.setMachineClients(List.of());
        AdminJwtDecoder strict = new AdminJwtDecoder(none, issuers, verifiers, revocations,
                Clock.fixed(now, ZoneOffset.UTC));
        assertThat(refusal(strict, token(TestTokens.admin(now).claim("azp", "ws-demo-tools").claim("auth_time", null))))
                .isEqualTo(AdminRefusal.WRONG_CLIENT);
        AdminProperties odd = new AdminProperties();
        odd.setMachineClients(List.of("ws-gateway-dashboard"));
        Jwt person = decoder.decode(token(TestTokens.admin(now)));
        assertThat(AdminJwtDecoder.isMachine(person, odd)).isFalse();
        assertThat(AdminJwtDecoder.signInTime(person, odd)).isEqualTo(now.minusSeconds(60));
    }

    @Test
    @DisplayName("a dashboard admin token passes all ten checks")
    void accepted() {
        Jwt jwt = decoder.decode(token(TestTokens.admin(now)));
        assertThat(jwt.getSubject()).isEqualTo(TestTokens.SUB);
        assertThat(AdminJwtDecoder.signedInAt(jwt)).isEqualTo(now.minusSeconds(60));
        assertThat(keyAsks).hasValue(1);
    }

    @Test
    @DisplayName("not a signed token at all: refused as malformed")
    void malformed() {
        for (String bad : new String[]{"", "abc", "a.b.c", "Bearer x"}) {
            assertThat(refusal(bad)).as(bad).isEqualTo(AdminRefusal.MALFORMED);
        }
        assertThat(keyAsks).hasValue(0);
    }

    @Test
    @DisplayName("check 2: only RS256; another method is refused before any key is fetched, and an unsigned token too")
    void wrongAlgorithm() {
        JWTClaimsSet claims = TestTokens.admin(now).build();
        assertThat(refusal(TestTokens.signHmac(claims))).isEqualTo(AdminRefusal.WRONG_ALGORITHM);
        assertThat(refusal(TestTokens.sign(claims, TestTokens.KEY, JWSAlgorithm.RS384, JOSEObjectType.JWT)))
                .isEqualTo(AdminRefusal.WRONG_ALGORITHM);
        assertThat(refusal(TestTokens.sign(claims, TestTokens.KEY, JWSAlgorithm.PS256, JOSEObjectType.JWT)))
                .isEqualTo(AdminRefusal.WRONG_ALGORITHM);
        assertThat(refusal(TestTokens.unsigned(claims))).isIn(AdminRefusal.MALFORMED, AdminRefusal.WRONG_ALGORITHM);
        assertThat(keyAsks).hasValue(0);
    }

    @Test
    @DisplayName("check 3: an issuer that isn't a tenant's sign-in, or none, is refused before any key is fetched")
    void unknownIssuer() {
        assertThat(refusal(token(TestTokens.admin(now).issuer("https://elsewhere.example/realms/x"))))
                .isEqualTo(AdminRefusal.UNKNOWN_ISSUER);
        assertThat(refusal(token(TestTokens.admin(now).issuer(null)))).isEqualTo(AdminRefusal.UNKNOWN_ISSUER);
        assertThat(keyAsks).hasValue(0);
    }

    @Test
    @DisplayName("check 1: signed with another key, or changed after signing: refused as a bad signature")
    void badSignature() {
        JWTClaimsSet claims = TestTokens.admin(now).build();
        assertThat(refusal(TestTokens.sign(claims, TestTokens.OTHER_KEY, JWSAlgorithm.RS256, JOSEObjectType.JWT)))
                .isEqualTo(AdminRefusal.BAD_SIGNATURE);

        String[] parts = token(TestTokens.admin(now).claim("azp", "agent-console")).split("\\.");
        String adminPayload = token(TestTokens.admin(now)).split("\\.")[1];
        String spliced = parts[0] + "." + adminPayload + "." + parts[2];
        assertThat(refusal(spliced)).isEqualTo(AdminRefusal.BAD_SIGNATURE);

        String edited = parts[0] + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(
                "{\"iss\":\"http://localhost:8180/realms/ws-gateway\",\"sub\":\"x\"}".getBytes()) + "." + parts[2];
        assertThat(refusal(edited)).isEqualTo(AdminRefusal.BAD_SIGNATURE);
    }

    @Test
    @DisplayName("the keys can't be fetched: refused with the try-again answer, not as a bad token")
    void keysUnavailable() {
        AdminJwtDecoder down = decoder(issuer -> token -> {
            throw new JwtException("Couldn't retrieve remote JWK set");
        });
        assertThat(refusal(down, token(TestTokens.admin(now)))).isEqualTo(AdminRefusal.KEYS_UNAVAILABLE);

        AdminJwtDecoder none = decoder(issuer -> {
            throw new AdminTokenRefusedException(AdminRefusal.KEYS_UNAVAILABLE);
        });
        assertThat(refusal(none, token(TestTokens.admin(now)))).isEqualTo(AdminRefusal.KEYS_UNAVAILABLE);
        assertThat(AdminRefusal.KEYS_UNAVAILABLE.status()).isEqualTo(503);
    }

    @Test
    @DisplayName("check 4: a token not meant for the gateway's admin routes is refused")
    void wrongAudience() {
        assertThat(refusal(token(TestTokens.admin(now).audience(List.of("account")))))
                .isEqualTo(AdminRefusal.WRONG_AUDIENCE);
        assertThat(refusal(token(TestTokens.admin(now).audience((String) null))))
                .isEqualTo(AdminRefusal.WRONG_AUDIENCE);
    }

    @Test
    @DisplayName("check 5: a token issued to another client (the console's) is refused, even with the admin audience")
    void wrongClient() {
        assertThat(refusal(token(TestTokens.admin(now).claim("azp", "agent-console"))))
                .isEqualTo(AdminRefusal.WRONG_CLIENT);
        assertThat(refusal(token(TestTokens.admin(now).claim("azp", null)))).isEqualTo(AdminRefusal.WRONG_CLIENT);
    }

    @Test
    @DisplayName("check 6: an ID or refresh token is refused; an at+jwt access token without the typ claim passes")
    void accessTokensOnly() {
        assertThat(refusal(token(TestTokens.admin(now).claim("typ", "ID")))).isEqualTo(AdminRefusal.NOT_ACCESS_TOKEN);
        assertThat(refusal(token(TestTokens.admin(now).claim("typ", "Refresh"))))
                .isEqualTo(AdminRefusal.NOT_ACCESS_TOKEN);
        assertThat(refusal(token(TestTokens.admin(now).claim("typ", null))))
                .isEqualTo(AdminRefusal.NOT_ACCESS_TOKEN);
        String atJwt = TestTokens.sign(TestTokens.admin(now).claim("typ", null).build(), TestTokens.KEY,
                JWSAlgorithm.RS256, new JOSEObjectType("at+jwt"));
        assertThat(decoder.decode(atJwt).getSubject()).isEqualTo(TestTokens.SUB);
        String noType = TestTokens.sign(TestTokens.admin(now).build(), TestTokens.KEY, JWSAlgorithm.RS256, null);
        assertThat(decoder.decode(noType).getSubject()).isEqualTo(TestTokens.SUB);
        String logout = TestTokens.sign(TestTokens.admin(now).build(), TestTokens.KEY, JWSAlgorithm.RS256,
                new JOSEObjectType("logout+jwt"));
        assertThat(refusal(logout)).isEqualTo(AdminRefusal.BAD_SIGNATURE);
    }

    @Test
    @DisplayName("check 7: expired, not yet valid, or missing its times: refused; 30 seconds of clock difference allowed")
    void times() {
        assertThat(refusal(token(TestTokens.admin(now).issueTime(Date.from(now.minusSeconds(331)))
                .expirationTime(Date.from(now.minusSeconds(31)))))).isEqualTo(AdminRefusal.EXPIRED);
        assertThat(decoder.decode(token(TestTokens.admin(now).issueTime(Date.from(now.minusSeconds(329)))
                .expirationTime(Date.from(now.minusSeconds(29)))))).isNotNull();
        assertThat(refusal(token(TestTokens.admin(now).expirationTime(null)))).isEqualTo(AdminRefusal.EXPIRED);
        assertThat(refusal(token(TestTokens.admin(now).issueTime(null)))).isEqualTo(AdminRefusal.EXPIRED);
        assertThat(refusal(token(TestTokens.admin(now).issueTime(Date.from(now.plusSeconds(31))))))
                .isEqualTo(AdminRefusal.EXPIRED);
        assertThat(refusal(token(TestTokens.admin(now).notBeforeTime(Date.from(now.plusSeconds(31))))))
                .isEqualTo(AdminRefusal.EXPIRED);
        assertThat(decoder.decode(token(TestTokens.admin(now).notBeforeTime(Date.from(now.plusSeconds(29))))))
                .isNotNull();
        // expiry before issue can't be right: refused as unreadable, not as a bad signature
        assertThat(refusal(token(TestTokens.admin(now).expirationTime(Date.from(now.minusSeconds(60))))))
                .isEqualTo(AdminRefusal.MALFORMED);
    }

    @Test
    @DisplayName("check 8: without the gateway-admin realm role (also when it's only a client role) the answer is 403")
    void notAdmin() {
        assertThat(refusal(token(TestTokens.admin(now)
                .claim("realm_access", Map.of("roles", List.of("default-roles-ws-gateway"))))))
                .isEqualTo(AdminRefusal.NOT_ADMIN);
        assertThat(refusal(token(TestTokens.admin(now).claim("realm_access", null)
                .claim("resource_access", Map.of("ws-gateway-dashboard", Map.of("roles", List.of("gateway-admin")))))))
                .isEqualTo(AdminRefusal.NOT_ADMIN);
        assertThat(AdminRefusal.NOT_ADMIN.status()).isEqualTo(403);
    }

    @Test
    @DisplayName("check 9: no subject, or no sign-in time: refused")
    void whoAndWhen() {
        assertThat(refusal(token(TestTokens.admin(now).subject(null)))).isEqualTo(AdminRefusal.MISSING_SUBJECT);
        assertThat(refusal(token(TestTokens.admin(now).subject(" ")))).isEqualTo(AdminRefusal.MISSING_SUBJECT);
        assertThat(refusal(token(TestTokens.admin(now).claim("auth_time", null))))
                .isEqualTo(AdminRefusal.MISSING_SUBJECT);
    }

    @Test
    @DisplayName("a token refused after its signature was checked names its tenant; one refused before names none")
    void refusalTenant() {
        Throwable notAdmin = catchThrowable(() -> decoder.decode(token(TestTokens.admin(now)
                .claim("realm_access", Map.of("roles", List.of("default-roles-ws-gateway"))))));
        assertThat(((AdminTokenRefusedException) notAdmin).tenant()).isEqualTo(TestTokens.TENANT);
        Throwable console = catchThrowable(() -> decoder.decode(token(TestTokens.console(now))));
        assertThat(((AdminTokenRefusedException) console).tenant()).isEqualTo(TestTokens.TENANT);

        // a forged token naming the tenant's issuer, signed with another key: no tenant
        Throwable forged = catchThrowable(() -> decoder.decode(TestTokens.sign(TestTokens.admin(now).build(),
                TestTokens.OTHER_KEY, JWSAlgorithm.RS256, JOSEObjectType.JWT)));
        assertThat(((AdminTokenRefusedException) forged).reason()).isEqualTo(AdminRefusal.BAD_SIGNATURE);
        assertThat(((AdminTokenRefusedException) forged).tenant()).isNull();
        Throwable elsewhere = catchThrowable(() -> decoder.decode(token(TestTokens.admin(now)
                .issuer("https://elsewhere.example/realms/x"))));
        assertThat(((AdminTokenRefusedException) elsewhere).tenant()).isNull();
        Throwable unreadable = catchThrowable(() -> decoder.decode("abc"));
        assertThat(((AdminTokenRefusedException) unreadable).tenant()).isNull();
    }

    @Test
    @DisplayName("check 10: a revoked token is refused")
    void revoked() {
        JWTClaimsSet.Builder claims = TestTokens.admin(now).jwtID("revoked-jti");
        when(revocations.isRevoked("revoked-jti")).thenReturn(true);
        assertThat(refusal(token(claims))).isEqualTo(AdminRefusal.REVOKED);
    }

    @Test
    @DisplayName("every refusal has a plain answer: 401 for the sign-in, 403 for the account, 503 while keys are down")
    void answers() {
        for (AdminRefusal r : AdminRefusal.values()) {
            assertThat(r.message()).as(r.name()).isNotBlank().doesNotContain("token").doesNotContain("JWT");
            assertThat(r.recorded()).as(r.name()).isNotBlank();
            switch (r) {
                case KEYS_UNAVAILABLE -> assertThat(r.status()).isEqualTo(503);
                case NOT_ADMIN, OTHER_TENANT, ACCOUNT_NOT_ACTIVE, OWN_ACCOUNT, MACHINE_NOT_ALLOWED ->
                        assertThat(r.status()).isEqualTo(403);
                default -> assertThat(r.status()).as(r.name()).isEqualTo(401);
            }
        }
    }

    @Test
    @DisplayName("the sign-in time is read from a number, an instant or a numeric string")
    void signedInAt() {
        assertThat(AdminJwtDecoder.signedInAt(jwt(Map.of("auth_time", 1_700_000_000L))))
                .isEqualTo(Instant.ofEpochSecond(1_700_000_000L));
        assertThat(AdminJwtDecoder.signedInAt(jwt(Map.of("auth_time", Instant.ofEpochSecond(5)))))
                .isEqualTo(Instant.ofEpochSecond(5));
        assertThat(AdminJwtDecoder.signedInAt(jwt(Map.of("auth_time", "42")))).isEqualTo(Instant.ofEpochSecond(42));
        assertThat(AdminJwtDecoder.signedInAt(jwt(Map.of("auth_time", "soon")))).isNull();
        assertThat(AdminJwtDecoder.signedInAt(jwt(Map.of("other", 1)))).isNull();
        assertThat(AdminJwtDecoder.signedInAt(null)).isNull();
    }

    private static Jwt jwt(Map<String, Object> claims) {
        return new Jwt("t", Instant.EPOCH, Instant.EPOCH.plusSeconds(60), Map.of("alg", "RS256"), claims);
    }
}
