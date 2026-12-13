package com.ws.wsAgenticSecurityGateway.security;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.ws.wsAgenticSecurityGateway.authConfig.service.DelegatingJwtDecoder;
import com.ws.wsAgenticSecurityGateway.security.admin.AdminProperties;
import com.ws.wsAgenticSecurityGateway.sts.service.StsKeyService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.Jwt;

import java.time.Instant;
import java.util.Date;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * The inbound token router. Besides picking the right verifier by issuer, it guarantees that a token verified by the
 * identity provider never comes out carrying the gateway's own issuer, so "issued by the gateway" can be trusted from
 * the issuer everywhere downstream (the task seal of intent-authZ piece 6, the front door, the delegation chain).
 */
class MultiIssuerJwtDecoderTest {

    private static final String BASE = "https://gateway.local";

    private DelegatingJwtDecoder idp;
    private StsJwtDecoder sts;
    private MultiIssuerJwtDecoder decoder;
    private RSAKey key;

    @BeforeEach
    void setUp() throws Exception {
        idp = mock(DelegatingJwtDecoder.class);
        sts = new StsJwtDecoder(mock(StsKeyService.class), BASE);
        decoder = new MultiIssuerJwtDecoder(idp, sts, new AdminProperties());
        key = new RSAKeyGenerator(2048).keyID("k").generate();
    }

    private String token(String issuer) throws Exception {
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("k").build(),
                new JWTClaimsSet.Builder().issuer(issuer).subject("s").build());
        jwt.sign(new RSASSASigner(key));
        return jwt.serialize();
    }

    /** What Spring hands back after verifying: the issuer normalised (a URL's scheme in lower case). */
    private static Jwt verified(String normalisedIssuer) {
        return Jwt.withTokenValue("t").header("alg", "RS256").issuer(normalisedIssuer).subject("s")
                .issuedAt(Instant.now()).expiresAt(Instant.now().plusSeconds(60)).build();
    }

    @Test
    @DisplayName("an identity-provider token passes through unchanged")
    void idpTokenPassesThrough() throws Exception {
        String iss = "http://localhost:8180/realms/ws-gateway";
        Jwt jwt = verified(iss);
        when(idp.decode(anyString())).thenReturn(jwt);

        assertThat(decoder.decode(token(iss))).isSameAs(jwt);
    }

    @Test
    @DisplayName("an IdP-verified token whose issuer becomes the gateway's own after normalising is refused")
    void idpTokenWithGatewayIssuerAfterNormalising_refused() throws Exception {
        // The raw issuer's upper-case scheme dodges the gateway's routing check, so the IdP verifies it; Spring then
        // lower-cases the scheme, and downstream it would look like a token the gateway issued.
        when(idp.decode(anyString())).thenReturn(verified(BASE + "/sts/amitdev.local"));

        assertThatThrownBy(() -> decoder.decode(token("HTTPS://gateway.local/sts/amitdev.local")))
                .isInstanceOf(BadJwtException.class);
    }

    @Test
    @DisplayName("a token naming the gateway's own issuer goes to the gateway's verifier, never the IdP")
    void gatewayIssuerRoutedToSts() throws Exception {
        String t = token(BASE + "/sts/amitdev.local");

        // No keys for the tenant in this test: the gateway's verifier refuses it, and the IdP is never asked.
        assertThatThrownBy(() -> decoder.decode(t)).isInstanceOf(BadJwtException.class);
        verify(idp, org.mockito.Mockito.never()).decode(anyString());
    }

    @Test
    @DisplayName("a gateway admin's sign-in is refused on the agent and tool routes, by its client or its audience")
    void adminTokenRefused() throws Exception {
        String iss = "http://localhost:8180/realms/ws-gateway";
        Jwt byClient = Jwt.withTokenValue("t").header("alg", "RS256").issuer(iss).subject("s")
                .claim("azp", "ws-gateway-dashboard").issuedAt(Instant.now())
                .expiresAt(Instant.now().plusSeconds(60)).build();
        when(idp.decode(anyString())).thenReturn(byClient);
        assertThatThrownBy(() -> decoder.decode(token(iss))).isInstanceOf(BadJwtException.class)
                .hasMessageContaining("dashboard only");

        Jwt byAudience = Jwt.withTokenValue("t").header("alg", "RS256").issuer(iss).subject("s")
                .claim("azp", "ws-agentic-console").audience(List.of("account", "ws-gateway-admin"))
                .issuedAt(Instant.now()).expiresAt(Instant.now().plusSeconds(60)).build();
        when(idp.decode(anyString())).thenReturn(byAudience);
        assertThatThrownBy(() -> decoder.decode(token(iss))).isInstanceOf(BadJwtException.class);

        Jwt console = Jwt.withTokenValue("t").header("alg", "RS256").issuer(iss).subject("s")
                .claim("azp", "ws-agentic-console").audience(List.of("account"))
                .claim("realm_access", java.util.Map.of("roles", List.of("gateway-admin")))
                .issuedAt(Instant.now()).expiresAt(Instant.now().plusSeconds(60)).build();
        when(idp.decode(anyString())).thenReturn(console);
        assertThat(decoder.decode(token(iss))).as("the role alone doesn't make a console sign-in an admin one")
                .isSameAs(console);
    }

    @Test
    @DisplayName("an identity provider's token that names no one is refused on the agent and tool routes (M1: sessions, "
            + "records and the person and service-identity checks all go by who a token names)")
    void idpTokenThatNamesNoOne_refused() throws Exception {
        String iss = "http://localhost:8180/realms/ws-gateway";
        Jwt noSubject = Jwt.withTokenValue("t").header("alg", "RS256").issuer(iss).claim("azp", "market-data")
                .issuedAt(Instant.now()).expiresAt(Instant.now().plusSeconds(60)).build();
        when(idp.decode(anyString())).thenReturn(noSubject);
        assertThatThrownBy(() -> decoder.decode(token(iss))).isInstanceOf(BadJwtException.class)
                .hasMessageContaining("who it was issued to");

        Jwt blankSubject = Jwt.withTokenValue("t").header("alg", "RS256").issuer(iss).subject(" ")
                .claim("azp", "market-data").issuedAt(Instant.now()).expiresAt(Instant.now().plusSeconds(60)).build();
        when(idp.decode(anyString())).thenReturn(blankSubject);
        assertThatThrownBy(() -> decoder.decode(token(iss))).isInstanceOf(BadJwtException.class);
    }

    @Test
    @DisplayName("a token the gateway itself issued is refused too when it names no one; one that names its person "
            + "passes")
    void gatewayTokenThatNamesNoOne_refused() throws Exception {
        StsKeyService keys = mock(StsKeyService.class);
        when(keys.jwks("amitdev.local")).thenReturn(new JWKSet(key.toPublicJWK()));
        MultiIssuerJwtDecoder withKeys = new MultiIssuerJwtDecoder(idp, new StsJwtDecoder(keys, BASE),
                new AdminProperties());

        assertThatThrownBy(() -> withKeys.decode(gatewayToken(null))).isInstanceOf(BadJwtException.class)
                .hasMessageContaining("who it was issued to");
        assertThat(withKeys.decode(gatewayToken("alice-sub")).getSubject()).isEqualTo("alice-sub");
    }

    /** A token signed as the gateway's own for tenant amitdev.local, naming {@code subject} (none when null). */
    private String gatewayToken(String subject) throws Exception {
        JWTClaimsSet.Builder claims = new JWTClaimsSet.Builder().issuer(BASE + "/sts/amitdev.local")
                .issueTime(new Date()).expirationTime(new Date(System.currentTimeMillis() + 60_000));
        if (subject != null) {
            claims.subject(subject);
        }
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("k").build(), claims.build());
        jwt.sign(new RSASSASigner(key));
        return jwt.serialize();
    }
}
