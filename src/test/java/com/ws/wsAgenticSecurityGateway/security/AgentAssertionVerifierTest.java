package com.ws.wsAgenticSecurityGateway.security;

import jakarta.servlet.http.HttpServletRequest;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.Jwt;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * The agent's own credential ({@code X-Agent-Assertion}). Piece 14 split the check so it can read the header's value
 * alone (the stateless door has the headers, not the request); every input still gives the same answer as before.
 */
class AgentAssertionVerifierTest {

    private final MultiIssuerJwtDecoder decoder = mock(MultiIssuerJwtDecoder.class);
    private final AgentAssertionVerifier verifier = new AgentAssertionVerifier(decoder);

    private static Jwt jwt(Map<String, Object> claims) {
        Jwt.Builder b = Jwt.withTokenValue("t").header("alg", "RS256").subject("s");
        claims.forEach(b::claim);
        return b.build();
    }

    @Test
    @DisplayName("the header's value: 'Bearer ' in any case, or a bare token")
    void verifyHeaderValue_bearerAnyCase_orBare() {
        when(decoder.decode("tok")).thenReturn(jwt(Map.of("azp", "news")));
        for (String value : new String[]{"Bearer tok", "bearer tok", "BEARER  tok ", "tok", " tok "}) {
            AgentAssertionVerifier.VerifiedAgent v = verifier.verifyHeaderValue(value);
            assertThat(v).as(value).isNotNull();
            assertThat(v.workloadId()).isEqualTo("news");
        }
    }

    @Test
    @DisplayName("absent or blank gives nothing, without decoding")
    void blankOrNull_isNull() {
        assertThat(verifier.verifyHeaderValue(null)).isNull();
        assertThat(verifier.verifyHeaderValue("  ")).isNull();
        verify(decoder, never()).decode(anyString());
    }

    @Test
    @DisplayName("a credential that doesn't verify gives nothing")
    void undecodable_isNull() {
        when(decoder.decode(anyString())).thenThrow(new BadJwtException("bad signature"));
        assertThat(verifier.verifyHeaderValue("Bearer forged")).isNull();
    }

    @Test
    @DisplayName("a credential naming no client gives nothing")
    void noAzpNoClientId_isNull() {
        when(decoder.decode("tok")).thenReturn(jwt(Map.of("scope", "x")));
        assertThat(verifier.verifyHeaderValue("tok")).isNull();
        when(decoder.decode("blank")).thenReturn(jwt(Map.of("azp", " ", "client_id", " ")));
        assertThat(verifier.verifyHeaderValue("blank")).isNull();
    }

    @Test
    @DisplayName("azp is read before client_id")
    void azpBeforeClientId() {
        when(decoder.decode("both")).thenReturn(jwt(Map.of("azp", "news", "client_id", "other")));
        when(decoder.decode("cid")).thenReturn(jwt(Map.of("client_id", "market-data")));
        assertThat(verifier.verifyHeaderValue("both").workloadId()).isEqualTo("news");
        assertThat(verifier.verifyHeaderValue("cid").workloadId()).isEqualTo("market-data");
    }

    @Test
    @DisplayName("the agent's own roles and groups, as before (a group's leading '/' dropped)")
    void rolesAndGroups_asBefore() {
        when(decoder.decode("tok")).thenReturn(jwt(Map.of("azp", "news",
                "realm_access", Map.of("roles", List.of("reader", "agent")),
                "groups", List.of("/finance", "ops", " "))));
        AgentAssertionVerifier.VerifiedAgent v = verifier.verifyHeaderValue("tok");
        assertThat(v.roles()).containsExactly("reader", "agent");
        assertThat(v.groups()).containsExactly("finance", "ops");
    }

    @Test
    @DisplayName("the request form reads the same header and gives the same answer; no request gives nothing")
    void verifyRequest_delegates_andNullRequestIsNull() {
        when(decoder.decode("tok")).thenReturn(jwt(Map.of("azp", "news")));
        MockHttpServletRequest req = new MockHttpServletRequest();
        req.addHeader(AgentAssertionVerifier.HEADER, "Bearer tok");
        assertThat(verifier.verify(req)).isEqualTo(verifier.verifyHeaderValue("Bearer tok"));
        assertThat(verifier.verifiedWorkloadId(req)).isEqualTo("news");
        assertThat(verifier.verify((HttpServletRequest) null)).isNull();
        assertThat(verifier.verify(new MockHttpServletRequest())).isNull();
    }
}
