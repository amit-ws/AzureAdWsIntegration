package com.ws.wsAgenticSecurityGateway.security;

import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.authConfig.service.AuthConfigService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;

import java.util.Arrays;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * The doors' token step: with sign-in on, a request reaches a door only with a verified sign-in. Before the M1 review
 * it only logged a missing one and passed the request on, so a request that skipped the sign-in check reached the
 * doors with no identity at all; now it's refused here too.
 */
class GatewayOAuth2FilterTest {

    private final GatewayAuditService audit = mock(GatewayAuditService.class);
    private final TokenClassificationService tokens = mock(TokenClassificationService.class);
    private final AuthConfigService auth = mock(AuthConfigService.class);
    private final IssuerTenants issuerTenants = mock(IssuerTenants.class);
    private final GatewayOAuth2Filter filter = new GatewayOAuth2Filter(audit, tokens, auth,
            new TenantResolver(auth, issuerTenants, mock(StsJwtDecoder.class)), ClientAddress.loopbackOnly());

    @AfterEach
    void signOut() {
        SecurityContextHolder.clearContext();
    }

    @Test
    @DisplayName("with sign-in on, a request with no verified sign-in, or an anonymous one, is refused as unsigned "
            + "and never reaches the door")
    void signInOn_noVerifiedSignInIsRefused() throws Exception {
        when(auth.getEffectiveMode()).thenReturn("oauth2");
        Authentication anonymous = new AnonymousAuthenticationToken("key", "anonymousUser",
                List.of(new SimpleGrantedAuthority("ROLE_ANONYMOUS")));
        for (Authentication who : Arrays.asList(null, anonymous)) {
            SecurityContextHolder.getContext().setAuthentication(who);
            MockHttpServletResponse response = new MockHttpServletResponse();
            MockFilterChain chain = new MockFilterChain();

            filter.doFilter(new MockHttpServletRequest("POST", "/stateless/mcp"), response, chain);

            assertThat(response.getStatus()).as(String.valueOf(who)).isEqualTo(401);
            assertThat(response.getHeader("WWW-Authenticate")).isEqualTo("Bearer");
            assertThat(chain.getRequest()).as("never passed on").isNull();
        }
        verifyNoInteractions(audit, tokens);
    }

    @Test
    @DisplayName("with sign-in off, a request goes on as before")
    void signInOff_passesOn() throws Exception {
        when(auth.getEffectiveMode()).thenReturn("none");
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(new MockHttpServletRequest("POST", "/mcp"), response, chain);

        assertThat(chain.getRequest()).isNotNull();
        assertThat(response.getStatus()).isEqualTo(200);
    }

    @Test
    @DisplayName("a verified sign-in goes on, with who signed in put on the request for the door, and is recorded as "
            + "its sender's: under the sign-in's own tenant, from the address the proxy forwarded for")
    void verifiedSignIn_passesOnWithItsClaims() throws Exception {
        when(auth.getEffectiveMode()).thenReturn("oauth2");
        when(issuerTenants.lookup("http://localhost:8180/realms/ws-gateway"))
                .thenReturn(new IssuerTenants.Lookup("amitdev.local", IssuerTenants.Outcome.ONE));
        when(tokens.classifyFromJwtSignals(any(), any()))
                .thenReturn(new TokenClassificationService.ClassificationResult("HUMAN_DELEGATED", "test"));
        Jwt jwt = Jwt.withTokenValue("token").header("alg", "RS256").subject("person-1").claim("azp", "market-data")
                .claim("iss", "http://localhost:8180/realms/ws-gateway").build();
        SecurityContextHolder.getContext().setAuthentication(new JwtAuthenticationToken(jwt));
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/stateless/mcp");
        request.addHeader("X-Forwarded-For", "203.0.113.9");   // from this machine's proxy
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(request, new MockHttpServletResponse(), chain);

        assertThat(chain.getRequest()).isNotNull();
        assertThat(request.getAttribute(GatewayOAuth2Filter.ATTR_CLIENT_ID)).isEqualTo("market-data");
        assertThat(request.getAttribute(GatewayOAuth2Filter.ATTR_SUBJECT)).isEqualTo("person-1");
        verify(audit).auditOAuth2AuthSuccess(isNull(), eq("market-data"), eq("person-1"), any(), any(), any(), any(),
                isNull(), eq("amitdev.local"), eq("203.0.113.9"), any(), isNull());
    }
}
