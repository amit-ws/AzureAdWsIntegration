package com.ws.wsAgenticSecurityGateway.security;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jwt.Jwt;

import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/** What makes a person's token an access token, and an admin token (M0b, step 8). */
class PersonTokenRulesTest {

    private static Jwt jwt(Map<String, Object> header, Map<String, Object> claims) {
        Map<String, Object> h = new HashMap<>(header);
        h.putIfAbsent("alg", "RS256");
        Map<String, Object> c = new HashMap<>(claims);
        c.putIfAbsent("sub", "s");
        return new Jwt("t", Instant.EPOCH, Instant.EPOCH.plusSeconds(60), h, c);
    }

    @Test
    @DisplayName("realm roles come from realm_access only; a client role of the same name doesn't count")
    void realmRoles() {
        Jwt both = jwt(Map.of(), Map.of(
                "realm_access", Map.of("roles", List.of("gateway-admin", "offline_access")),
                "resource_access", Map.of("x", Map.of("roles", List.of("other")))));
        assertThat(PersonTokenRules.realmRoles(both)).containsExactly("gateway-admin", "offline_access");
        assertThat(PersonTokenRules.hasRealmRole(both, "gateway-admin")).isTrue();
        Jwt clientOnly = jwt(Map.of(), Map.of("resource_access",
                Map.of("ws-gateway-dashboard", Map.of("roles", List.of("gateway-admin")))));
        assertThat(PersonTokenRules.hasRealmRole(clientOnly, "gateway-admin")).isFalse();
        assertThat(PersonTokenRules.hasRealmRole(both, " ")).isFalse();
        assertThat(PersonTokenRules.realmRoles(jwt(Map.of(), Map.of("realm_access", "junk")))).isEmpty();
        assertThat(PersonTokenRules.realmRoles(null)).isEmpty();
    }

    @Test
    @DisplayName("an access token says so in its typ claim (Keycloak) or its header (RFC 9068); ID tokens don't")
    void accessTokens() {
        assertThat(PersonTokenRules.isAccessToken(jwt(Map.of("typ", "JWT"), Map.of("typ", "Bearer")))).isTrue();
        assertThat(PersonTokenRules.isAccessToken(jwt(Map.of("typ", "at+jwt"), Map.of()))).isTrue();
        assertThat(PersonTokenRules.isAccessToken(jwt(Map.of("typ", "application/at+jwt"), Map.of()))).isTrue();
        assertThat(PersonTokenRules.isAccessToken(jwt(Map.of("typ", "JWT"), Map.of("typ", "ID")))).isFalse();
        assertThat(PersonTokenRules.isAccessToken(jwt(Map.of("typ", "JWT"), Map.of()))).isFalse();
        assertThat(PersonTokenRules.isAccessToken(null)).isFalse();
    }

    @Test
    @DisplayName("an admin token is one issued to the dashboard's client or carrying the admin audience")
    void adminTokens() {
        assertThat(PersonTokenRules.isAdminToken(jwt(Map.of(), Map.of("azp", "ws-gateway-dashboard")),
                "ws-gateway-dashboard", "ws-gateway-admin")).isTrue();
        assertThat(PersonTokenRules.isAdminToken(jwt(Map.of(), Map.of("azp", "agent-console",
                "aud", List.of("account", "ws-gateway-admin"))), "ws-gateway-dashboard", "ws-gateway-admin")).isTrue();
        assertThat(PersonTokenRules.isAdminToken(jwt(Map.of(), Map.of("azp", "agent-console", "aud",
                List.of("account"), "realm_access", Map.of("roles", List.of("gateway-admin")))),
                "ws-gateway-dashboard", "ws-gateway-admin")).as("the role alone doesn't make an admin token").isFalse();
        assertThat(PersonTokenRules.isAdminToken(null, "a", "b")).isFalse();
    }
}
