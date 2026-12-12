package com.ws.wsAgenticSecurityGateway.security;

import org.springframework.security.oauth2.jwt.Jwt;

import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Small, shared readings of a person's sign-in token: the realm roles it grants, whether it is an access token, and
 * whether it was issued for the gateway's admin routes. Used by the admin sign-in check and by the data plane, which
 * refuses admin tokens (an admin sign-in is for the dashboard only).
 */
public final class PersonTokenRules {

    private PersonTokenRules() {
    }

    /** The realm roles the token grants (Keycloak's {@code realm_access.roles}); empty when it names none. */
    public static Set<String> realmRoles(Jwt jwt) {
        Set<String> roles = new LinkedHashSet<>();
        Object realmAccess = jwt == null ? null : jwt.getClaims().get("realm_access");
        if (realmAccess instanceof Map<?, ?> access && access.get("roles") instanceof List<?> list) {
            for (Object r : list) {
                if (r != null) {
                    roles.add(String.valueOf(r));
                }
            }
        }
        return roles;
    }

    /** Whether the token grants this realm role. */
    public static boolean hasRealmRole(Jwt jwt, String role) {
        return role != null && !role.isBlank() && realmRoles(jwt).contains(role);
    }

    /**
     * Whether the token is an access token: Keycloak marks one with the claim {@code typ: "Bearer"} (an ID token says
     * "ID", a refresh token "Refresh"); a token following RFC 9068 says so in its header ({@code typ: at+jwt}).
     */
    public static boolean isAccessToken(Jwt jwt) {
        if (jwt == null) {
            return false;
        }
        if ("Bearer".equalsIgnoreCase(jwt.getClaimAsString("typ"))) {
            return true;
        }
        Object headerTyp = jwt.getHeaders().get("typ");
        return headerTyp != null && ("at+jwt".equalsIgnoreCase(headerTyp.toString())
                || "application/at+jwt".equalsIgnoreCase(headerTyp.toString()));
    }

    /** Whether the token was issued for the gateway's admin routes: to the dashboard's client, or for their audience. */
    public static boolean isAdminToken(Jwt jwt, String adminClientId, String adminAudience) {
        if (jwt == null) {
            return false;
        }
        String azp = jwt.getClaimAsString("azp");
        if (adminClientId != null && !adminClientId.isBlank() && adminClientId.equals(azp)) {
            return true;
        }
        List<String> audiences = jwt.getAudience();
        return adminAudience != null && !adminAudience.isBlank() && audiences != null
                && audiences.contains(adminAudience);
    }
}
