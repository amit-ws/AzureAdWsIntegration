package com.ws.wsAgenticSecurityGateway.security.admin;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.jwt.SignedJWT;
import com.ws.wsAgenticSecurityGateway.security.IssuerTenants;
import com.ws.wsAgenticSecurityGateway.security.PersonTokenRules;
import com.ws.wsAgenticSecurityGateway.sts.service.StsRevocationService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.stereotype.Component;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.function.Function;

/**
 * The admin sign-in check (M0b, step 8): a token reaches an admin route only when all ten checks pass.
 * <ol>
 *   <li>its signature matches the keys its identity provider publishes;</li>
 *   <li>it was signed with RS256, and nothing else;</li>
 *   <li>its issuer is the sign-in of exactly one tenant;</li>
 *   <li>it was issued for the gateway's admin routes (the audience);</li>
 *   <li>it was issued to the dashboard (the client, {@code azp});</li>
 *   <li>it is an access token, not an ID or refresh token;</li>
 *   <li>it hasn't expired and is already valid ({@code exp}, {@code nbf}, {@code iat}, allowing
 *       {@value #SKEW_SECONDS} seconds of clock difference);</li>
 *   <li>the account holds the gateway admin role;</li>
 *   <li>it names the account ({@code sub}) and when it signed in ({@code auth_time});</li>
 *   <li>it hasn't been revoked.</li>
 * </ol>
 * A token that fails gets an {@link AdminTokenRefusedException} naming the check; the caller is never told which.
 */
@Component
public class AdminJwtDecoder implements JwtDecoder {

    static final long SKEW_SECONDS = 30;
    private static final Duration SKEW = Duration.ofSeconds(SKEW_SECONDS);

    private final AdminProperties properties;
    private final IssuerTenants issuerTenants;
    private final Function<String, JwtDecoder> verifiers;
    private final StsRevocationService revocations;
    private final Clock clock;

    @Autowired
    public AdminJwtDecoder(AdminProperties properties, IssuerTenants issuerTenants, IssuerVerifiers verifiers,
                           StsRevocationService revocations) {
        this(properties, issuerTenants, verifiers::verifierFor, revocations, Clock.systemUTC());
    }

    AdminJwtDecoder(AdminProperties properties, IssuerTenants issuerTenants, Function<String, JwtDecoder> verifiers,
                    StsRevocationService revocations, Clock clock) {
        this.properties = properties;
        this.issuerTenants = issuerTenants;
        this.verifiers = verifiers;
        this.revocations = revocations;
        this.clock = clock;
    }

    @Override
    public Jwt decode(String token) throws JwtException {
        SignedJWT parsed;
        String issuer;
        try {
            parsed = SignedJWT.parse(token);
            issuer = parsed.getJWTClaimsSet().getIssuer();
        } catch (Exception e) {
            throw new AdminTokenRefusedException(AdminRefusal.MALFORMED, e);
        }
        // 2: the signing method, read before any key is used, so no other method is ever tried
        if (!JWSAlgorithm.RS256.equals(parsed.getHeader().getAlgorithm())) {
            throw new AdminTokenRefusedException(AdminRefusal.WRONG_ALGORITHM);
        }
        // 3: the issuer, so only a tenant's own identity provider is asked for keys
        String tenant = issuerTenants.tenantOf(issuer);
        if (tenant == null) {
            throw new AdminTokenRefusedException(AdminRefusal.UNKNOWN_ISSUER);
        }
        // 1: the signature
        Jwt jwt;
        try {
            jwt = verifiers.apply(issuer).decode(token);
        } catch (AdminTokenRefusedException e) {
            throw e;
        } catch (BadJwtException e) {
            // a signature, key or header failure comes from the JOSE checks; anything else (times that can't be
            // right together, say) means the sign-in couldn't be read
            throw new AdminTokenRefusedException(e.getCause() instanceof BadJOSEException
                    ? AdminRefusal.BAD_SIGNATURE : AdminRefusal.MALFORMED, e);
        } catch (JwtException e) {
            throw new AdminTokenRefusedException(AdminRefusal.KEYS_UNAVAILABLE, e);
        }
        if (!issuer.equals(jwt.getClaimAsString("iss"))) {
            throw new AdminTokenRefusedException(AdminRefusal.UNKNOWN_ISSUER);
        }
        // From here the tenant's own identity provider signed the token, so a refusal names that tenant.
        // 4: the audience
        List<String> audiences = jwt.getAudience();
        if (audiences == null || !audiences.contains(properties.getAudience())) {
            throw AdminTokenRefusedException.verified(AdminRefusal.WRONG_AUDIENCE, tenant);
        }
        // 5: the client: the dashboard (a person), or a machine client the settings allow
        if (!properties.getClientId().equals(jwt.getClaimAsString("azp")) && !isMachine(jwt, properties)) {
            throw AdminTokenRefusedException.verified(AdminRefusal.WRONG_CLIENT, tenant);
        }
        // 6: an access token
        if (!PersonTokenRules.isAccessToken(jwt)) {
            throw AdminTokenRefusedException.verified(AdminRefusal.NOT_ACCESS_TOKEN, tenant);
        }
        // 7: the times
        if (!timely(jwt)) {
            throw AdminTokenRefusedException.verified(AdminRefusal.EXPIRED, tenant);
        }
        // 8: the admin role
        if (!PersonTokenRules.hasRealmRole(jwt, properties.getRole())) {
            throw AdminTokenRefusedException.verified(AdminRefusal.NOT_ADMIN, tenant);
        }
        // 9: who signed in, and when
        if (jwt.getSubject() == null || jwt.getSubject().isBlank() || signInTime(jwt, properties) == null) {
            throw AdminTokenRefusedException.verified(AdminRefusal.MISSING_SUBJECT, tenant);
        }
        // 10: not revoked
        if (revocations != null && revocations.isRevoked(jwt.getId())) {
            throw AdminTokenRefusedException.verified(AdminRefusal.REVOKED, tenant);
        }
        return jwt;
    }

    /** Whether the token was issued to one of the machine clients the settings allow (never the dashboard's client). */
    public static boolean isMachine(Jwt jwt, AdminProperties properties) {
        String client = jwt == null ? null : jwt.getClaimAsString("azp");
        return client != null && properties != null && properties.getMachineClients() != null
                && !client.equals(properties.getClientId()) && properties.getMachineClients().contains(client);
    }

    /**
     * When the caller signed in: a person's {@code auth_time}; for a machine client, when its token was issued
     * ({@code iat}), since a client-credentials token is issued only once the client has proved its own secret.
     */
    public static Instant signInTime(Jwt jwt, AdminProperties properties) {
        return isMachine(jwt, properties) ? jwt.getIssuedAt() : signedInAt(jwt);
    }

    /** When the account signed in ({@code auth_time}, seconds since the epoch); null when the token doesn't say. */
    public static Instant signedInAt(Jwt jwt) {
        Object value = jwt == null ? null : jwt.getClaims().get("auth_time");
        if (value instanceof Instant instant) {
            return instant;
        }
        if (value instanceof Number n) {
            return Instant.ofEpochSecond(n.longValue());
        }
        if (value instanceof String s && !s.isBlank()) {
            try {
                return Instant.ofEpochSecond(Long.parseLong(s.trim()));
            } catch (NumberFormatException e) {
                return null;
            }
        }
        return null;
    }

    private boolean timely(Jwt jwt) {
        Instant now = clock.instant();
        Instant expires = jwt.getExpiresAt();
        Instant issued = jwt.getIssuedAt();
        Instant notBefore = jwt.getNotBefore();
        if (expires == null || issued == null) {
            return false;
        }
        if (!now.minus(SKEW).isBefore(expires)) {
            return false;
        }
        if (issued.isAfter(now.plus(SKEW))) {
            return false;
        }
        return notBefore == null || !notBefore.isAfter(now.plus(SKEW));
    }
}
