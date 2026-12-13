package com.ws.wsAgenticSecurityGateway.security;

import com.nimbusds.jwt.SignedJWT;
import com.ws.wsAgenticSecurityGateway.authConfig.service.DelegatingJwtDecoder;
import com.ws.wsAgenticSecurityGateway.security.admin.AdminProperties;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimNames;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.stereotype.Component;

/**
 * The gateway's inbound JWT decoder: multi-issuer. It routes a token by its {@code iss} claim to the right
 * verifier — the gateway's own {@link StsJwtDecoder} for a gateway-minted OBO (the multi-hop A2A return leg),
 * or the configured IdP decoder ({@link DelegatingJwtDecoder}, e.g. Keycloak) for a first-hop external token.
 *
 * <p>Routing reads the (as-yet unverified) issuer only to pick a decoder; the chosen decoder then performs the
 * full cryptographic + claim validation, so a forged issuer buys nothing. This is what lets the gateway accept
 * its own short-TTL delegation credential back on hop 2 and extend the {@code act_chain}, without ever
 * broadening trust of the external IdP.
 *
 * <p>A gateway admin's sign-in (issued to the dashboard, for the admin routes) is refused here: it is for the
 * dashboard only and never calls agents or tools (M0b, step 8; RFC 8725 §3.11).
 */
@Component
public class MultiIssuerJwtDecoder implements JwtDecoder {

    private final DelegatingJwtDecoder idpDecoder;
    private final StsJwtDecoder stsDecoder;
    private final AdminProperties admin;

    public MultiIssuerJwtDecoder(DelegatingJwtDecoder idpDecoder, StsJwtDecoder stsDecoder, AdminProperties admin) {
        this.idpDecoder = idpDecoder;
        this.stsDecoder = stsDecoder;
        this.admin = admin;
    }

    @Override
    public Jwt decode(String token) throws JwtException {
        String issuer = peekIssuer(token);
        if (stsDecoder.handles(issuer)) {
            return namingWhoItsFor(stsDecoder.decode(token)); // gateway-minted OBO (multi-hop return leg)
        }
        Jwt jwt = idpDecoder.decode(token);  // external IdP (first hop)
        // Routing reads the raw issuer, but downstream code sees the issuer Spring normalised (a URL's scheme in lower
        // case). An IdP-verified token must never come out looking like one the gateway issued: everything after
        // this point (the task seal of intent-authZ piece 6, the front door, the delegation chain) trusts the issuer.
        if (stsDecoder.handles(jwt.getClaimAsString(JwtClaimNames.ISS))) {
            throw new BadJwtException("An identity-provider token can't carry the gateway's own issuer");
        }
        if (admin != null && PersonTokenRules.isAdminToken(jwt, admin.getClientId(), admin.getAudience())) {
            throw new BadJwtException("A gateway admin's sign-in is for the dashboard only");
        }
        return namingWhoItsFor(jwt);
    }

    /**
     * A token on the agent and tool routes names who it was issued to: its {@code sub}, which a JWT access token must
     * carry (RFC 9068, section 2.2). Sessions, the records and the person and service-identity checks all go by it, so
     * a token that named no one passed them all as no one (M1: found when the second review's fixes were checked; the
     * admin routes already refuse such a token).
     */
    private static Jwt namingWhoItsFor(Jwt jwt) {
        String subject = jwt.getSubject();
        if (subject == null || subject.isBlank()) {
            throw new BadJwtException("The token doesn't name who it was issued to");
        }
        return jwt;
    }

    /** Read the issuer without verifying — only to choose a decoder; the decoder does the real validation. */
    private static String peekIssuer(String token) {
        try {
            return SignedJWT.parse(token).getJWTClaimsSet().getIssuer();
        } catch (Exception e) {
            return null; // let the IdP decoder surface the canonical malformed-token error
        }
    }
}
