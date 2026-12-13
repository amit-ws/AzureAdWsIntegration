package com.ws.wsAgenticSecurityGateway.security;

import com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode;
import com.ws.wsAgenticSecurityGateway.authConfig.service.AuthConfigService;
import jakarta.servlet.http.HttpServletRequest;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.Map;

/**
 * The one tenant rule for every door (M0b, step 4): a signed-in request's tenant comes from its verified sign-in,
 * never from what the request says about itself.
 * <ul>
 *   <li>A token the gateway issued belongs to the tenant whose keys signed it (its issuer names that tenant). Its
 *       {@code ws_tenant} claim may only agree; a claim that differs is refused ({@code -33017}).</li>
 *   <li>An identity provider's token belongs to the one tenant whose sign-in settings name its issuer
 *       ({@link IssuerTenants}). No such tenant, or more than one, is refused ({@code -33018}), never put in
 *       {@value #DEFAULT_TENANT}.</li>
 *   <li>The {@value #TENANT_HEADER} header may only agree with the sign-in; a header that differs is refused
 *       ({@code -33017}).</li>
 *   <li>With sign-in off on the gateway (mode none), nothing changes: the header, else {@value #DEFAULT_TENANT}.</li>
 * </ul>
 * The rule doesn't depend on the intent state: Off, Watch only and On decide the tenant the same way.
 */
@Component
@Slf4j
public class TenantResolver {

    public static final String DEFAULT_TENANT = "default";
    /** The request attribute holding the tenant a door decided for this request; set only when it was allowed. */
    public static final String ATTR_TENANT = "ws.gateway.tenant";
    /** The request attribute holding the whole decision, so a request is decided once. */
    static final String ATTR_DECISION = "ws.gateway.tenant.decision";
    static final String TENANT_HEADER = "X-WS-Tenant";
    static final String TENANT_CLAIM = "ws_tenant";
    private static final String SIGN_IN_MODE = "oauth2";

    /** Where the tenant came from. */
    public enum Source {
        /** A token the gateway issued: the tenant that signed it. */
        GATEWAY_TOKEN,
        /** An identity provider's token: the tenant its issuer is linked to. */
        SIGN_IN,
        /** Sign-in is off on the gateway: the tenant header. */
        HEADER,
        /** Sign-in is off on the gateway and no header was sent. */
        DEFAULT
    }

    /**
     * A door's decision. {@code code} is set when the request is refused; {@code tenant} is then the tenant to file
     * the refusal under: the sign-in's own tenant when it's known (or, for a session opened under another tenant,
     * that session's tenant, see {@link #onSession}), else {@code null}. {@code why} says, in plain words, what was
     * wrong, for the gateway's records and log only.
     */
    public record Decision(String tenant, Source source, GatewayErrorCode code, String why) {

        public boolean refused() {
            return code != null;
        }

        /** Whether the tenant came from a sign-in (rather than a header or the default, with sign-in off). */
        public boolean fromSignIn() {
            return source == Source.GATEWAY_TOKEN || source == Source.SIGN_IN;
        }

        /** The words the caller is told: the code's own sentence. */
        public String message() {
            return code != null ? code.getMessage() : null;
        }

        static Decision allow(String tenant, Source source) {
            return new Decision(tenant, source, null, null);
        }

        static Decision refuse(GatewayErrorCode code, String tenant, Source source, String why) {
            return new Decision(tenant, source, code, why);
        }
    }

    private final AuthConfigService authConfig;
    private final IssuerTenants issuerTenants;
    private final StsJwtDecoder sts;

    public TenantResolver(AuthConfigService authConfig, IssuerTenants issuerTenants, StsJwtDecoder sts) {
        this.authConfig = authConfig;
        this.issuerTenants = issuerTenants;
        this.sts = sts;
    }

    /**
     * Decides the request's tenant from its verified sign-in (the attributes {@link GatewayOAuth2Filter} set) and its
     * tenant header. Decided once per request: later calls return the same decision. When allowed, the tenant is also
     * put on the request as {@link #ATTR_TENANT}, for the step to read.
     */
    @SuppressWarnings("unchecked")
    public Decision decide(HttpServletRequest request) {
        if (request == null) {
            return decide(null, null, null);
        }
        if (request.getAttribute(ATTR_DECISION) instanceof Decision already) {
            return already;
        }
        Object issuer = request.getAttribute(GatewayOAuth2Filter.ATTR_ISSUER);
        Object claims = request.getAttribute(GatewayOAuth2Filter.ATTR_RAW_CLAIMS);
        Decision decision = decide(issuer instanceof String s ? s : null,
                claims instanceof Map<?, ?> m ? (Map<String, ?>) m : null, request.getHeader(TENANT_HEADER));
        request.setAttribute(ATTR_DECISION, decision);
        if (!decision.refused()) {
            request.setAttribute(ATTR_TENANT, decision.tenant());
        }
        return decision;
    }

    /**
     * The rule itself, for a door that reads the sign-in without a servlet request (the stateless tool door).
     *
     * @param issuer the verified token's issuer, or {@code null} when no token was verified
     * @param claims the verified token's claims
     * @param header the tenant header's value, or {@code null}
     */
    public Decision decide(String issuer, Map<String, ?> claims, String header) {
        String named = header == null || header.isBlank() ? null : header.trim();
        if (!SIGN_IN_MODE.equals(authConfig.getEffectiveMode())) {
            return named != null ? Decision.allow(named, Source.HEADER) : Decision.allow(DEFAULT_TENANT, Source.DEFAULT);
        }
        Decision signedIn = fromSignIn(issuer, claims);
        if (signedIn.refused()) {
            return signedIn;
        }
        if (named != null && !named.equals(signedIn.tenant())) {
            return Decision.refuse(GatewayErrorCode.TENANT_MISMATCH, signedIn.tenant(), signedIn.source(),
                    "The request named a tenant its sign-in doesn't belong to");
        }
        return signedIn;
    }

    /**
     * A session opened under one tenant can't be used with another tenant's sign-in: the decision for a request on a
     * session, given the tenant the session was opened under ({@code null} when not known). Only a sign-in binds a
     * session; with sign-in off, the header decides each request, as before.
     * <p>The refusal is filed under the session's own tenant, whose session was named. Its record says where the
     * request came from and names no one: not who opened the session (they didn't send it, M1), nor the other
     * tenant's sign-in, so neither tenant's people show up in the other's records.
     */
    public static Decision onSession(Decision decided, String openedUnder) {
        if (decided == null || decided.refused() || !decided.fromSignIn() || openedUnder == null
                || openedUnder.equals(decided.tenant())) {
            return decided;
        }
        return Decision.refuse(GatewayErrorCode.TENANT_MISMATCH, openedUnder, decided.source(),
                "The session was opened under another tenant's sign-in");
    }

    /**
     * Kept for callers that only need the tenant: the decided tenant, or {@code null} when the request is refused.
     * With sign-in off it's the header, else {@value #DEFAULT_TENANT}, as before.
     */
    public String resolve(HttpServletRequest request) {
        Decision decision = decide(request);
        return decision.refused() ? null : decision.tenant();
    }

    private Decision fromSignIn(String issuer, Map<String, ?> claims) {
        if (issuer == null || issuer.isBlank()) {
            return Decision.refuse(GatewayErrorCode.TENANT_UNKNOWN, null, Source.SIGN_IN,
                    "Sign-in is on, but the request carried no verified sign-in");
        }
        if (sts.handles(issuer)) {
            String tenant = sts.tenantOf(issuer);
            if (tenant == null) {
                return Decision.refuse(GatewayErrorCode.TENANT_UNKNOWN, null, Source.GATEWAY_TOKEN,
                        "The gateway token names no tenant");
            }
            Object claim = claims != null ? claims.get(TENANT_CLAIM) : null;
            if (claim != null && !tenant.equals(claim)) {
                return Decision.refuse(GatewayErrorCode.TENANT_MISMATCH, tenant, Source.GATEWAY_TOKEN,
                        "The gateway token's tenant claim doesn't match the tenant that signed it");
            }
            return Decision.allow(tenant, Source.GATEWAY_TOKEN);
        }
        IssuerTenants.Lookup found = issuerTenants.lookup(issuer);
        if (found.found()) {
            return Decision.allow(found.tenant(), Source.SIGN_IN);
        }
        String why = switch (found.outcome()) {
            case AMBIGUOUS -> "The sign-in's issuer is linked to more than one tenant";
            case UNAVAILABLE -> "The sign-in settings couldn't be read";
            default -> "The sign-in's issuer isn't linked to any tenant";
        };
        log.debug("Tenant refused for issuer {}: {}", issuer, why);
        return Decision.refuse(GatewayErrorCode.TENANT_UNKNOWN, null, Source.SIGN_IN, why);
    }
}
