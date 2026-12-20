package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.security.IssuerTenants;
import com.ws.wsAgenticSecurityGateway.authConfig.service.AuthConfigService;
import com.ws.wsAgenticSecurityGateway.authConfig.service.DelegatingJwtDecoder;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.door.DoorRegistry;
import com.ws.wsAgenticSecurityGateway.security.StsJwtDecoder;
import com.ws.wsAgenticSecurityGateway.security.TokenClassificationService;
import com.ws.wsAgenticSecurityGateway.sts.service.StsRevocationService;
import jakarta.servlet.http.HttpServletRequest;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.time.Instant;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Who may answer an approval (intent-authZ MVP, piece 9): only the person, signed in to the console with their own
 * identity-provider sign-in, never an agent. It reads the bearer token itself, so it doesn't depend on any route
 * being registered as protected, and it fails closed in every sign-in mode.
 *
 * <p>The person passes only if all of these hold, in this order:
 * <ol>
 *   <li>no tenant header (the tenant comes only from the sign-in) and no agent assertion header;</li>
 *   <li>the gateway is in sign-in (oauth2) mode;</li>
 *   <li>exactly one bearer token, verified by the identity-provider decoder only, so a token the gateway issued to an
 *       agent can't verify;</li>
 *   <li>an issuer that isn't the gateway's own;</li>
 *   <li>no delegation or gateway claims (an agent's token for the same person carries them);</li>
 *   <li>an access token, not an ID token;</li>
 *   <li>issued to the console's own client ({@code azp}, no fallback to other claims);</li>
 *   <li>a person, not a machine (no service-account or client-credentials markers, and classified as a person);</li>
 *   <li>a person id the gateway knows as ACTIVE;</li>
 *   <li>a token that isn't revoked;</li>
 *   <li>to approve, a sign-in at most {@code approval-login-max-age} old (RFC 9470 step-up otherwise). Saying no,
 *       stopping or allowing more steps needs only the person's own sign-in ({@link #RECENT_SIGN_IN_FOR}).</li>
 * </ol>
 * The tenant is the one the issuer's sign-in settings name (as for the console's own calls). It never logs the
 * token, its claims' values, or anything the person typed.
 */
@Slf4j
@Component
public class ApprovalGuard {

    static final String TENANT_HEADER = "X-WS-Tenant";
    static final String AGENT_ASSERTION_HEADER = "X-Agent-Assertion";
    /** Claims only a delegated or gateway-issued token carries. */
    static final List<String> DELEGATION_CLAIMS = List.of("act", "act_chain", "task_ref", "cnf", "ws_tenant",
            "obo_invariants", "tctx");
    /** Claims only a machine's (client-credentials) token carries. */
    static final List<String> CLIENT_CLAIMS = List.of("client_id", "clientId", "clientHost", "clientAddress");
    static final long FUTURE_SKEW_SECONDS = 60;
    static final int MAX_SUB = 256;

    static final String NOT_A_PERSON = "Approvals need your own sign-in, in an app where you answer approvals.";
    static final String STALE_SIGN_IN = "Please sign in again to approve: approving needs a recent sign-in.";

    /**
     * The answers that need a recent sign-in (engine plan step 14): only Approve, the one that lets a held action run.
     * Decline and Stop only take risk away, and Continue allows only more steps the rules already allow, each still
     * checked, with a change or a send still waiting for its own Approve; so saying no is one click with the person's
     * normal sign-in (step-up only to grant risk, RFC 9470). The approvals list sends this, so the console follows it.
     */
    public static final List<String> RECENT_SIGN_IN_FOR = List.of("approve");
    static final String NO_TENANT = "This sign-in isn't set up for any tenant on the gateway, so it can't answer "
            + "approvals.";
    static final String APPROVALS_UNAVAILABLE = "Approvals aren't available right now.";

    private static final Pattern BEARER = Pattern.compile("(?i)^Bearer ([A-Za-z0-9._~+/=-]+)$");

    private final DelegatingJwtDecoder idpDecoder;
    private final StsJwtDecoder stsDecoder;
    private final AuthConfigService authConfig;
    private final IntentProperties properties;
    private final TokenClassificationService classifier;
    private final AgentRegistryService registry;
    private final StsRevocationService revocation;
    private final IssuerTenants issuerTenants;
    private final AtomicBoolean warnedNoSignInTime = new AtomicBoolean();
    /** The doors (build order step 44): which apps answer approvals. Without it, only the default door's app does. */
    private volatile DoorRegistry doors;

    @Autowired(required = false)
    public void setDoorRegistry(DoorRegistry doors) {
        this.doors = doors;
    }

    /**
     * The person who may answer: their id, sign-in provider (as the task sealed it), tenant, name and sign-in time, and
     * the app they answer in (build order step 44: the approvals channel of one or more doors; null in older tests,
     * meaning the default door's app).
     */
    public record Person(String sub, String iss, String tenant, String username, Instant authTime, String client) {

        /** A person answering in the default door's app. */
        public Person(String sub, String iss, String tenant, String username, Instant authTime) {
            this(sub, iss, tenant, username, authTime, null);
        }
    }

    /**
     * Why someone may not answer.
     *
     * @param status          the HTTP status to answer with
     * @param why             a short code for the records
     * @param message         plain words for the caller
     * @param wwwAuthenticate the WWW-Authenticate header for a 401, else null
     * @param seen            who the verified token names, when it verified (for the records), else null
     * @param account         for a person whose account isn't active, which way in one plain word the person's app
     *                        words itself ({@link #ACCOUNT_BLOCKED}, {@link #ACCOUNT_WAITING} or
     *                        {@link #ACCOUNT_INACTIVE}), else null (engine plan section 19, Step 48)
     */
    public record Refusal(int status, String why, String message, String wwwAuthenticate, Person seen,
                          String account) {
        public Refusal(int status, String why, String message, String wwwAuthenticate, Person seen) {
            this(status, why, message, wwwAuthenticate, seen, null);
        }
    }

    /** A person an administrator blocked. */
    public static final String ACCOUNT_BLOCKED = "blocked";
    /** A person waiting for an administrator's approval. */
    public static final String ACCOUNT_WAITING = "waiting";
    /** A person the gateway doesn't have as active for any other reason (not on record yet, say). */
    public static final String ACCOUNT_INACTIVE = "inactive";

    /** Either the person or why not. */
    public record Result(Person person, Refusal refusal) {
        public boolean ok() {
            return person != null;
        }
    }

    public ApprovalGuard(@Qualifier("delegatingJwtDecoder") DelegatingJwtDecoder idpDecoder, StsJwtDecoder stsDecoder,
                         AuthConfigService authConfig, IntentProperties properties,
                         TokenClassificationService classifier, AgentRegistryService registry,
                         StsRevocationService revocation, IssuerTenants issuerTenants) {
        this.idpDecoder = idpDecoder;
        this.stsDecoder = stsDecoder;
        this.authConfig = authConfig;
        this.properties = properties;
        this.classifier = classifier;
        this.registry = registry;
        this.revocation = revocation;
        this.issuerTenants = issuerTenants;
    }

    /**
     * Checks the caller.
     *
     * @param request   the HTTP request
     * @param recentSignIn true when the call needs a recent sign-in (an answer in {@link #RECENT_SIGN_IN_FOR})
     * @param now       the time of the check
     */
    public Result check(HttpServletRequest request, boolean recentSignIn, Instant now) {
        if (request.getHeader(TENANT_HEADER) != null) {
            return refuse(400, "TENANT_HEADER", "Approvals take the tenant from your sign-in; don't send a tenant "
                    + "header.", null, null, "a tenant header was sent");
        }
        if (request.getHeader(AGENT_ASSERTION_HEADER) != null) {
            return refuse(403, "AGENT_HEADER", NOT_A_PERSON, null, null, "an agent assertion header was sent");
        }
        if (!"oauth2".equalsIgnoreCase(authConfig.getEffectiveMode())) {
            return refuse(403, "SIGN_IN_OFF", "Sign-in is off on the gateway, so approvals are off.", null, null,
                    "the gateway isn't in sign-in mode");
        }
        List<String> auth = request.getHeaders("Authorization") != null
                ? Collections.list(request.getHeaders("Authorization")) : List.of();
        Matcher bearer = auth.size() == 1 ? BEARER.matcher(auth.get(0).trim()) : null;
        if (bearer == null || !bearer.matches()) {
            return refuse(401, "NO_TOKEN", "Sign in to answer approvals.", "Bearer", null,
                    auth.isEmpty() ? "no bearer token" : "not exactly one bearer token");
        }

        Jwt jwt;
        try {
            jwt = idpDecoder.decode(bearer.group(1)); // the identity provider's keys only: never the gateway's own
        } catch (RuntimeException e) {
            return refuse(401, "BAD_TOKEN", "Your sign-in isn't valid any more. Please sign in again.",
                    "Bearer error=\"invalid_token\"", null, "the token didn't verify (" + e.getClass().getSimpleName()
                            + ")");
        }

        String iss = issuer(jwt);
        String rawIss = text(jwt.getClaims().get("iss"));
        if (iss == null || stsDecoder.handles(iss) || stsDecoder.handles(rawIss)) {
            return refuse(403, "NOT_A_PERSON", NOT_A_PERSON, null, null, "the issuer is missing or the gateway's own");
        }
        String sub = jwt.getSubject();
        String username = text(jwt.getClaims().get("preferred_username"));
        // The tenant the issuer is linked to, as on every door (M0b, step 4): exactly one, or no answer is taken.
        IssuerTenants.Lookup linked = issuerTenants.lookup(iss);
        if (linked.outcome() == IssuerTenants.Outcome.UNAVAILABLE) {
            return refuse(503, "SIGN_IN_SETTINGS_UNAVAILABLE", APPROVALS_UNAVAILABLE, null, null,
                    "the sign-in settings couldn't be read");
        }
        if (!linked.found()) {
            return refuse(403, "TENANT_UNKNOWN", NO_TENANT, null, null,
                    "the issuer is linked to " + (linked.outcome() == IssuerTenants.Outcome.AMBIGUOUS
                            ? "more than one tenant" : "no tenant"));
        }
        String tenant = linked.tenant();
        Person seen = sub != null && !sub.isBlank() && sub.length() <= MAX_SUB
                ? new Person(sub, iss, tenant, username, null) : null;

        for (String claim : DELEGATION_CLAIMS) {
            if (jwt.getClaims().containsKey(claim)) {
                return refuse(403, "NOT_A_PERSON", NOT_A_PERSON, null, seen, "the token carries a delegation claim");
            }
        }
        Object typ = jwt.getClaims().get("typ");
        if ((typ != null && !"Bearer".equalsIgnoreCase(String.valueOf(typ))) || jwt.getClaims().containsKey("at_hash")) {
            return refuse(403, "NOT_A_PERSON", NOT_A_PERSON, null, seen, "not an access token");
        }
        // The app must be one of the tenant's apps for people (build order step 44): a door where they type their
        // requests or an app that answers a door's approvals. The console, the default door, is both.
        String client = text(jwt.getClaims().get("azp"));
        if (!personApp(tenant, client)) {
            return refuse(403, "NOT_A_PERSON", NOT_A_PERSON, null, seen, "not one of the tenant's apps for people");
        }
        if (!isPerson(jwt, username, tenant)) {
            return refuse(403, "NOT_A_PERSON", NOT_A_PERSON, null, seen, "a machine's token");
        }
        if (seen == null) {
            return refuse(403, "NOT_A_PERSON", NOT_A_PERSON, null, null, "no usable person id");
        }
        String status = registry.getHumanStatus(sub);
        if (!"ACTIVE".equals(status)) {
            return notActive(status, seen);
        }
        if (revocation.isRevoked(jwt.getId())) {
            return refuse(401, "REVOKED", "Your sign-in was revoked. Please sign in again.",
                    "Bearer error=\"invalid_token\"", seen, "the token was revoked");
        }

        Instant authTime = signInTime(jwt);
        Person person = new Person(sub, iss, tenant, username, authTime, client);
        if (recentSignIn) {
            if (authTime == null) {
                if (warnedNoSignInTime.compareAndSet(false, true)) {
                    log.warn("Approvals: the sign-in of app {} carries no sign-in time (auth_time), so nothing can be "
                            + "approved in it. Give that app's client the scope that adds the sign-in time (in "
                            + "Keycloak, 'basic').", client);
                }
                return stepUp(person, "NO_SIGN_IN_TIME", "the token has no sign-in time");
            }
            if (authTime.isAfter(now.plusSeconds(FUTURE_SKEW_SECONDS))) {
                return stepUp(person, "STALE_SIGN_IN", "the sign-in time is in the future");
            }
            if (Duration.between(authTime, now).compareTo(maxAge()) > 0) {
                return stepUp(person, "STALE_SIGN_IN", "the sign-in is older than allowed");
            }
        }
        return new Result(person, null);
    }

    /** Whether an app is one of the tenant's apps for people: a door that takes words, or an approvals channel. */
    private boolean personApp(String tenant, String client) {
        if (client == null || client.isBlank()) {
            return false;
        }
        DoorRegistry d = doors;
        if (d == null) {
            String console = properties.getFrontDoorAzp();
            return console != null && console.equals(client);
        }
        return d.personApp(tenant, client);
    }

    /** How old a sign-in may be for an answer. */
    public Duration maxAge() {
        Duration d = properties.getApprovalLoginMaxAge();
        return d != null ? d : Duration.ofMinutes(5);
    }

    /** How long ago the person signed in, in whole seconds, or null when the token doesn't say. */
    public static Long signedInSecondsAgo(Person p, Instant now) {
        return p.authTime() != null ? Math.max(0, Duration.between(p.authTime(), now).getSeconds()) : null;
    }

    private Result stepUp(Person person, String why, String detail) {
        String header = "Bearer error=\"insufficient_user_authentication\", "
                + "error_description=\"A more recent sign-in is required\", max_age=\"" + maxAge().getSeconds() + "\"";
        return refuse(401, why, STALE_SIGN_IN, header, person, detail);
    }

    private boolean isPerson(Jwt jwt, String username, String tenant) {
        // The start of a machine account's user name comes from the tenant's sign-in settings (build order step 53).
        String prefix = authConfig != null ? authConfig.machineAccountPrefix(tenant) : null;
        if (prefix == null) {
            prefix = AuthConfigService.DEFAULT_MACHINE_ACCOUNT_PREFIX;
        }
        if (!prefix.isEmpty() && username != null
                && username.toLowerCase(Locale.ROOT).startsWith(prefix.toLowerCase(Locale.ROOT))) {
            return false;
        }
        for (String claim : CLIENT_CLAIMS) {
            if (jwt.getClaims().containsKey(claim)) {
                return false;
            }
        }
        for (String claim : new String[]{"gty", "grant_type"}) {
            Object grant = jwt.getClaims().get(claim);
            if (grant != null && "client_credentials".equalsIgnoreCase(String.valueOf(grant).trim())) {
                return false;
            }
        }
        // No custom claims: a self-set token-type claim can't make a machine look like a person.
        TokenClassificationService.ClassificationResult kind =
                classifier.classifyFromJwtSignals(new HashMap<>(jwt.getClaims()), null);
        return kind != null && TokenClassificationService.TOKEN_TYPE_HUMAN.equals(kind.tokenType());
    }

    /** The issuer exactly as the front door recorded it when it sealed the task's owner. */
    private static String issuer(Jwt jwt) {
        try {
            return jwt.getIssuer() != null ? jwt.getIssuer().toString() : null;
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static Instant signInTime(Jwt jwt) {
        try {
            return jwt.getClaims().get("auth_time") != null ? jwt.getClaimAsInstant("auth_time") : null;
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static String text(Object value) {
        return value != null ? String.valueOf(value) : null;
    }

    /**
     * A person whose account isn't active, said as it is (Step 48). The guard covers all of the person's own reads and
     * answers (their approvals, their requests, a request's check and its trail), so the words name the account, not
     * one of them: a blocked person was told "you can't answer approvals" while reading their trail.
     */
    private static Result notActive(String status, Person seen) {
        String account;
        String message;
        if ("BLOCKED".equals(status)) {
            account = ACCOUNT_BLOCKED;
            message = "Your account is blocked by an administrator. Contact your administrator to have access restored.";
        } else if ("PENDING".equals(status)) {
            account = ACCOUNT_WAITING;
            message = "Your account is waiting for an administrator's approval.";
        } else {
            account = ACCOUNT_INACTIVE;
            message = "Your account isn't active on the gateway. Contact your administrator.";
        }
        log.warn("Approvals: refused (NOT_ACTIVE): the person's account is {}", account);
        return new Result(null, new Refusal(403, "NOT_ACTIVE", message, null, seen, account));
    }

    private static Result refuse(int status, String why, String message, String header, Person seen, String detail) {
        log.warn("Approvals: refused ({}): {}", why, detail);
        return new Result(null, new Refusal(status, why, message, header, seen));
    }
}
