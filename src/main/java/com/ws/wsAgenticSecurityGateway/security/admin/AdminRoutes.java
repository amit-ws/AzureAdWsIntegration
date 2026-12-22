package com.ws.wsAgenticSecurityGateway.security.admin;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.web.util.matcher.AntPathRequestMatcher;
import org.springframework.security.web.util.matcher.OrRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;

import java.util.List;
import java.util.Set;

/**
 * The routes behind the admin sign-in: every intent setting route; every policy, custom attribute and capability
 * profile route, reads included (engine plan, build order step 3); every tool server, direct tool run, agent, service
 * identity, people, token-signing key and access map route, and the calls running right now, reads included (build
 * order step 4); and every change to the sign-in settings. Reading the sign-in settings, the records and the rest of
 * the overview stays open until build order step 5.
 */
public final class AdminRoutes {

    private AdminRoutes() {
    }

    public static final String INTENT = "/api/admin/intent/**";
    public static final String AUTH_CONFIG = "/api/admin/auth-config/**";
    public static final String PEOPLE = "/api/admin/human-users/**";
    public static final String POLICIES = "/api/admin/policies/**";
    public static final String CUSTOM_ATTRIBUTES = "/api/admin/custom-attributes/**";
    public static final String CAPABILITY_PROFILES = "/api/admin/capability-profiles/**";
    public static final String MCP_SERVERS = "/api/admin/mcp-servers/**";
    public static final String DIRECT_TOOLS = "/api/mcp/**";
    public static final String AGENTS = "/api/admin/agents/**";
    public static final String A2A = "/api/admin/a2a/**";
    public static final String IDENTITIES = "/api/admin/nhis/**";
    public static final String SIGNING_KEYS = "/api/admin/sts/**";
    /** The gateway's encryption keys: where the root key is, each tenant's data keys, and rotating them (step 55). */
    public static final String KEYS = "/api/admin/keys/**";
    public static final String ACCESS_GRAPH = "/api/admin/access-graph/**";
    /** The calls running right now, with their arguments and who runs them (the dashboard's In-Flight page). */
    public static final String IN_FLIGHT = "/api/admin/dashboard/in-flight/**";

    /** The paths the admin browser rules (CORS) cover: exactly the admin chain's. */
    public static final List<String> CORS_PATHS = List.of(INTENT, AUTH_CONFIG, PEOPLE, POLICIES, CUSTOM_ATTRIBUTES,
            CAPABILITY_PROFILES, MCP_SERVERS, DIRECT_TOOLS, AGENTS, A2A, IDENTITIES, SIGNING_KEYS, KEYS, ACCESS_GRAPH,
            IN_FLIGHT);

    private static final Set<String> READS = Set.of("GET", "HEAD");

    private static final RequestMatcher INTENT_ROUTES = new AntPathRequestMatcher(INTENT);
    private static final RequestMatcher AUTH_CONFIG_ROUTES = new AntPathRequestMatcher(AUTH_CONFIG);
    private static final RequestMatcher PEOPLE_ROUTES = new AntPathRequestMatcher(PEOPLE);

    /**
     * What decides who may do what: the policies, the custom attributes they read and the capability profiles. Every
     * call needs a gateway admin, reads included, since a policy list shows exactly what is allowed and what is not.
     */
    public static final RequestMatcher POLICY_ROUTES = new OrRequestMatcher(new AntPathRequestMatcher(POLICIES),
            new AntPathRequestMatcher(CUSTOM_ATTRIBUTES), new AntPathRequestMatcher(CAPABILITY_PROFILES));

    /**
     * What connects and runs things, and who they are: the tool servers and their settings, the dashboard's direct tool
     * runs, the agents and their sessions, service identities, people, the gateway's token-signing keys and revocations,
     * its encryption keys, the access map, and the calls running right now. Every call needs a gateway admin, reads included: a server's
     * settings say where its keys go, a direct run calls a tool with the server's own key, the session lists name who is
     * working, the access map shows who can reach what, and a running call shows its arguments.
     */
    public static final RequestMatcher OPERATIONS_ROUTES = new OrRequestMatcher(new AntPathRequestMatcher(MCP_SERVERS),
            new AntPathRequestMatcher(DIRECT_TOOLS), new AntPathRequestMatcher(AGENTS), new AntPathRequestMatcher(A2A),
            new AntPathRequestMatcher(IDENTITIES), PEOPLE_ROUTES, new AntPathRequestMatcher(SIGNING_KEYS),
            new AntPathRequestMatcher(KEYS), new AntPathRequestMatcher(ACCESS_GRAPH),
            new AntPathRequestMatcher(IN_FLIGHT));

    /** Changes to the sign-in settings (create, update, remove, validate, discover, refresh the keys). */
    public static final RequestMatcher AUTH_CONFIG_WRITES =
            request -> !isRead(request) && AUTH_CONFIG_ROUTES.matches(request);

    /**
     * Calls sent as POST that only check or draft and change nothing: a policy's wording and what it reads (validate,
     * check), what the saved policies would decide (test), the policy and capability profile assistants' drafts (chat),
     * what approving an intent label draft would do (check), and whether a tool server answers (Test Connection, for a
     * form or a saved server). Check again on a server or an agent (Step 40) is here too: it reads now what the nightly
     * check and the gateway's own retries read anyway, and anything changed goes to review, approving nothing. Checking a
     * saved run report file (Step 57) only reads the file. Like
     * reads, they need a gateway admin but not a recent sign-in, so an admin who has been drafting for a while isn't
     * sent to sign in again before anything is saved.
     */
    public static final RequestMatcher CHECKS_ONLY = new OrRequestMatcher(
            new AntPathRequestMatcher("/api/admin/policies/validate", "POST"),
            new AntPathRequestMatcher("/api/admin/policies/check", "POST"),
            new AntPathRequestMatcher("/api/admin/policies/test", "POST"),
            new AntPathRequestMatcher("/api/admin/policies/chat", "POST"),
            new AntPathRequestMatcher("/api/admin/capability-profiles/chat", "POST"),
            new AntPathRequestMatcher("/api/admin/intent/setup/drafts/*/check", "POST"),
            new AntPathRequestMatcher("/api/admin/mcp-servers/test", "POST"),
            new AntPathRequestMatcher("/api/admin/mcp-servers/*/test", "POST"),
            new AntPathRequestMatcher("/api/admin/mcp-servers/*/check", "POST"),
            new AntPathRequestMatcher("/api/admin/a2a/agents/*/check", "POST"),
            // Build order step 57: checking a saved run report file reads it and changes nothing.
            new AntPathRequestMatcher("/api/admin/intent/runs/check-file", "POST"),
            // Build order step 61: trying two values with a door's kind of value reads the pack and changes nothing.
            new AntPathRequestMatcher("/api/admin/intent/doors/*/pack/kinds/*/match", "POST"),
            // Build order step 77: measuring a door's request form reads its examples with the reader, behind people's
            // requests, and changes nothing.
            new AntPathRequestMatcher("/api/admin/intent/doors/*/capture-form/measure", "POST"));

    /**
     * Calls that only take authority away (build order steps 13 and 39): ending a request, withdrawing one waiting card,
     * or taking a mark away from an agent, a server or a field (build order step 96). Like the person's own Stop, they
     * need a gateway admin but not a recent sign-in, so an admin stepping in on something going wrong isn't sent to
     * sign in again first.
     */
    public static final RequestMatcher TAKES_AWAY_ONLY = new OrRequestMatcher(
            new AntPathRequestMatcher("/api/admin/intent/runs/*/end", "POST"),
            new AntPathRequestMatcher("/api/admin/intent/approvals/*/end-request", "POST"),
            new AntPathRequestMatcher("/api/admin/intent/approvals/*/withdraw", "POST"),
            new AntPathRequestMatcher("/api/admin/intent/setup/marks/*/remove", "POST"),
            new AntPathRequestMatcher("/api/admin/intent/setup/relations/marks/*/remove", "POST"));

    /** Changes that need a gateway admin but not a recent sign-in: checks and drafts, and calls that take away. */
    public static final RequestMatcher NO_RECENT_SIGN_IN = new OrRequestMatcher(CHECKS_ONLY, TAKES_AWAY_ONLY);

    /** Everything the admin chain guards. */
    public static final RequestMatcher ALL =
            new OrRequestMatcher(INTENT_ROUTES, POLICY_ROUTES, OPERATIONS_ROUTES, AUTH_CONFIG_WRITES);

    /** Every admin route. */
    public static final String ADMIN_API = "/api/admin/**";

    private static final RequestMatcher ADMIN_API_ROUTES = new AntPathRequestMatcher(ADMIN_API);

    /**
     * Any admin call that sends a bearer sign-in. The admin chain checks every sign-in that is sent, so a bad one is
     * refused and a good one names its sender, even on routes that don't need a sign-in yet (they close in build order
     * step 5). The same calls without a sign-in go on as before until then.
     */
    public static final RequestMatcher SIGNED_IN_CALLS = request -> ADMIN_API_ROUTES.matches(request) && sendsBearer(request);

    /** Everything the admin chain covers: the guarded routes, and every admin call that sends a sign-in. */
    public static final RequestMatcher CHAIN = new OrRequestMatcher(ALL, SIGNED_IN_CALLS);

    // What the demo tools call (engine plan, build order step 2), and so all a machine sign-in may do.
    private static final RequestMatcher MACHINE_READS = new OrRequestMatcher(
            new AntPathRequestMatcher("/api/admin/policies/**"),
            new AntPathRequestMatcher("/api/admin/capability-profiles/**"),
            new AntPathRequestMatcher("/api/admin/agents/**"),
            new AntPathRequestMatcher("/api/admin/audit/**"),
            new AntPathRequestMatcher("/api/admin/mcp-servers/**"));
    private static final RequestMatcher MACHINE_CHANGES = new OrRequestMatcher(
            new AntPathRequestMatcher("/api/admin/policies", "POST"),
            new AntPathRequestMatcher("/api/admin/policies/test", "POST"),
            new AntPathRequestMatcher("/api/admin/policies/*", "PUT"),
            new AntPathRequestMatcher("/api/admin/policies/*", "DELETE"),
            new AntPathRequestMatcher("/api/admin/capability-profiles", "POST"),
            new AntPathRequestMatcher("/api/admin/capability-profiles/*", "DELETE"),
            new AntPathRequestMatcher("/api/admin/capability-profiles/*/assign/*", "POST"),
            new AntPathRequestMatcher("/api/admin/capability-profiles/*/assign/*", "DELETE"),
            new AntPathRequestMatcher("/api/admin/mcp-servers/*/reconnect", "POST"));

    /**
     * What a machine sign-in may do, and nothing else: read policies, capability profiles, agents, records and tool
     * servers; add, switch, test and remove policies; add, assign and remove capability profiles; reconnect a tool server.
     * Never the sign-in settings, people or the intent setting.
     */
    public static final RequestMatcher MACHINE = request ->
            (isRead(request) && MACHINE_READS.matches(request)) || MACHINE_CHANGES.matches(request);

    /** Whether the call sends a bearer sign-in. */
    static boolean sendsBearer(HttpServletRequest request) {
        String value = request == null ? null : request.getHeader("Authorization");
        return value != null && value.regionMatches(true, 0, "Bearer ", 0, 7);
    }

    /** A read: GET or HEAD. A browser's CORS check (OPTIONS) is answered before any of this. */
    public static boolean isRead(HttpServletRequest request) {
        return request != null && READS.contains(request.getMethod());
    }
}
