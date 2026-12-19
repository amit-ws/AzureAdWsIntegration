package com.ws.wsAgenticSecurityGateway.security.admin;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.web.util.matcher.AntPathRequestMatcher;
import org.springframework.security.web.util.matcher.OrRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;

import java.util.List;
import java.util.Set;

/**
 * The routes behind the admin sign-in: every intent setting route; every policy, custom attribute and capability
 * profile route, reads included (engine plan, build order step 3); and every change to the sign-in settings and to
 * people's status. Reading the sign-in settings and the people lists stays as it is today.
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

    /** The paths the admin browser rules (CORS) cover: exactly the admin chain's. */
    public static final List<String> CORS_PATHS =
            List.of(INTENT, AUTH_CONFIG, PEOPLE, POLICIES, CUSTOM_ATTRIBUTES, CAPABILITY_PROFILES);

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

    /** Changes to the sign-in settings (create, update, remove, validate, discover, refresh the keys). */
    public static final RequestMatcher AUTH_CONFIG_WRITES =
            request -> !isRead(request) && AUTH_CONFIG_ROUTES.matches(request);

    /** Changes to people's status (approve, block, unblock). */
    public static final RequestMatcher PEOPLE_WRITES = request -> !isRead(request) && PEOPLE_ROUTES.matches(request);

    /**
     * Calls sent as POST that only check or draft and change nothing: a policy's wording and what it reads (validate,
     * check), what the saved policies would decide (test), the policy and capability profile assistants' drafts (chat),
     * and what approving an intent label draft would do (check). Like reads, they need a gateway admin but not a recent
     * sign-in, so an admin who has been drafting for a while isn't sent to sign in again before anything is saved.
     */
    public static final RequestMatcher CHECKS_ONLY = new OrRequestMatcher(
            new AntPathRequestMatcher("/api/admin/policies/validate", "POST"),
            new AntPathRequestMatcher("/api/admin/policies/check", "POST"),
            new AntPathRequestMatcher("/api/admin/policies/test", "POST"),
            new AntPathRequestMatcher("/api/admin/policies/chat", "POST"),
            new AntPathRequestMatcher("/api/admin/capability-profiles/chat", "POST"),
            new AntPathRequestMatcher("/api/admin/intent/drafts/*/check", "POST"));

    /** Everything the admin chain guards. */
    public static final RequestMatcher ALL =
            new OrRequestMatcher(INTENT_ROUTES, POLICY_ROUTES, AUTH_CONFIG_WRITES, PEOPLE_WRITES);

    /** Every admin route. */
    public static final String ADMIN_API = "/api/admin/**";

    private static final RequestMatcher ADMIN_API_ROUTES = new AntPathRequestMatcher(ADMIN_API);

    /**
     * Any admin call that sends a bearer sign-in. The admin chain checks every sign-in that is sent, so a bad one is
     * refused and a good one names its sender, even on routes that don't need a sign-in yet (they close in build order
     * steps 4 and 5). The same calls without a sign-in go on as before until then.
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
