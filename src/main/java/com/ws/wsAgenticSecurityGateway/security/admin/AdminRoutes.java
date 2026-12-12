package com.ws.wsAgenticSecurityGateway.security.admin;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.web.util.matcher.AntPathRequestMatcher;
import org.springframework.security.web.util.matcher.OrRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;

import java.util.List;
import java.util.Set;

/**
 * The routes behind the admin sign-in: every intent setting route, and every change to the sign-in settings and to
 * people's status. Reading the sign-in settings and the people lists stays as it is today.
 */
public final class AdminRoutes {

    private AdminRoutes() {
    }

    public static final String INTENT = "/api/admin/intent/**";
    public static final String AUTH_CONFIG = "/api/admin/auth-config/**";
    public static final String PEOPLE = "/api/admin/human-users/**";

    /** The paths the admin browser rules (CORS) cover: exactly the admin chain's. */
    public static final List<String> CORS_PATHS = List.of(INTENT, AUTH_CONFIG, PEOPLE);

    private static final Set<String> READS = Set.of("GET", "HEAD");

    private static final RequestMatcher INTENT_ROUTES = new AntPathRequestMatcher(INTENT);
    private static final RequestMatcher AUTH_CONFIG_ROUTES = new AntPathRequestMatcher(AUTH_CONFIG);
    private static final RequestMatcher PEOPLE_ROUTES = new AntPathRequestMatcher(PEOPLE);

    /** Changes to the sign-in settings (create, update, remove, validate, discover, refresh the keys). */
    public static final RequestMatcher AUTH_CONFIG_WRITES =
            request -> !isRead(request) && AUTH_CONFIG_ROUTES.matches(request);

    /** Changes to people's status (approve, block, unblock). */
    public static final RequestMatcher PEOPLE_WRITES = request -> !isRead(request) && PEOPLE_ROUTES.matches(request);

    /** Everything the admin chain guards. */
    public static final RequestMatcher ALL = new OrRequestMatcher(INTENT_ROUTES, AUTH_CONFIG_WRITES, PEOPLE_WRITES);

    /** A read: GET or HEAD. A browser's CORS check (OPTIONS) is answered before any of this. */
    public static boolean isRead(HttpServletRequest request) {
        return request != null && READS.contains(request.getMethod());
    }
}
