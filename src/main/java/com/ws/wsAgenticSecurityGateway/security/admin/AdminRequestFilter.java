package com.ws.wsAgenticSecurityGateway.security.admin;

import com.ws.wsAgenticSecurityGateway.agentRegistry.repository.GatewayHumanUserRepository;
import com.ws.wsAgenticSecurityGateway.common.interceptor.TenantInterceptor;
import com.ws.wsAgenticSecurityGateway.security.IssuerTenants;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Set;

/**
 * The admin chain's checks after the sign-in itself passed (M0b, step 8):
 * <ul>
 *   <li>the tenant is the one the sign-in's identity provider belongs to; a request naming another tenant is
 *       refused, and one naming none gets the sign-in's;</li>
 *   <li>an account the gateway recorded as blocked, in any tenant, is refused, and so is a record with no status or one
 *       the gateway doesn't know (fail closed), read by the account's subject exactly as the data plane reads it; an
 *       account with no record at all, or one still waiting for approval, is allowed (see {@link #mayAdminister});</li>
 *   <li>a change (anything but a read, a check or draft that changes nothing, {@link AdminRoutes#CHECKS_ONLY}, or a
 *       call that only takes authority away from a request, {@link AdminRoutes#TAKES_AWAY_ONLY})
 *       needs a sign-in younger than the allowed age, else the caller is asked to sign in again (RFC 9470).</li>
 * </ul>
 * When all pass, the request carries its tenant and its {@link AdminActor}. A call with no sign-in passes through
 * untouched: the chain's rules then decide (the first-sign-in setup exception, or a refusal).
 *
 * <p>Not a bean, so it runs only inside the admin chain and never as a filter of its own.
 */
public class AdminRequestFilter extends OncePerRequestFilter {

    private static final Set<String> CHANGES = Set.of("POST", "PUT", "PATCH", "DELETE");

    private final IssuerTenants issuerTenants;
    private final GatewayHumanUserRepository people;
    private final AdminProperties properties;
    private final AdminResponses responses;
    private final Clock clock;
    private final MachineSignInRecord machineSignIns;

    public AdminRequestFilter(IssuerTenants issuerTenants, GatewayHumanUserRepository people, AdminProperties properties,
                              AdminResponses responses, Clock clock) {
        this(issuerTenants, people, properties, responses, clock, null);
    }

    public AdminRequestFilter(IssuerTenants issuerTenants, GatewayHumanUserRepository people, AdminProperties properties,
                              AdminResponses responses, Clock clock, MachineSignInRecord machineSignIns) {
        this.machineSignIns = machineSignIns;
        this.issuerTenants = issuerTenants;
        this.people = people;
        this.properties = properties;
        this.responses = responses;
        this.clock = clock;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (!(authentication instanceof JwtAuthenticationToken signedIn) || !authentication.isAuthenticated()) {
            chain.doFilter(request, response);
            return;
        }
        Jwt jwt = signedIn.getToken();
        String tenant = issuerTenants.tenantOf(jwt.getClaimAsString("iss"));
        if (tenant == null) {
            responses.refuse(request, response, AdminRefusal.UNKNOWN_ISSUER);
            return;
        }
        String named = request.getHeader(TenantInterceptor.TENANT_HEADER);
        if (named != null && !named.isBlank() && !named.trim().equals(tenant)) {
            responses.refuse(request, response, AdminRefusal.OTHER_TENANT, tenant);
            return;
        }
        boolean machine = AdminJwtDecoder.isMachine(jwt, properties);
        if (machine && !AdminRoutes.MACHINE.matches(request)) {
            responses.refuse(request, response, AdminRefusal.MACHINE_NOT_ALLOWED, tenant);
            return;
        }
        List<String> statuses;
        try {
            statuses = machine ? List.of() : people.findStatusesByIdpSubject(jwt.getSubject());
        } catch (RuntimeException e) {
            responses.refuse(request, response, AdminRefusal.KEYS_UNAVAILABLE, tenant);
            return;
        }
        if (statuses != null && statuses.stream().anyMatch(s -> !mayAdminister(s))) {
            responses.refuse(request, response, AdminRefusal.ACCOUNT_NOT_ACTIVE, tenant);
            return;
        }
        if (CHANGES.contains(request.getMethod()) && !AdminRoutes.NO_RECENT_SIGN_IN.matches(request)) {
            Instant signedInAt = AdminJwtDecoder.signInTime(jwt, properties);
            if (signedInAt == null || signedInAt.plus(properties.getMaxSignInAge()).isBefore(clock.instant())) {
                responses.refuse(request, response, AdminRefusal.SIGN_IN_TOO_OLD, tenant);
                return;
            }
        }
        request.setAttribute(TenantInterceptor.ADMIN_TENANT_ATTR, tenant);
        request.setAttribute(AdminActor.ATTR,
                new AdminActor(jwt.getSubject(), jwt.getClaimAsString("preferred_username"), tenant,
                        jwt.getClaimAsString("azp"), machine));
        if (machine && machineSignIns != null) {
            machineSignIns.used(jwt, tenant, request);
        }
        chain.doFilter(request, response);
    }

    /**
     * Whether a person record with this status leaves its owner able to use the admin routes. Active and waiting for
     * approval do; blocked doesn't, and neither does a missing or unknown status (fail closed). A record waiting for
     * approval says no more against the person than having no record, which is allowed: it only means the gateway has
     * met them, say through an agent console, and no admin has yet let them act through agents. Refusing it locked out
     * any admin who had once signed in to a console, and since approving people is itself an admin change, it left a
     * lone admin no way back. Approval still governs what the person may run through agents, which is checked there.
     */
    static boolean mayAdminister(String status) {
        if (status == null) {
            return false;
        }
        String s = status.trim();
        return "ACTIVE".equalsIgnoreCase(s) || "PENDING".equalsIgnoreCase(s);
    }
}
