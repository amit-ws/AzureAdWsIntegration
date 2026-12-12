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
 *   <li>an account the gateway recorded as anything but active (pending or blocked, in any tenant) is refused, read
 *       by the account's subject exactly as the data plane reads it; an account with no record at all is allowed;</li>
 *   <li>a change (anything but a read) needs a sign-in younger than the allowed age, else the caller is asked to sign
 *       in again (RFC 9470).</li>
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

    public AdminRequestFilter(IssuerTenants issuerTenants, GatewayHumanUserRepository people, AdminProperties properties,
                              AdminResponses responses, Clock clock) {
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
        List<String> statuses;
        try {
            statuses = people.findStatusesByIdpSubject(jwt.getSubject());
        } catch (RuntimeException e) {
            responses.refuse(request, response, AdminRefusal.KEYS_UNAVAILABLE, tenant);
            return;
        }
        if (statuses != null && statuses.stream().anyMatch(s -> s == null || !"ACTIVE".equalsIgnoreCase(s.trim()))) {
            responses.refuse(request, response, AdminRefusal.ACCOUNT_NOT_ACTIVE, tenant);
            return;
        }
        if (CHANGES.contains(request.getMethod())) {
            Instant signedInAt = AdminJwtDecoder.signedInAt(jwt);
            if (signedInAt == null || signedInAt.plus(properties.getMaxSignInAge()).isBefore(clock.instant())) {
                responses.refuse(request, response, AdminRefusal.SIGN_IN_TOO_OLD, tenant);
                return;
            }
        }
        request.setAttribute(TenantInterceptor.ADMIN_TENANT_ATTR, tenant);
        request.setAttribute(AdminActor.ATTR,
                new AdminActor(jwt.getSubject(), jwt.getClaimAsString("preferred_username"), tenant));
        chain.doFilter(request, response);
    }
}
