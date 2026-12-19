package com.ws.wsAgenticSecurityGateway.security.admin;

import com.ws.wsAgenticSecurityGateway.agentRegistry.repository.GatewayHumanUserRepository;
import com.ws.wsAgenticSecurityGateway.security.ClientAddress;
import com.ws.wsAgenticSecurityGateway.security.IssuerTenants;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.security.oauth2.server.resource.web.authentication.BearerTokenAuthenticationFilter;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;

import java.time.Clock;

/**
 * The admin chain (M0b, step 8), ahead of every other chain: the intent setting routes, every policy, custom attribute
 * and capability profile route (build order step 3), every tool server, direct tool run, agent, service identity,
 * people, token-signing key, access map and running-calls route (build order step 4), and every change to the sign-in
 * settings, need a gateway admin's sign-in (see {@link AdminJwtDecoder} and {@link AdminRequestFilter}). Bearer tokens only, so no cookies and no cross-site form posts; browsers may call these
 * routes only from the dashboard's address (the admin rules in the CORS settings).
 *
 * <p>Changes to the sign-in settings may also go ahead without a token while no tenant has a working sign-in yet
 * ({@link AdminBootstrap}): otherwise the first sign-in could never be set up.
 */
@Slf4j
@Configuration
public class AdminSecurityConfig {

    @Bean
    @Order(0)
    public SecurityFilterChain adminSecurityFilterChain(HttpSecurity http, AdminJwtDecoder decoder,
                                                        AdminProperties properties, IssuerTenants issuerTenants,
                                                        GatewayHumanUserRepository people, AdminBootstrap bootstrap,
                                                        AdminRefusalRecorder recorder,
                                                        ClientAddress clientAddress,
                                                        MachineSignInRecord machineSignIns) throws Exception {
        log.info("Configuring the admin security chain (intent settings, policies, custom attributes, capability "
                + "profiles, tool servers, direct tool runs, agents, service identities, people, token-signing keys, "
                + "the access map, the calls running now, sign-in settings changes, and every admin call that sends a "
                + "sign-in)");
        AdminResponses responses = new AdminResponses(recorder, properties, clientAddress);
        http
            .securityMatcher(AdminRoutes.CHAIN)
            .csrf(AbstractHttpConfigurer::disable)
            .cors(Customizer.withDefaults())
            .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            .requestCache(AbstractHttpConfigurer::disable)
            .exceptionHandling(errors -> errors
                .authenticationEntryPoint(responses)
                .accessDeniedHandler(responses))
            .oauth2ResourceServer(oauth2 -> oauth2
                .jwt(jwt -> jwt.decoder(decoder))
                .authenticationEntryPoint(responses)
                .accessDeniedHandler(responses))
            .addFilterAfter(new AdminRequestFilter(issuerTenants, people, properties, responses, Clock.systemUTC(),
                            machineSignIns),
                    BearerTokenAuthenticationFilter.class)
            .authorizeHttpRequests(auth -> auth
                .requestMatchers(AdminRoutes.AUTH_CONFIG_WRITES).access(signedInOrFirstSetup(bootstrap))
                .anyRequest().access(AdminSecurityConfig::signedIn));
        return http.build();
    }

    /** An admin who passed every check (the request filter refuses everyone else before this is asked). */
    private static AuthorizationDecision signedIn(java.util.function.Supplier<Authentication> authentication,
                                                  RequestAuthorizationContext context) {
        Authentication a = authentication.get();
        return new AuthorizationDecision(a instanceof JwtAuthenticationToken && a.isAuthenticated()
                && context.getRequest().getAttribute(AdminActor.ATTR) instanceof AdminActor);
    }

    /** An admin, or, with no token at all, the first-sign-in setup exception. */
    private static AuthorizationManager<RequestAuthorizationContext> signedInOrFirstSetup(AdminBootstrap bootstrap) {
        return (authentication, context) -> {
            if (signedIn(authentication, context).isGranted()) {
                return new AuthorizationDecision(true);
            }
            Authentication a = authentication.get();
            boolean noToken = !(a instanceof JwtAuthenticationToken)
                    && context.getRequest().getHeader("Authorization") == null;
            return new AuthorizationDecision(noToken && bootstrap.allows(context.getRequest()));
        };
    }
}
