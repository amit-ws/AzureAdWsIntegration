package com.ws.wsAgenticSecurityGateway.security.admin;

import com.ws.wsAgenticSecurityGateway.authConfig.repository.GatewayAuthConfigRepository;
import com.ws.wsAgenticSecurityGateway.security.ClientAddress;
import jakarta.servlet.http.HttpServletRequest;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * The first-sign-in setup exception: before any tenant has a working sign-in there is no admin who could sign in, so
 * a change to the sign-in settings may be sent without a token, but only when all three hold on that very request:
 * <ol>
 *   <li>it comes from this machine and names no other: the connection itself is from 127.0.0.1 or ::1, and every
 *   address a forwarding header names (X-Forwarded-For, Forwarded, X-Real-IP and the like) is too, whichever proxies
 *   are listed ({@link ClientAddress#fromThisMachineOnly}). So a forwarded address can refuse it but never allow it,
 *   a proxy on this machine that passes on a caller from elsewhere is refused, and so is a service-mesh sidecar that
 *   connects from another local address, as Istio's does from 127.0.0.6 (M1 final review and the checks of its
 *   fixes); a proxy that connects from 127.0.0.1 or ::1 and passes on no address at all still makes its callers look
 *   local;</li>
 *   <li>a fresh database read finds no enabled sign-in for any tenant, and the settings file sets no sign-in mode;</li>
 *   <li>it carries no {@code Origin} header (a script) or exactly the dashboard's.</li>
 * </ol>
 * Once any tenant has a working sign-in, every change to the sign-in settings needs the admin, also during a restart.
 * The decision never uses the cached sign-in mode.
 */
@Slf4j
@Component
public class AdminBootstrap {

    private static final String SIGN_IN_MODE = "oauth2";

    private final GatewayAuthConfigRepository repository;
    private final AdminProperties properties;
    private final String fileSignInMode;

    public AdminBootstrap(GatewayAuthConfigRepository repository, AdminProperties properties,
                          @Value("${ws.gateway.auth.mode:none}") String fileSignInMode) {
        this.repository = repository;
        this.properties = properties;
        this.fileSignInMode = fileSignInMode;
    }

    /** Whether this tokenless change to the sign-in settings may go ahead. */
    public boolean allows(HttpServletRequest request) {
        if (!ClientAddress.fromThisMachineOnly(request)) {
            return false;
        }
        String origin = request.getHeader("Origin");
        if (origin != null && !properties.getAllowedOrigins().contains(origin)) {
            return false;
        }
        if (fileSignInMode != null && !fileSignInMode.isBlank() && !"none".equalsIgnoreCase(fileSignInMode.trim())) {
            return false;
        }
        try {
            return !repository.existsByEnabledTrueAndAuthMode(SIGN_IN_MODE);
        } catch (RuntimeException e) {
            log.warn("The sign-in settings couldn't be read ({}), so a change without an admin sign-in is refused",
                    e.getClass().getSimpleName());
            return false;
        }
    }
}
