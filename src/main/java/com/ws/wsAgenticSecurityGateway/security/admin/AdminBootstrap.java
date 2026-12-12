package com.ws.wsAgenticSecurityGateway.security.admin;

import com.ws.wsAgenticSecurityGateway.authConfig.repository.GatewayAuthConfigRepository;
import jakarta.servlet.http.HttpServletRequest;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.util.Set;

/**
 * The first-sign-in setup exception: before any tenant has a working sign-in there is no admin who could sign in, so
 * a change to the sign-in settings may be sent without a token, but only when all three hold on that very request:
 * <ol>
 *   <li>it comes from this machine (127.0.0.1 or ::1);</li>
 *   <li>a fresh database read finds no enabled sign-in for any tenant, and the settings file sets no sign-in mode;</li>
 *   <li>it carries no {@code Origin} header (a script) or exactly the dashboard's.</li>
 * </ol>
 * Once any tenant has a working sign-in, every change to the sign-in settings needs the admin, also during a restart.
 * The decision never uses the cached sign-in mode.
 */
@Slf4j
@Component
public class AdminBootstrap {

    private static final Set<String> LOOPBACK = Set.of("127.0.0.1", "::1", "0:0:0:0:0:0:0:1");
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
        if (request == null || !LOOPBACK.contains(request.getRemoteAddr())) {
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
