package com.ws.wsAgenticSecurityGateway.security.admin;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.util.List;

/**
 * Settings for the admin sign-in (M0b, step 8): who counts as a gateway admin, and which browser pages may call the
 * admin routes.
 *
 * <p>An admin signs in to the dashboard through the identity provider, as a dedicated account. The dashboard's sign-in
 * client, the audience it asks for and the admin role are set up once in the identity provider; these settings name
 * them, so a token from any other client, for any other audience or without the role is refused.
 */
@Component
@ConfigurationProperties(prefix = "ws.gateway.admin")
@Data
public class AdminProperties {

    /** The dashboard's sign-in client: an admin token must have been issued to it ({@code azp}). */
    private String clientId = "ws-gateway-dashboard";

    /**
     * Machine clients that may sign in with their own secret (OAuth 2.0 client credentials, RFC 6749 section 4.4) and use
     * only the admin routes the demo tools call ({@link AdminRoutes#MACHINE}), never a person's account.
     */
    private List<String> machineClients = List.of("ws-demo-tools");

    /** The audience every admin token carries ({@code aud}). */
    private String audience = "ws-gateway-admin";

    /** The identity provider's realm role a gateway admin holds. */
    private String role = "gateway-admin";

    /** A change (anything but a read) needs a sign-in at most this old. */
    private Duration maxSignInAge = Duration.ofMinutes(15);

    /** The browser origins allowed to call the admin routes: the dashboard's address. */
    private List<String> allowedOrigins = List.of("http://localhost:8899");
}
