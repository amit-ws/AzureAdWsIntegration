package com.ws.wsAgenticSecurityGateway.security.admin;

import com.ws.wsAgenticSecurityGateway.security.ClientAddress;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.access.AccessDeniedHandler;

import java.io.IOException;
import java.util.Map;

/**
 * The admin chain's answers to a refused call: a status, a short message that never says which check failed, and for
 * a missing or refused sign-in the {@code WWW-Authenticate} header a client reads to sign in again. Every refusal is
 * counted for the record.
 */
public class AdminResponses implements AuthenticationEntryPoint, AccessDeniedHandler {

    private static final ObjectMapper JSON = new ObjectMapper();

    private final AdminRefusalRecorder recorder;
    private final AdminProperties properties;
    private final ClientAddress clientAddress;

    public AdminResponses(AdminRefusalRecorder recorder, AdminProperties properties, ClientAddress clientAddress) {
        this.recorder = recorder;
        this.clientAddress = clientAddress;
        this.properties = properties;
    }

    /** No sign-in, or one the checks refused. */
    @Override
    public void commence(HttpServletRequest request, HttpServletResponse response,
                         AuthenticationException failure) throws IOException {
        AdminTokenRefusedException refused = AdminTokenRefusedException.in(failure);
        AdminRefusal reason = refused != null ? refused.reason() : null;
        if (reason == null) {
            reason = hasBearer(request) ? AdminRefusal.MALFORMED : AdminRefusal.NO_TOKEN;
        }
        // the tenant only when the token's signature was verified before it was refused
        refuse(request, response, reason, refused != null ? refused.tenant() : null);
    }

    /** Signed in, but not allowed. */
    @Override
    public void handle(HttpServletRequest request, HttpServletResponse response,
                       AccessDeniedException denied) throws IOException {
        refuse(request, response, AdminRefusal.NOT_ADMIN);
    }

    /** Answer and count a refusal. */
    public void refuse(HttpServletRequest request, HttpServletResponse response, AdminRefusal reason)
            throws IOException {
        // The actor is set only once the sign-in was verified, so a header can never pick the tenant.
        AdminActor actor = AdminActor.of(request);
        refuse(request, response, reason, actor != null ? actor.tenant() : null);
    }

    /**
     * Refuse the call and count it.
     *
     * @param tenant the tenant of the sign-in the gateway verified, or null when there was none
     */
    public void refuse(HttpServletRequest request, HttpServletResponse response, AdminRefusal reason, String tenant)
            throws IOException {
        if (recorder != null) {
            recorder.refused(reason, clientAddress.of(request), tenant);
        }
        if (response.isCommitted()) {
            return;
        }
        response.setStatus(reason.status());
        if (reason == AdminRefusal.SIGN_IN_TOO_OLD) {
            long maxAge = properties.getMaxSignInAge().toSeconds();
            response.setHeader("WWW-Authenticate", "Bearer error=\"insufficient_user_authentication\", "
                    + "error_description=\"A recent sign-in is required\", max_age=" + maxAge);
        } else if (reason.status() == 401) {
            response.setHeader("WWW-Authenticate", hasBearer(request)
                    ? "Bearer error=\"invalid_token\"" : "Bearer");
        }
        response.setHeader("Cache-Control", "no-store");
        response.setContentType("application/json");
        response.setCharacterEncoding("UTF-8");
        response.getWriter().write(JSON.writeValueAsString(Map.of("error", reason.message())));
    }

    private static boolean hasBearer(HttpServletRequest request) {
        String header = request.getHeader("Authorization");
        return header != null && header.regionMatches(true, 0, "Bearer", 0, 6);
    }
}
