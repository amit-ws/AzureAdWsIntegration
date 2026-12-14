package com.ws.wsAgenticSecurityGateway.protocol.readiness;

import com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode;
import com.ws.wsAgenticSecurityGateway.security.ProtocolRouteRegistry;
import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

/**
 * Turns a protocol door's request away while the doors don't take requests (engine plan section 19, Step 49): every
 * door an adapter registered as a protocol data plane (the session and stateless tool doors, and the A2A door), as the
 * sign-in check finds them, so a new door is covered the moment it registers. The answer is the one a server gives
 * when it can't take a request for now: HTTP 503 with Retry-After, and a JSON-RPC error that says the gateway is still
 * starting (code {@link GatewayErrorCode#GATEWAY_NOT_READY}, with the state and the seconds to wait in its data), so a
 * client can tell it from a proxy's 503 and say so plainly. The request isn't read: it is turned away before the
 * sign-in check, as a readiness probe keeps all traffic off an instance that isn't ready, so nothing about it is
 * recorded beyond a count. A browser's preflight (OPTIONS) goes through, so its own answer isn't hidden.
 */
public class DoorReadinessFilter implements Filter {

    /** How long a client is asked to wait before trying again: a start takes tens of seconds. */
    static final int RETRY_AFTER_SECONDS = 5;
    static final String STARTING = "The gateway is still starting. Please try again in a moment.";
    static final String NOT_TAKING = "The gateway isn't taking requests right now. Please try again in a moment.";

    private final DoorReadiness readiness;
    private final ProtocolRouteRegistry doors;

    public DoorReadinessFilter(DoorReadiness readiness, ProtocolRouteRegistry doors) {
        this.readiness = readiness;
        this.doors = doors;
    }

    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
            throws IOException, ServletException {
        DoorReadiness.State state = readiness.state();
        if (state == DoorReadiness.State.READY || !(request instanceof HttpServletRequest http)
                || !(response instanceof HttpServletResponse out) || "OPTIONS".equalsIgnoreCase(http.getMethod())
                || !doors.isProtected(http)) {
            chain.doFilter(request, response);
            return;
        }
        readiness.turnedAway(http.getRequestURI());
        out.setStatus(HttpServletResponse.SC_SERVICE_UNAVAILABLE);
        out.setHeader("Retry-After", String.valueOf(RETRY_AFTER_SECONDS));
        out.setContentType("application/json");
        out.setCharacterEncoding(StandardCharsets.UTF_8.name());
        out.getWriter().write(answer(state));
    }

    /** The JSON-RPC error a turned-away request gets. Its id is null: the request wasn't read. */
    static String answer(DoorReadiness.State state) {
        boolean starting = state == DoorReadiness.State.STARTING;
        return "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":" + GatewayErrorCode.GATEWAY_NOT_READY.getCode()
                + ",\"message\":\"" + (starting ? STARTING : NOT_TAKING) + "\",\"data\":{\"state\":\""
                + state.label() + "\",\"retryAfterSeconds\":" + RETRY_AFTER_SECONDS + "}},\"id\":null}";
    }
}
