package com.ws.wsAgenticSecurityGateway.security.admin;

import jakarta.servlet.http.HttpServletRequest;

/**
 * The admin making a call, taken from the verified admin sign-in and never from a header: the account's subject, its
 * user name (for people reading the records) and the tenant its sign-in belongs to. Set on the request by the admin
 * chain once every check has passed.
 */
public record AdminActor(String sub, String username, String tenant, String clientId, boolean machine) {

    /** A person signed in through the dashboard. */
    public AdminActor(String sub, String username, String tenant) {
        this(sub, username, tenant, null, false);
    }

    /** The request attribute holding the actor. */
    public static final String ATTR = "ws.gateway.admin.actor";

    /** The admin of this request, or null when the call wasn't made with an admin sign-in. */
    public static AdminActor of(HttpServletRequest request) {
        return request != null && request.getAttribute(ATTR) instanceof AdminActor actor ? actor : null;
    }

    /** The name the records show: a machine's client and "(machine)", else the user name, else the subject. */
    public String recordedName() {
        if (machine && clientId != null && !clientId.isBlank()) {
            return clientId + " (machine)";
        }
        return username != null && !username.isBlank() ? username : sub;
    }
}
