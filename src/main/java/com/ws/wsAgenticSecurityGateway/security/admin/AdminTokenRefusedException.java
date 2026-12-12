package com.ws.wsAgenticSecurityGateway.security.admin;

import org.springframework.security.oauth2.jwt.BadJwtException;

/**
 * An admin token that failed one of the admin checks, with the reason. A {@link BadJwtException}, so the sign-in
 * filter answers through the admin entry point (which reads the reason) rather than failing the request.
 *
 * <p>A token refused after its signature was verified also carries the tenant of the identity provider that signed
 * it, so the refusal can go in that tenant's log. One refused before then carries none: nothing in it can be trusted.
 */
public class AdminTokenRefusedException extends BadJwtException {

    private final AdminRefusal reason;
    private final String tenant;

    public AdminTokenRefusedException(AdminRefusal reason) {
        this(reason, (String) null);
    }

    public AdminTokenRefusedException(AdminRefusal reason, Throwable cause) {
        super(reason.recorded(), cause);
        this.reason = reason;
        this.tenant = null;
    }

    private AdminTokenRefusedException(AdminRefusal reason, String tenant) {
        super(reason.recorded());
        this.reason = reason;
        this.tenant = tenant;
    }

    /** A refusal of a token whose signature was verified, from the identity provider of {@code tenant}. */
    public static AdminTokenRefusedException verified(AdminRefusal reason, String tenant) {
        return new AdminTokenRefusedException(reason, tenant);
    }

    public AdminRefusal reason() {
        return reason;
    }

    /** The tenant whose identity provider signed the refused token, or null when the signature wasn't verified. */
    public String tenant() {
        return tenant;
    }

    /** The admin refusal in an exception's cause chain, if any. */
    public static AdminRefusal find(Throwable t) {
        AdminTokenRefusedException refused = in(t);
        return refused != null ? refused.reason() : null;
    }

    /** The admin refusal exception in an exception's cause chain, if any. */
    public static AdminTokenRefusedException in(Throwable t) {
        for (Throwable c = t; c != null; c = c.getCause() == c ? null : c.getCause()) {
            if (c instanceof AdminTokenRefusedException refused) {
                return refused;
            }
        }
        return null;
    }
}
