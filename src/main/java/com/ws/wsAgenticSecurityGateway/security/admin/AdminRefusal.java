package com.ws.wsAgenticSecurityGateway.security.admin;

/**
 * Why an admin call was refused: the answer the caller gets (a status and a short message that never says which check
 * failed), and the plain reason kept in the record for whoever reviews the refusals.
 */
public enum AdminRefusal {

    NO_TOKEN(401, Messages.SIGN_IN, "no admin sign-in was sent"),
    MALFORMED(401, Messages.SIGN_IN, "the sign-in couldn't be read"),
    WRONG_ALGORITHM(401, Messages.SIGN_IN, "the sign-in was signed with a method other than RS256"),
    UNKNOWN_ISSUER(401, Messages.SIGN_IN, "the sign-in came from an identity provider no single tenant uses"),
    BAD_SIGNATURE(401, Messages.SIGN_IN, "the sign-in's signature didn't match the identity provider's keys"),
    KEYS_UNAVAILABLE(503, "The admin sign-in can't be checked right now. Try again shortly.",
            "the identity provider's keys couldn't be fetched"),
    WRONG_AUDIENCE(401, Messages.SIGN_IN, "the sign-in wasn't issued for the gateway's admin routes"),
    WRONG_CLIENT(401, Messages.SIGN_IN, "the sign-in was issued to a client other than the dashboard or an allowed machine client"),
    NOT_ACCESS_TOKEN(401, Messages.SIGN_IN, "the token isn't an access token"),
    EXPIRED(401, Messages.SIGN_IN, "the sign-in has expired or isn't valid yet"),
    NOT_ADMIN(403, "Your account isn't a gateway admin.", "the account doesn't have the gateway admin role"),
    MISSING_SUBJECT(401, Messages.SIGN_IN, "the sign-in doesn't name the account or when it signed in"),
    REVOKED(401, Messages.SIGN_IN, "the sign-in was revoked"),
    OTHER_TENANT(403, "This sign-in belongs to another tenant.",
            "the request named a tenant other than the sign-in's"),
    ACCOUNT_NOT_ACTIVE(403, "Your account isn't active on the gateway, so you can't make admin changes.",
            "the account is blocked on the gateway, or its record has no status the gateway knows"),
    OWN_ACCOUNT(403, "You can't change your own account's status. Another admin has to do it.",
            "an admin tried to approve, block or unblock their own account"),
    SIGN_IN_TOO_OLD(401, "A recent sign-in is required for this change. Sign in again.",
            "a change was sent with a sign-in older than allowed"),
    MACHINE_NOT_ALLOWED(403, "This machine sign-in can't be used here. It may only manage policies, capability profiles "
            + "and tool server reconnects, and read agents and records.",
            "a machine sign-in was used outside the routes allowed to machines");

    /** The status the caller gets. */
    private final int status;
    /** What the caller is told. */
    private final String message;
    /** What the record says. */
    private final String recorded;

    AdminRefusal(int status, String message, String recorded) {
        this.status = status;
        this.message = message;
        this.recorded = recorded;
    }

    public int status() {
        return status;
    }

    public String message() {
        return message;
    }

    public String recorded() {
        return recorded;
    }

    private static final class Messages {
        static final String SIGN_IN = "Sign in as a gateway admin to use this page.";
    }
}
