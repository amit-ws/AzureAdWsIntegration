package com.ws.wsAgenticSecurityGateway.audit.service;

/**
 * Finds whose verified sign-in a record is about: the person, or the service identity, with this subject in the
 * sign-in's own tenant (M1 final review). A sign-in record names its sender's own person and never the session
 * owner's, so the share of a tenant's records tied to a verified person stays true. Implemented by the agent registry;
 * optional, so the audit service runs without it.
 */
@FunctionalInterface
public interface SignInPeople {

    /** The person's and the service identity's ids; both null when the gateway doesn't know this sign-in yet. */
    record Ids(String humanUserId, String nhiId) {
        public static final Ids NONE = new Ids(null, null);
    }

    /**
     * @param subject   the sign-in's verified subject
     * @param tokenType how the sign-in was classified: a person's (HUMAN_DELEGATED) or a service's (AUTOMATED_AGENT)
     * @param tenant    the tenant the sign-in belongs to; the lookup never leaves it
     */
    Ids find(String subject, String tokenType, String tenant);
}
