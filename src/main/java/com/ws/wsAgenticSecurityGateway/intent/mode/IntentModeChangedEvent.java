package com.ws.wsAgenticSecurityGateway.intent.mode;

/**
 * Published after an admin's change to a tenant's intent state, or to a door's own setting, has been stored (M0b, step 9;
 * build order step 44). Nothing needs it yet:
 * the state a step reads is already the new one when this is published. It is here for later work that must react to
 * a change as it happens.
 *
 * @param tenant  the tenant whose state changed
 * @param from    the state before
 * @param to      the state now
 * @param version the setting's version now (the door's version for a door's change)
 * @param door    the door's app id when a door's own setting changed (build order step 44): {@code from} or {@code to}
 *                is then null when the door followed, or now follows, the tenant's setting; null for the tenant's own
 */
public record IntentModeChangedEvent(String tenant, IntentMode from, IntentMode to, long version, String door) {

    /** A change to the tenant's own setting. */
    public IntentModeChangedEvent(String tenant, IntentMode from, IntentMode to, long version) {
        this(tenant, from, to, version, null);
    }
}
