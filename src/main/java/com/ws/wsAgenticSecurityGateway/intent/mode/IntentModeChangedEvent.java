package com.ws.wsAgenticSecurityGateway.intent.mode;

/**
 * Published after an admin's change to a tenant's intent state has been stored (M0b, step 9). Nothing needs it yet:
 * the state a step reads is already the new one when this is published. It is here for later work that must react to
 * a change as it happens.
 *
 * @param tenant  the tenant whose state changed
 * @param from    the state before
 * @param to      the state now
 * @param version the setting's version now
 */
public record IntentModeChangedEvent(String tenant, IntentMode from, IntentMode to, long version) {
}
