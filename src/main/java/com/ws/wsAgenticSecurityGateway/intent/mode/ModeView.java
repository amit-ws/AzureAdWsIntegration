package com.ws.wsAgenticSecurityGateway.intent.mode;

import java.time.Instant;
import java.util.List;

/**
 * A tenant's intent state as the admin page shows it.
 *
 * @param tenant           the admin's tenant
 * @param state            "off", "watch" or "on"
 * @param version          the setting's version (0 while the starting value is used)
 * @param changedAt        when it was last changed; null while the starting value is used
 * @param changedBy        who changed it (the user name if known); null while the starting value is used
 * @param reason           why it was changed; null while the starting value is used
 * @param stored           whether a stored setting exists, or the gateway's starting value is used
 * @param flags            plain notes for the page: the starting value is in use, the stored setting was changed
 *                         outside the gateway, or the setting can't be refreshed right now
 */
public record ModeView(String tenant, String state, long version, Instant changedAt, String changedBy, String reason,
                       boolean stored, List<String> flags) {

    public static final String FLAG_STARTING_VALUE = "Not stored yet: using the starting value";
    public static final String FLAG_OUTSIDE_CHANGE = "Changed outside the gateway";
    public static final String FLAG_STALE = "Can't refresh: showing the last known state";
}
