package com.ws.wsAgenticSecurityGateway.intent.door;

import com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode;

import java.util.Locale;
import java.util.Optional;

/**
 * A door's own intent setting (build order step 44): Off, Watch only or On for the door's steps, or Follow, the
 * tenant's setting. Stored as the names (FOLLOW, OFF, WATCH, ON), never by position.
 */
public enum DoorSetting {
    FOLLOW(null), OFF(IntentMode.OFF), WATCH(IntentMode.WATCH), ON(IntentMode.ON);

    private final IntentMode mode;

    DoorSetting(IntentMode mode) {
        this.mode = mode;
    }

    /** The door's own state, or null when it follows the tenant's setting. */
    public IntentMode mode() {
        return mode;
    }

    /** The name used in records and on the page: "follow", "off", "watch" or "on". */
    public String wire() {
        return name().toLowerCase(Locale.ROOT);
    }

    /** A setting from a page or a record: any case, trimmed; "watch_only" also means Watch only. Empty otherwise. */
    public static Optional<DoorSetting> parse(String s) {
        if (s == null || s.isBlank()) {
            return Optional.empty();
        }
        String v = s.trim().toUpperCase(Locale.ROOT);
        if (v.equals("FOLLOW")) {
            return Optional.of(FOLLOW);
        }
        return IntentMode.parse(v).map(DoorSetting::of);
    }

    /** The setting that is this state. */
    public static DoorSetting of(IntentMode mode) {
        if (mode == null) {
            return FOLLOW;
        }
        return switch (mode) {
            case OFF -> OFF;
            case WATCH -> WATCH;
            case ON -> ON;
        };
    }
}
