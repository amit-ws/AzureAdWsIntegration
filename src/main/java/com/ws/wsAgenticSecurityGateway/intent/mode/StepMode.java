package com.ws.wsAgenticSecurityGateway.intent.mode;

/**
 * The intent state one step was stamped with when it started, and where that came from. Every decision about the step
 * reads this stamp, never the setting, so a step is decided in one state from start to end.
 *
 * @param tenant  the step's tenant, worked out once for the whole step
 * @param mode    the state
 * @param version the setting's version the state was read at (0 for the starting value): the door's version when
 *                the door's own setting decided ({@link Source#DOOR}), else the tenant's
 * @param source  where the state came from
 * @param door    the app id of the door the step came through (build order step 44), or null when it came through
 *                no door: its state is then the tenant's
 */
public record StepMode(String tenant, IntentMode mode, long version, Source source, String door) {

    /** Where a step's state came from. */
    public enum Source {
        /** The tenant's stored setting. */
        STORED,
        /** The own setting of the door the step came through (build order step 44). */
        DOOR,
        /** The gateway's starting value: the tenant has no stored setting. */
        STARTING_VALUE,
        /** No tenant is known for the step: the strictest state any tenant is in. */
        STRICTEST,
        /** The one run of a call a person approved: approvals exist only in On. */
        APPROVED_CARD,
        /** No state could be read, or the step was never stamped: On, the safe side. */
        FAIL_SAFE
    }

    public StepMode {
        if (mode == null) {
            throw new IllegalArgumentException("A step's intent state is required");
        }
        if (source == null) {
            throw new IllegalArgumentException("Where a step's intent state came from is required");
        }
    }

    /** A step that came through no door: its state is the tenant's (or the strictest, with no tenant). */
    public StepMode(String tenant, IntentMode mode, long version, Source source) {
        this(tenant, mode, version, source, null);
    }

    /** The same state, for a step that came through this door and follows the tenant's setting. */
    public StepMode atDoor(String door) {
        return new StepMode(tenant, mode, version, source, door);
    }

    /** On, because nothing better is known. */
    public static StepMode failSafe(String tenant) {
        return new StepMode(tenant, IntentMode.ON, 0L, Source.FAIL_SAFE, null);
    }

    /** On, because nothing better is known, for a step that came through this door. */
    public static StepMode failSafe(String tenant, String door) {
        return new StepMode(tenant, IntentMode.ON, 0L, Source.FAIL_SAFE, door);
    }

    /** The run of an approved call: always On, with the setting's version at the time of the run. */
    public static StepMode approvedCard(String tenant, long version) {
        return new StepMode(tenant, IntentMode.ON, version, Source.APPROVED_CARD, null);
    }

    /** The run of an approved call from a request that came through this door: always On. */
    public static StepMode approvedCard(String tenant, long version, String door) {
        return new StepMode(tenant, IntentMode.ON, version, Source.APPROVED_CARD, door);
    }
}
