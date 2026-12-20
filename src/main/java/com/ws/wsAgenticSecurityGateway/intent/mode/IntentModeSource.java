package com.ws.wsAgenticSecurityGateway.intent.mode;

/**
 * Where a step's intent state comes from. Read once per step, when the step starts; never from the database on a
 * request.
 */
public interface IntentModeSource {

    /** The state a new step in this tenant runs in. A null or blank tenant gets the strictest state. */
    StepMode modeFor(String tenant);

    /**
     * The state a new step in this tenant, through this door (build order step 44), runs in: the door's own setting
     * when it has one, else the tenant's. A null door is the tenant's setting.
     */
    default StepMode modeFor(String tenant, String door) {
        return modeFor(tenant);
    }

    /** The strictest state any tenant or door is in: for a step whose tenant isn't known. */
    IntentMode strictest();

    /** The state the gateway starts in, from its settings. */
    IntentMode startingValue();
}
