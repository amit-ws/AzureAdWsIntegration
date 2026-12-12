package com.ws.wsAgenticSecurityGateway.support;

import com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentModeSource;
import com.ws.wsAgenticSecurityGateway.intent.mode.StepMode;
import com.ws.wsAgenticSecurityGateway.orchestration.model.Hop;

/**
 * Test helpers for a step's intent state: stamp one hop, or give the orchestrator a source that puts every step in one
 * state. A hop nobody stamps runs in On.
 */
public final class Steps {

    private Steps() {
    }

    /** Stamps the hop with this state, from the starting value, and returns it. */
    public static Hop stamp(Hop hop, IntentMode mode) {
        return stamp(hop, mode, null);
    }

    /** Stamps the hop with this state and tenant, from the starting value, and returns it. */
    public static Hop stamp(Hop hop, IntentMode mode, String tenant) {
        hop.stampMode(new StepMode(tenant, mode, 0L, StepMode.Source.STARTING_VALUE));
        return hop;
    }

    /** Every step in every tenant runs in this state. */
    public static IntentModeSource modes(IntentMode mode) {
        return new IntentModeSource() {
            @Override
            public StepMode modeFor(String tenant) {
                return new StepMode(tenant, mode, 0L, StepMode.Source.STARTING_VALUE);
            }

            @Override
            public IntentMode strictest() {
                return mode;
            }

            @Override
            public IntentMode startingValue() {
                return mode;
            }
        };
    }
}
