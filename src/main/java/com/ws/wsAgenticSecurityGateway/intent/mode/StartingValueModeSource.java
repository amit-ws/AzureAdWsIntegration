package com.ws.wsAgenticSecurityGateway.intent.mode;

import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

/**
 * Every tenant runs in the gateway's starting state, read once from the settings when the gateway starts
 * ({@code ws.gateway.intent.starting-mode}, else {@code ws.gateway.intent.enabled}). A value it can't read stops the
 * gateway from starting.
 */
@Slf4j
@Component
public class StartingValueModeSource implements IntentModeSource {

    private final IntentMode startingValue;

    public StartingValueModeSource(IntentProperties properties) {
        this.startingValue = properties.startingModeValue();
        log.info("Intent: starting state {} (from {})", startingValue.wire(), properties.startingModeKey());
    }

    @Override
    public StepMode modeFor(String tenant) {
        return new StepMode(tenant, startingValue, 0L, StepMode.Source.STARTING_VALUE);
    }

    @Override
    public IntentMode strictest() {
        return startingValue;
    }

    @Override
    public IntentMode startingValue() {
        return startingValue;
    }
}
