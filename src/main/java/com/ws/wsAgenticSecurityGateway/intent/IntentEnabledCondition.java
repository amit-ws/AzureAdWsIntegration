package com.ws.wsAgenticSecurityGateway.intent;

import com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.context.annotation.Condition;
import org.springframework.context.annotation.ConditionContext;
import org.springframework.core.type.AnnotatedTypeMetadata;

/**
 * True when the gateway doesn't start in Off: reads {@code ws.gateway.intent.starting-mode}, else
 * {@code ws.gateway.intent.enabled}, as {@link IntentProperties#startingModeValue()} does, so "true", "on", "yes" and
 * "1" all count for the fallback. The intent services that serve people (approvals, the person's task view, the door
 * checks) therefore load whenever steps start in a state that reads the request, and never go missing while they do.
 */
public class IntentEnabledCondition implements Condition {

    @Override
    public boolean matches(ConditionContext context, AnnotatedTypeMetadata metadata) {
        try {
            Binder binder = Binder.get(context.getEnvironment());
            String starting = binder.bind("ws.gateway.intent.starting-mode", String.class).orElse("");
            if (!starting.isBlank()) {
                // A value that isn't a state also stops the gateway at startup, from the settings themselves.
                return IntentMode.parse(starting).map(IntentMode::readsRequest).orElse(false);
            }
            // Unset counts as off here, as it always has: the shipped settings always set it (default true).
            return binder.bind("ws.gateway.intent.enabled", Boolean.class).orElse(false);
        } catch (RuntimeException e) {
            return false; // a value that isn't a boolean also fails the settings themselves at startup
        }
    }
}
