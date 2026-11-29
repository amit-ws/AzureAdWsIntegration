package com.ws.wsAgenticSecurityGateway.intent;

import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.context.annotation.Condition;
import org.springframework.context.annotation.ConditionContext;
import org.springframework.core.type.AnnotatedTypeMetadata;

/**
 * True when intent is on (intent-authZ MVP, piece 9): reads {@code ws.gateway.intent.enabled} exactly as
 * {@link IntentProperties} binds it, so "true", "on", "yes" and "1" all count. A bean switched on with this condition
 * therefore exists exactly when the rest of intent is on (a plain property condition would accept only "true").
 */
public class IntentEnabledCondition implements Condition {

    @Override
    public boolean matches(ConditionContext context, AnnotatedTypeMetadata metadata) {
        try {
            return Binder.get(context.getEnvironment()).bind("ws.gateway.intent.enabled", Boolean.class)
                    .orElse(false);
        } catch (RuntimeException e) {
            return false; // a value that isn't a boolean also fails the settings themselves at startup
        }
    }
}
