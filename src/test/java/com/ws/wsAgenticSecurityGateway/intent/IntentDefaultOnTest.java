package com.ws.wsAgenticSecurityGateway.intent;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.env.YamlPropertySourceLoader;
import org.springframework.core.env.MapPropertySource;
import org.springframework.core.env.PropertySource;
import org.springframework.core.env.StandardEnvironment;
import org.springframework.core.io.ClassPathResource;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The gateway starts with task checks on by default (decided 2026-12-01): the shipped {@code application.yml} reads
 * {@code ws.gateway.intent.enabled} from {@code WS_INTENT_ENABLED} with a default of true, and only an explicit off
 * switches them off. Read the way the intent beans' condition reads it.
 */
class IntentDefaultOnTest {

    /** The shipped settings alone, without this machine's own environment or system properties. */
    private static StandardEnvironment shippedSettings(Map<String, Object> overrides) throws Exception {
        StandardEnvironment env = new StandardEnvironment();
        env.getPropertySources().remove(StandardEnvironment.SYSTEM_ENVIRONMENT_PROPERTY_SOURCE_NAME);
        env.getPropertySources().remove(StandardEnvironment.SYSTEM_PROPERTIES_PROPERTY_SOURCE_NAME);
        List<PropertySource<?>> yml = new YamlPropertySourceLoader()
                .load("application.yml", new ClassPathResource("application.yml"));
        yml.forEach(env.getPropertySources()::addLast);
        if (!overrides.isEmpty()) {
            env.getPropertySources().addFirst(new MapPropertySource("overrides", overrides));
        }
        return env;
    }

    private static boolean intentOn(StandardEnvironment env) {
        return Binder.get(env).bind("ws.gateway.intent.enabled", Boolean.class).orElse(false);
    }

    @Test
    @DisplayName("with nothing set, task checks are on")
    void onByDefault() throws Exception {
        assertThat(intentOn(shippedSettings(Map.of()))).isTrue();
    }

    @Test
    @DisplayName("WS_INTENT_ENABLED=false (or off, no, 0) switches them off; true keeps them on")
    void offOnlyWhenSetOff() throws Exception {
        for (String off : new String[]{"false", "off", "no", "0"}) {
            assertThat(intentOn(shippedSettings(Map.of("WS_INTENT_ENABLED", off)))).as(off).isFalse();
        }
        assertThat(intentOn(shippedSettings(Map.of("WS_INTENT_ENABLED", "true")))).isTrue();
    }
}
