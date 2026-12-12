package com.ws.wsAgenticSecurityGateway.intent;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentModeChangeRepository;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentModeRepository;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentModeService;
import com.ws.wsAgenticSecurityGateway.security.IssuerTenants;
import com.ws.wsAgenticSecurityGateway.intent.mode.StepMode;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.env.YamlPropertySourceLoader;
import org.springframework.core.env.MapPropertySource;
import org.springframework.core.env.PropertySource;
import org.springframework.core.env.StandardEnvironment;
import org.springframework.core.io.ClassPathResource;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;

/**
 * The state the gateway starts in (M0b, replacing the default-on test): {@code starting-mode} decides when it is set;
 * when it is blank, the old {@code enabled} switch is the fallback, so a gateway set up before M0b starts as it did.
 * Nothing set starts in On (decided 2026-12-01). A value that isn't a state stops startup. Read from the shipped
 * {@code application.yml}, the way the gateway binds it.
 */
class IntentStartingValueTest {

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

    private static IntentProperties bound(Map<String, Object> overrides) throws Exception {
        return Binder.get(shippedSettings(overrides))
                .bind("ws.gateway.intent", Bindable.ofInstance(new IntentProperties()))
                .orElseThrow(() -> new AssertionError("the shipped settings have no ws.gateway.intent block"));
    }

    /** The gateway's intent states with nothing stored: every tenant runs in the starting value. */
    private static IntentModeService modes(IntentProperties p) {
        return new IntentModeService(p, mock(IntentModeRepository.class), mock(IntentModeChangeRepository.class),
                mock(IssuerTenants.class), mock(GatewayAuditService.class),
                mock(org.springframework.transaction.PlatformTransactionManager.class), event -> { });
    }

    @Test
    @DisplayName("with nothing set, the gateway starts in On, from the fallback")
    void onByDefault() throws Exception {
        IntentProperties p = bound(Map.of());
        assertThat(p.getStartingMode()).isBlank();
        assertThat(p.startingModeValue()).isEqualTo(IntentMode.ON);
        assertThat(p.startingModeKey()).isEqualTo("enabled");
    }

    @Test
    @DisplayName("the fallback: WS_INTENT_ENABLED=false (or off, no, 0) starts in Off; true in On")
    void enabledIsTheFallback() throws Exception {
        for (String off : new String[]{"false", "off", "no", "0"}) {
            IntentProperties p = bound(Map.of("WS_INTENT_ENABLED", off));
            assertThat(p.startingModeValue()).as(off).isEqualTo(IntentMode.OFF);
            assertThat(p.startingModeKey()).isEqualTo("enabled");
        }
        assertThat(bound(Map.of("WS_INTENT_ENABLED", "true")).startingModeValue()).isEqualTo(IntentMode.ON);
    }

    @Test
    @DisplayName("WS_INTENT_STARTING_MODE wins over the fallback, either way, in any case")
    void startingModeWins() throws Exception {
        IntentProperties off = bound(Map.of("WS_INTENT_STARTING_MODE", "off", "WS_INTENT_ENABLED", "true"));
        assertThat(off.startingModeValue()).isEqualTo(IntentMode.OFF);
        assertThat(off.startingModeKey()).isEqualTo("starting-mode");
        IntentProperties on = bound(Map.of("WS_INTENT_STARTING_MODE", " On ", "WS_INTENT_ENABLED", "false"));
        assertThat(on.startingModeValue()).isEqualTo(IntentMode.ON);
        assertThat(bound(Map.of("WS_INTENT_STARTING_MODE", "  ", "WS_INTENT_ENABLED", "false")).startingModeValue())
                .as("blank counts as unset").isEqualTo(IntentMode.OFF);
        for (String watch : new String[]{"watch", "WATCH", " watch_only "}) {
            IntentProperties w = bound(Map.of("WS_INTENT_STARTING_MODE", watch, "WS_INTENT_ENABLED", "true"));
            assertThat(w.startingModeValue()).as(watch).isEqualTo(IntentMode.WATCH);
            assertThat(w.startingModeKey()).isEqualTo("starting-mode");
        }
    }

    @Test
    @DisplayName("a value that isn't a state stops startup, naming the setting and the choices")
    void badValueStopsStartup() throws Exception {
        for (String bad : new String[]{"maybe", "true", "watching"}) {
            IntentProperties p = bound(Map.of("WS_INTENT_STARTING_MODE", bad));
            assertThatThrownBy(p::startingModeValue).as(bad).isInstanceOf(IllegalStateException.class)
                    .hasMessage("ws.gateway.intent.starting-mode must be off, watch or on");
            assertThatThrownBy(() -> modes(p)).as(bad)
                    .isInstanceOf(IllegalStateException.class);
        }
    }

    @Test
    @DisplayName("every step in every tenant starts in the starting value, at version 0; the startup log names it and "
            + "the setting it came from")
    void sourceUsesTheStartingValue() throws Exception {
        Logger logger = (Logger) LoggerFactory.getLogger(IntentModeService.class);
        ListAppender<ILoggingEvent> logs = new ListAppender<>();
        logs.start();
        logger.addAppender(logs);
        Level before = logger.getLevel();
        logger.setLevel(Level.INFO);
        try {
            IntentModeService off = modes(bound(Map.of("WS_INTENT_STARTING_MODE", "off")));
            assertThat(off.modeFor("acme")).isEqualTo(new StepMode("acme", IntentMode.OFF, 0L,
                    StepMode.Source.STARTING_VALUE));
            assertThat(off.modeFor(null)).as("no tenant: the strictest state, which is the starting value while "
                    + "no tenant has a sign-in").isEqualTo(new StepMode(null, IntentMode.OFF, 0L, StepMode.Source.STRICTEST));
            assertThat(off.strictest()).isEqualTo(IntentMode.OFF);
            assertThat(off.startingValue()).isEqualTo(IntentMode.OFF);

            IntentModeService on = modes(bound(Map.of()));
            assertThat(on.modeFor("acme").mode()).isEqualTo(IntentMode.ON);

            assertThat(logs.list).extracting(ILoggingEvent::getFormattedMessage).containsExactly(
                    "Intent: starting state off (from starting-mode)",
                    "Intent: starting state on (from enabled)");
        } finally {
            logger.detachAppender(logs);
            logger.setLevel(before);
        }
    }
}
