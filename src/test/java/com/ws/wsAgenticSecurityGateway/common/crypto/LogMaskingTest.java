package com.ws.wsAgenticSecurityGateway.common.crypto;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.LoggerContext;
import ch.qos.logback.classic.spi.LoggingEvent;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/** Every log line is written with known tool-server credentials replaced, in the message and the exception text. */
class LogMaskingTest {

    private static final String KEY = "Lg-Masking-80808";

    @AfterEach
    void forget() {
        KnownSecrets.forgetAllForTests();
    }

    private static LoggingEvent event(String message, Throwable thrown) {
        LoggerContext context = new LoggerContext();
        return new LoggingEvent(LogMaskingTest.class.getName(), context.getLogger("test"), Level.ERROR, message,
                thrown, null);
    }

    @Test
    @DisplayName("the converters write a known value in a message and in an exception's message as the marker")
    void convertersMask() {
        KnownSecrets.learn("https://h.test/mcp?apikey=" + KEY, Map.of(), null);
        LoggingEvent e = event("calling https://h.test/mcp?apikey=" + KEY,
                new IllegalStateException("401 for https://h.test/mcp?apikey=" + KEY));

        MaskedMessageConverter message = new MaskedMessageConverter();
        message.start();
        MaskedThrowableConverter thrown = new MaskedThrowableConverter();
        thrown.setContext(new LoggerContext());
        thrown.start();

        assertThat(message.convert(e)).isEqualTo("calling https://h.test/mcp?apikey=[credential removed]");
        String trace = thrown.convert(e);
        assertThat(trace).contains("401 for https://h.test/mcp?apikey=[credential removed]").doesNotContain(KEY);
    }

    @Test
    @DisplayName("logback.xml binds both converters, and its pattern names the exception writer itself")
    void logbackBindsBoth() throws Exception {
        String xml;
        try (InputStream in = getClass().getResourceAsStream("/logback.xml")) {
            assertThat(in).isNotNull();
            xml = new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
        assertThat(xml).contains("conversionWord=\"msg\" converterClass=\"" + MaskedMessageConverter.class.getName() + "\"");
        assertThat(xml).contains("conversionWord=\"ex\" converterClass=\"" + MaskedThrowableConverter.class.getName() + "\"");
        assertThat(xml).contains("%msg%n%ex</pattern>");
    }
}
