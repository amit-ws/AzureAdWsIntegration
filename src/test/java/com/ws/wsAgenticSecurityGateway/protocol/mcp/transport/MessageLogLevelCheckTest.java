package com.ws.wsAgenticSecurityGateway.protocol.mcp.transport;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.boot.env.YamlPropertySourceLoader;
import org.springframework.core.env.PropertySource;
import org.springframework.core.io.ClassPathResource;

import java.util.HashMap;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The tool library's log, which writes whole messages at debug level, ships at INFO, and the gateway says so at start
 * when it is turned up (build order step 58).
 */
class MessageLogLevelCheckTest {

    private final Map<String, Level> before = new HashMap<>();
    private final ListAppender<ILoggingEvent> lines = new ListAppender<>();
    private Logger checkLog;

    @BeforeEach
    void keep() {
        for (String name : MessageLogLevelCheck.MESSAGE_LOGS) {
            before.put(name, ((Logger) LoggerFactory.getLogger(name)).getLevel());
        }
        checkLog = (Logger) LoggerFactory.getLogger(MessageLogLevelCheck.class);
        lines.start();
        checkLog.addAppender(lines);
    }

    @AfterEach
    void restore() {
        before.forEach((name, level) -> ((Logger) LoggerFactory.getLogger(name)).setLevel(level));
        checkLog.detachAppender(lines);
    }

    @Test
    @DisplayName("the gateway's settings keep the tool library's log at INFO")
    void shipsAtInfo() throws Exception {
        Object level = null;
        for (PropertySource<?> source : new YamlPropertySourceLoader()
                .load("application", new ClassPathResource("application.yml"))) {
            Object v = source.getProperty("logging.level.io.modelcontextprotocol");
            if (v != null) {
                level = v;
            }
        }
        assertThat(String.valueOf(level)).isEqualTo("INFO");
    }

    @Test
    @DisplayName("turned up to debug: a warning at start names the log; at INFO: nothing")
    void warnsWhenTurnedUp() {
        ((Logger) LoggerFactory.getLogger("io.modelcontextprotocol")).setLevel(Level.INFO);
        new MessageLogLevelCheck().check();
        assertThat(lines.list).isEmpty();

        ((Logger) LoggerFactory.getLogger("io.modelcontextprotocol")).setLevel(Level.DEBUG);
        new MessageLogLevelCheck().check();
        assertThat(lines.list).hasSize(1);
        assertThat(lines.list.get(0).getLevel()).isEqualTo(Level.WARN);
        assertThat(lines.list.get(0).getFormattedMessage()).contains("[io.modelcontextprotocol]")
                .contains("Set them back to INFO");

        // Only one part of the library turned up: that part is named.
        lines.list.clear();
        ((Logger) LoggerFactory.getLogger("io.modelcontextprotocol")).setLevel(Level.INFO);
        ((Logger) LoggerFactory.getLogger("io.modelcontextprotocol.client")).setLevel(Level.TRACE);
        new MessageLogLevelCheck().check();
        assertThat(lines.list).hasSize(1);
        assertThat(lines.list.get(0).getFormattedMessage()).contains("[io.modelcontextprotocol.client]");
    }
}
