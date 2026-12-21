package com.ws.wsAgenticSecurityGateway.protocol.mcp.transport;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.session.ClientSession;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.session.SessionManager;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import reactor.core.publisher.Mono;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * The stdio door writes a message's method, id and size to the log, never its parameters, raw data, client data or
 * any part of a credential (build order step 58), even with its log at debug.
 */
class StdioServerTransportLogTest {

    private static final String INPUT = "input-value-5e1b";
    private static final String TOKEN = "tok-abcdefgh-ijklmnop-qrst";

    private final ListAppender<ILoggingEvent> lines = new ListAppender<>();
    private Logger logger;
    private Level before;

    @BeforeEach
    void watch() {
        logger = (Logger) LoggerFactory.getLogger(StdioServerTransport.class);
        before = logger.getLevel();
        logger.setLevel(Level.DEBUG);
        lines.start();
        logger.addAppender(lines);
    }

    @AfterEach
    void stop() {
        logger.detachAppender(lines);
        logger.setLevel(before);
    }

    /**
     * The lines logged so far. The transport logs from its own reader thread while the test reads; the appender adds
     * each line holding its own lock, so a copy taken under that lock is whole.
     */
    private List<ILoggingEvent> seen() {
        synchronized (lines) {
            return new ArrayList<>(lines.list);
        }
    }

    @Test
    @DisplayName("an opening with a token, a call with inputs and a broken line: no value, token part or line in the log")
    void noValues() throws Exception {
        String messages = String.join("\n",
                "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-03-26\","
                        + "\"capabilities\":{},\"clientInfo\":{\"name\":\"agent\",\"version\":\"1\"},\"token\":\""
                        + TOKEN + "\"}}",
                "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"lookup\","
                        + "\"arguments\":{\"account\":\"" + INPUT + "\"}}}",
                "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"arguments\":{\"a\":\""
                        + INPUT + "\"", // cut short: can't be read
                "") + "\n";
        SessionManager sessions = mock(SessionManager.class);
        ClientSession session = mock(ClientSession.class);
        when(sessions.getCurrentSession()).thenReturn(session);
        when(session.getSessionId()).thenReturn("s-1");
        StdioServerTransport transport = new StdioServerTransport(
                new ByteArrayInputStream(messages.getBytes(StandardCharsets.UTF_8)), new ByteArrayOutputStream(),
                sessions, mock(GatewayAuditService.class));
        transport.connect(m -> Mono.empty()).subscribe();
        long until = System.currentTimeMillis() + 5_000;
        while (System.currentTimeMillis() < until && seen().stream()
                .noneMatch(e -> e.getFormattedMessage().contains("cleaned up after pipe close"))) {
            Thread.sleep(20);
        }
        String all = seen().stream().map(e -> e.getFormattedMessage()
                        + (e.getThrowableProxy() == null ? "" : " " + e.getThrowableProxy().getMessage()))
                .collect(Collectors.joining("\n"));
        assertThat(all).contains("cleaned up after pipe close").contains("Request tools/call (id 2)")
                .contains("Failed to process a message (");
        assertThat(all).doesNotContain(INPUT).doesNotContain(TOKEN.substring(0, 4))
                .doesNotContain(TOKEN.substring(TOKEN.length() - 4)).doesNotContain("arguments");
    }
}
