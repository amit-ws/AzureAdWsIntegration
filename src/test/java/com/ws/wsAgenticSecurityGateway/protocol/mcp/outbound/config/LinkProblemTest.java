package com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.net.ConnectException;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.util.concurrent.TimeoutException;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * What went wrong with a tool server's connection, in plain words, and whether trying again can help (engine plan
 * section 19, Step 50). The cause chain is read as the network reported it, then as the server answered.
 */
class LinkProblemTest {

    private static RuntimeException wrapped(Throwable cause) {
        return new RuntimeException("Failed to connect to MCP server 'broker'", new RuntimeException(cause));
    }

    @Test
    @DisplayName("network failures are read from the cause chain, whatever wraps them")
    void networkFailures() {
        assertThat(LinkProblem.of(wrapped(new ConnectException("Connection refused")))).isEqualTo(LinkProblem.UNREACHABLE);
        assertThat(LinkProblem.of(wrapped(new UnknownHostException("tools.example")))).isEqualTo(LinkProblem.ADDRESS_NOT_FOUND);
        assertThat(LinkProblem.of(wrapped(new SocketTimeoutException("Read timed out")))).isEqualTo(LinkProblem.TIMED_OUT);
        assertThat(LinkProblem.of(wrapped(new TimeoutException()))).isEqualTo(LinkProblem.TIMED_OUT);
        assertThat(LinkProblem.of(wrapped(new SocketException("Connection reset")))).isEqualTo(LinkProblem.UNREACHABLE);
        assertThat(LinkProblem.of(wrapped(new ToolServerSessionLostException("HTTP 404: gone"))))
                .isEqualTo(LinkProblem.SESSION_ENDED);
        // A connection that couldn't be opened carries its own reading (Step 50 live check).
        assertThat(LinkProblem.of(wrapped(new ToolServerNotReachedException(LinkProblem.TIMED_OUT,
                new SocketTimeoutException("Connect timed out"))))).isEqualTo(LinkProblem.TIMED_OUT);
        assertThat(LinkProblem.of(wrapped(new ToolServerNotReachedException(LinkProblem.ADDRESS_NOT_FOUND,
                new UnknownHostException("tools.example"))))).isEqualTo(LinkProblem.ADDRESS_NOT_FOUND);
    }

    @Test
    @DisplayName("a refused sign-in and invalid settings need an admin; other answers are worth another try")
    void answers() {
        assertThat(LinkProblem.of(wrapped(new RuntimeException("HTTP 401: unauthorized")))).isEqualTo(LinkProblem.SIGN_IN_REFUSED);
        assertThat(LinkProblem.of(wrapped(new RuntimeException("HTTP 403: forbidden")))).isEqualTo(LinkProblem.SIGN_IN_REFUSED);
        assertThat(LinkProblem.of(wrapped(new RuntimeException("HTTP 502: bad gateway")))).isEqualTo(LinkProblem.ERROR_ANSWER);
        assertThat(LinkProblem.of(new ToolServerSettingsInvalidException("Invalid configuration for server 'x': no URL",
                new IllegalArgumentException("no URL")))).isEqualTo(LinkProblem.INVALID_SETTINGS);
        assertThat(LinkProblem.SIGN_IN_REFUSED.worthRetrying()).isFalse();
        assertThat(LinkProblem.INVALID_SETTINGS.worthRetrying()).isFalse();
        assertThat(LinkProblem.ERROR_ANSWER.worthRetrying()).isTrue();
        assertThat(LinkProblem.SESSION_ENDED.worthRetrying()).isTrue();
    }

    @Test
    @DisplayName("a text that merely mentions a status or a timeout deep inside isn't read before a real network error")
    void networkErrorsComeFirst() {
        RuntimeException mixed = new RuntimeException("HTTP 401 seen earlier", new ConnectException("refused"));
        assertThat(LinkProblem.of(mixed)).isEqualTo(LinkProblem.UNREACHABLE);
    }

    @Test
    @DisplayName("anything else is a setup failure, worth another try; every problem has plain words")
    void defaults() {
        assertThat(LinkProblem.of(new IllegalStateException("something odd"))).isEqualTo(LinkProblem.SETUP_FAILED);
        assertThat(LinkProblem.of(null)).isEqualTo(LinkProblem.SETUP_FAILED);
        for (LinkProblem p : LinkProblem.values()) {
            assertThat(p.words()).isNotBlank().doesNotContain("—");
        }
    }
}
