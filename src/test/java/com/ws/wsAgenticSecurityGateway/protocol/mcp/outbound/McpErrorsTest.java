package com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class McpErrorsTest {

    @Test
    @DisplayName("a failure's reason is the server's own reply, not the client's generic wrapper")
    void reasonIsTheInnermostMessage() {
        Exception reply = new IllegalStateException("HTTP 401: {\"error\": \"Invalid API key\"}");
        Exception wrapped = new RuntimeException("Client failed to initialize by explicit API call",
                new RuntimeException(reply));
        assertThat(McpErrors.reason(wrapped)).isEqualTo("HTTP 401: {\"error\": \"Invalid API key\"}");
    }

    @Test
    @DisplayName("a cause with no message keeps the nearest message above it, and nothing at all names the error")
    void reasonWithoutMessages() {
        Exception refused = new RuntimeException("Connection refused", new java.net.ConnectException());
        assertThat(McpErrors.reason(refused)).isEqualTo("Connection refused");
        assertThat(McpErrors.reason(new IllegalStateException())).isEqualTo("IllegalStateException");
        assertThat(McpErrors.reason(null)).isEqualTo("Unknown error");
    }
}
