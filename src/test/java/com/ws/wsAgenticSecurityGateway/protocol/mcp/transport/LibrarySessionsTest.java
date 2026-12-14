package com.ws.wsAgenticSecurityGateway.protocol.mcp.transport;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.modelcontextprotocol.server.McpServer;
import io.modelcontextprotocol.server.McpSyncServer;
import io.modelcontextprotocol.server.transport.HttpServletStreamableServerTransportProvider;
import io.modelcontextprotocol.spec.McpSchema;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.nio.charset.StandardCharsets;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The gateway ends the MCP library's own copy of a session it lets go (engine plan section 19, Step 49; features doc,
 * "A forgotten session stays in the tool library"). Run against the real library (0.12.1) behind the session door: a
 * session opened through it, with its event stream open, is dropped from the library, its stream is closed, and the
 * library answers anything more on it as unknown (404), as after the client's own end.
 */
class LibrarySessionsTest {

    private HttpServletStreamableServerTransportProvider library;
    private McpSyncServer server;
    private LibrarySessions sessions;

    @BeforeEach
    void setUp() {
        library = HttpServletStreamableServerTransportProvider.builder()
                .objectMapper(McpRequestReading.libraryMapper(new ObjectMapper()))
                .mcpEndpoint("/mcp")
                .build();
        server = McpServer.sync(library)
                .serverInfo("gateway", "1")
                .capabilities(McpSchema.ServerCapabilities.builder().tools(true).build())
                .build();
        sessions = new LibrarySessions(library);
    }

    @AfterEach
    void tearDown() {
        server.close();
    }

    private static MockHttpServletRequest post(String body, String session) {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/mcp");
        request.setContentType("application/json");
        request.addHeader("Accept", "application/json, text/event-stream");
        request.setAsyncSupported(true); // the library answers a request on a session down an event stream
        if (session != null) {
            request.addHeader("mcp-session-id", session);
        }
        request.setContent(body.getBytes(StandardCharsets.UTF_8));
        return request;
    }

    private String open() throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();
        library.service(post("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{"
                + "\"protocolVersion\":\"2025-03-26\",\"capabilities\":{},"
                + "\"clientInfo\":{\"name\":\"agent\",\"version\":\"1\"}}}", null), response);
        assertThat(response.getStatus()).isEqualTo(200);
        String id = response.getHeader("mcp-session-id");
        assertThat(id).isNotBlank();
        return id;
    }

    private MockHttpServletRequest openStream(String session) throws Exception {
        MockHttpServletRequest stream = new MockHttpServletRequest("GET", "/mcp");
        stream.addHeader("Accept", "text/event-stream");
        stream.addHeader("mcp-session-id", session);
        stream.setAsyncSupported(true);
        library.service(stream, new MockHttpServletResponse());
        assertThat(stream.isAsyncStarted()).as("the session's event stream is open").isTrue();
        return stream;
    }

    @Test
    @DisplayName("ending a session drops the library's copy, closes its event stream, and the library then answers "
            + "it as unknown (404)")
    void endingASessionEndsItInTheLibrary() throws Exception {
        String id = open();
        String other = open();
        MockHttpServletRequest stream = openStream(id);
        assertThat(sessions.count()).isEqualTo(2);
        assertThat(sessions.has(id)).isTrue();

        assertThat(sessions.end(id)).isTrue();

        assertThat(sessions.count()).as("only that session").isEqualTo(1);
        assertThat(sessions.has(id)).as("the door's check sees it gone (Step 50)").isFalse();
        assertThat(sessions.has(other)).isTrue();
        long until = System.currentTimeMillis() + 2000;
        while (stream.isAsyncStarted() && System.currentTimeMillis() < until) {
            Thread.sleep(10);
        }
        assertThat(stream.isAsyncStarted()).as("its event stream was closed, so the client's stream ends").isFalse();
        MockHttpServletResponse after = new MockHttpServletResponse();
        library.service(post("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{}}", id), after);
        assertThat(after.getStatus()).as("the library no longer knows it").isEqualTo(404);
        MockHttpServletResponse stillThere = new MockHttpServletResponse();
        library.service(post("{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/list\",\"params\":{}}", other),
                stillThere);
        assertThat(stillThere.getStatus()).as("the other session goes on").isEqualTo(200);
    }

    @Test
    @DisplayName("a session the library doesn't hold (ended by its client, or unknown) is left alone")
    void anUnknownSessionIsLeftAlone() throws Exception {
        String id = open();
        MockHttpServletResponse ended = new MockHttpServletResponse();
        MockHttpServletRequest delete = new MockHttpServletRequest("DELETE", "/mcp");
        delete.addHeader("mcp-session-id", id);
        library.service(delete, ended);
        assertThat(ended.getStatus()).isEqualTo(200);

        assertThat(sessions.has(id)).as("a session its client ended is gone from the library").isFalse();
        assertThat(sessions.has(null)).isFalse();
        assertThat(sessions.end(id)).isFalse();
        assertThat(sessions.end("never-opened")).isFalse();
        assertThat(sessions.end(null)).isFalse();
        assertThat(sessions.count()).isZero();
    }

    @Test
    @DisplayName("without the library's session list, the gateway doesn't start")
    void failsFastWithoutTheLibrarysSessions() {
        assertThatThrownBy(() -> new LibrarySessions(null))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("can't reach the MCP library's sessions");
    }
}
