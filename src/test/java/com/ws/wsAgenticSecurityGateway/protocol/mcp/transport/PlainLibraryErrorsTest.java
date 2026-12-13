package com.ws.wsAgenticSecurityGateway.protocol.mcp.transport;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.modelcontextprotocol.spec.McpError;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletResponse;

import java.io.PrintWriter;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The MCP library's own error replies go out in plain words (M1 re-review). Found by the re-review: for a request the
 * library reads but won't handle, it wrote its internal error object out whole as the reply, 22 KB with its stack
 * trace, naming the gateway's own classes. The library's status is kept; its words go to the log only.
 */
class PlainLibraryErrorsTest {

    private final ObjectMapper json = new ObjectMapper();

    /** What the library writes for an error (both transports, 0.12.1: its responseError). */
    private void libraryRefuses(HttpServletResponse response, int status, String message) throws Exception {
        response.setContentType("application/json");
        response.setCharacterEncoding("UTF-8");
        response.setStatus(status);
        String body = json.writeValueAsString(new McpError(message));
        PrintWriter writer = response.getWriter();
        writer.write(body);
        writer.flush();
    }

    private JsonNode answered(int status, String message, String requestIdRaw, MockHttpServletResponse response)
            throws Exception {
        PlainLibraryErrors plain = new PlainLibraryErrors(response);
        libraryRefuses(plain, status, message);
        plain.finish("Session", requestIdRaw);
        return json.readTree(response.getContentAsString());
    }

    @Test
    @DisplayName("what the library writes for an error is its exception with its stack trace: that is what's replaced")
    void theLibrarysErrorBodyCarriesItsStackTrace() throws Exception {
        String body = json.writeValueAsString(new McpError("Session not found: s-9"));
        assertThat(body).contains("stackTrace").contains("PlainLibraryErrorsTest");
    }

    @Test
    @DisplayName("a library error goes out as a plain JSON-RPC error, with the library's status and the request's id, "
            + "and nothing of the library's error object")
    void aLibraryErrorGoesOutInPlainWords() throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();

        JsonNode body = answered(400, "text/event-stream required in Accept header", "7", response);

        assertThat(response.getStatus()).isEqualTo(400);
        assertThat(body.path("jsonrpc").asText()).isEqualTo("2.0");
        assertThat(body.path("error").path("code").asInt()).isEqualTo(-32600);
        assertThat(body.path("error").path("message").asText()).isEqualTo(PlainLibraryErrors.ACCEPT);
        assertThat(body.path("id").asInt()).isEqualTo(7);
        assertThat(response.getContentAsString()).doesNotContain("stackTrace").doesNotContain("com.ws")
                .doesNotContain("io.modelcontextprotocol").doesNotContain("Exception");
        assertThat(response.getContentType()).startsWith("application/json");
    }

    @Test
    @DisplayName("each kind of library error has its own plain words; a message the library phrases differently falls "
            + "back to the words for its status")
    void eachKindHasItsOwnWords() throws Exception {
        assertThat(answered(404, "Session not found: s-9", null, new MockHttpServletResponse()).path("error")
                .path("message").asText()).isEqualTo(PlainLibraryErrors.SESSION_ENDED);
        assertThat(answered(400, "Session ID required in mcp-session-id header", null, new MockHttpServletResponse())
                .path("error").path("message").asText()).isEqualTo(PlainLibraryErrors.SESSION_HEADER);
        assertThat(answered(400, "The server accepts either requests or notifications", "7",
                new MockHttpServletResponse()).path("error").path("message").asText())
                .isEqualTo(PlainLibraryErrors.NOT_A_REQUEST);
        assertThat(answered(400, "Invalid message format: something new", "7", new MockHttpServletResponse())
                .path("error").path("message").asText()).isEqualTo(PlainLibraryErrors.NOT_HANDLED);
        JsonNode failed = answered(500, "Error processing message: java.lang.NullPointerException", "7",
                new MockHttpServletResponse());
        assertThat(failed.path("error").path("code").asInt()).isEqualTo(-32603);
        assertThat(failed.path("error").path("message").asText()).isEqualTo(PlainLibraryErrors.FAILED);
        assertThat(failed.path("id").asInt()).isEqualTo(7);
        JsonNode notOffered = answered(500, "Failed to handle request: Missing handler for request type: foo/bar", "7",
                new MockHttpServletResponse());
        assertThat(notOffered.path("error").path("code").asInt()).isEqualTo(-32601);
        assertThat(notOffered.path("error").path("message").asText()).isEqualTo(PlainLibraryErrors.NOT_OFFERED);

        MockHttpServletResponse noId = new MockHttpServletResponse();
        assertThat(answered(404, "Session not found: s-9", "null", noId).path("id").isNull()).isTrue();
        assertThat(noId.getStatus()).isEqualTo(404);
    }

    @Test
    @DisplayName("a normal answer and an event stream go out exactly as the library writes them")
    void otherRepliesGoOutAsWritten() throws Exception {
        MockHttpServletResponse answer = new MockHttpServletResponse();
        PlainLibraryErrors plain = new PlainLibraryErrors(answer);
        plain.setContentType("application/json");
        plain.setStatus(200);
        plain.getWriter().write("{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{}}");
        plain.getWriter().flush();
        plain.finish("Session", "7");
        assertThat(answer.getContentAsString()).isEqualTo("{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{}}");

        MockHttpServletResponse stream = new MockHttpServletResponse();
        PlainLibraryErrors streamed = new PlainLibraryErrors(stream);
        streamed.setContentType("text/event-stream");
        streamed.getWriter().write("id:1\ndata:{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{}}\n\n");
        streamed.getWriter().flush();
        streamed.finish("Session", "7");
        assertThat(stream.getContentAsString())
                .isEqualTo("id:1\ndata:{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{}}\n\n");

        MockHttpServletResponse accepted = new MockHttpServletResponse();
        PlainLibraryErrors notified = new PlainLibraryErrors(accepted);
        notified.setStatus(202);
        notified.finish("Session", "null");
        assertThat(accepted.getStatus()).isEqualTo(202);
        assertThat(accepted.getContentAsString()).isEmpty();
    }

    @Test
    @DisplayName("an error the library leaves to the server's own error page, and an error status with no body, are "
            + "left as they are")
    void errorPagesAndEmptyErrorsAreLeftAlone() throws Exception {
        MockHttpServletResponse page = new MockHttpServletResponse();
        PlainLibraryErrors plain = new PlainLibraryErrors(page);
        plain.sendError(404);
        plain.finish("Stateless", "7");
        assertThat(page.getStatus()).isEqualTo(404);
        assertThat(page.getContentAsString()).isEmpty();

        MockHttpServletResponse empty = new MockHttpServletResponse();
        PlainLibraryErrors none = new PlainLibraryErrors(empty);
        none.setStatus(500);
        none.finish("Session", "7");
        assertThat(empty.getStatus()).isEqualTo(500);
        assertThat(empty.getContentAsString()).isEmpty();
    }
}
