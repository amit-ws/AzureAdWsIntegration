package com.ws.wsAgenticSecurityGateway.protocol.mcp.transport;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The doors (both MCP doors' filters) check a request's body exactly as the MCP library behind them reads it, so a
 * request can't read one way to a door's check and another way to the library (M1).
 */
class CachedBodyHttpServletRequestTest {

    private final ObjectMapper json = new ObjectMapper();

    private static byte[] bytes(Object... parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (Object part : parts) {
            if (part instanceof String s) {
                out.writeBytes(s.getBytes(StandardCharsets.UTF_8));
            } else {
                for (int b : (int[]) part) {
                    out.write(b);
                }
            }
        }
        return out.toByteArray();
    }

    /** The request as it reaches the door; read as UTF-8, as the library read it through the door before (M0b). */
    private static MockHttpServletRequest arriving(byte[] body) {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/mcp");
        request.setContentType("application/json");
        request.setCharacterEncoding("UTF-8");
        request.setContent(body);
        return request;
    }

    private static final List<byte[]> BODIES = List.of(
            bytes("{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/li\nst\"}"),
            bytes("{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/li\r\nst\"}"),
            bytes("{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/li\rst\"}\r"),
            bytes("\n\r\n{\"id\":1\n2,\r\r\"method\":\"tools/list\"}\n\n"),
            bytes(new int[] {0xEF, 0xBB, 0xBF}, "{\"method\":\"tools/list\",\"id\":7}"),
            bytes("{\"method\":\"tools/list\",\"x\":\"", new int[] {0xC3, 0x28, 0xFF, 0xED, 0xA0, 0x80}, "\"}"),
            bytes("{\"method\":\"tools/list\",\"x\":\"é中😀\"}"),
            bytes(""),
            bytes("\n"));

    @Test
    @DisplayName("the doors read exactly the text the library reads, and the library reads what it read before: line "
            + "breaks of every kind, a byte-order mark, bytes that aren't UTF-8, an empty body")
    void doorsReadWhatTheLibraryReads() throws Exception {
        for (byte[] body : BODIES) {
            HttpMcpAuditFilter.CachedBodyHttpServletRequest wrapped =
                    new HttpMcpAuditFilter.CachedBodyHttpServletRequest(arriving(body));
            String doors = wrapped.getText();

            assertThat(new String(wrapped.getCachedBody(), StandardCharsets.UTF_8)).as(doors).isEqualTo(doors);
            assertThat(McpLibraryStandIn.read(wrapped)).as(doors).isEqualTo(doors);
            assertThat(McpLibraryStandIn.read(arriving(body))).as(doors).isEqualTo(doors);
            assertThat(McpLibraryStandIn.read(wrapped)).as("read twice").isEqualTo(doors);
        }
    }

    @Test
    @DisplayName("a valid request reads as it did, line breaks between its parts and an escaped one in a string kept")
    void validRequestReadsAsItDid() throws Exception {
        String pretty = "{\n  \"jsonrpc\": \"2.0\",\r\n  \"id\": 7,\r  \"method\": \"tools/call\",\n"
                + "  \"params\": {\"name\": \"beta\", \"text\": \"two\\nlines\"}\n}\n";

        HttpMcpAuditFilter.CachedBodyHttpServletRequest wrapped =
                new HttpMcpAuditFilter.CachedBodyHttpServletRequest(arriving(pretty.getBytes(StandardCharsets.UTF_8)));

        assertThat(json.readTree(wrapped.getCachedBody())).isEqualTo(json.readTree(pretty));
        assertThat(json.readTree(wrapped.getCachedBody()).path("params").path("text").asText()).isEqualTo("two\nlines");
    }

    @Test
    @DisplayName("the request reports the length of the body it serves")
    void lengthIsTheServedLength() throws Exception {
        HttpMcpAuditFilter.CachedBodyHttpServletRequest wrapped = new HttpMcpAuditFilter.CachedBodyHttpServletRequest(
                arriving("{\"id\":\n7}\r\n".getBytes(StandardCharsets.UTF_8)));

        assertThat(wrapped.getInputStream().readAllBytes()).isEqualTo("{\"id\":7}".getBytes(StandardCharsets.UTF_8));
        assertThat(wrapped.getContentLength()).isEqualTo(8);
        assertThat(wrapped.getContentLengthLong()).isEqualTo(8L);
    }
}
