package com.ws.wsAgenticSecurityGateway.protocol.mcp.transport;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.modelcontextprotocol.spec.McpSchema;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.mock.web.MockFilterChain;

import java.io.BufferedReader;
import java.io.IOException;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Stands in for the MCP library behind the doors (io.modelcontextprotocol 0.12.1, both its transports): it reads a
 * request's body one line at a time, joins the lines with nothing between them, and turns that text into one JSON-RPC
 * message with the library's own reading ({@code McpSchema.deserializeJsonRpcMessage}) and a mapper set up as the
 * gateway sets up the library's. The doors' tests answer through it, so a body the doors and the library would read
 * differently shows up.
 */
final class McpLibraryStandIn {

    /** List requests split over lines: not JSON as they arrive, but a tools/list once the library joins the lines. */
    static final List<String> SPLIT_LISTS = List.of(
            "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/li\nst\",\"params\":{}}",
            "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/li\r\nst\",\"params\":{}}",
            "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/li\rst\",\"params\":{}}",
            "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/list\",\"params\":{\"n\":1\n2}}");

    /**
     * A tools/list with a field name of 30,000 "é": 60,000 bytes, so too long for a reading that counts a name's bytes
     * (more than Jackson's 50,000), but 30,000 characters, so fine for the library, which reads text and counts them.
     */
    static final String LONG_NAME_LIST = "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/list\",\"params\":{\""
            + "é".repeat(30_000) + "\":0}}";

    /** The same long name on a tool call. */
    static final String LONG_NAME_CALL = "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":"
            + "{\"name\":\"beta\",\"" + "é".repeat(30_000) + "\":0}}";

    private McpLibraryStandIn() {
    }

    /** The body as the library reads it (its doPost: getReader, then readLine and append, with nothing between). */
    static String read(HttpServletRequest request) throws IOException {
        BufferedReader reader = request.getReader();
        StringBuilder body = new StringBuilder();
        for (String line = reader.readLine(); line != null; line = reader.readLine()) {
            body.append(line);
        }
        return body.toString();
    }

    /**
     * The library answering: a tools/list with the given tools, anything else it can read with "method not found",
     * and a body it can't read as one message with a parse error (HTTP 400). Counts the requests it's handed.
     */
    static MockFilterChain answeringToolLists(ObjectMapper json, List<String> tools, AtomicInteger served) {
        return new MockFilterChain(new HttpServlet() {
            @Override
            protected void service(HttpServletRequest req, HttpServletResponse res) throws IOException {
                served.incrementAndGet();
                res.setContentType("application/json");
                McpSchema.JSONRPCMessage message;
                try {
                    message = McpSchema.deserializeJsonRpcMessage(
                            json.copy().configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false), read(req));
                } catch (Exception e) {
                    res.setStatus(400);
                    res.getWriter().write("{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32700,"
                            + "\"message\":\"Invalid message format\"}}");
                    return;
                }
                ObjectNode reply = json.createObjectNode().put("jsonrpc", "2.0");
                McpSchema.JSONRPCRequest request = message instanceof McpSchema.JSONRPCRequest r ? r : null;
                reply.set("id", json.valueToTree(request != null ? request.id() : null));
                if (request != null && "tools/list".equals(request.method())) {
                    ArrayNode list = reply.putObject("result").putArray("tools");
                    tools.forEach(name -> list.addObject().put("name", name));
                } else {
                    reply.putObject("error").put("code", -32601).put("message", "Method not found");
                }
                res.getWriter().write(json.writeValueAsString(reply));
            }
        });
    }
}
