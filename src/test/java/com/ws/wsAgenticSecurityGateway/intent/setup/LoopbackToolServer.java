package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;

/**
 * A tool server on the loopback address for tests (engine M2, design Stage 7), speaking just enough of MCP over plain
 * HTTP: initialize, the initialized notice, tools/list and tools/call. It lists the three check tools the demo tools
 * server lists with its output check on, all declaring one output shape: one answers to it, one answers with the
 * wrong type, and one leaves the structured answer out. Built on the JDK's own HTTP server: no new dependency.
 */
final class LoopbackToolServer implements AutoCloseable {

    static final String CONFORMING = "check_output_conforming";
    static final String WRONG = "check_output_wrong";
    static final String MISSING = "check_output_missing";

    private static final ObjectMapper JSON = new ObjectMapper();

    private final HttpServer server;

    private LoopbackToolServer(HttpServer server) {
        this.server = server;
    }

    static LoopbackToolServer start() throws IOException {
        HttpServer http = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        http.createContext("/mcp", LoopbackToolServer::handle);
        http.start();
        return new LoopbackToolServer(http);
    }

    String url() {
        return "http://127.0.0.1:" + server.getAddress().getPort() + "/mcp";
    }

    @Override
    public void close() {
        server.stop(0);
    }

    /** The output shape all three tools declare. */
    static ObjectNode outputShape() {
        ObjectNode shape = JSON.createObjectNode().put("type", "object");
        shape.putObject("properties").putObject("echo").put("type", "string");
        shape.putArray("required").add("echo");
        shape.put("additionalProperties", false);
        return shape;
    }

    private static void handle(HttpExchange ex) throws IOException {
        try {
            if (!"POST".equals(ex.getRequestMethod())) {
                ex.sendResponseHeaders(405, -1);
                return;
            }
            JsonNode message;
            try (InputStream in = ex.getRequestBody()) {
                message = JSON.readTree(in);
            }
            if (message == null || !message.has("id")) {
                ex.sendResponseHeaders(202, -1); // a notice: nothing to answer
                return;
            }
            ObjectNode reply = JSON.createObjectNode().put("jsonrpc", "2.0");
            reply.set("id", message.get("id"));
            String method = message.path("method").asText();
            switch (method) {
                case "initialize" -> {
                    ObjectNode result = reply.putObject("result");
                    result.put("protocolVersion", message.path("params").path("protocolVersion").asText("2025-03-26"));
                    result.putObject("capabilities").putObject("tools");
                    result.putObject("serverInfo").put("name", "loopback-checks").put("version", "1.0");
                    ex.getResponseHeaders().add("mcp-session-id", "loopback-1");
                }
                case "tools/list" -> {
                    ArrayNode tools = reply.putObject("result").putArray("tools");
                    for (String name : new String[]{CONFORMING, WRONG, MISSING}) {
                        ObjectNode t = tools.addObject().put("name", name).put("description", "A result check.");
                        ObjectNode in = t.putObject("inputSchema").put("type", "object");
                        in.putObject("properties").putObject("text").put("type", "string");
                        in.putArray("required").add("text");
                        t.set("outputSchema", outputShape());
                    }
                }
                case "tools/call" -> {
                    String name = message.path("params").path("name").asText();
                    String text = message.path("params").path("arguments").path("text").asText("");
                    ObjectNode result = reply.putObject("result");
                    ObjectNode echo = JSON.createObjectNode().put("echo", text);
                    ObjectNode wrong = JSON.createObjectNode().put("echo", 5);
                    JsonNode answer = WRONG.equals(name) ? wrong : echo;
                    result.putArray("content").addObject().put("type", "text").put("text", answer.toString());
                    if (!MISSING.equals(name)) {
                        result.set("structuredContent", answer);
                    }
                    result.put("isError", false);
                }
                case "ping" -> reply.putObject("result");
                default -> reply.putObject("error").put("code", -32601).put("message", "Method not found");
            }
            byte[] body = JSON.writeValueAsBytes(reply);
            ex.getResponseHeaders().add("Content-Type", "application/json");
            ex.sendResponseHeaders(200, body.length);
            try (OutputStream out = ex.getResponseBody()) {
                out.write(body);
            }
        } finally {
            ex.close();
        }
    }
}
