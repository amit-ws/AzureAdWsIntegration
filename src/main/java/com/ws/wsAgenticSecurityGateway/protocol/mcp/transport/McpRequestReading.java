package com.ws.wsAgenticSecurityGateway.protocol.mcp.transport;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.modelcontextprotocol.spec.McpSchema;

/**
 * A request to an MCP door, read the one way the MCP library behind both doors reads it (0.12.1, both transports): the
 * library's own reading ({@link McpSchema#deserializeJsonRpcMessage}) of the very text the library is handed
 * ({@link HttpMcpAuditFilter.CachedBodyHttpServletRequest#getText()}), with a mapper set up as the library's. The doors
 * decide on this reading, so a request can't read one way to their checks and another way to the library (M1).
 *
 * <p>Found by the M1 review: the doors read a body's bytes and the library reads its text, and Jackson counts a field
 * name's bytes in the first and its characters in the second. A list with a name of 30,000 "é" (60,000 bytes) was
 * unreadable to the doors, so it passed them as no method at all, and the library read it as a tools/list and answered
 * with the whole catalogue. A body the library can't read has no reading, and the doors refuse it before it reaches
 * the library, which would refuse it too.
 *
 * <p>The doors see what the library sees in the rest: the message's kind, its method and its id. The kind matters as
 * much as the method (found by the M1 re-review): the library runs a request, hands a notification to a handler if it
 * has one, and opens a session only for an initialize request it accepts. A notification named "initialize" or
 * "tools/list" is not that request, and the doors don't treat it as one: it skipped a session's identity check and
 * was recorded as a list the library never ran.
 *
 * @param json   the request as a tree, read from the same text with the same mapper, for the doors' other reads
 * @param method the library's method: a request's or a notification's; empty for an answer or when it names none
 * @param kind   what the library takes the message for
 */
record McpRequestReading(JsonNode json, String method, Kind kind) {

    /** What the library takes a message for: it acts on each kind differently. */
    enum Kind {
        /** A request: the library runs its method and answers it. */
        REQUEST,
        /** A notification: the library hands it to a handler for its method, if any, and answers with nothing. */
        NOTIFICATION,
        /** An answer to a request of the server's own. */
        ANSWER
    }

    /**
     * The mapper the library is given (both transports) and the doors read with: the application's, accepting fields it
     * doesn't know, since clients send capabilities newer than the library's classes.
     */
    static ObjectMapper libraryMapper(ObjectMapper application) {
        return application.copy().configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);
    }

    /** The request as the library reads {@code text}, or {@code null} when the library can't read it either. */
    static McpRequestReading of(ObjectMapper libraryMapper, String text) {
        McpSchema.JSONRPCMessage message;
        JsonNode json;
        try {
            message = McpSchema.deserializeJsonRpcMessage(libraryMapper, text);
            json = libraryMapper.readTree(text);
        } catch (Exception e) {
            return null;
        }
        String method = message instanceof McpSchema.JSONRPCRequest request ? request.method()
                : message instanceof McpSchema.JSONRPCNotification notification ? notification.method() : null;
        Kind kind = message instanceof McpSchema.JSONRPCRequest ? Kind.REQUEST
                : message instanceof McpSchema.JSONRPCNotification ? Kind.NOTIFICATION : Kind.ANSWER;
        return new McpRequestReading(json, method != null ? method : "", kind);
    }

    /** Whether the library runs this as a request (not a notification or an answer). */
    boolean isRequest() {
        return kind == Kind.REQUEST;
    }

    /** Whether the library runs this as a request for {@code name}: a notification of that name is not one. */
    boolean isRequestFor(String name) {
        return kind == Kind.REQUEST && name.equals(method);
    }

    /** The request's id as text, for records; {@code null} when it has none. */
    String requestId() {
        return json.has("id") ? json.get("id").asText() : null;
    }

    /** The request's id as it's written back in an answer; {@code null} when it has none. */
    String requestIdRaw() {
        return json.has("id") ? json.get("id").toString() : "null";
    }
}
