package com.ws.wsAgenticSecurityGateway.protocol.mcp.transport;

import com.fasterxml.jackson.core.exc.StreamConstraintsException;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.modelcontextprotocol.spec.McpSchema;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Both MCP doors decide on a request as the MCP library behind them reads it: the library's own reading of the very
 * text the library is handed, with a mapper set up as the library's (M1). Found by the M1 review: the doors read a
 * body's bytes and the library reads its text, and Jackson counts a field name's bytes in one and its characters in
 * the other. A list with a name of 30,000 "é" (60,000 bytes) was unreadable to the doors, so it passed them as no
 * method at all, and the library read it as a tools/list and answered with the whole catalogue.
 */
class McpRequestReadingTest {

    private final ObjectMapper base = new ObjectMapper();
    private final ObjectMapper library = McpRequestReading.libraryMapper(base);

    @Test
    @DisplayName("a field name too long to read as bytes but not as text is read as the library reads it")
    void aLongNameReadsAsTheLibraryReadsIt() throws Exception {
        String text = McpLibraryStandIn.LONG_NAME_LIST;
        assertThatThrownBy(() -> base.readTree(text.getBytes(StandardCharsets.UTF_8)))
                .as("the doors' reading before this fix").isInstanceOf(StreamConstraintsException.class);

        McpRequestReading reading = McpRequestReading.of(library, text);

        assertThat(reading).isNotNull();
        assertThat(reading.method()).isEqualTo("tools/list");
        assertThat(reading.requestId()).isEqualTo("7");
        assertThat(reading.requestIdRaw()).isEqualTo("7");
        assertThat(((McpSchema.JSONRPCRequest) McpSchema.deserializeJsonRpcMessage(library, text)).method())
                .as("the library's reading").isEqualTo("tools/list");
    }

    @Test
    @DisplayName("the doors can read a request exactly when the library can, and see the library's method: lists, "
            + "notifications, answers, a repeated or missing method, trailing text, a byte-order mark, names too long "
            + "for either reading, and bodies that aren't one message")
    void readableExactlyWhenTheLibraryCanRead() {
        List<String> bodies = List.of(
                "", " ", "null", "7", "\"tools/list\"", "{", "[]",
                "[{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/list\"}]",
                "{\"jsonrpc\":\"2.0\"}",
                "{\"no\":\"method\"}",
                "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":{\"name\":\"tools/list\"}}",
                "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":null}",
                "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"method\":\"tools/list\"}",
                "{\"jsonrpc\":\"2.0\",\"method\":\"tools/call\",\"params\":{\"name\":\"beta\"}}",
                "{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{}}",
                "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/list\"} {\"id\":8,\"method\":\"tools/call\"}",
                "﻿{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/list\"}",
                "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/list\",\"params\":{\"" + "e".repeat(50_001)
                        + "\":0}}",
                McpLibraryStandIn.LONG_NAME_LIST,
                McpLibraryStandIn.LONG_NAME_CALL);
        int readable = 0;
        for (String text : bodies) {
            String shown = text.length() > 90 ? text.substring(0, 90) + "..." : text;
            McpSchema.JSONRPCMessage libraryReads;
            try {
                libraryReads = McpSchema.deserializeJsonRpcMessage(library, text);
            } catch (Exception e) {
                libraryReads = null;
            }

            McpRequestReading reading = McpRequestReading.of(library, text);

            if (libraryReads == null) {
                assertThat(reading).as(shown).isNull();
                continue;
            }
            readable++;
            assertThat(reading).as(shown).isNotNull();
            String method = libraryReads instanceof McpSchema.JSONRPCRequest r ? r.method()
                    : libraryReads instanceof McpSchema.JSONRPCNotification n ? n.method() : null;
            assertThat(reading.method()).as(shown).isEqualTo(method != null ? method : "");
            McpRequestReading.Kind kind = libraryReads instanceof McpSchema.JSONRPCRequest
                    ? McpRequestReading.Kind.REQUEST
                    : libraryReads instanceof McpSchema.JSONRPCNotification ? McpRequestReading.Kind.NOTIFICATION
                    : McpRequestReading.Kind.ANSWER;
            assertThat(reading.kind()).as(shown).isEqualTo(kind);
        }
        assertThat(readable).as("some of them are readable, so both sides of the rule are tested").isBetween(4, 10);
    }

    @Test
    @DisplayName("a notification named like a request is not that request, as the library doesn't run it as one "
            + "(found by the M1 re-review)")
    void aNotificationIsNotTheRequestItIsNamedFor() {
        McpRequestReading notification = McpRequestReading.of(library,
                "{\"jsonrpc\":\"2.0\",\"method\":\"initialize\",\"params\":{}}");
        McpRequestReading request = McpRequestReading.of(library,
                "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}");
        McpRequestReading answer = McpRequestReading.of(library, "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}");

        assertThat(notification.method()).isEqualTo("initialize");
        assertThat(notification.kind()).isEqualTo(McpRequestReading.Kind.NOTIFICATION);
        assertThat(notification.isRequest()).isFalse();
        assertThat(notification.isRequestFor("initialize")).isFalse();
        assertThat(request.kind()).isEqualTo(McpRequestReading.Kind.REQUEST);
        assertThat(request.isRequestFor("initialize")).isTrue();
        assertThat(request.isRequestFor("tools/list")).isFalse();
        assertThat(answer.kind()).isEqualTo(McpRequestReading.Kind.ANSWER);
        assertThat(answer.isRequest()).isFalse();
        assertThat(answer.method()).isEmpty();
    }

    @Test
    @DisplayName("the library's mapper is the application's, accepting fields it doesn't know, as the transports need")
    void libraryMapperAcceptsUnknownFields() {
        assertThat(library).isNotSameAs(base);
        assertThat(library.isEnabled(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)).isFalse();
        assertThat(base.isEnabled(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)).as("left as it was").isTrue();
    }
}
