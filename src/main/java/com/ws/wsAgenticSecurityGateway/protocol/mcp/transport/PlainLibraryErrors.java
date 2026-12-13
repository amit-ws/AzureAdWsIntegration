package com.ws.wsAgenticSecurityGateway.protocol.mcp.transport;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode;
import jakarta.servlet.ServletOutputStream;
import jakarta.servlet.WriteListener;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpServletResponseWrapper;
import lombok.extern.slf4j.Slf4j;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.util.Locale;

/**
 * The MCP library's own error replies, in plain words (M1 re-review). When the library behind a door won't handle a
 * request (a session it doesn't have, a missing header, a message it can read but won't take), it writes its internal
 * error object out whole as the reply: the exception, its causes and its stack trace, naming the gateway's own
 * classes. A door hands the library this wrapper instead of its reply: once the library sets an error status, what it
 * writes is held back, and {@link #finish} sends a JSON-RPC error in plain words in its place, with the library's
 * status. What the library said goes to the gateway's log only. Every other reply, event streams included, goes out
 * as the library writes it.
 */
@Slf4j
final class PlainLibraryErrors extends HttpServletResponseWrapper {

    /** The door's own words for a session that is over (as for an ended session's requests); MCP clients reconnect. */
    static final String SESSION_ENDED = "This session has ended. Please reconnect the AI agent.";
    static final String ACCEPT = "The request's Accept header must allow both application/json and "
            + "text/event-stream.";
    static final String SESSION_HEADER = "This request needs the Mcp-Session-Id header its session was given.";
    static final String NOT_A_REQUEST = "This door takes requests and notifications only.";
    static final String NOT_HANDLED = "This request couldn't be handled as sent.";
    static final String NOT_OFFERED = "This door doesn't offer the method this request names.";
    static final String FAILED = "The gateway couldn't handle this request. Please try again.";
    /** The code the door's own refusal of an ended session carries. */
    static final int ENDED_CODE = -32001;

    private static final ObjectMapper READER = new ObjectMapper();

    private final HttpServletResponse original;
    /** What the library writes once it has set an error status; {@code null} until then. */
    private ByteArrayOutputStream heldBack;
    private PrintWriter heldWriter;
    private ServletOutputStream heldStream;

    PlainLibraryErrors(HttpServletResponse response) {
        super(response);
        this.original = response;
    }

    @Override
    public void setStatus(int status) {
        super.setStatus(status);
        if (status >= 400 && heldBack == null && !original.isCommitted()) {
            heldBack = new ByteArrayOutputStream();
        }
    }

    @Override
    public PrintWriter getWriter() throws IOException {
        if (heldBack == null) {
            return super.getWriter();
        }
        if (heldWriter == null) {
            heldWriter = new PrintWriter(new OutputStreamWriter(heldBack, StandardCharsets.UTF_8));
        }
        return heldWriter;
    }

    @Override
    public ServletOutputStream getOutputStream() throws IOException {
        if (heldBack == null) {
            return super.getOutputStream();
        }
        if (heldStream == null) {
            heldStream = new ServletOutputStream() {
                @Override
                public void write(int b) {
                    heldBack.write(b);
                }

                @Override
                public boolean isReady() {
                    return true;
                }

                @Override
                public void setWriteListener(WriteListener listener) {
                }
            };
        }
        return heldStream;
    }

    @Override
    public void flushBuffer() throws IOException {
        if (heldBack == null) {
            super.flushBuffer();
        }
    }

    @Override
    public void setContentLength(int length) {
        if (heldBack == null) {
            super.setContentLength(length);
        }
    }

    @Override
    public void setContentLengthLong(long length) {
        if (heldBack == null) {
            super.setContentLengthLong(length);
        }
    }

    /**
     * Once the library has answered: when it wrote an error body, a JSON-RPC error in plain words goes out in its
     * place, with the library's status; otherwise nothing changes.
     *
     * @param door         which door, for the log
     * @param requestIdRaw the request's id as written back in an answer; {@code null} or "null" when it has none
     */
    void finish(String door, String requestIdRaw) {
        if (heldBack == null) {
            return;
        }
        if (heldWriter != null) {
            heldWriter.flush();
        }
        if (heldBack.size() == 0) {
            return;
        }
        int status = getStatus();
        String said = librarySaid(heldBack.toByteArray());
        log.warn("{} door: the MCP library refused a request (HTTP {}): {}", door, status, said);
        Plain plain = plainWords(status, said);
        String body = "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":" + plain.code() + ",\"message\":\"" + plain.message()
                + "\"},\"id\":" + (requestIdRaw != null ? requestIdRaw : "null") + "}";
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        try {
            original.resetBuffer();
            original.setContentType("application/json");
            original.setCharacterEncoding("UTF-8");
            original.setContentLength(bytes.length);
            try {
                original.getOutputStream().write(bytes);
                original.getOutputStream().flush();
            } catch (IllegalStateException writerInUse) {
                original.getWriter().write(body);
                original.getWriter().flush();
            }
        } catch (IOException | IllegalStateException e) {
            log.error("{} door: couldn't send the plain error in place of the library's ({})", door,
                    e.getClass().getSimpleName());
        }
    }

    /** The code and words a library error goes out with. */
    record Plain(int code, String message) {}

    /**
     * The plain words for what the library said. The library's message only picks the words, it's never sent: a
     * message it may phrase differently in another version falls back to the words for its status.
     */
    static Plain plainWords(int status, String said) {
        if (status == HttpServletResponse.SC_NOT_FOUND) {
            return new Plain(ENDED_CODE, SESSION_ENDED);
        }
        String s = said != null ? said.toLowerCase(Locale.ROOT) : "";
        if (s.contains("accept header")) {
            return new Plain(GatewayErrorCode.INVALID_REQUEST.getCode(), ACCEPT);
        }
        if (s.contains("session id required")) {
            return new Plain(GatewayErrorCode.INVALID_REQUEST.getCode(), SESSION_HEADER);
        }
        if (s.contains("accepts either requests or notifications")) {
            return new Plain(GatewayErrorCode.INVALID_REQUEST.getCode(), NOT_A_REQUEST);
        }
        if (s.contains("missing handler for request type")) {
            // The stateless library answers a method it has no handler for with HTTP 500; retrying can't help.
            return new Plain(GatewayErrorCode.METHOD_NOT_FOUND.getCode(), NOT_OFFERED);
        }
        if (status >= 500) {
            return new Plain(GatewayErrorCode.INTERNAL_ERROR.getCode(), FAILED);
        }
        return new Plain(GatewayErrorCode.INVALID_REQUEST.getCode(), NOT_HANDLED);
    }

    /** The library's own message, for the log and to pick the words: its error object's message, else the start. */
    static String librarySaid(byte[] body) {
        String text = new String(body, StandardCharsets.UTF_8);
        try {
            JsonNode tree = READER.readTree(text);
            JsonNode message = tree != null ? tree.get("message") : null;
            if (message != null && message.isTextual()) {
                text = message.asText();
            }
        } catch (IOException notJson) {
            // the start of the text, below
        }
        return text.length() > 300 ? text.substring(0, 300) + "..." : text;
    }
}
