package com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config;

import java.net.ConnectException;
import java.net.NoRouteToHostException;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.util.Locale;
import java.util.concurrent.TimeoutException;

/**
 * Why the gateway lost, or couldn't make, its connection to a tool server (engine plan section 19, Step 50), in words an
 * administrator can act on. The raw error can carry a server's address, which can hold a key, so only these words are
 * shown or recorded as the reason; the raw error goes to the debug log, where configured keys are removed.
 */
public enum LinkProblem {

    /** The server answered "session not found" (HTTP 404) for the gateway's session: it restarted or let it expire. */
    SESSION_ENDED("The tool server no longer knew the gateway's session (it may have restarted)", true),
    /** Nothing accepted the connection, or it was cut. */
    UNREACHABLE("The tool server couldn't be reached", true),
    /** The server took the connection but didn't answer in time. */
    TIMED_OUT("The tool server didn't answer in time", true),
    /** The server's host name didn't resolve. */
    ADDRESS_NOT_FOUND("The tool server's address couldn't be found", true),
    /**
     * The server turned the gateway's sign-in down (HTTP 401 or 403). Trying again with the same key can't succeed and
     * can lock the account at the server, so the gateway stops trying until an administrator connects it.
     */
    SIGN_IN_REFUSED("The tool server refused the gateway's sign-in; check its key, then connect it", false),
    /** The server answered with another error status. */
    ERROR_ANSWER("The tool server answered with an error", true),
    /** Anything else while setting the connection up. */
    SETUP_FAILED("The connection to the tool server couldn't be set up", true),
    /** The server's settings aren't valid; trying again can't help until an administrator fixes them. */
    INVALID_SETTINGS("The tool server's settings aren't valid; fix them, then connect it", false),
    /** A regular check found the connection closed, without having been told why. */
    FOUND_CLOSED("The gateway found its connection to the tool server closed", true);

    private final String words;
    private final boolean worthRetrying;

    LinkProblem(String words, boolean worthRetrying) {
        this.words = words;
        this.worthRetrying = worthRetrying;
    }

    /** The plain reason shown on MCP Servers and recorded. Never holds an address or a key. */
    public String words() {
        return words;
    }

    /** Whether the gateway keeps trying by itself. */
    public boolean worthRetrying() {
        return worthRetrying;
    }

    /** The problem behind an error, read through its causes. */
    public static LinkProblem of(Throwable error) {
        int depth = 0;
        for (Throwable t = error; t != null && depth < 16; t = t.getCause(), depth++) {
            if (t instanceof ToolServerSessionLostException) {
                return SESSION_ENDED;
            }
            if (t instanceof ToolServerNotReachedException notReached) {
                return notReached.problem();
            }
            if (t instanceof ToolServerSettingsInvalidException) {
                return INVALID_SETTINGS;
            }
            if (t instanceof UnknownHostException) {
                return ADDRESS_NOT_FOUND;
            }
            if (t instanceof SocketTimeoutException || t instanceof TimeoutException) {
                return TIMED_OUT;
            }
            if (t instanceof ConnectException || t instanceof NoRouteToHostException) {
                return UNREACHABLE;
            }
            if (t.getCause() == t) {
                break;
            }
        }
        // A status the server answered with, as the transport words it ("HTTP 401: ..."), read only after the network
        // errors above: an error that merely mentions a status in its text isn't one.
        depth = 0;
        for (Throwable t = error; t != null && depth < 16; t = t.getCause(), depth++) {
            String m = t.getMessage();
            if (m != null) {
                String text = m.strip();
                if (text.startsWith("HTTP 401") || text.startsWith("HTTP 403")) {
                    return SIGN_IN_REFUSED;
                }
                if (text.startsWith("HTTP ")) {
                    return ERROR_ANSWER;
                }
                if (text.toLowerCase(Locale.ROOT).contains("timeout") || text.toLowerCase(Locale.ROOT).contains("timed out")) {
                    return TIMED_OUT;
                }
            }
            if (t instanceof SocketException) {
                return UNREACHABLE;
            }
            if (t.getCause() == t) {
                break;
            }
        }
        return SETUP_FAILED;
    }
}
