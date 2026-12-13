package com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound;

import java.util.Locale;

/** How the gateway reads errors from tool servers. */
public final class McpErrors {

    private McpErrors() {
    }

    /**
     * True when a downstream {@code resources/list}, {@code prompts/list} or {@code resources/templates/list} failed
     * only because the server doesn't support that (optional) capability: JSON-RPC method-not-found ({@code -32601}),
     * or the MCP client's "does not provide the … capability" guard. That is not a real error: the UI should simply
     * show nothing, and a listing counts it as a completed empty one. Genuine transport and sign-in failures don't
     * match and still surface as errors.
     */
    public static boolean isCapabilityUnsupported(Throwable e) {
        for (Throwable t = e; t != null; t = t.getCause()) {
            String m = t.getMessage();
            if (m != null) {
                String lower = m.toLowerCase(Locale.ROOT);
                if (m.contains("-32601")
                        || lower.contains("method not found")
                        || lower.contains("does not provide")) {
                    return true;
                }
            }
            if (t.getCause() == t) {
                break;
            }
        }
        return false;
    }

    /**
     * The most specific reason a call to a tool server failed: the innermost message in the cause chain. The MCP
     * client wraps the server's own reply (for example "HTTP 401: ...") in a generic "Client failed to initialize"
     * error, and a record that kept only that would not tell an admin why. Never null. A configured key in it is
     * removed where it is recorded or logged.
     */
    public static String reason(Throwable e) {
        if (e == null) {
            return "Unknown error";
        }
        String reason = null;
        int depth = 0;
        for (Throwable t = e; t != null && depth < 16; t = t.getCause(), depth++) {
            String m = t.getMessage();
            if (m != null && !m.isBlank()) {
                reason = m;
            }
            if (t.getCause() == t) {
                break;
            }
        }
        return reason != null ? reason : e.getClass().getSimpleName();
    }
}
