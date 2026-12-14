package com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config;

/**
 * The gateway couldn't open a connection to the tool server, so nothing of the request left the gateway and it
 * certainly didn't run (engine plan section 19, Step 50, found in its live check: a call made while the server was down
 * read "it was sent, but no clear answer came back"). A failure once the connection is open means the request may have
 * run, and is never this.
 */
public class ToolServerNotReachedException extends RuntimeException {

    private final LinkProblem problem;

    public ToolServerNotReachedException(LinkProblem problem, Throwable cause) {
        super(problem.words(), cause);
        this.problem = problem;
    }

    /** Why the connection couldn't be opened. */
    public LinkProblem problem() {
        return problem;
    }

    /** The first one among an error's causes, or null when the request may have left the gateway. */
    public static ToolServerNotReachedException in(Throwable error) {
        int depth = 0;
        for (Throwable t = error; t != null && depth < 16; t = t.getCause(), depth++) {
            if (t instanceof ToolServerNotReachedException notReached) {
                return notReached;
            }
            if (t.getCause() == t) {
                break;
            }
        }
        return null;
    }
}
