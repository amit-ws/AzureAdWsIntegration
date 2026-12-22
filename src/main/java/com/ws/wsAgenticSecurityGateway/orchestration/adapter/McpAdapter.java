package com.ws.wsAgenticSecurityGateway.orchestration.adapter;

import com.fasterxml.jackson.databind.JsonNode;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityResult;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.model.UriTemplates;
import com.ws.wsAgenticSecurityGateway.orchestration.model.Hop;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.HttpMcpTransport;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.McpSession;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.McpSessionManager;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.ToolServerLink;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.ToolServerNotReachedException;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.ToolServerReconnector;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.service.McpClientService;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.result.McpResultText;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.session.ClientSession;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.session.SessionManager;
import io.modelcontextprotocol.spec.McpSchema;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * MCP implementation of {@link ProtocolAdapter}: performs the downstream MCP call via
 * {@link McpClientService} and brokers the per-target downstream credentials (agent-provided
 * tokens injected onto the outbound request via {@link HttpMcpTransport}'s ThreadLocal).
 *
 * <p>The credential logic here was extracted verbatim from {@code ToolCallOrchestrator}
 * (the {@code resolveAndApplyAgentToken} / {@code buildOverrideHeaders} helpers).
 */
@Service
@Slf4j
public class McpAdapter implements ProtocolAdapter {

    private final McpClientService mcpClientService;

    /** Southbound session manager (gateway → downstream MCP servers) — source of the connection status
     *  and downstream session id the spine used to read directly. */
    private final McpSessionManager mcpSessionManager;

    /** Northbound agent session (source of agent-provided tokens). Wired at startup, mirrors
     *  the previous {@code ToolCallOrchestrator.setSessionManager} pattern. */
    private volatile SessionManager sessionManager;

    /** Whether a tool server is being reconnected by the gateway (engine plan Step 50); none until it is set. */
    private volatile ToolServerReconnector reconnector;

    public McpAdapter(McpClientService mcpClientService, McpSessionManager mcpSessionManager) {
        this.mcpClientService = mcpClientService;
        this.mcpSessionManager = mcpSessionManager;
    }

    @Override
    public String protocol() {
        return "MCP";
    }

    @Override
    public boolean isTargetConnected(String targetName) {
        return mcpSessionManager != null && mcpSessionManager.isConnected(targetName);
    }

    /** Says a server the gateway is reconnecting by itself is coming back, or that it waits for an admin. */
    @Override
    public String notConnectedReason(String targetName) {
        ToolServerReconnector links = reconnector;
        ToolServerLink link = links != null ? links.view(targetName) : null;
        if (link != null && ToolServerLink.RECONNECTING.equals(link.state())) {
            return "Server '" + targetName + "' is not connected right now; the gateway is reconnecting it by itself, "
                    + "try again in a moment";
        }
        if (link != null && ToolServerLink.NEEDS_ATTENTION.equals(link.state()) && link.problem() != null) {
            return "Server '" + targetName + "' is not connected and needs an administrator: " + link.problem();
        }
        return ProtocolAdapter.super.notConnectedReason(targetName);
    }

    /** The reconnector whose state {@link #notConnectedReason} reads; null reads none. */
    @Autowired(required = false)
    public void setReconnector(ToolServerReconnector reconnector) {
        this.reconnector = reconnector;
    }

    @Override
    public String downstreamSessionId(String targetName) {
        try {
            McpSession session = mcpSessionManager != null ? mcpSessionManager.getSession(targetName) : null;
            return session != null ? session.getSessionId() : null;
        } catch (Exception e) {
            return null;
        }
    }

    public void setSessionManager(SessionManager sessionManager) {
        this.sessionManager = sessionManager;
    }

    @Override
    public CapabilityResult callTool(Hop hop, JsonNode argsJson, String correlationId,
                                     LocalDateTime firedAt, int eventSequence) {
        return whole(send(hop, argsJson, correlationId, firedAt, eventSequence));
    }

    /**
     * Sends the call. When the gateway couldn't even open a connection to the server, nothing was sent, so it is
     * reported as not sent rather than as a call that may have run (engine plan section 19, Step 50).
     */
    private McpSchema.CallToolResult send(Hop hop, JsonNode argsJson, String correlationId, LocalDateTime firedAt,
                                          int eventSequence) {
        try {
            return mcpClientService.callToolResult(correlationId, hop.serverName(), hop.originalName(), argsJson,
                    firedAt, eventSequence);
        } catch (RuntimeException e) {
            ToolServerNotReachedException notReached = ToolServerNotReachedException.in(e);
            if (notReached != null) {
                throw new NotSentException(notReachedReason(hop.serverName(), notReached));
            }
            throw e;
        }
    }

    /** What the agent is told when the server couldn't be reached: nothing was sent, and whether it comes back. */
    private String notReachedReason(String serverName, ToolServerNotReachedException notReached) {
        ToolServerReconnector links = reconnector;
        ToolServerLink link = links != null ? links.view(serverName) : null;
        String coming = link != null && ToolServerLink.RECONNECTING.equals(link.state())
                ? "; the gateway is reconnecting it by itself, try again in a moment" : "";
        String why = notReached.getMessage();
        why = why.isEmpty() ? why : Character.toLowerCase(why.charAt(0)) + why.substring(1);
        return "Nothing was sent to server '" + serverName + "': " + why + coming;
    }

    /**
     * An approved call (intent-authZ piece 9): the same call, audit and result as {@link #callTool}. A result the tool
     * marks as an error ({@code isError}) is an ok result marked as the tool's own failure, carrying the tool's text,
     * so the run ends failed and its text is checked like every other answer (M2 Stage 6).
     */
    @Override
    public CapabilityResult callApprovedTool(Hop hop, JsonNode argsJson, String correlationId,
                                             LocalDateTime firedAt, int eventSequence) {
        if (!isTargetConnected(hop.serverName())) {
            throw new NotSentException("the server isn't connected");
        }
        return whole(send(hop, argsJson, correlationId, firedAt, eventSequence));
    }

    /**
     * Build order step 71: a tool's answer kept from an approved call, as the spine hands it back when the person
     * finishes the answer: exactly as {@link #callTool} would have.
     */
    public static CapabilityResult answerOf(McpSchema.CallToolResult answer) {
        return whole(answer);
    }

    /**
     * A tool's whole answer for the spine (M2 Stage 6): every content block, the structured part and the tool's own
     * error flag go back to the agent as they came; the egress check reads the text of all of them (McpResultText).
     */
    private static CapabilityResult whole(McpSchema.CallToolResult answer) {
        List<McpSchema.Content> content = answer != null && answer.content() != null ? answer.content() : List.of();
        Map<String, Object> structured = answer != null ? answer.structuredContent() : null;
        return CapabilityResult.ok(content, summarize(content), McpResultText.live(content, structured),
                        content.size(), typesOf(content))
                .withStructured(structured)
                .withDownstreamFailed(answer != null && Boolean.TRUE.equals(answer.isError()));
    }

    @Override
    public CapabilityResult invokeSkill(Hop hop, JsonNode argsJson, String correlationId,
                                        LocalDateTime firedAt, int eventSequence) {
        throw new UnsupportedOperationException(
                "MCP adapter does not support agent SKILL invocation — skills are an A2A capability");
    }

    @Override
    public CapabilityResult getPrompt(Hop hop) {
        return promptAnswerOf(mcpClientService.getPrompt(hop.serverName(), hop.originalName(), hop.arguments()));
    }

    /**
     * A prompt's answer for the spine, as {@link #getPrompt} hands it back; also a prompt's answer kept from an
     * approved fetch (build order step 88), handed back when the person finishes the answer.
     */
    public static CapabilityResult promptAnswerOf(McpSchema.GetPromptResult result) {
        int messageCount = result != null && result.messages() != null ? result.messages().size() : 0;
        return CapabilityResult.ok(result, summarizePrompt(result), fullTextPrompt(result), messageCount, "PROMPT");
    }

    /** The prompt description, blank-checked and truncated — mirrors the spine's former {@code enrichPromptResponseData}. */
    private static String summarizePrompt(McpSchema.GetPromptResult result) {
        if (result == null || result.description() == null || result.description().isBlank()) {
            return "";
        }
        String description = result.description();
        return description.length() > 2000 ? description.substring(0, 2000) + "..." : description;
    }

    /** The full prompt body — description plus every message's text, untruncated — for egress post-processing. */
    private static String fullTextPrompt(McpSchema.GetPromptResult result) {
        if (result == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        if (result.description() != null && !result.description().isBlank()) {
            sb.append(result.description());
        }
        if (result.messages() != null) {
            for (McpSchema.PromptMessage m : result.messages()) {
                if (m.content() instanceof McpSchema.TextContent t && t.text() != null) {
                    if (sb.length() > 0) {
                        sb.append("\n");
                    }
                    sb.append(t.text());
                }
            }
        }
        return sb.toString();
    }

    /**
     * Reads the resource from its server: a plain resource at its published address, and a read through an address
     * template (build order step 85) at the concrete address the agent read, which the spine checked fits it.
     */
    @Override
    public CapabilityResult readResource(Hop hop, String correlationId,
                                         LocalDateTime firedAt, int eventSequence) {
        String address = UriTemplates.isTemplate(hop.originalName()) && hop.resourceUri() != null
                ? hop.resourceUri() : hop.originalName();
        return resourceAnswerOf(mcpClientService.readResource(correlationId, hop.serverName(), address, firedAt,
                eventSequence));
    }

    /**
     * A resource read's answer for the spine, as {@link #readResource} hands it back; also a read's contents kept from
     * an approved read (build order step 88), handed back when the person finishes the answer.
     */
    public static CapabilityResult resourceAnswerOf(List<McpSchema.ResourceContents> contents) {
        return CapabilityResult.ok(contents, summarizeResource(contents), fullTextResource(contents),
                contents != null ? contents.size() : 0, typesOfResource(contents));
    }

    /**
     * The first text content, truncated — the neutral audit / in-flight summary the spine records.
     * Moved verbatim from the spine's former {@code enrichResponseData}: reading MCP content is the
     * adapter's job, so the spine only ever sees the neutral summary string.
     */
    private static String summarize(List<McpSchema.Content> content) {
        if (content == null) {
            return "";
        }
        for (McpSchema.Content c : content) {
            if (c instanceof McpSchema.TextContent t) {
                String text = t.text() != null ? t.text() : "";
                return text.length() > 2000 ? text.substring(0, 2000) + "..." : text;
            }
        }
        return "";
    }

    /** Comma-joined content kinds (e.g. {@code "TEXT,IMAGE"}) for the in-flight display. */
    private static String typesOf(List<McpSchema.Content> content) {
        if (content == null) {
            return "";
        }
        StringBuilder types = new StringBuilder();
        for (McpSchema.Content c : content) {
            String kind = c instanceof McpSchema.TextContent ? "TEXT"
                    : c instanceof McpSchema.ImageContent ? "IMAGE"
                    : c instanceof McpSchema.AudioContent ? "AUDIO"
                    : c instanceof McpSchema.EmbeddedResource ? "RESOURCE"
                    : c instanceof McpSchema.ResourceLink ? "RESOURCE_LINK"
                    : null;
            if (kind != null) {
                types.append(types.length() > 0 ? "," : "").append(kind);
            }
        }
        return types.toString();
    }

    /** The first text resource content, truncated — mirrors the spine's former {@code enrichResourceResponseData}. */
    private static String summarizeResource(List<McpSchema.ResourceContents> contents) {
        if (contents == null) {
            return "";
        }
        for (McpSchema.ResourceContents rc : contents) {
            if (rc instanceof McpSchema.TextResourceContents t) {
                String text = t.text() != null ? t.text() : "";
                return text.length() > 2000 ? text.substring(0, 2000) + "..." : text;
            }
        }
        return "";
    }

    /** All text resource contents, concatenated untruncated — for egress post-processing. */
    private static String fullTextResource(List<McpSchema.ResourceContents> contents) {
        if (contents == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        for (McpSchema.ResourceContents rc : contents) {
            if (rc instanceof McpSchema.TextResourceContents t && t.text() != null) {
                if (sb.length() > 0) {
                    sb.append("\n");
                }
                sb.append(t.text());
            }
        }
        return sb.toString();
    }

    /** Comma-joined resource content kinds (e.g. {@code "TEXT,BLOB"}) for the in-flight display. */
    private static String typesOfResource(List<McpSchema.ResourceContents> contents) {
        if (contents == null) {
            return "";
        }
        StringBuilder types = new StringBuilder();
        for (McpSchema.ResourceContents rc : contents) {
            String kind = rc instanceof McpSchema.TextResourceContents ? "TEXT"
                    : rc instanceof McpSchema.BlobResourceContents ? "BLOB"
                    : null;
            if (kind != null) {
                types.append(types.length() > 0 ? "," : "").append(kind);
            }
        }
        return types.toString();
    }

    // ---------------------------------------------------------------------
    // Downstream credential brokering (moved from ToolCallOrchestrator)
    // ---------------------------------------------------------------------

    private static final Set<String> AUTH_TOKEN_KEYS = Set.of(
            "token", "accessToken", "access_token",
            "bearerToken", "bearer_token",
            "authToken", "auth_token",
            "authorization", "jwt"
    );

    private static final Set<String> API_KEY_KEYS = Set.of(
            "apiKey", "api_key"
    );

    @Override
    public boolean applyCredentials(Hop hop, String correlationId) {
        try {
            if (sessionManager != null) {
                ClientSession session = sessionManager.getCurrentSession();
                if (session != null && session.hasTokens()) {
                    Map<String, String> agentTokens = session.getTokens();
                    Map<String, String> overrideHeaders = buildOverrideHeaders(agentTokens);

                    if (overrideHeaders != null && !overrideHeaders.isEmpty()) {
                        HttpMcpTransport.setRequestOverrideHeaders(overrideHeaders);
                        log.info("[{}] Agent token override applied ({} headers, keys: {})",
                                correlationId, overrideHeaders.size(), agentTokens.keySet());
                        return true;
                    }
                }
            }
        } catch (Exception e) {
            log.debug("Could not resolve agent token from session: {}", e.getMessage());
        }
        return false;
    }

    @Override
    public boolean carriesCallerCredentials(Hop hop) {
        try {
            if (sessionManager != null) {
                ClientSession session = sessionManager.getCurrentSession();
                if (session != null && session.hasTokens()) {
                    Map<String, String> headers = buildOverrideHeaders(session.getTokens());
                    return headers != null && !headers.isEmpty();
                }
            }
        } catch (Exception e) {
            log.debug("Could not check the agent's session for its own credentials: {}", e.getMessage());
            return true; // can't tell: treat it as the agent's own, so an approved run never swaps credentials
        }
        return false;
    }

    @Override
    public void clearCredentials(String correlationId) {
        HttpMcpTransport.clearRequestOverrideHeaders();
        log.debug("[{}] Cleared agent token override from ThreadLocal", correlationId);
    }

    private Map<String, String> buildOverrideHeaders(Map<String, String> agentTokens) {
        if (agentTokens == null || agentTokens.isEmpty()) {
            return null;
        }

        Map<String, String> overrideHeaders = new HashMap<>();

        for (Map.Entry<String, String> entry : agentTokens.entrySet()) {
            String key = entry.getKey();
            String value = entry.getValue();

            if (value == null || value.isBlank()) {
                continue;
            }

            if ("authorization".equalsIgnoreCase(key)) {
                overrideHeaders.put("Authorization", value);
            } else if (AUTH_TOKEN_KEYS.contains(key)) {
                if (value.toLowerCase().startsWith("bearer ")) {
                    overrideHeaders.put("Authorization", value);
                } else {
                    overrideHeaders.put("Authorization", "Bearer " + value);
                }
            } else if (API_KEY_KEYS.contains(key)) {
                overrideHeaders.put("X-API-Key", value);
            }
        }

        return overrideHeaders.isEmpty() ? null : overrideHeaders;
    }
}
