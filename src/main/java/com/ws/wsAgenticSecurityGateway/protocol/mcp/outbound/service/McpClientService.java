package com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.service;

import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.McpErrors;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.McpSession;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.McpSessionManager;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.ToolServerReconnector;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.ToolServerSessionLostException;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.result.McpResultText;
import io.modelcontextprotocol.client.McpSyncClient;
import io.modelcontextprotocol.spec.McpSchema;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

@Service
@Slf4j
public class McpClientService {

    private final McpSessionManager sessionManager;
    private final GatewayAuditService auditService;
    private final ObjectMapper objectMapper;

    /** Told of every answer (engine M2, design 5.9); hears nothing until one is set. */
    private volatile ToolResultObserver resultObserver = ToolResultObserver.NONE;

    /**
     * Gets a new session when a tool server forgot the gateway's (engine plan Step 50); without one, a request the
     * server refused that way fails as before.
     */
    private volatile ToolServerReconnector reconnector;

    public McpClientService(McpSessionManager sessionManager,
                            GatewayAuditService auditService) {
        this.sessionManager = sessionManager;
        this.auditService = auditService;
        this.objectMapper = new ObjectMapper();
    }

    /** The reconnector that renews a session a tool server forgot; null sends nothing again. */
    @Autowired(required = false)
    public void setReconnector(ToolServerReconnector reconnector) {
        this.reconnector = reconnector;
    }

    /**
     * Sends a request on the server's session. When the server answers that it no longer knows the session (HTTP 404),
     * which by the MCP specification means it ran nothing, the request waits for a new session and is sent once more
     * on it (engine plan section 19, Step 50). Any other failure, a second refusal, or no new session in time goes to
     * the caller ("not sent" in the last case). {@code used[0]} holds the session the answer came from.
     */
    private <T> T sendOnce(String serverName, McpSession[] used, Function<McpSession, T> request) {
        try {
            return request.apply(used[0]);
        } catch (RuntimeException e) {
            ToolServerReconnector renewer = reconnector;
            if (renewer == null || !ToolServerSessionLostException.in(e)) {
                throw e;
            }
            log.warn("Server '{}' no longer knew the gateway's session, so it ran nothing; getting a new session and "
                    + "sending the request once more", serverName);
            used[0] = renewer.renewNow(serverName, used[0]);
            return request.apply(used[0]);
        }
    }

    /** The observer told of every answer that arrives; null restores the one that hears nothing. */
    @Autowired(required = false)
    public void setToolResultObserver(ToolResultObserver observer) {
        this.resultObserver = observer != null ? observer : ToolResultObserver.NONE;
    }

    public Map<String, Map<String, Object>> listServers() {
        Map<String, Map<String, Object>> serversInfo = new HashMap<>();

        sessionManager.getAllSessions().forEach((configName, session) -> {
            Map<String, Object> info = new HashMap<>();
            info.put("configName", configName);
            info.put("status", session.isActive() ? "connected" : "disconnected");
            info.put("connectedAt", session.getConnectedAt().toString());
            info.put("toolCount", session.getToolCount());
            info.put("resourceCount", session.getResources() != null ? session.getResources().size() : 0);
            info.put("promptCount", session.getPrompts() != null ? session.getPrompts().size() : 0);

            if (session.getServerInfo() != null) {
                info.put("serverName", session.getServerInfo().name());
                info.put("serverVersion", session.getServerInfo().version());
            }
            // The MCP protocol version agreed with the server at connect (M2).
            if (session.getAgreedVersion() != null) {
                info.put("protocolVersion", session.getAgreedVersion());
            }

            if (session.getCapabilities() != null) {
                Map<String, Boolean> capabilities = new HashMap<>();
                capabilities.put("tools", session.getCapabilities().tools() != null);
                capabilities.put("resources", session.getCapabilities().resources() != null);
                capabilities.put("prompts", session.getCapabilities().prompts() != null);
                capabilities.put("logging", session.getCapabilities().logging() != null);
                info.put("capabilities", capabilities);
            }

            serversInfo.put(configName, info);
        });

        return serversInfo;
    }

    public Map<String, Object> getServerStatus(String serverName) {
        McpSession session = sessionManager.getSession(serverName);
        McpSyncClient client = session.getClient();

        Map<String, Object> status = new HashMap<>();
        status.put("serverName", serverName);
        status.put("initialized", client.isInitialized());
        status.put("active", session.isActive());
        status.put("connectedAt", session.getConnectedAt());
        status.put("serverInfo", client.getServerInfo());
        status.put("capabilities", client.getServerCapabilities());
        status.put("toolCount", session.getToolCount());

        if (session.getTools() != null) {
            status.put("toolNames", session.getTools().stream()
                    .map(McpSchema.Tool::name)
                    .toList());
        }

        return status;
    }

    public List<McpSchema.Tool> listTools(String serverName) {
        McpSession session = sessionManager.getSession(serverName);

        if (session.getTools() != null) {
            log.info("Returning {} cached tools for server '{}'",
                    session.getTools().size(), serverName);
            return session.getTools();
        }

        log.info("Fetching tools from server '{}'...", serverName);
        long start = System.currentTimeMillis();
        McpSession[] used = {session};
        try {
            List<McpSchema.Tool> tools = sendOnce(serverName, used, s -> s.getClient().listTools().tools());
            session = used[0];
            session.setTools(tools);
            long duration = System.currentTimeMillis() - start;
            List<String> toolNames = tools.stream().map(McpSchema.Tool::name).toList();
            auditService.auditClientToolsListFetched(session.getSessionId(), serverName, tools.size(), toolNames, duration);
            return tools;
        } catch (Exception e) {
            long duration = System.currentTimeMillis() - start;
            auditService.auditClientToolsListFailed(session.getSessionId(), serverName, e.getMessage(), duration);
            throw e;
        }
    }

    public List<McpSchema.Resource> listResources(String serverName) {
        McpSession session = sessionManager.getSession(serverName);

        if (session.getResources() != null) {
            return session.getResources();
        }

        // Resources are an OPTIONAL MCP capability. If the server never advertised it, there is nothing to
        // list — return empty rather than calling resources/list (which a non-supporting server rejects,
        // surfacing as a confusing "Failed to load" error in the UI). Mirrors McpSessionManager's guard.
        McpSchema.ServerCapabilities caps = session.getCapabilities();
        if (caps == null || caps.resources() == null) {
            log.info("Server '{}' does not advertise the resources capability — returning no resources", serverName);
            session.setResources(List.of());
            return List.of();
        }

        log.info("Fetching resources from server '{}'...", serverName);
        long start = System.currentTimeMillis();
        McpSession[] used = {session};
        try {
            List<McpSchema.Resource> resources = sendOnce(serverName, used, s -> s.getClient().listResources().resources());
            session = used[0];
            session.setResources(resources);
            long duration = System.currentTimeMillis() - start;
            List<String> uris = resources.stream().map(McpSchema.Resource::uri).toList();
            auditService.auditClientResourcesListFetched(session.getSessionId(), serverName, resources.size(), uris, duration);
            return resources;
        } catch (Exception e) {
            if (isCapabilityUnsupported(e)) {
                log.info("Server '{}' does not support resources/list ({}) — returning no resources", serverName, e.getMessage());
                session.setResources(List.of());
                return List.of();
            }
            long duration = System.currentTimeMillis() - start;
            auditService.auditClientResourcesListFailed(session.getSessionId(), serverName, e.getMessage(), duration);
            throw e;
        }
    }

    public List<McpSchema.Prompt> listPrompts(String serverName) {
        McpSession session = sessionManager.getSession(serverName);

        if (session.getPrompts() != null) {
            return session.getPrompts();
        }

        // Prompts are an OPTIONAL MCP capability. If the server never advertised it, there is nothing to
        // list — return empty rather than calling prompts/list (which a non-supporting server like Alpha
        // Vantage rejects with JSON-RPC -32601, surfacing as a confusing "Failed to load" error in the UI).
        McpSchema.ServerCapabilities caps = session.getCapabilities();
        if (caps == null || caps.prompts() == null) {
            log.info("Server '{}' does not advertise the prompts capability — returning no prompts", serverName);
            session.setPrompts(List.of());
            return List.of();
        }

        log.info("Fetching prompts from server '{}'...", serverName);
        long start = System.currentTimeMillis();
        McpSession[] used = {session};
        try {
            List<McpSchema.Prompt> prompts = sendOnce(serverName, used, s -> s.getClient().listPrompts().prompts());
            session = used[0];
            session.setPrompts(prompts);
            long duration = System.currentTimeMillis() - start;
            List<String> promptNames = prompts.stream().map(McpSchema.Prompt::name).toList();
            auditService.auditClientPromptsListFetched(session.getSessionId(), serverName, prompts.size(), promptNames, duration);
            return prompts;
        } catch (Exception e) {
            if (isCapabilityUnsupported(e)) {
                log.info("Server '{}' does not support prompts/list ({}) — returning no prompts", serverName, e.getMessage());
                session.setPrompts(List.of());
                return List.of();
            }
            long duration = System.currentTimeMillis() - start;
            auditService.auditClientPromptsListFailed(session.getSessionId(), serverName, e.getMessage(), duration);
            throw e;
        }
    }

    private boolean isCapabilityUnsupported(Throwable e) {
        return McpErrors.isCapabilityUnsupported(e);
    }

    public List<McpSchema.Content> callTool(String correlationId, String serverName, String toolName, JsonNode input,
                                             LocalDateTime firedAt, Integer eventSequence) {
        return callToolResult(correlationId, serverName, toolName, input, firedAt, eventSequence).content();
    }

    /**
     * The tool call with the server's whole answer, including whether the tool itself reported an error
     * ({@code isError}); intent-authZ piece 9 runs approved calls through this. Same logs, audit and exceptions as
     * {@link #callTool}, which returns this answer's content.
     */
    public McpSchema.CallToolResult callToolResult(String correlationId, String serverName, String toolName,
                                                   JsonNode input, LocalDateTime firedAt, Integer eventSequence) {
        log.info("Calling tool '{}' on server '{}'", toolName, serverName);
        long start = System.currentTimeMillis();

        McpSession[] used = {sessionManager.getSession(serverName)};

        Map<String, Object> args = objectMapper.convertValue(
                input,
                new TypeReference<>() {
                }
        );

        McpSchema.CallToolRequest request = new McpSchema.CallToolRequest(toolName, args);

        try {
            McpSchema.CallToolResult answer = withContent(sendOnce(serverName, used,
                    s -> s.getClient().callTool(request)));
            McpSession session = used[0];
            List<McpSchema.Content> result = answer.content();
            boolean toolError = Boolean.TRUE.equals(answer.isError());
            long duration = System.currentTimeMillis() - start;

            // The size and kinds only, never the answer's text.
            log.info("Tool '{}' answered with {} content item(s){}{}", toolName, result.size(),
                    answer.structuredContent() != null ? " and a structured part" : "",
                    toolError ? ", flagged by the tool as an error" : "");

            result.forEach(content -> {
                if (content instanceof McpSchema.TextContent t) {
                    log.debug("TEXT: {} chars", t.text() != null ? t.text().length() : 0);
                } else if (content instanceof McpSchema.ImageContent) {
                    log.debug("IMAGE");
                } else if (content instanceof McpSchema.AudioContent) {
                    log.debug("AUDIO");
                } else if (content instanceof McpSchema.EmbeddedResource) {
                    log.debug("EMBEDDED RESOURCE");
                } else if (content instanceof McpSchema.ResourceLink) {
                    log.debug("RESOURCE LINK");
                }
            });

            auditService.auditClientToolInvocation(session.getSessionId(), correlationId, serverName, toolName, args,
                    McpResultText.contentJson(result), toolError, McpResultText.structuredJson(answer.structuredContent()),
                    duration, firedAt, eventSequence);

            tellObserver(session, toolName, answer);
            return answer;
        } catch (Exception e) {
            long duration = System.currentTimeMillis() - start;
            auditService.auditClientToolInvocationFailed(
                    used[0].getSessionId(), correlationId, serverName, toolName, args, e.getMessage(), GatewayErrorCode.INTERNAL_ERROR, duration, firedAt, eventSequence);
            throw e;
        }
    }

    /**
     * Passes the answer, with the tool as the session lists it now, to the observer. Never throws: nothing here may
     * change what the caller receives.
     */
    private void tellObserver(McpSession session, String toolName, McpSchema.CallToolResult answer) {
        ToolResultObserver observer = resultObserver;
        if (observer == ToolResultObserver.NONE) {
            return;
        }
        try {
            observer.toolAnswered(session.getWsTenantName(), session.getServerName(), listed(session, toolName),
                    answer);
        } catch (RuntimeException e) {
            log.debug("The tool answer observer failed ({}); the answer is returned as usual",
                    e.getClass().getSimpleName());
        }
    }

    /** The tool as the session lists it, or null. The last one listed under the name counts, as in the records. */
    static McpSchema.Tool listed(McpSession session, String toolName) {
        List<McpSchema.Tool> tools = session.getTools();
        if (tools == null || toolName == null) {
            return null;
        }
        McpSchema.Tool found = null;
        for (McpSchema.Tool t : tools) {
            if (t != null && toolName.equals(t.name())) {
                found = t;
            }
        }
        return found;
    }

    /**
     * The answer with its content never null (M2 Stage 6): a tool that returns no content blocks gets an empty list,
     * with the same error flag, structured part and metadata. It used to end as an internal error.
     */
    static McpSchema.CallToolResult withContent(McpSchema.CallToolResult answer) {
        if (answer == null) {
            return new McpSchema.CallToolResult(List.of(), null, null, null);
        }
        return answer.content() != null ? answer
                : new McpSchema.CallToolResult(List.of(), answer.isError(), answer.structuredContent(), answer.meta());
    }

    public McpSchema.GetPromptResult getPrompt(String serverName, String promptName,
                                                Map<String, Object> arguments) {
        log.info("Getting prompt '{}' from server '{}'", promptName, serverName);
        long start = System.currentTimeMillis();

        McpSession[] used = {sessionManager.getSession(serverName)};

        McpSchema.GetPromptRequest request = new McpSchema.GetPromptRequest(promptName, arguments);

        try {
            McpSchema.GetPromptResult result = sendOnce(serverName, used, s -> s.getClient().getPrompt(request));
            long duration = System.currentTimeMillis() - start;

            int messageCount = result.messages() != null ? result.messages().size() : 0;
            log.info("Prompt '{}' retrieved successfully, {} message(s)", promptName, messageCount);

            return result;
        } catch (Exception e) {
            long duration = System.currentTimeMillis() - start;
            log.error("Failed to get prompt '{}' from '{}': {}", promptName, serverName, e.getMessage());
            throw e;
        }
    }

    public List<McpSchema.ResourceContents> readResource(String correlationId, String serverName, String uri,
                                                          LocalDateTime firedAt, Integer eventSequence) {
        log.info("Reading resource '{}' from server '{}'", uri, serverName);
        long start = System.currentTimeMillis();

        McpSession[] used = {sessionManager.getSession(serverName)};

        McpSchema.ReadResourceRequest request = new McpSchema.ReadResourceRequest(uri);

        try {
            List<McpSchema.ResourceContents> contents = sendOnce(serverName, used,
                    s -> s.getClient().readResource(request).contents());
            McpSession session = used[0];
            long duration = System.currentTimeMillis() - start;

            log.info("Resource read successfully, {} content item(s)", contents.size());

            auditService.auditClientResourceRead(session.getSessionId(), correlationId, serverName, uri, contents, duration, firedAt, eventSequence);

            return contents;
        } catch (Exception e) {
            long duration = System.currentTimeMillis() - start;
            auditService.auditClientResourceReadFailed(used[0].getSessionId(), correlationId, serverName, uri, e.getMessage(), duration, firedAt, eventSequence);
            throw e;
        }
    }

    public void disconnect(String serverName) {
        log.info("Disconnecting server '{}'...", serverName);
        sessionManager.disconnect(serverName);
    }

    public void disconnectAll() {
        log.info("Disconnecting all servers...");
        for (String serverName : sessionManager.getServerNames()) {
            sessionManager.disconnect(serverName);
        }
    }

    public void printSessionInfo(String serverName) {
        McpSession session = sessionManager.getSession(serverName);
        McpSyncClient client = session.getClient();

        System.out.println("MCP SESSION INFO: " + serverName);
        System.out.println("Status: " + (session.isActive() ? "ACTIVE" : "INACTIVE"));
        System.out.println("Connected At: " + session.getConnectedAt());
        System.out.println("Initialized: " + client.isInitialized());

        if (client.getServerInfo() != null) {
            System.out.println("\n--- SERVER INFO ---");
            System.out.println("Name: " + client.getServerInfo().name());
            System.out.println("Version: " + client.getServerInfo().version());
        }

        if (client.getClientInfo() != null) {
            System.out.println("\n--- CLIENT INFO ---");
            System.out.println("Name: " + client.getClientInfo().name());
            System.out.println("Version: " + client.getClientInfo().version());
        }

        McpSchema.ServerCapabilities caps = client.getServerCapabilities();
        if (caps != null) {
            System.out.println("\n--- SERVER CAPABILITIES ---");
            System.out.println("Tools: " + (caps.tools() != null ? "SUPPORTED" : "NOT SUPPORTED"));
            System.out.println("Resources: " + (caps.resources() != null ? "SUPPORTED" : "NOT SUPPORTED"));
            System.out.println("Prompts: " + (caps.prompts() != null ? "SUPPORTED" : "NOT SUPPORTED"));
            System.out.println("Logging: " + (caps.logging() != null ? "SUPPORTED" : "NOT SUPPORTED"));
            System.out.println("Completions: " + (caps.completions() != null ? "SUPPORTED" : "NOT SUPPORTED"));
        }

        System.out.println("\n--- CACHED DATA ---");
        System.out.println("Tools: " + session.getToolCount());
        System.out.println("Resources: " + (session.getResources() != null ? session.getResources().size() : 0));
        System.out.println("Prompts: " + (session.getPrompts() != null ? session.getPrompts().size() : 0));
    }
}
