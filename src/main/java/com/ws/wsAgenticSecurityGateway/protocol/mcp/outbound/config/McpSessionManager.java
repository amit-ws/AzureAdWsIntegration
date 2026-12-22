package com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config;

import java.util.concurrent.atomic.AtomicReference;
import java.util.ArrayList;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.McpErrors;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.capability.pin.McpDefinitions;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.Projection;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.DeclaredCapability;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.ListingSequence;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.ListingOutcome;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.CapabilitySyncEvent;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.EndpointFingerprint;
import com.ws.wsAgenticSecurityGateway.common.crypto.KnownSecrets;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.CapabilityRegistryChangedEvent;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.capability.service.McpCapabilityRegistrar;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.entity.GatewayMcpServerSessionEntity;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.entity.GatewayServerConfigEntity;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.repository.GatewayMcpServerSessionRepository;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.repository.GatewayServerConfigRepository;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import io.modelcontextprotocol.client.McpClient;
import io.modelcontextprotocol.client.McpSyncClient;
import io.modelcontextprotocol.spec.McpClientTransport;
import io.modelcontextprotocol.spec.McpSchema;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;

@Component
@Slf4j
public class McpSessionManager {

    private final Map<String, McpSession> sessions = new ConcurrentHashMap<>();
    /**
     * One lock per server (engine plan section 19, Step 50). Connects, disconnects and re-lists of one server take
     * turns; a slow or unreachable server holds up only its own, never another server's or an admin's action on it.
     */
    private final Map<String, ReentrantLock> serverLocks = new ConcurrentHashMap<>();

    /** Who asked for a connect (Step 50). */
    public enum ConnectKind {
        /** An admin, or the gateway's start: any session the server has is closed first. */
        REQUESTED,
        /** The gateway's own reconnect: the lost session stays listed until the new one is ready, then is replaced. */
        AUTOMATIC
    }

    private volatile boolean shuttingDown = false;

    private final GatewayAuditService auditService;

    private final McpCapabilityRegistrar capabilityRegistrar;

    private final ObjectMapper objectMapper;

    private final GatewayMcpServerSessionRepository serverSessionRepository;
    private final ApplicationEventPublisher eventPublisher;
    private final GatewayServerConfigRepository serverConfigRepository;
    /** Re-lists a server after its change notices, off the client library's notification thread. */
    private final RelistWorker relistWorker;

    public McpSessionManager(GatewayAuditService auditService,
                             McpCapabilityRegistrar capabilityRegistrar,
                             GatewayMcpServerSessionRepository serverSessionRepository,
                             ApplicationEventPublisher eventPublisher,
                             GatewayServerConfigRepository serverConfigRepository) {
        this.auditService = auditService;
        this.capabilityRegistrar = capabilityRegistrar;
        this.serverSessionRepository = serverSessionRepository;
        this.eventPublisher = eventPublisher;
        this.serverConfigRepository = serverConfigRepository;
        this.objectMapper = new ObjectMapper();
        this.relistWorker = RelistWorker.onOwnThread(this::underServerLock,
                (server, session) -> sessions.get(server) == session, this::relistAfterNotice);
    }

    /** The change notices a server can send; each one re-lists the server (coalesced per server). */
    static McpClient.SyncSpec withChangeNotices(McpClient.SyncSpec spec, java.util.function.Consumer<String> onNotice) {
        return spec
                .toolsChangeConsumer(tools -> onNotice.accept(TOOLS_CHANGED))
                .resourcesChangeConsumer(resources -> onNotice.accept(RESOURCES_CHANGED))
                .promptsChangeConsumer(prompts -> onNotice.accept(PROMPTS_CHANGED));
    }

    static final String TOOLS_CHANGED = "notifications/tools/list_changed";
    static final String RESOURCES_CHANGED = "notifications/resources/list_changed";
    static final String PROMPTS_CHANGED = "notifications/prompts/list_changed";

    /** A connect an admin or the gateway's start asked for: any session the server has is closed first. */
    public void connect(String serverName, McpServerConfig config, String wsTenantName) throws Exception {
        connect(serverName, config, wsTenantName, ConnectKind.REQUESTED);
    }

    /**
     * Connects a server under its own lock (Step 50). An automatic connect replaces the server's lost session only once
     * the new one is ready, so the server's tools stay listed while it reconnects and calls to it are refused at once.
     */
    public void connect(String serverName, McpServerConfig config, String wsTenantName, ConnectKind kind)
            throws Exception {
        ReentrantLock lock = lockFor(serverName);
        lock.lock();
        try (TenantScope ignored = TenantScope.of(wsTenantName)) {
            if (shuttingDown) {
                throw new IllegalStateException("The gateway is stopping, so server '" + serverName
                        + "' isn't connected");
            }
            connectInTenant(serverName, config, wsTenantName, kind);
        } finally {
            lock.unlock();
        }
    }

    /** The lock one server's connects, disconnects and re-lists take turns on. */
    ReentrantLock lockFor(String serverName) {
        return serverLocks.computeIfAbsent(serverName, name -> new ReentrantLock());
    }

    /** Runs work while holding the server's lock (the re-list worker's re-lists). */
    void underServerLock(String serverName, Runnable work) {
        ReentrantLock lock = lockFor(serverName);
        lock.lock();
        try {
            work.run();
        } finally {
            lock.unlock();
        }
    }

    /**
     * Waits at most {@code waitMillis} for the server's lock; true when it was taken (the caller must then unlock it).
     * A request waiting for a reconnect another thread is doing waits here, never longer than the bound.
     */
    boolean tryLockServer(String serverName, long waitMillis) throws InterruptedException {
        return lockFor(serverName).tryLock(Math.max(0, waitMillis), TimeUnit.MILLISECONDS);
    }

    void unlockServer(String serverName) {
        lockFor(serverName).unlock();
    }

    /** Whether the server has a session now, connected or lost (Step 50). */
    public boolean hasSession(String serverName) {
        return serverName != null && sessions.containsKey(serverName);
    }

    /** Whether the gateway is stopping, so no connect may start. */
    public boolean isShuttingDown() {
        return shuttingDown;
    }

    private void connectInTenant(String serverName, McpServerConfig config, String wsTenantName, ConnectKind kind)
            throws Exception {
        if (config != null) {
            KnownSecrets.learn(config.getUrl(), config.getHeaders(), config.getConfig()); // before any network call
        }
        HttpMcpTransport.clearRequestOverrideHeaders();

        McpSession previous = sessions.get(serverName);
        if (previous != null && kind == ConnectKind.AUTOMATIC && previous.getTransport() != null
                && previous.getTransport().isConnected()) {
            // Connected again already (a call waiting on the server, or an admin, got there first): the gateway's own
            // try leaves the working session alone rather than replacing it (Step 50).
            log.debug("Server '{}' is connected again already; the gateway's own try has nothing to do", serverName);
            return;
        }
        if (previous != null && kind == ConnectKind.REQUESTED) {
 log.warn("⚠ Server '{}' is already connected. Disconnecting first...", serverName);
            disconnectLocked(serverName);
            previous = null;
        }

 log.debug("Connecting to MCP server '{}'...", serverName);
        long startTime = System.currentTimeMillis();

        try {
            config.validate();
        } catch (Exception e) {
            long duration = System.currentTimeMillis() - startTime;
            auditService.auditClientSessionInitFailed(null, serverName,
                    "Invalid configuration: " + e.getMessage(), duration);
            if (kind == ConnectKind.REQUESTED) {
                eventPublisher.publishEvent(ToolServerLinkEvent.connectFailed(serverName, wsTenantName,
                        LinkProblem.INVALID_SETTINGS, kind));
            }
            throw new ToolServerSettingsInvalidException("Invalid configuration for server '" + serverName + "': "
                    + e.getMessage(), e);
        }

        McpSyncClient client = null;
        HttpMcpTransport builtTransport = null;
        boolean stored = false;
        try {
            Map<String, String> headers = config.getHeaders();

 log.debug("Creating HTTP transport for: {}", EndpointFingerprint.originOf(config.getUrl()));
            HttpMcpTransport httpTransport = new HttpMcpTransport(
                    config.getUrl(),
                    headers,
                    config.getTimeout()
            );
            builtTransport = httpTransport;

            McpClientTransport mcpTransport = httpTransport;

            McpSchema.ClientCapabilities capabilities = new McpSchema.ClientCapabilities(
                    Map.of(),
                    null,
                    null,
                    null
            );

 log.debug("Building MCP client for '{}'...", serverName);
            // The session a notice belongs to is known only after initialize; a notice before that is skipped, since
            // the connect's own listing follows it.
            AtomicReference<McpSession> noticeOwner = new AtomicReference<>();
            client = withChangeNotices(McpClient.sync(mcpTransport)
                    .clientInfo(new McpSchema.Implementation(
                            "ws-agentic-gateway", "1.0.0"))
                    .capabilities(capabilities), notice -> {
 log.info("Server '{}' sent {} — re-listing its capabilities", serverName, notice);
                        relistWorker.submit(serverName, noticeOwner.get(), notice);
                    })
                    .build();

 log.debug("Initializing MCP client for '{}'...", serverName);

            client.initialize();

            if (!client.isInitialized()) {
                long duration = System.currentTimeMillis() - startTime;
                auditService.auditClientSessionInitFailed(null, serverName,
                        "Client initialization returned false", duration);
                throw new RuntimeException("Client initialization failed for server: " + serverName);
            }

            McpSession session = new McpSession(serverName, client, httpTransport, wsTenantName);
            noticeOwner.set(session);

            session.setServerInfo(client.getServerInfo());
            session.setCapabilities(client.getServerCapabilities());
            session.setInstructions(client.getServerInstructions());
            McpSchema.InitializeResult agreed = client.getCurrentInitializationResult();
            session.setAgreedVersion(agreed != null ? agreed.protocolVersion() : null);
            keepEndpoint(session, config.getUrl());

 log.debug("Server '{}' connected successfully — {} v{}",
                    serverName,
                    client.getServerInfo().name(),
                    client.getServerInfo().version());

            ListingOutcomes outcomes = fetchAndCacheTools(serverName, session);

            sessions.put(serverName, session);
            stored = true;
            watchLink(serverName, session, httpTransport);
            if (previous != null && previous != session) {
                retire(serverName, previous);
            }

            boolean registered = false;
            try {
                JsonNode capsJson = null;
                if (client.getServerCapabilities() != null) {
                    capsJson = objectMapper.valueToTree(Map.of(
                            "tools", client.getServerCapabilities().tools() != null,
                            "resources", client.getServerCapabilities().resources() != null,
                            "prompts", client.getServerCapabilities().prompts() != null,
                            "logging", client.getServerCapabilities().logging() != null
                    ));
                }

                capabilityRegistrar.registerServer(
                        session.getSessionId(),
                        serverName,
                        client.getServerInfo() != null ? client.getServerInfo().name() : serverName,
                        client.getServerInfo() != null ? client.getServerInfo().version() : null,
                        session.getAgreedVersion(),
                        capsJson,
                        session.getTools(),
                        session.getResources(),
                        session.getTemplates(),
                        session.getPrompts(),
                        wsTenantName
                );
 log.debug("Server '{}' capabilities registered in registry", serverName);
                registered = true;
                eventPublisher.publishEvent(new CapabilityRegistryChangedEvent(
                        kind == ConnectKind.AUTOMATIC ? "SERVER_RECONNECTED" : "SERVER_CONNECTED", serverName));
            } catch (Exception regEx) {
 log.error("⚠ Failed to register server '{}' in registry: {}",
                        serverName, regEx.getMessage(), regEx);
            }
            if (registered) {
                publishSync(session, outcomes, kind == ConnectKind.AUTOMATIC
                        ? CapabilitySyncEvent.Trigger.RECONNECT : CapabilitySyncEvent.Trigger.CONNECT);
            }

            try {
                if (previous != null) {
                    serverSessionRepository.markDisconnected(serverName); // the lost session's row
                }
                GatewayMcpServerSessionEntity entity = GatewayMcpServerSessionEntity.builder()
                        .serverName(serverName)
                        .sessionId(session.getSessionId())
                        .serverDisplayName(client.getServerInfo() != null ? client.getServerInfo().name() : serverName)
                        .serverVersion(client.getServerInfo() != null ? client.getServerInfo().version() : null)
                        .serverUrl(EndpointFingerprint.address(config.getUrl()))
                        .toolCount(session.getTools() != null ? session.getTools().size() : 0)
                        .resourceCount(session.getResources() != null ? session.getResources().size() : 0)
                        .promptCount(session.getPrompts() != null ? session.getPrompts().size() : 0)
                        .status("CONNECTED")
                        .wsTenantName(wsTenantName)
                        .build();
                serverSessionRepository.save(entity);
 log.debug("WS Client-side session persisted for server '{}'", serverName);
            } catch (Exception dbEx) {
 log.error("⚠ Failed to persist WS Client-side session for '{}': {}",
                        serverName, dbEx.getMessage());
            }

            long duration = System.currentTimeMillis() - startTime;

            Map<String, Object> serverInfoMap = new HashMap<>();
            if (client.getServerInfo() != null) {
                serverInfoMap.put("name", client.getServerInfo().name());
                serverInfoMap.put("version", client.getServerInfo().version());
            }

            Map<String, Object> capsMap = new HashMap<>();
            if (client.getServerCapabilities() != null) {
                capsMap.put("tools", client.getServerCapabilities().tools() != null);
                capsMap.put("resources", client.getServerCapabilities().resources() != null);
                capsMap.put("prompts", client.getServerCapabilities().prompts() != null);
                capsMap.put("logging", client.getServerCapabilities().logging() != null);
            }

            auditService.auditClientSessionInitialized(
                    session.getSessionId(), serverName, null, serverInfoMap, capsMap, duration);

            log.info("MCP server '{}' connected — {} v{}, protocol {}, {} tools, {} resources, {} prompts; listing {}",
                    serverName,
                    client.getServerInfo() != null ? client.getServerInfo().name() : serverName,
                    client.getServerInfo() != null ? client.getServerInfo().version() : "?",
                    session.getAgreedVersion() != null ? session.getAgreedVersion() : "?",
                    session.getToolCount(),
                    session.getResources() != null ? session.getResources().size() : 0,
                    session.getPrompts() != null ? session.getPrompts().size() : 0,
                    outcomes.text());
            eventPublisher.publishEvent(ToolServerLinkEvent.up(serverName, wsTenantName, kind));

        } catch (Exception e) {
            long duration = System.currentTimeMillis() - startTime;
            String reason = McpErrors.reason(e);
            if (!stored) {
                closeQuietly(serverName, client, builtTransport); // nothing half-built is left behind by a retry
            }
            auditService.auditClientSessionInitFailed(null, serverName, reason, duration);
            if (kind == ConnectKind.AUTOMATIC) {
                // The reconnector logs the failed try once, with the next try's time (Step 50).
                log.debug("Reconnecting to server '{}' failed: {}", serverName, reason, e);
            } else {
                log.error("Failed to connect to server '{}': {}", serverName, reason, e);
                eventPublisher.publishEvent(ToolServerLinkEvent.connectFailed(serverName, wsTenantName,
                        LinkProblem.of(e), kind));
            }
            throw new RuntimeException("Failed to connect to MCP server '" + serverName + "': " + e.getMessage(), e);
        } finally {
            HttpMcpTransport.clearRequestOverrideHeaders();
        }
    }

    /**
     * Tells the reconnector when this session's connection is lost after it was set up (Step 50). Only the server's
     * current session counts: a replaced or closed one is ignored.
     */
    private void watchLink(String serverName, McpSession session, HttpMcpTransport transport) {
        transport.onLost(problem -> {
            if (shuttingDown || sessions.get(serverName) != session) {
                return;
            }
            log.warn("Lost the connection to tool server '{}': {}", serverName, problem.words());
            try (TenantScope ignored = TenantScope.of(session.getWsTenantName())) {
                auditService.auditClientSessionLost(session.getSessionId(), serverName, problem.words());
            } catch (RuntimeException e) {
                log.warn("The lost connection to '{}' couldn't be recorded: {}", serverName, e.getMessage());
            }
            try {
                // The session's record says so at once, not only once it is replaced (Step 50, found in its live
                // check: the record read "connected" for the whole outage).
                serverSessionRepository.markDisconnected(serverName);
            } catch (RuntimeException e) {
                log.warn("The record of the lost session of '{}' couldn't be updated: {}", serverName,
                        e.getMessage());
            }
            eventPublisher.publishEvent(ToolServerLinkEvent.lost(serverName, session.getWsTenantName(), problem));
        });
    }

    /** Closes a lost session the gateway's own reconnect replaced, without taking the server out of the registry. */
    private void retire(String serverName, McpSession previous) {
        try {
            previous.close();
        } catch (RuntimeException e) {
            log.debug("Closing the replaced session of '{}' failed: {}", serverName, e.getMessage());
        }
        log.info("Server '{}': the lost session {} was replaced by the gateway's reconnect", serverName,
                previous.getSessionId());
    }

    /** Closes what a failed connect built, so repeated tries leave nothing behind. Never throws. */
    private static void closeQuietly(String serverName, McpSyncClient client, HttpMcpTransport transport) {
        try {
            if (transport != null) {
                transport.closeGracefully().block();
            }
        } catch (RuntimeException e) {
            log.debug("Closing the failed connection to '{}' failed: {}", serverName, e.getMessage());
        }
        try {
            if (client != null) {
                client.close();
            }
        } catch (RuntimeException e) {
            log.debug("Closing the failed client of '{}' failed: {}", serverName, e.getMessage());
        }
    }

    /**
     * Dry-run connectivity probe for a candidate MCP server config used by the admin "Test Connection" flow.
     * Builds a transport + client, performs the MCP initialize handshake, counts advertised capabilities, then
     * tears everything down — WITHOUT storing a session, registering capabilities, persisting a session row, or
     * emitting connect audit events. This is deliberately NOT {@code synchronized} (it touches no shared state)
     * so a slow probe never blocks real connect/disconnect traffic. Throws with a human-readable message on any
     * failure (validation, handshake, or I/O); the caller turns that into a test result.
     */
    public ProbeResult probe(McpServerConfig config) throws Exception {
        KnownSecrets.learn(config.getUrl(), config.getHeaders(), config.getConfig()); // before any network call
        config.validate();
        HttpMcpTransport.clearRequestOverrideHeaders();
        long start = System.currentTimeMillis();

        HttpMcpTransport transport = new HttpMcpTransport(
                config.getUrl(), config.getHeaders(), config.getTimeout());
        McpSyncClient client = McpClient.sync(transport)
                .clientInfo(new McpSchema.Implementation("ws-agentic-gateway-probe", "1.0.0"))
                .capabilities(new McpSchema.ClientCapabilities(Map.of(), null, null, null))
                .build();
        try {
            client.initialize();
            if (!client.isInitialized()) {
                throw new RuntimeException("MCP initialize handshake did not complete");
            }

            McpSchema.ServerCapabilities caps = client.getServerCapabilities();
            int tools = (caps != null && caps.tools() != null) ? client.listTools().tools().size() : 0;
            int resources = (caps != null && caps.resources() != null) ? client.listResources().resources().size() : 0;
            int prompts = (caps != null && caps.prompts() != null) ? client.listPrompts().prompts().size() : 0;

            long latency = System.currentTimeMillis() - start;
            McpSchema.Implementation info = client.getServerInfo();
            log.info("Probe OK for {} — {} tool(s), {} resource(s), {} prompt(s) in {}ms",
                    EndpointFingerprint.originOf(config.getUrl()), tools, resources, prompts, latency);
            return new ProbeResult(
                    latency,
                    info != null ? info.name() : null,
                    info != null ? info.version() : null,
                    tools, resources, prompts);
        } finally {
            try {
                transport.closeGracefully().block();
            } catch (Exception ignore) {
                // best-effort teardown; the probe result is already computed
            }
            HttpMcpTransport.clearRequestOverrideHeaders();
        }
    }

    /** Successful {@link #probe} outcome — server identity + advertised capability counts + handshake latency. */
    public record ProbeResult(long latencyMs, String serverInfoName, String serverInfoVersion,
                              int toolCount, int resourceCount, int promptCount) {}

    ListingOutcomes fetchAndCacheTools(String serverName, McpSession session) {
        ListingOutcomes.Builder outcomes = ListingOutcomes.start(session.getCapabilities());
        String listing = null; // the kind whose call is running, so the one catch knows which kind ended the try
        try {
            McpSyncClient client = session.getClient();

            if (session.getCapabilities() != null &&
                    session.getCapabilities().tools() != null) {

 log.debug("Fetching tools for server '{}'...", serverName);
                long toolsStart = System.currentTimeMillis();
                listing = ListingOutcomes.TOOL;
                List<McpSchema.Tool> tools = client.listTools().tools();
                session.setTools(tools);
                outcomes.completed(ListingOutcomes.TOOL, tools.size());
                long toolsDuration = System.currentTimeMillis() - toolsStart;

                log.debug("Found {} tools:", tools.size());
                tools.forEach(tool ->
                        log.debug("- {} : {}", tool.name(),
                                tool.description() != null ? tool.description() : "No description")
                );

                List<String> toolNames = tools.stream().map(McpSchema.Tool::name).toList();
                auditService.auditClientToolsListFetched(session.getSessionId(), serverName, tools.size(), toolNames, toolsDuration);
            } else {
 log.debug("ℹ Server '{}' does not support tools capability", serverName);
            }

            if (session.getCapabilities() != null &&
                    session.getCapabilities().resources() != null) {

 log.debug("Fetching resources for server '{}'...", serverName);
                long resStart = System.currentTimeMillis();
                listing = ListingOutcomes.RESOURCE;
                List<McpSchema.Resource> resources = client.listResources().resources();
                session.setResources(resources);
                outcomes.completed(ListingOutcomes.RESOURCE, resources.size());
                long resDuration = System.currentTimeMillis() - resStart;
                log.debug("Found {} resources", resources.size());

                List<String> resourceUris = resources.stream().map(McpSchema.Resource::uri).toList();
                auditService.auditClientResourcesListFetched(session.getSessionId(), serverName, resources.size(), resourceUris, resDuration);
            }

            if (session.getCapabilities() != null &&
                    session.getCapabilities().prompts() != null) {

 log.debug("Fetching prompts for server '{}'...", serverName);
                long promptStart = System.currentTimeMillis();
                listing = ListingOutcomes.PROMPT;
                List<McpSchema.Prompt> prompts = client.listPrompts().prompts();
                session.setPrompts(prompts);
                outcomes.completed(ListingOutcomes.PROMPT, prompts.size());
                long promptDuration = System.currentTimeMillis() - promptStart;
                log.debug("Found {} prompts", prompts.size());

                List<String> promptNames = prompts.stream().map(McpSchema.Prompt::name).toList();
                auditService.auditClientPromptsListFetched(session.getSessionId(), serverName, prompts.size(), promptNames, promptDuration);
            }

        } catch (Exception e) {
 log.error("⚠ Failed to fetch capabilities for '{}': {}", serverName, e.getMessage());
            auditService.auditClientToolsListFailed(session.getSessionId(), serverName, e.getMessage(), 0);
            outcomes.ended(listing, e);
        }

        // Templates belong to resources, so they are listed only when the resources listing got an answer, in their
        // own try so a failure here leaves the other kinds' outcomes as they are.
        if (outcomes.listTemplates()) {
            try {
                List<McpSchema.ResourceTemplate> templates = session.getClient().listResourceTemplates().resourceTemplates();
                session.setTemplates(templates);
                outcomes.templates(templates.size());
                log.debug("Found {} resource templates for '{}'", templates.size(), serverName);
            } catch (Exception e) {
                outcomes.templatesFailed(e);
                if (McpErrors.isCapabilityUnsupported(e)) {
                    session.setTemplates(List.of());
                } else {
                    log.warn("Listing the resource templates of '{}' failed: {}", serverName, e.getMessage());
                }
            }
        }
        ListingOutcomes done = outcomes.build(ListingSequence.next());
        session.setLastOutcomes(done);
        return done;
    }

    /** Keeps the digest and origin of the server's address on the session; never the address, which can hold a key. */
    private static void keepEndpoint(McpSession session, String url) {
        try {
            EndpointFingerprint endpoint = EndpointFingerprint.of(url);
            session.setEndpoint(endpoint.s256(), endpoint.origin());
        } catch (RuntimeException e) {
            session.setEndpoint(null, EndpointFingerprint.UNREADABLE);
        }
    }

    /**
     * Publishes what the server declares, with a fingerprint per item, after the registry has learned the listing.
     * Its own try: nothing here can stop or undo the registry event, and an item with no standard form is skipped on
     * its own. Only kinds whose listing completed carry items; the others are left as they are.
     */
    private void publishSync(McpSession session, ListingOutcomes outcomes, CapabilitySyncEvent.Trigger trigger) {
        try {
            String owner = session.getServerName();
            List<DeclaredCapability> items = new ArrayList<>();
            List<CapabilitySyncEvent.Skipped> skipped = new ArrayList<>();
            List<String> notes = new ArrayList<>();
            if (session.getServerInfo() != null) {
                collect(McpDefinitions.server(session.getServerInfo(), session.getInstructions()), "SERVER", items,
                        skipped, notes);
            }
            if (completed(outcomes, ListingOutcomes.TOOL)) {
                collect(McpDefinitions.tools(owner, session.getTools()), ListingOutcomes.TOOL, items, skipped, notes);
            }
            if (completed(outcomes, ListingOutcomes.PROMPT)) {
                collect(McpDefinitions.prompts(owner, session.getPrompts()), ListingOutcomes.PROMPT, items, skipped,
                        notes);
            }
            if (completed(outcomes, ListingOutcomes.RESOURCE)) {
                collect(McpDefinitions.resources(owner, session.getResources()), ListingOutcomes.RESOURCE, items,
                        skipped, notes);
            }
            if (completed(outcomes, ListingOutcomes.RESOURCE_TEMPLATE)) {
                collect(McpDefinitions.templates(owner, session.getTemplates(), session.getResources()),
                        ListingOutcomes.RESOURCE_TEMPLATE, items, skipped, notes);
            }
            eventPublisher.publishEvent(new CapabilitySyncEvent(session.getWsTenantName(), "MCP", owner, null, trigger,
                    outcomes.sequence(), outcomes.listedAt(), outcomes.asMap(), items, skipped, notes,
                    session.getEndpointS256(), session.getEndpointOrigin(), session.getAgreedVersion(), null, null));
        } catch (Exception e) {
            log.warn("What server '{}' declares couldn't be fingerprinted this time: {}", session.getServerName(),
                    e.getMessage());
        }
    }

    private static boolean completed(ListingOutcomes outcomes, String kind) {
        return outcomes.of(kind).status() == ListingOutcome.Status.COMPLETED;
    }

    private static void collect(Projection projection, String kind, List<DeclaredCapability> items,
                                List<CapabilitySyncEvent.Skipped> skipped, List<String> notes) {
        items.addAll(projection.items());
        projection.skipped().forEach(key -> skipped.add(new CapabilitySyncEvent.Skipped(kind, key)));
        notes.addAll(projection.notes());
    }

    /**
     * Re-lists a server after its change notices (run by the re-list worker, under the server's lock, for the server's
     * current session only). Each notice received is audited under its own name.
     */
    void relistAfterNotice(String serverName, McpSession session, List<String> notices) {
        try (TenantScope ignored = TenantScope.of(session.getWsTenantName())) {
            relistInTenant(serverName, session, notices, CapabilitySyncEvent.Trigger.SERVER_NOTICE);
        }
    }

    public static final String NOT_CONNECTED = "The server isn't connected right now, so its lists couldn't be read. The "
            + "gateway reconnects it by itself.";
    public static final String NOT_LISTED = "The server's lists couldn't be read just now.";

    /**
     * What reading a server's lists again came to (engine plan Step 40): whether it had a session, whether its lists
     * were read and recorded, and the plain reason when something couldn't be read.
     */
    public record Relisted(boolean connected, boolean listed, String problem) {
    }

    /**
     * Reads a server's tools, resources and prompts again on its current session, as a change notice would, and
     * records the listing under {@code trigger} (NIGHTLY or CHECK_AGAIN): anything changed goes back to review through
     * the same path. Holds the server's lock, so it never overlaps a connect or another listing. A server with no
     * session isn't connected here (its reconnect runs by itself). Never throws.
     */
    public Relisted recheck(String serverName, CapabilitySyncEvent.Trigger trigger) {
        if (serverName == null || !sessions.containsKey(serverName)) {
            return new Relisted(false, false, NOT_CONNECTED);
        }
        java.util.concurrent.atomic.AtomicReference<Relisted> out =
                new java.util.concurrent.atomic.AtomicReference<>(new Relisted(false, false, NOT_CONNECTED));
        try {
            underServerLock(serverName, () -> {
                McpSession current = sessions.get(serverName);
                if (current == null) {
                    return;
                }
                try (TenantScope ignored = TenantScope.of(current.getWsTenantName())) {
                    ListingOutcomes outcomes = relistInTenant(serverName, current, List.of(), trigger);
                    out.set(outcomes == null ? new Relisted(true, false, NOT_LISTED)
                            : new Relisted(true, true, unread(outcomes)));
                }
            });
        } catch (RuntimeException e) {
            log.warn("Reading server '{}''s lists again failed: {}", serverName, e.getMessage());
            return new Relisted(true, false, NOT_LISTED);
        }
        return out.get();
    }

    /** The lists a listing couldn't read, in plain words, or null when all were read. */
    static String unread(ListingOutcomes outcomes) {
        List<String> kinds = new java.util.ArrayList<>();
        for (Map.Entry<String, ListingOutcome> e : outcomes.asMap().entrySet()) {
            if (!e.getValue().isComplete()) {
                kinds.add(switch (e.getKey()) {
                    case ListingOutcomes.TOOL -> "tools";
                    case ListingOutcomes.PROMPT -> "prompts";
                    case ListingOutcomes.RESOURCE -> "resources";
                    case ListingOutcomes.RESOURCE_TEMPLATE -> "resource templates";
                    default -> e.getKey().toLowerCase(java.util.Locale.ROOT);
                });
            }
        }
        return kinds.isEmpty() ? null : "These lists couldn't be read: " + String.join(", ", kinds) + ".";
    }

    /** Re-lists on the server's current session; returns the outcomes when the listing was registered, else null. */
    private ListingOutcomes relistInTenant(String serverName, McpSession session, List<String> notices,
                                           CapabilitySyncEvent.Trigger trigger) {
        for (String notice : notices) {
            auditService.auditClientNotificationReceived(session.getSessionId(), serverName, notice);
        }

        boolean registered = false;
        ListingOutcomes outcomes = null;
        try {
            outcomes = fetchAndCacheTools(serverName, session);

            JsonNode capsJson = null;
            if (session.getCapabilities() != null) {
                capsJson = objectMapper.valueToTree(Map.of(
                        "tools", session.getCapabilities().tools() != null,
                        "resources", session.getCapabilities().resources() != null,
                        "prompts", session.getCapabilities().prompts() != null,
                        "logging", session.getCapabilities().logging() != null
                ));
            }

            capabilityRegistrar.registerServer(
                    session.getSessionId(),
                    serverName,
                    session.getServerInfo() != null ? session.getServerInfo().name() : serverName,
                    session.getServerInfo() != null ? session.getServerInfo().version() : null,
                    session.getAgreedVersion(),
                    capsJson,
                    session.getTools(),
                    session.getResources(),
                    session.getTemplates(),
                    session.getPrompts(),
                    session.getWsTenantName()
            );

            if (trigger == CapabilitySyncEvent.Trigger.SERVER_NOTICE) {
                log.info("Server '{}' capabilities refreshed after WS Client-side notification", serverName);
            } else {
                log.info("Server '{}' lists read again ({})", serverName, trigger);
            }
            registered = true;

            eventPublisher.publishEvent(
                    new CapabilityRegistryChangedEvent("SOUTHBOUND_TOOLS_CHANGED", serverName));

        } catch (Exception e) {
            log.error("⚠ Failed to re-list server '{}' ({}): {}", serverName, trigger, e.getMessage(), e);
        }
        if (registered) {
            publishSync(session, outcomes, trigger);
            return outcomes;
        }
        return null;
    }

    /** The server's session if it has one now; never throws for a server that isn't connected. */
    public java.util.Optional<McpSession> findSession(String serverName) {
        return serverName == null ? java.util.Optional.empty() : java.util.Optional.ofNullable(sessions.get(serverName));
    }

    public McpSession getSession(String serverName) {
        McpSession session = sessions.get(serverName);
        if (session == null) {
            throw new SessionMissingException(sessionMissingReason(serverName));
        }
        return session;
    }

    /**
     * Explain WHY a server has no live session so the caller — ultimately the agent firing a tool — gets an
     * actionable message instead of a bare "not connected". A disabled server is an administrative block,
     * distinct from one that merely dropped its session or was never connected. Best-effort: any lookup
     * problem (no tenant in scope, etc.) falls back to the generic "not connected".
     */
    private String sessionMissingReason(String serverName) {
        try {
            String tenant = TenantContext.get();
            if (tenant != null && !tenant.isBlank()) {
                GatewayServerConfigEntity cfg =
                        serverConfigRepository.findByServerNameAndWsTenantName(serverName, tenant).orElse(null);
                if (cfg != null && !Boolean.TRUE.equals(cfg.getEnabled())) {
                    return "Server '" + serverName + "' is disabled by an administrator";
                }
            }
        } catch (Exception ignored) {
            // fall through to the generic message
        }
        return "Server '" + serverName + "' is not connected";
    }

    public McpSyncClient getClient(String serverName) {
        return getSession(serverName).getClient();
    }

    public Map<String, McpSession> getAllSessions() {
        return Map.copyOf(sessions);
    }

    public List<String> getServerNames() {
        return List.copyOf(sessions.keySet());
    }

    public boolean isConnected(String serverName) {
        McpSession session = sessions.get(serverName);
        if (session == null) {
            log.debug("Connectivity check failed for '{}': no in-memory session", serverName);
            return false;
        }

        boolean dbConnected = serverSessionRepository
                .findByServerNameAndStatus(serverName, "CONNECTED")
                .isPresent();
        if (!dbConnected) {
            log.debug("Connectivity check failed for '{}': DB status is not CONNECTED", serverName);
            return false;
        }

        boolean transportConnected = session.getTransport() != null && session.getTransport().isConnected();
        if (!transportConnected) {
            log.warn("Connectivity check failed for '{}': session='{}', dbStatus='CONNECTED', transportConnected=false",
                    serverName, session.getSessionId());
            return false;
        }

        if (!session.isActive()) {
            log.warn("Connectivity check note for '{}': session='{}' transportConnected=true but clientInitialized=false",
                    serverName, session.getSessionId());
        }

        return true;
    }

    /**
     * Ends the server's session on purpose (an admin's disconnect, disable, delete or update): the reconnector stops
     * trying to connect it (Step 50).
     */
    @Transactional
    public void disconnect(String serverName) {
        ReentrantLock lock = lockFor(serverName);
        lock.lock();
        try {
            disconnectLocked(serverName);
        } finally {
            lock.unlock();
        }
        eventPublisher.publishEvent(ToolServerLinkEvent.released(serverName));
    }

    /** Ends the server's session, holding its lock; tells no one it was on purpose. */
    private void disconnectLocked(String serverName) {
        McpSession session = sessions.remove(serverName);
        if (session != null) {
 log.debug("Disconnecting server '{}'...", serverName);
            try {
                session.close();
 log.debug("Server '{}' disconnected successfully", serverName);
            } catch (Exception e) {
 log.error("⚠ Error during disconnect for '{}': {}", serverName, e.getMessage());
            }

            if (!shuttingDown) {
                // In the background (build order step 56): never waiting on the records table while holding the
                // server's lock.
                try (TenantScope ignored = TenantScope.of(session.getWsTenantName())) {
                    auditService.auditClientSessionDisconnected(session.getSessionId(), serverName);
                } catch (Exception e) {
 log.error("⚠ Failed audit for '{}': {}", serverName, e.getMessage());
                }

                try {
                    int updated = serverSessionRepository.markDisconnected(serverName);
                    if (updated > 0) {
 log.debug("WS Client-side session marked DISCONNECTED for '{}' (rows={})",
                                serverName, updated);
                    } else {
 log.warn("⚠ No CONNECTED WS Client-side DB session row found to disconnect for '{}'",
                                serverName);
                    }
                } catch (Exception dbEx) {
 log.error("⚠ Failed to mark WS Client-side session DISCONNECTED for '{}': {}",
                            serverName, dbEx.getMessage(), dbEx);
                }

                try (TenantScope ignored = TenantScope.of(session.getWsTenantName())) {
                    capabilityRegistrar.removeServer(session.getSessionId(), serverName);
                    eventPublisher.publishEvent(new CapabilityRegistryChangedEvent("SERVER_DISCONNECTED", serverName));
                } catch (Exception e) {
 log.error("⚠ Failed to remove server '{}' from registry: {}",
                            serverName, e.getMessage());
                }
            }
        } else {
 log.warn("⚠ Server '{}' was not connected", serverName);
        }
    }

    @Transactional
    public void shutdown() {
 log.info("Gateway shutting down — disconnecting all WS Client-side MCP servers...");
        shuttingDown = true;
        relistWorker.shutdown();

        try {
            serverSessionRepository.markAllDisconnected();
 log.info("All WS Client-side sessions marked DISCONNECTED in DB");
        } catch (Exception e) {
 log.error("⚠ Failed to mark sessions DISCONNECTED in DB: {}", e.getMessage());
        }

        for (String serverName : List.copyOf(sessions.keySet())) {
            McpSession session;
            ReentrantLock lock = lockFor(serverName);
            boolean locked = false;
            try {
                // A connect in progress gets a moment to finish; a hanging one doesn't hold up the stop.
                locked = lock.tryLock(2, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            try {
                session = sessions.remove(serverName);
            } finally {
                if (locked) {
                    lock.unlock();
                }
            }
            if (session != null) {
                try (TenantScope ignored = TenantScope.of(session.getWsTenantName())) {
                    auditService.auditClientSessionDisconnectedSync(session.getSessionId(), serverName);
                } catch (Exception e) {
 log.error("⚠ Failed shutdown audit for '{}': {}", serverName, e.getMessage());
                }
                try {
                    session.close();
 log.info("Server '{}' disconnected", serverName);
                } catch (Exception e) {
 log.error("⚠ Error closing '{}': {}", serverName, e.getMessage());
                }
            }
        }
        sessions.clear();
 log.info("All WS Client-side sessions disconnected gracefully");
    }

    @Transactional
    public void cleanupOrphanedSessions() {
        try {
            List<GatewayMcpServerSessionEntity> orphaned = serverSessionRepository.findByStatus("CONNECTED");
            if (!orphaned.isEmpty()) {
                // Each record in the background (build order step 56), outside this transaction: a record that can't
                // be saved rolled the clean-up back and stopped the gateway's start.
                for (GatewayMcpServerSessionEntity session : orphaned) {
                    try (TenantScope ignored = TenantScope.of(session.getWsTenantName())) {
                        auditService.auditClientSessionDisconnected(session.getSessionId(), session.getServerName());
                    }
                }
                serverSessionRepository.markAllDisconnected();
 log.info("Startup cleanup: marked {} orphaned WS Client-side session(s) as DISCONNECTED", orphaned.size());
            } else {
 log.info("Startup cleanup: no orphaned WS Client-side sessions found");
            }
        } catch (Exception e) {
 log.error("⚠ Failed to cleanup orphaned WS Client-side sessions: {}", e.getMessage());
        }
    }

    /**
     * Puts a server's tenant on the thread for one step, so the step's records file under that tenant. Startup, the
     * re-list thread and shutdown carry none, and their records fell to "system", where the tenant's admins can't
     * see them. Closing restores what was there.
     */
    static final class TenantScope implements AutoCloseable {
        private final String previous;
        private final boolean changed;

        private TenantScope(String tenant) {
            previous = TenantContext.get();
            changed = tenant != null && !tenant.isBlank();
            if (changed) {
                TenantContext.set(tenant);
            }
        }

        static TenantScope of(String tenant) {
            return new TenantScope(tenant);
        }

        @Override
        public void close() {
            if (!changed) {
                return;
            }
            if (previous == null) {
                TenantContext.clear();
            } else {
                TenantContext.set(previous);
            }
        }
    }
}
