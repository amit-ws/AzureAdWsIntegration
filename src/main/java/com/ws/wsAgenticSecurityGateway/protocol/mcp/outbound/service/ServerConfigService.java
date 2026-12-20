package com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.service;
import com.ws.wsAgenticSecurityGateway.common.crypto.KnownSecrets;
import com.ws.wsAgenticSecurityGateway.common.crypto.SecretCryptoService;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.CapabilityOwnerRemovedEvent;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.ListingSequence;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.McpServerConfig;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.McpSession;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.McpSessionManager;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.ToolServerConnector;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.ToolServerLink;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.ToolServerReconnector;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.dto.ServerConfigRequest;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.dto.ServerConfigResponse;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.dto.ServerConfigTestResponse;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.entity.GatewayServerConfigEntity;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.repository.GatewayServerConfigRepository;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Service
@Slf4j
public class ServerConfigService implements ToolServerConnector {

    private static final Pattern ENV_VAR_PATTERN = Pattern.compile("\\$\\{env:([^}]+)}");

    /** What an unsaved Test Connection that names a key from the gateway's settings is told (build order step 4). */
    static final String UNSAVED_TEST_NAMES_A_KEY = "Keys from the gateway's settings are filled in only for a saved "
            + "server, so they never go to an address nobody saved. Save the server and use Test on it, or type the "
            + "key in for this test.";
    private static final String REDACTED_MARKER = "***REDACTED***";

    private final GatewayServerConfigRepository configRepository;
    private final McpSessionManager sessionManager;
    private final GatewayAuditService auditService;
    private final SecretCryptoService cryptoService;
    private final ObjectMapper objectMapper;
    private final ApplicationEventPublisher eventPublisher;
    /** What MCP Servers shows about each server's reconnects (engine plan Step 50); none until it is set. */
    private volatile ToolServerReconnector links;

    public ServerConfigService(GatewayServerConfigRepository configRepository,
                               McpSessionManager sessionManager,
                               GatewayAuditService auditService,
                               SecretCryptoService cryptoService,
                               ObjectMapper objectMapper,
                               ApplicationEventPublisher eventPublisher) {
        this.configRepository = configRepository;
        this.sessionManager = sessionManager;
        this.auditService = auditService;
        this.cryptoService = cryptoService;
        this.objectMapper = objectMapper;
        this.eventPublisher = eventPublisher;
    }

    /** The reconnector whose state MCP Servers shows; null shows none. */
    @Autowired(required = false)
    public void setLinks(ToolServerReconnector links) {
        this.links = links;
    }

    @Transactional
    public ServerConfigResponse createServerConfig(ServerConfigRequest request) {
        String tenant = TenantContext.get();
        if (configRepository.existsByServerNameAndWsTenantName(request.getServerName(), tenant)) {
            throw new IllegalArgumentException(
                    "Server config '" + request.getServerName() + "' already exists");
        }

        GatewayServerConfigEntity entity = GatewayServerConfigEntity.builder()
                .serverName(request.getServerName())
                .type(request.getType() != null ? request.getType() : "http")
                .url(prepareUrlForStorage(tenant, request.getUrl(), null))
                .headers(toJsonNode(prepareHeadersForStorage(tenant, request.getHeaders(), null)))
                .serverConfig(toJsonNode(prepareServerConfigForStorage(tenant, request.getServerConfig(), null)))
                .timeoutSeconds(request.getTimeoutSeconds() != null ? request.getTimeoutSeconds() : 30)
                .enabled(request.getEnabled() != null ? request.getEnabled() : true)
                .autoConnect(request.getAutoConnect() != null ? request.getAutoConnect() : true)
                .wsTenantName(tenant)
                .build();

        entity = configRepository.save(entity);
        String maskedUrl = maskUrlForResponse(entity.getWsTenantName(), entity.getUrl());
        log.info("Server config '{}' created (url={})", entity.getServerName(), maskedUrl);

        auditService.auditServerConfigCreated(entity.getServerName(), maskedUrl);

        if (Boolean.TRUE.equals(entity.getEnabled()) && Boolean.TRUE.equals(entity.getAutoConnect())) {
            try {
                connectFromConfig(entity);
                log.debug("Server '{}' auto-connected after creation", entity.getServerName());
            } catch (Exception e) {
                log.warn("Auto-connect failed for '{}' after creation: {}",
                        entity.getServerName(), e.getMessage());
            }
        }

        return toResponse(entity);
    }

    @Transactional(readOnly = true)
    public List<ServerConfigResponse> listServerConfigs() {
        List<GatewayServerConfigEntity> entities = configRepository.findAllByWsTenantNameOrderByServerNameAsc(TenantContext.get());
        List<ServerConfigResponse> responses = new ArrayList<>();
        for (GatewayServerConfigEntity entity : entities) {
            responses.add(toResponse(entity));
        }
        return responses;
    }

    @Transactional(readOnly = true)
    public ServerConfigResponse getServerConfig(String serverName) {
        GatewayServerConfigEntity entity = configRepository.findByServerNameAndWsTenantName(serverName, TenantContext.get())
                .orElseThrow(() -> new NoSuchElementException(
                        "Server config '" + serverName + "' not found"));
        return toResponse(entity);
    }

    @Transactional
    public ServerConfigResponse updateServerConfig(String serverName, ServerConfigRequest request) {
        GatewayServerConfigEntity entity = configRepository.findByServerNameAndWsTenantName(serverName, TenantContext.get())
                .orElseThrow(() -> new NoSuchElementException(
                        "Server config '" + serverName + "' not found"));

        // A server the gateway is reconnecting, or whose connection was lost, counts as connected here: an admin's fix
        // to its settings is tried at once (Step 50).
        boolean wasConnected = sessionManager.isConnected(serverName) || sessionManager.hasSession(serverName)
                || isReconnecting(serverName);

        if (wasConnected) {
            try {
                sessionManager.disconnect(serverName);
                log.debug("Server '{}' disconnected before config update", serverName);
            } catch (Exception e) {
                log.warn("Error disconnecting '{}' before update: {}", serverName, e.getMessage());
            }
        }

        if (request.getUrl() != null) entity.setUrl(prepareUrlForStorage(entity.getWsTenantName(), request.getUrl(), entity.getUrl()));
        if (request.getType() != null) entity.setType(request.getType());
        if (request.getHeaders() != null) {
            Map<String, String> existingStoredHeaders = jsonNodeToStringMap(entity.getHeaders());
            Map<String, String> headersToStore =
                    prepareHeadersForStorage(entity.getWsTenantName(), request.getHeaders(), existingStoredHeaders);
            entity.setHeaders(toJsonNode(headersToStore));
        }
        if (request.getServerConfig() != null) {
            entity.setServerConfig(toJsonNode(prepareServerConfigForStorage(entity.getWsTenantName(),
                    request.getServerConfig(), jsonNodeToObjectMap(entity.getServerConfig()))));
        }
        if (request.getTimeoutSeconds() != null) entity.setTimeoutSeconds(request.getTimeoutSeconds());
        if (request.getEnabled() != null) entity.setEnabled(request.getEnabled());
        if (request.getAutoConnect() != null) entity.setAutoConnect(request.getAutoConnect());

        entity = configRepository.save(entity);
        log.info("Server config '{}' updated", serverName);

        auditService.auditServerConfigUpdated(serverName, maskUrlForResponse(entity.getWsTenantName(), entity.getUrl()), "Configuration updated");

        if (wasConnected && Boolean.TRUE.equals(entity.getEnabled())) {
            try {
                connectFromConfig(entity);
                log.debug("Server '{}' reconnected after config update", serverName);
            } catch (Exception e) {
                log.warn("Reconnect failed for '{}' after update: {}", serverName, e.getMessage());
            }
        }

        return toResponse(entity);
    }

    @Transactional
    public void deleteServerConfig(String serverName) {
        GatewayServerConfigEntity entity = configRepository.findByServerNameAndWsTenantName(serverName, TenantContext.get())
                .orElseThrow(() -> new NoSuchElementException(
                        "Server config '" + serverName + "' not found"));

        if (sessionManager.isConnected(serverName) || sessionManager.hasSession(serverName)
                || isReconnecting(serverName)) {
            try {
                sessionManager.disconnect(serverName); // also stops the gateway's own reconnects (Step 50)
                log.debug("Server '{}' disconnected before deletion", serverName);
            } catch (Exception e) {
                log.warn("Error disconnecting '{}' before deletion: {}", serverName, e.getMessage());
            }
        }

        configRepository.delete(entity);
        log.info("Server config '{}' deleted", serverName);
        // An admin's delete is the only thing that marks what the server declared as removed (applied after commit);
        // a disconnect, an update or a reconnect leaves those records as they are.
        eventPublisher.publishEvent(new CapabilityOwnerRemovedEvent(entity.getWsTenantName(), "MCP", serverName,
                ListingSequence.next(), Instant.now()));

        auditService.auditServerConfigDeleted(serverName);
    }

    public void connectServer(String serverName) {
        GatewayServerConfigEntity entity = configRepository.findByServerNameAndWsTenantName(serverName, TenantContext.get())
                .orElseThrow(() -> new NoSuchElementException(
                        "Server config '" + serverName + "' not found"));

        if (!Boolean.TRUE.equals(entity.getEnabled())) {
            throw new IllegalStateException("Server '" + serverName + "' is disabled. Enable it first.");
        }

        connectFromConfig(entity);
    }

    public void reconnectServer(String serverName) {
        GatewayServerConfigEntity entity = configRepository.findByServerNameAndWsTenantName(serverName, TenantContext.get())
                .orElseThrow(() -> new NoSuchElementException(
                        "Server config '" + serverName + "' not found"));

        if (!Boolean.TRUE.equals(entity.getEnabled())) {
            throw new IllegalStateException("Server '" + serverName + "' is disabled. Enable it first.");
        }

        if (sessionManager.isConnected(serverName)) {
            try {
                sessionManager.disconnect(serverName);
            } catch (Exception e) {
                log.warn("Error disconnecting '{}' before reconnect: {}", serverName, e.getMessage());
            }
        }

        connectFromConfig(entity);
    }

    @Transactional(readOnly = true)
    public List<GatewayServerConfigEntity> getStartupConfigs() {
        return configRepository.findByEnabledTrueAndAutoConnectTrue();
    }

    /**
     * Dry-run "Test Connection" for an UNSAVED config (the add/edit form). Probes the given URL + headers
     * without persisting anything. A still-masked secret is rejected up front (testing with a redacted value is
     * meaningless; the caller should re-enter it or test the saved server). Keys from the gateway's own settings
     * ({@code ${env:...}}) are never filled in here: they go only to a saved server's own saved address, through
     * {@link #testConnection(String)} and connect (engine plan, build order step 4), so an unsaved test that names one is
     * refused before anything is sent, and the refusal is recorded.
     * Not {@code @Transactional}: it does no DB work and must not hold a connection across the network probe.
     */
    public ServerConfigTestResponse testConnection(ServerConfigRequest request) {
        if (namesStoredKey(request)) {
            auditService.auditServerConfigTested(request.getServerName(), maskUrlForResponse(TenantContext.get(), request.getUrl()), false,
                    "Test refused: it named a key from the gateway's settings, which is filled in only for a saved "
                            + "server");
            throw new IllegalArgumentException(UNSAVED_TEST_NAMES_A_KEY);
        }
        Map<String, String> headers = request.getHeaders();
        assertNoMaskedSecret(headers);
        assertNoMaskedUrlSecret(request.getUrl());

        McpServerConfig cfg = new McpServerConfig();
        cfg.setType(request.getType() != null ? request.getType() : "http");
        cfg.setUrl(request.getUrl());
        cfg.setHeaders(headers);
        cfg.setConfig(request.getServerConfig());
        cfg.setTimeout(request.getTimeoutSeconds() != null ? request.getTimeoutSeconds() : 30);
        return runProbe(request.getServerName(), maskUrlForResponse(TenantContext.get(), request.getUrl()), cfg);
    }

    /**
     * Dry-run "Test Connection" for a SAVED config (re-validate an existing server). Loads the tenant-scoped
     * config, decrypts its stored secret headers + resolves env vars, and probes. Reads the entity in its own
     * short transaction, then probes outside any transaction.
     */
    public ServerConfigTestResponse testConnection(String serverName) {
        GatewayServerConfigEntity entity = loadForTenant(serverName);
        Map<String, String> resolvedHeaders = buildRuntimeHeaders(entity.getWsTenantName(), jsonNodeToStringMap(entity.getHeaders()));

        McpServerConfig cfg = new McpServerConfig();
        cfg.setType(entity.getType());
        cfg.setUrl(buildRuntimeUrl(entity.getWsTenantName(), entity.getUrl()));
        cfg.setHeaders(resolvedHeaders);
        cfg.setConfig(buildRuntimeServerConfig(entity.getWsTenantName(), jsonNodeToObjectMap(entity.getServerConfig())));
        cfg.setTimeout(entity.getTimeoutSeconds());
        return runProbe(serverName, maskUrlForResponse(entity.getWsTenantName(), entity.getUrl()), cfg);
    }

    /**
     * Flip a server's {@code enabled} flag without a full edit. Disabling a currently-connected server also
     * disconnects it (a disabled server must not keep a live session); enabling does NOT auto-connect — the
     * admin drives the explicit connect. No-op if already in the requested state.
     */
    @Transactional
    public ServerConfigResponse setEnabled(String serverName, boolean enabled) {
        GatewayServerConfigEntity entity = loadForTenant(serverName);

        if (Boolean.valueOf(enabled).equals(entity.getEnabled())) {
            return toResponse(entity);
        }

        if (!enabled && (sessionManager.isConnected(serverName) || sessionManager.hasSession(serverName)
                || isReconnecting(serverName))) {
            try {
                sessionManager.disconnect(serverName); // also stops the gateway's own reconnects (Step 50)
                log.debug("Server '{}' disconnected because it was disabled", serverName);
            } catch (Exception e) {
                log.warn("Error disconnecting '{}' while disabling: {}", serverName, e.getMessage());
            }
        }

        entity.setEnabled(enabled);
        entity = configRepository.save(entity);
        auditService.auditServerConfigUpdated(serverName, maskUrlForResponse(entity.getWsTenantName(), entity.getUrl()),
                enabled ? "Server enabled" : "Server disabled");
        log.info("Server config '{}' {}", serverName, enabled ? "enabled" : "disabled");
        return toResponse(entity);
    }

    private GatewayServerConfigEntity loadForTenant(String serverName) {
        return configRepository.findByServerNameAndWsTenantName(serverName, TenantContext.get())
                .orElseThrow(() -> new NoSuchElementException(
                        "Server config '" + serverName + "' not found"));
    }

    private ServerConfigTestResponse runProbe(String serverName, String url, McpServerConfig cfg) {
        try {
            McpSessionManager.ProbeResult r = sessionManager.probe(cfg);
            auditService.auditServerConfigTested(serverName, url, true,
                    "Test OK — " + r.latencyMs() + "ms, " + r.toolCount() + " tools, "
                            + r.resourceCount() + " resources, " + r.promptCount() + " prompts");
            return ServerConfigTestResponse.builder()
                    .ok(true)
                    .serverName(serverName)
                    .url(url)
                    .latencyMs(r.latencyMs())
                    .serverInfoName(r.serverInfoName())
                    .serverInfoVersion(r.serverInfoVersion())
                    .toolCount(r.toolCount())
                    .resourceCount(r.resourceCount())
                    .promptCount(r.promptCount())
                    .build();
        } catch (Exception e) {
            String msg = e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName();
            log.info("Test-connection failed for '{}' ({}): {}", serverName, url, msg);
            auditService.auditServerConfigTested(serverName, url, false, "Test failed — " + msg);
            return ServerConfigTestResponse.builder()
                    .ok(false)
                    .serverName(serverName)
                    .url(url)
                    .error(msg)
                    .build();
        }
    }

    private void assertNoMaskedSecret(Map<String, String> headers) {
        if (headers == null) return;
        for (Map.Entry<String, String> entry : headers.entrySet()) {
            if (isMaskedPlaceholder(entry.getValue())) {
                throw new IllegalArgumentException(
                        "Header '" + entry.getKey() + "' still holds a masked secret. Re-enter its real value to "
                                + "test, or use Test on the saved server.");
            }
        }
    }

    public void connectFromConfig(GatewayServerConfigEntity entity) {
        McpServerConfig mcpConfig = runtimeConfig(entity);
        try {
            sessionManager.connect(entity.getServerName(), mcpConfig, entity.getWsTenantName());
        } catch (Exception e) {
            throw new RuntimeException("Failed to connect server '" + entity.getServerName() + "': " + e.getMessage(), e);
        }
    }

    /**
     * The gateway's own reconnect (engine plan section 19, Step 50), with the settings saved for the server now, so a
     * key an admin changed is used by the next try. False, without trying, when the server's settings were removed or
     * it was disabled: nobody wants it connected any more.
     */
    @Override
    public boolean reconnect(String tenant, String serverName) throws Exception {
        GatewayServerConfigEntity entity = configRepository.findByServerNameAndWsTenantName(serverName, tenant)
                .orElse(null);
        if (entity == null || !Boolean.TRUE.equals(entity.getEnabled())) {
            return false;
        }
        sessionManager.connect(serverName, runtimeConfig(entity), entity.getWsTenantName(),
                McpSessionManager.ConnectKind.AUTOMATIC);
        return true;
    }

    /** The settings a connect uses: secrets decrypted and placeholders filled in, never stored this way. */
    private McpServerConfig runtimeConfig(GatewayServerConfigEntity entity) {
        Map<String, String> storedHeaders = jsonNodeToStringMap(entity.getHeaders());
        Map<String, String> resolvedHeaders = buildRuntimeHeaders(entity.getWsTenantName(), storedHeaders);

        Map<String, Object> config = buildRuntimeServerConfig(entity.getWsTenantName(), jsonNodeToObjectMap(entity.getServerConfig()));

        McpServerConfig mcpConfig = new McpServerConfig();
        mcpConfig.setType(entity.getType());
        mcpConfig.setUrl(buildRuntimeUrl(entity.getWsTenantName(), entity.getUrl()));
        mcpConfig.setHeaders(resolvedHeaders);
        mcpConfig.setConfig(config);
        mcpConfig.setTimeout(entity.getTimeoutSeconds());
        return mcpConfig;
    }

    private boolean isReconnecting(String serverName) {
        ToolServerReconnector reconnector = links;
        return reconnector != null && reconnector.isWatching(serverName);
    }

    private Map<String, String> resolveEnvVars(Map<String, String> headers) {
        if (headers == null || headers.isEmpty()) {
            return headers;
        }

        Map<String, String> resolved = new LinkedHashMap<>();
        for (Map.Entry<String, String> entry : headers.entrySet()) {
            String value = entry.getValue();
            if (value != null && value.contains("${env:")) {
                StringBuffer sb = new StringBuffer();
                Matcher matcher = ENV_VAR_PATTERN.matcher(value);
                while (matcher.find()) {
                    String varName = matcher.group(1);
                    String envValue = System.getenv(varName);
                    if (envValue != null) {
                        matcher.appendReplacement(sb, Matcher.quoteReplacement(envValue));
                        log.debug("Resolved env var '{}' for header '{}'", varName, entry.getKey());
                    } else {
                        log.warn("Environment variable '{}' not found for header '{}' — keeping literal",
                                varName, entry.getKey());
                        matcher.appendReplacement(sb, Matcher.quoteReplacement(matcher.group(0)));
                    }
                }
                matcher.appendTail(sb);
                resolved.put(entry.getKey(), sb.toString());
            } else {
                resolved.put(entry.getKey(), value);
            }
        }
        return resolved;
    }

    private Map<String, String> buildRuntimeHeaders(String tenant, Map<String, String> storedHeaders) {
        if (storedHeaders == null || storedHeaders.isEmpty()) {
            return storedHeaders;
        }

        Map<String, String> decrypted = new LinkedHashMap<>();
        for (Map.Entry<String, String> entry : storedHeaders.entrySet()) {
            try {
                String decryptedValue = cryptoService.decryptIfEncrypted(tenant, entry.getValue());
                // The header's name only: its value, stored or decrypted, is never logged, not even in part.
                log.debug("Header '{}' prepared for the connect", entry.getKey());
                decrypted.put(entry.getKey(), decryptedValue);
            } catch (Exception e) {
                throw new IllegalStateException(
                        "Failed to decrypt header '" + entry.getKey() + "' for server config runtime use", e);
            }
        }
        return resolveEnvVars(decrypted);
    }

    private ServerConfigResponse toResponse(GatewayServerConfigEntity entity) {
        Map<String, String> storedHeaders = jsonNodeToStringMap(entity.getHeaders());
        Map<String, String> maskedHeaders = maskHeadersForResponse(entity.getWsTenantName(), storedHeaders);
        Map<String, Object> serverConfigMap = maskServerConfigForResponse(entity.getWsTenantName(), jsonNodeToObjectMap(entity.getServerConfig()));

        boolean connected = sessionManager.isConnected(entity.getServerName());
        String connectionSessionId = null;
        java.time.LocalDateTime connectedAt = null;
        int toolCount = 0;
        int resourceCount = 0;
        int promptCount = 0;

        if (connected) {
            try {
                McpSession session = sessionManager.getSession(entity.getServerName());
                connectionSessionId = session.getSessionId();
                connectedAt = session.getConnectedAt();
                toolCount = session.getTools() != null ? session.getTools().size() : 0;
                resourceCount = session.getResources() != null ? session.getResources().size() : 0;
                promptCount = session.getPrompts() != null ? session.getPrompts().size() : 0;
            } catch (Exception e) {
                log.warn("Could not enrich session data for '{}': {}", entity.getServerName(), e.getMessage());
            }
        }

        return ServerConfigResponse.builder()
                .id(entity.getId())
                .serverName(entity.getServerName())
                .type(entity.getType())
                .url(maskUrlForResponse(entity.getWsTenantName(), entity.getUrl()))
                .headers(maskedHeaders)
                .serverConfig(serverConfigMap)
                .timeoutSeconds(entity.getTimeoutSeconds())
                .enabled(entity.getEnabled())
                .autoConnect(entity.getAutoConnect())
                .createdAt(entity.getCreatedAt())
                .updatedAt(entity.getUpdatedAt())
                .connected(connected)
                .connectionSessionId(connectionSessionId)
                .connectedAt(connectedAt)
                .toolCount(toolCount)
                .resourceCount(resourceCount)
                .promptCount(promptCount)
                .link(linkView(entity.getServerName()))
                .build();
    }

    /** The server's reconnect state for MCP Servers (Step 50); null when there is nothing to show. */
    private ToolServerLink linkView(String serverName) {
        ToolServerReconnector reconnector = links;
        if (reconnector == null) {
            return null;
        }
        try {
            ToolServerLink link = reconnector.view(serverName);
            return link == null || link.equals(ToolServerLink.NONE) ? null : link;
        } catch (RuntimeException e) {
            log.debug("The reconnect state of '{}' couldn't be read: {}", serverName, e.getMessage());
            return null;
        }
    }

    private Map<String, String> prepareHeadersForStorage(String tenant, Map<String, String> incomingHeaders,
                                                         Map<String, String> existingStoredHeaders) {
        if (incomingHeaders == null) return null;

        Map<String, String> headersToStore = new LinkedHashMap<>();
        for (Map.Entry<String, String> entry : incomingHeaders.entrySet()) {
            String key = entry.getKey();
            String incomingValue = entry.getValue();

            if (incomingValue == null) {
                headersToStore.put(key, null);
                continue;
            }

            String existingStoredValue = existingStoredHeaders != null
                    ? existingStoredHeaders.get(key)
                    : null;
            if (existingStoredValue == null && existingStoredHeaders != null) {
                existingStoredValue = findHeaderValueIgnoreCase(existingStoredHeaders, key);
            }

            if (isMaskedPlaceholder(incomingValue)) {
                if (existingStoredValue != null &&
                        (cryptoService.isEncryptedValue(existingStoredValue) || isSecretHeaderKey(key))) {
                    headersToStore.put(key, existingStoredValue);
                    continue;
                }
                throw new IllegalArgumentException(
                        "Masked value received for header '" + key + "' but no existing secret is available. "
                                + "Resubmit the real value.");
            }

            if (isSecretHeaderKey(key) && !containsEnvPlaceholder(incomingValue)) {
                headersToStore.put(key, cryptoService.encrypt(tenant, incomingValue.trim()));
            } else {
                headersToStore.put(key, incomingValue.trim());
            }
        }
        return headersToStore;
    }

    private Map<String, String> maskHeadersForResponse(String tenant, Map<String, String> storedHeaders) {
        if (storedHeaders == null) return null;

        Map<String, String> masked = new LinkedHashMap<>();
        for (Map.Entry<String, String> entry : storedHeaders.entrySet()) {
            String key = entry.getKey();
            String value = entry.getValue();

            String plainValue;
            try {
                plainValue = cryptoService.decryptIfEncrypted(tenant, value);
            } catch (Exception e) {
                log.warn("Failed to decrypt header '{}' for response masking: {}", key, e.getMessage());
                plainValue = null;
            }

            if (isSecretHeaderKey(key) && plainValue != null && !containsEnvPlaceholder(plainValue)) {
                masked.put(key, maskValue(plainValue));
            } else {
                masked.put(key, plainValue);
            }
        }
        return masked;
    }

    /** The one rule for secret names (KnownSecrets.isSecretName), so storage encryption and masking can't drift apart. */
    private boolean isSecretHeaderKey(String headerKey) {
        return KnownSecrets.isSecretName(headerKey);
    }

    private boolean isMaskedPlaceholder(String value) {
        return value != null && value.contains(REDACTED_MARKER);
    }

    private boolean containsEnvPlaceholder(String value) {
        return value != null && value.contains("${env:");
    }

    /** Whether an unsaved config names a key from the gateway's settings anywhere: its address, headers or settings. */
    private boolean namesStoredKey(ServerConfigRequest request) {
        if (containsEnvPlaceholder(request.getUrl())) {
            return true;
        }
        if (request.getHeaders() != null) {
            for (Map.Entry<String, String> h : request.getHeaders().entrySet()) {
                if (containsEnvPlaceholder(h.getKey()) || containsEnvPlaceholder(h.getValue())) {
                    return true;
                }
            }
        }
        if (request.getServerConfig() == null) {
            return false;
        }
        try {
            return containsEnvPlaceholder(objectMapper.writeValueAsString(request.getServerConfig()));
        } catch (Exception e) {
            return true;   // settings that can't be read aren't sent either
        }
    }

    /**
     * What admins and records see of a stored key: the marker, plus the last 4 characters when the key is at least 16
     * long, enough to tell keys apart without giving much away (the usual console practice). Before, the first 4 and
     * the last 4 both showed: half of a 16-character key, in every record of a change.
     */
    static String maskValue(String value) {
        if (value == null) return null;
        if (value.length() < 16) return REDACTED_MARKER;
        return REDACTED_MARKER + value.substring(value.length() - 4);
    }

    private String findHeaderValueIgnoreCase(Map<String, String> headers, String requestedKey) {
        if (headers == null || requestedKey == null) return null;
        for (Map.Entry<String, String> entry : headers.entrySet()) {
            if (requestedKey.equalsIgnoreCase(entry.getKey())) {
                return entry.getValue();
            }
        }
        return null;
    }

    // ── URL query-string secret handling (mirrors the header flow: encrypt at rest, mask on read, decrypt on use) ──
    // API keys are commonly passed in the URL (e.g. ?apikey=KEY). Those must not sit in the DB in plaintext.

    /** Encrypt sensitive URL query params (apikey/token/key/…) for storage; preserve a masked/unchanged secret. */
    private String prepareUrlForStorage(String tenant, String incomingUrl, String existingStoredUrl) {
        if (incomingUrl == null) {
            return null;
        }
        int q = incomingUrl.indexOf('?');
        if (q < 0) {
            return incomingUrl;   // no query string → no URL secrets
        }
        String base = incomingUrl.substring(0, q);
        List<String[]> params = parseQuery(incomingUrl.substring(q + 1));
        Map<String, String> existing = queryParamsDecoded(existingStoredUrl);
        for (String[] p : params) {
            if (p[1] == null || !isSecretHeaderKey(p[0])) {
                continue;
            }
            String decoded = urlDecode(p[1]);
            if (isMaskedPlaceholder(decoded)) {
                String prev = existing.get(p[0]);
                if (prev != null && (cryptoService.isEncryptedValue(prev) || isSecretHeaderKey(p[0]))) {
                    p[1] = urlEncode(prev);   // keep the stored secret (edit didn't change the key)
                    continue;
                }
                throw new IllegalArgumentException("Masked value received for URL parameter '" + p[0]
                        + "' but no existing secret is available. Resubmit the real value.");
            }
            if (cryptoService.isEncryptedValue(decoded) || containsEnvPlaceholder(decoded)) {
                p[1] = urlEncode(decoded);   // already encrypted, or an ${env:...} placeholder — store verbatim
            } else {
                p[1] = urlEncode(cryptoService.encrypt(tenant, decoded.trim()));
            }
        }
        return rebuildUrl(base, params);
    }

    /** Mask sensitive URL query params for API responses. Works for stored (encrypted) or plaintext URLs. */
    private String maskUrlForResponse(String tenant, String url) {
        if (url == null) {
            return null;
        }
        int q = url.indexOf('?');
        if (q < 0) {
            return url;
        }
        String base = url.substring(0, q);
        List<String[]> params = parseQuery(url.substring(q + 1));
        for (String[] p : params) {
            if (p[1] == null || !isSecretHeaderKey(p[0])) {
                continue;
            }
            String plain;
            try {
                plain = cryptoService.decryptIfEncrypted(tenant, urlDecode(p[1]));
            } catch (Exception e) {
                continue;
            }
            if (!containsEnvPlaceholder(plain)) {
                p[1] = urlEncode(maskValue(plain));
            }
        }
        return rebuildUrl(base, params);
    }

    /** Decrypt sensitive URL query params to their real values (+ resolve env vars) for the outbound connection. */
    private String buildRuntimeUrl(String tenant, String url) {
        if (url == null) {
            return null;
        }
        int q = url.indexOf('?');
        if (q < 0) {
            return url;
        }
        String base = url.substring(0, q);
        List<String[]> params = parseQuery(url.substring(q + 1));
        for (String[] p : params) {
            if (p[1] == null || !isSecretHeaderKey(p[0])) {
                continue;
            }
            String plain;
            try {
                plain = cryptoService.decryptIfEncrypted(tenant, urlDecode(p[1]));
            } catch (Exception e) {
                throw new IllegalStateException("Failed to decrypt URL parameter '" + p[0]
                        + "' for server config runtime use", e);
            }
            p[1] = urlEncode(resolveEnvVarInValue(plain));
        }
        return rebuildUrl(base, params);
    }

    private void assertNoMaskedUrlSecret(String url) {
        if (url == null) {
            return;
        }
        int q = url.indexOf('?');
        if (q < 0) {
            return;
        }
        for (String[] p : parseQuery(url.substring(q + 1))) {
            if (p[1] != null && isSecretHeaderKey(p[0]) && isMaskedPlaceholder(urlDecode(p[1]))) {
                throw new IllegalArgumentException("URL parameter '" + p[0] + "' still holds a masked secret. "
                        + "Re-enter its real value to test, or use Test on the saved server.");
            }
        }
    }

    // ── server_config secret handling (top-level string values under secret-named keys) ──

    private Map<String, Object> prepareServerConfigForStorage(String tenant, Map<String, Object> incoming,
                                                              Map<String, Object> existing) {
        if (incoming == null) {
            return null;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        for (Map.Entry<String, Object> e : incoming.entrySet()) {
            Object v = e.getValue();
            if (!(v instanceof String s) || !isSecretHeaderKey(e.getKey())) {
                out.put(e.getKey(), v);
                continue;
            }
            if (isMaskedPlaceholder(s)) {
                Object prev = existing != null ? existing.get(e.getKey()) : null;
                out.put(e.getKey(), prev != null ? prev : s);
            } else if (cryptoService.isEncryptedValue(s) || containsEnvPlaceholder(s)) {
                out.put(e.getKey(), s);
            } else {
                out.put(e.getKey(), cryptoService.encrypt(tenant, s.trim()));
            }
        }
        return out;
    }

    private Map<String, Object> maskServerConfigForResponse(String tenant, Map<String, Object> stored) {
        if (stored == null) {
            return null;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        for (Map.Entry<String, Object> e : stored.entrySet()) {
            Object v = e.getValue();
            if (v instanceof String s && isSecretHeaderKey(e.getKey())) {
                String plain;
                try {
                    plain = cryptoService.decryptIfEncrypted(tenant, s);
                } catch (Exception ex) {
                    plain = null;
                }
                out.put(e.getKey(), plain != null && !containsEnvPlaceholder(plain) ? maskValue(plain) : plain);
            } else {
                out.put(e.getKey(), v);
            }
        }
        return out;
    }

    private Map<String, Object> buildRuntimeServerConfig(String tenant, Map<String, Object> stored) {
        if (stored == null) {
            return null;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        for (Map.Entry<String, Object> e : stored.entrySet()) {
            Object v = e.getValue();
            if (v instanceof String s && isSecretHeaderKey(e.getKey())) {
                out.put(e.getKey(), resolveEnvVarInValue(cryptoService.decryptIfEncrypted(tenant, s)));
            } else {
                out.put(e.getKey(), v);
            }
        }
        return out;
    }

    // ── URL query helpers ──

    private static List<String[]> parseQuery(String query) {
        List<String[]> out = new ArrayList<>();
        if (query == null || query.isEmpty()) {
            return out;
        }
        for (String part : query.split("&")) {
            int eq = part.indexOf('=');
            out.add(eq < 0 ? new String[]{part, null} : new String[]{part.substring(0, eq), part.substring(eq + 1)});
        }
        return out;
    }

    private static String rebuildUrl(String base, List<String[]> params) {
        if (params.isEmpty()) {
            return base;
        }
        StringBuilder sb = new StringBuilder(base).append('?');
        for (int i = 0; i < params.size(); i++) {
            if (i > 0) {
                sb.append('&');
            }
            sb.append(params.get(i)[0]);
            if (params.get(i)[1] != null) {
                sb.append('=').append(params.get(i)[1]);
            }
        }
        return sb.toString();
    }

    private Map<String, String> queryParamsDecoded(String url) {
        Map<String, String> m = new LinkedHashMap<>();
        if (url == null) {
            return m;
        }
        int q = url.indexOf('?');
        if (q < 0) {
            return m;
        }
        for (String[] p : parseQuery(url.substring(q + 1))) {
            if (p[1] != null) {
                m.put(p[0], urlDecode(p[1]));
            }
        }
        return m;
    }

    private static String urlEncode(String v) {
        return java.net.URLEncoder.encode(v, java.nio.charset.StandardCharsets.UTF_8);
    }

    private static String urlDecode(String v) {
        return java.net.URLDecoder.decode(v, java.nio.charset.StandardCharsets.UTF_8);
    }

    private String resolveEnvVarInValue(String value) {
        if (value == null || !value.contains("${env:")) {
            return value;
        }
        StringBuffer sb = new StringBuffer();
        Matcher m = ENV_VAR_PATTERN.matcher(value);
        while (m.find()) {
            String env = System.getenv(m.group(1));
            m.appendReplacement(sb, Matcher.quoteReplacement(env != null ? env : m.group(0)));
        }
        m.appendTail(sb);
        return sb.toString();
    }

    private JsonNode toJsonNode(Object value) {
        if (value == null) return null;
        try {
            return objectMapper.valueToTree(value);
        } catch (Exception e) {
            log.warn("Failed to convert to JsonNode: {}", e.getMessage());
            return null;
        }
    }

    private Map<String, String> jsonNodeToStringMap(JsonNode node) {
        if (node == null || node.isNull()) return null;
        try {
            Map<String, String> map = new LinkedHashMap<>();
            node.fields().forEachRemaining(entry ->
                    map.put(entry.getKey(), entry.getValue().asText()));
            return map;
        } catch (Exception e) {
            log.warn("Failed to convert JsonNode to Map<String,String>: {}", e.getMessage());
            return null;
        }
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> jsonNodeToObjectMap(JsonNode node) {
        if (node == null || node.isNull()) return null;
        try {
            return objectMapper.convertValue(node, Map.class);
        } catch (Exception e) {
            log.warn("Failed to convert JsonNode to Map<String,Object>: {}", e.getMessage());
            return null;
        }
    }
}
