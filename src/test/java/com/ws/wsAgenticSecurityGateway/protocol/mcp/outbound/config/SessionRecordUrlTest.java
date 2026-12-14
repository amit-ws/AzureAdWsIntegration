package com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.common.crypto.KnownSecrets;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.capability.service.McpCapabilityRegistrar;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.entity.GatewayMcpServerSessionEntity;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.entity.GatewayServerConfigEntity;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.repository.GatewayMcpServerSessionRepository;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.repository.GatewayServerConfigRepository;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.service.ServerConfigService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.slf4j.LoggerFactory;
import org.springframework.context.ApplicationEventPublisher;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * An address's key never reaches the session record or a log line (M2 Stage 2, V13): the record keeps the address
 * without its query or user part, and the probe's and the startup's log lines name only the origin.
 */
class SessionRecordUrlTest {

    private static final String KEY = "Zq7SessionRecordKey41";
    private static final String URL = "https://mcp.example.test:8443/mcp?apikey=" + KEY + "&x=1";

    private final GatewayMcpServerSessionRepository sessionRows = mock(GatewayMcpServerSessionRepository.class);
    private final McpSessionManager manager = new McpSessionManager(mock(GatewayAuditService.class),
            mock(McpCapabilityRegistrar.class), sessionRows, mock(ApplicationEventPublisher.class),
            mock(GatewayServerConfigRepository.class));

    @AfterEach
    void forget() {
        KnownSecrets.forgetAllForTests();
    }

    private static ListAppender<ILoggingEvent> capture(Class<?> type) {
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        ((Logger) LoggerFactory.getLogger(type)).addAppender(appender);
        return appender;
    }

    private static McpServerConfig config() {
        McpServerConfig config = new McpServerConfig();
        config.setUrl(URL);
        config.setHeaders(Map.of());
        return config;
    }

    @Test
    @DisplayName("the session record keeps the address without its query, and no log line of the connect names the key")
    void sessionRecordHasNoQuery() throws Exception {
        ListAppender<ILoggingEvent> logs = capture(McpSessionManager.class);
        try (StubbedMcpClient server = new StubbedMcpClient(List.of(StubbedMcpClient.tool("GET_QUOTE", Map.of())))) {
            manager.connect("alpha", config(), "amitdev.local");
        }
        ArgumentCaptor<GatewayMcpServerSessionEntity> row = ArgumentCaptor.forClass(GatewayMcpServerSessionEntity.class);
        verify(sessionRows).save(row.capture());
        assertThat(row.getValue().getServerUrl()).isEqualTo("https://mcp.example.test:8443/mcp");
        assertThat(logs.list).noneMatch(e -> e.getFormattedMessage().contains(KEY) || e.getFormattedMessage().contains("apikey"));
    }

    @Test
    @DisplayName("the Test Connection log line names only the origin")
    void probeLogsOrigin() throws Exception {
        ListAppender<ILoggingEvent> logs = capture(McpSessionManager.class);
        try (StubbedMcpClient server = new StubbedMcpClient(List.of(StubbedMcpClient.tool("GET_QUOTE", Map.of())))) {
            manager.probe(config());
        }
        assertThat(logs.list).anyMatch(e -> e.getFormattedMessage().startsWith("Probe OK for https://mcp.example.test:8443 "));
        assertThat(logs.list).noneMatch(e -> e.getFormattedMessage().contains(KEY) || e.getFormattedMessage().contains("/mcp?"));
    }

    @Test
    @DisplayName("the startup line for a stored address holding its key in plain text shows no query string")
    void startupLineShowsOrigin() {
        ServerConfigService configs = mock(ServerConfigService.class);
        GatewayServerConfigEntity stored = new GatewayServerConfigEntity();
        stored.setServerName("alpha");
        stored.setType("http");
        stored.setUrl(URL);
        when(configs.getStartupConfigs()).thenReturn(List.of(stored));
        ListAppender<ILoggingEvent> logs = capture(McpClientInitializer.class);
        new McpClientInitializer(configs, mock(McpSessionManager.class),
                new com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.health.WsClientHealthProperties()).run(null);
        assertThat(logs.list).anyMatch(e -> e.getFormattedMessage()
                .equals("Connecting to server: alpha (type http, address https://mcp.example.test:8443)"));
        assertThat(logs.list).noneMatch(e -> e.getFormattedMessage().contains(KEY) || e.getFormattedMessage().contains("?"));
    }
}
