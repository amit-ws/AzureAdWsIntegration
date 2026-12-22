package com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config;

import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.CapabilityRegistryChangedEvent;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.CapabilitySyncEvent;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.DeclaredCapability;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.EndpointFingerprint;
import com.ws.wsAgenticSecurityGateway.common.crypto.KnownSecrets;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.capability.service.McpCapabilityRegistrar;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.repository.GatewayMcpServerSessionRepository;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.repository.GatewayServerConfigRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.InOrder;
import org.springframework.context.ApplicationEventPublisher;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

/**
 * What a connect and a change notice publish (M2 Stage 2, E3): the registry learns the server first, and the sync
 * event follows in its own try, with the agreed version, the instructions, the listing's sequence and the address's
 * digest. Nothing in the sync path can stop the registry event.
 */
class McpSessionManagerSyncEventTest {

    private static final String URL = "http://localhost:11010/mcp/";

    private final GatewayAuditService audit = mock(GatewayAuditService.class);
    private final McpCapabilityRegistrar registrar = mock(McpCapabilityRegistrar.class);
    private final ApplicationEventPublisher events = mock(ApplicationEventPublisher.class);
    private final McpSessionManager manager = new McpSessionManager(audit, registrar,
            mock(GatewayMcpServerSessionRepository.class), events, mock(GatewayServerConfigRepository.class));

    @AfterEach
    void forget() {
        KnownSecrets.forgetAllForTests();
    }

    private static McpServerConfig config() {
        McpServerConfig config = new McpServerConfig();
        config.setUrl(URL);
        config.setHeaders(Map.of());
        return config;
    }

    private List<Object> published() {
        ArgumentCaptor<Object> all = ArgumentCaptor.forClass(Object.class);
        verify(events, atLeastOnce()).publishEvent(all.capture());
        return all.getAllValues();
    }

    private List<CapabilitySyncEvent> syncs() {
        return published().stream().filter(CapabilitySyncEvent.class::isInstance).map(CapabilitySyncEvent.class::cast)
                .toList();
    }

    @Test
    @DisplayName("the sync event follows SERVER_CONNECTED, with the agreed version, instructions, sequence and endpoint")
    void publishedAfterTheRegistryEvent() throws Exception {
        try (StubbedMcpClient server = new StubbedMcpClient(List.of(StubbedMcpClient.tool("GET_QUOTE", Map.of())))) {
            manager.connect("broker", config(), "amitdev.local");
        }
        InOrder order = inOrder(events);
        order.verify(events).publishEvent(argThat((Object e) -> e instanceof CapabilityRegistryChangedEvent));
        order.verify(events).publishEvent(argThat((Object e) -> e instanceof CapabilitySyncEvent));

        CapabilitySyncEvent sync = syncs().get(0);
        assertThat(sync.trigger()).isEqualTo(CapabilitySyncEvent.Trigger.CONNECT);
        assertThat(sync.protocol()).isEqualTo("MCP");
        assertThat(sync.owner()).isEqualTo("broker");
        assertThat(sync.tenant()).isEqualTo("amitdev.local");
        assertThat(sync.agreedVersion()).isEqualTo("2024-11-05");
        assertThat(sync.sequence()).isPositive();
        assertThat(sync.endpointS256()).isEqualTo(EndpointFingerprint.of(URL).s256());
        assertThat(sync.endpointOrigin()).isEqualTo("http://localhost:11010");
        assertThat(sync.outcomesText()).isEqualTo("TOOL=COMPLETED:1;PROMPT=NOT_OFFERED;RESOURCE=NOT_OFFERED;RESOURCE_TEMPLATE=NOT_OFFERED");
        DeclaredCapability serverRow = sync.items().stream().filter(i -> i.kind().equals("SERVER")).findFirst().orElseThrow();
        assertThat(serverRow.definition().get("instructions").asText()).isEqualTo(StubbedMcpClient.INSTRUCTIONS);
        assertThat(sync.items()).extracting(DeclaredCapability::upstreamKey).containsExactly("server", "GET_QUOTE");
    }

    @Test
    @DisplayName("a tool holding NaN: SERVER_CONNECTED still goes out, and the sync event skips only that tool")
    void anItemWithNoStandardFormIsSkippedAlone() throws Exception {
        Map<String, Object> nan = Map.of("price", Map.of("type", "number", "maximum", Double.NaN));
        try (StubbedMcpClient server = new StubbedMcpClient(List.of(StubbedMcpClient.tool("GOOD", Map.of()),
                StubbedMcpClient.tool("BAD", nan)))) {
            manager.connect("broker", config(), "amitdev.local");
        }
        assertThat(published()).anyMatch(CapabilityRegistryChangedEvent.class::isInstance);
        CapabilitySyncEvent sync = syncs().get(0);
        assertThat(sync.items()).extracting(DeclaredCapability::upstreamKey).containsExactly("server", "GOOD");
        assertThat(sync.skipped()).containsExactly(new CapabilitySyncEvent.Skipped("TOOL", "BAD"));
        assertThat(sync.notes()).contains(CapabilitySyncEvent.NOT_FINGERPRINTED);
    }

    @Test
    @DisplayName("a SERVER_CONNECTED listener that throws doesn't stop the sync event")
    void aThrowingListenerDoesNotStopIt() throws Exception {
        doThrow(new IllegalStateException("listener failed")).when(events)
                .publishEvent(argThat((Object e) -> e instanceof CapabilityRegistryChangedEvent));
        try (StubbedMcpClient server = new StubbedMcpClient(List.of(StubbedMcpClient.tool("GET_QUOTE", Map.of())))) {
            manager.connect("broker", config(), "amitdev.local");
        }
        assertThat(syncs()).hasSize(1);
    }

    @Test
    @DisplayName("a notice re-list carries the connect's endpoint digest, with no configuration in scope")
    void aNoticeKeepsTheEndpoint() throws Exception {
        try (StubbedMcpClient server = new StubbedMcpClient(List.of(StubbedMcpClient.tool("GET_QUOTE", Map.of())))) {
            manager.connect("broker", config(), "amitdev.local");
            McpSession session = manager.getSession("broker");
            manager.relistAfterNotice("broker", session, List.of(McpSessionManager.RESOURCES_CHANGED));
        }
        List<CapabilitySyncEvent> syncs = syncs();
        assertThat(syncs).hasSize(2);
        CapabilitySyncEvent notice = syncs.get(1);
        assertThat(notice.trigger()).isEqualTo(CapabilitySyncEvent.Trigger.SERVER_NOTICE);
        assertThat(notice.endpointS256()).isEqualTo(syncs.get(0).endpointS256());
        assertThat(notice.sequence()).isGreaterThan(syncs.get(0).sequence());
        verify(audit).auditClientNotificationReceived(anyString(), eq("broker"), eq(McpSessionManager.RESOURCES_CHANGED));
    }

    @Test
    @DisplayName("Check again and the nightly check re-list the current session under their own trigger (Step 40)")
    void aRecheckListsAgainUnderItsTrigger() throws Exception {
        try (StubbedMcpClient server = new StubbedMcpClient(List.of(StubbedMcpClient.tool("GET_QUOTE", Map.of())))) {
            manager.connect("broker", config(), "amitdev.local");
            McpSessionManager.Relisted again = manager.recheck("broker", CapabilitySyncEvent.Trigger.CHECK_AGAIN);
            McpSessionManager.Relisted nightly = manager.recheck("broker", CapabilitySyncEvent.Trigger.NIGHTLY);
            assertThat(again).isEqualTo(new McpSessionManager.Relisted(true, true, null));
            assertThat(nightly.listed()).isTrue();
        }
        List<CapabilitySyncEvent> syncs = syncs();
        assertThat(syncs).extracting(CapabilitySyncEvent::trigger).containsExactly(
                CapabilitySyncEvent.Trigger.CONNECT, CapabilitySyncEvent.Trigger.CHECK_AGAIN,
                CapabilitySyncEvent.Trigger.NIGHTLY);
        assertThat(syncs.get(1).endpointS256()).isEqualTo(syncs.get(0).endpointS256());
        verify(registrar, times(3)).registerServer(any(), eq("broker"), any(), any(), any(), any(), any(), any(), any(),
                any(), any());
        verify(audit, org.mockito.Mockito.never()).auditClientNotificationReceived(anyString(), anyString(),
                anyString());
    }

    @Test
    @DisplayName("a recheck of a server with no session says it isn't connected and lists nothing")
    void aRecheckWithNoSessionSaysNotConnected() {
        McpSessionManager.Relisted r = manager.recheck("broker", CapabilitySyncEvent.Trigger.CHECK_AGAIN);
        assertThat(r).isEqualTo(new McpSessionManager.Relisted(false, false, McpSessionManager.NOT_CONNECTED));
        assertThat(manager.recheck(null, CapabilitySyncEvent.Trigger.NIGHTLY).connected()).isFalse();
        verify(registrar, org.mockito.Mockito.never()).registerServer(any(), any(), any(), any(), any(), any(), any(),
                any(), any(), any(), any());
    }

    @Test
    @DisplayName("a recheck whose registration fails says the lists weren't read")
    void aFailedRecheckSaysSo() throws Exception {
        try (StubbedMcpClient server = new StubbedMcpClient(List.of(StubbedMcpClient.tool("GET_QUOTE", Map.of())))) {
            manager.connect("broker", config(), "amitdev.local");
            doThrow(new IllegalStateException("registry down")).when(registrar).registerServer(any(), any(), any(),
                    any(), any(), any(), any(), any(), any(), any(), any());
            assertThat(manager.recheck("broker", CapabilitySyncEvent.Trigger.CHECK_AGAIN))
                    .isEqualTo(new McpSessionManager.Relisted(true, false, McpSessionManager.NOT_LISTED));
        }
    }

    @Test
    @DisplayName("registerServer throws: no sync event")
    void noSyncWhenRegistrationFails() throws Exception {
        doThrow(new IllegalStateException("registry down")).when(registrar).registerServer(any(), any(), any(), any(),
                any(), any(), any(), any(), any(), any(), any());
        try (StubbedMcpClient server = new StubbedMcpClient(List.of(StubbedMcpClient.tool("GET_QUOTE", Map.of())))) {
            manager.connect("broker", config(), "amitdev.local");
            manager.relistAfterNotice("broker", manager.getSession("broker"), List.of(McpSessionManager.TOOLS_CHANGED));
        }
        ArgumentCaptor<Object> all = ArgumentCaptor.forClass(Object.class);
        verify(events, org.mockito.Mockito.atLeast(0)).publishEvent(all.capture());
        assertThat(all.getAllValues()).noneMatch(CapabilitySyncEvent.class::isInstance);
    }

    @Test
    @DisplayName("both registerServer calls get the agreed version; disconnect publishes no sync event")
    void versionOnBothPathsAndNothingOnDisconnect() throws Exception {
        try (StubbedMcpClient server = new StubbedMcpClient(List.of(StubbedMcpClient.tool("GET_QUOTE", Map.of())))) {
            manager.connect("broker", config(), "amitdev.local");
            manager.relistAfterNotice("broker", manager.getSession("broker"), List.of(McpSessionManager.TOOLS_CHANGED));
            verify(registrar, times(2)).registerServer(any(), eq("broker"), any(), any(), eq("2024-11-05"), any(),
                    any(), any(), any(), any(), any());
            int before = syncs().size();
            manager.disconnect("broker");
            assertThat(syncs()).hasSize(before);
        }
        verify(registrar, org.mockito.Mockito.never()).registerServer(any(), any(), any(), any(), isNull(), any(),
                any(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("a failed connect records the server's own reply, not the client's generic wrapper")
    void failedConnectRecordsTheServersReason() {
        try (StubbedMcpClient server = new StubbedMcpClient(List.of())) {
            org.mockito.Mockito.when(server.client.initialize()).thenThrow(new RuntimeException(
                    "Client failed to initialize by explicit API call",
                    new RuntimeException(new IllegalStateException("HTTP 401: {\"error\": \"Invalid API key\"}"))));
            org.assertj.core.api.Assertions.assertThatThrownBy(() -> manager.connect("broker", config(), "amitdev.local"))
                    .isInstanceOf(RuntimeException.class);
        }
        verify(audit).auditClientSessionInitFailed(isNull(), eq("broker"),
                eq("HTTP 401: {\"error\": \"Invalid API key\"}"), org.mockito.ArgumentMatchers.anyLong());
    }
}
