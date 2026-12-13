package com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config;

import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.ListingOutcome.Status;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.capability.service.McpCapabilityRegistrar;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.repository.GatewayMcpServerSessionRepository;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.repository.GatewayServerConfigRepository;
import io.modelcontextprotocol.client.McpSyncClient;
import io.modelcontextprotocol.spec.McpError;
import io.modelcontextprotocol.spec.McpSchema;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.context.ApplicationEventPublisher;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;
import static org.mockito.Mockito.when;

/**
 * How one listing of a tool server ends, per kind (M2 Decision 6): the one try for tools, resources and prompts ends
 * at the first call that throws, an unadvertised kind is a completed empty listing whatever happened to the others,
 * and templates follow resources in their own try.
 */
class ListingOutcomesTest {

    private final GatewayAuditService audit = mock(GatewayAuditService.class);
    private final McpSessionManager manager = new McpSessionManager(audit, mock(McpCapabilityRegistrar.class),
            mock(GatewayMcpServerSessionRepository.class), mock(ApplicationEventPublisher.class),
            mock(GatewayServerConfigRepository.class));
    private final McpSyncClient client = mock(McpSyncClient.class);

    private McpSession session(McpSchema.ServerCapabilities caps) {
        McpSession session = new McpSession("broker", client, null, "amitdev.local");
        session.setCapabilities(caps);
        return session;
    }

    private static McpSchema.ServerCapabilities caps(boolean tools, boolean resources, boolean prompts) {
        McpSchema.ServerCapabilities.Builder b = McpSchema.ServerCapabilities.builder();
        if (tools) {
            b.tools(false);
        }
        if (resources) {
            b.resources(false, false);
        }
        if (prompts) {
            b.prompts(false);
        }
        return b.build();
    }

    private static McpSchema.Tool tool(String name) {
        return McpSchema.Tool.builder().name(name).description("d").inputSchema(
                new McpSchema.JsonSchema("object", Map.of(), List.of(), null, null, null)).build();
    }

    private static McpError notSupported() {
        return new McpError(new McpSchema.JSONRPCResponse.JSONRPCError(-32601, "Method not found", null));
    }

    private void toolsAnswer(String... names) {
        when(client.listTools()).thenReturn(new McpSchema.ListToolsResult(
                java.util.Arrays.stream(names).map(ListingOutcomesTest::tool).toList(), null));
    }

    private void resourcesAnswer() {
        when(client.listResources()).thenReturn(new McpSchema.ListResourcesResult(List.of(
                McpSchema.Resource.builder().uri("file:///a").name("a").build()), null));
    }

    private void templatesAnswer() {
        when(client.listResourceTemplates()).thenReturn(new McpSchema.ListResourceTemplatesResult(List.of(
                new McpSchema.ResourceTemplate("file:///{x}", "t", null, null, null)), null));
    }

    @Test
    @DisplayName("tools and resources listed, prompts not advertised: completed, completed, not offered")
    void listedAndNotAdvertised() {
        toolsAnswer("a", "b");
        resourcesAnswer();
        templatesAnswer();
        ListingOutcomes out = manager.fetchAndCacheTools("broker", session(caps(true, true, false)));
        assertThat(out.text()).isEqualTo("TOOL=COMPLETED:2;PROMPT=NOT_OFFERED;RESOURCE=COMPLETED:1;RESOURCE_TEMPLATE=COMPLETED:1");
        verify(client, never()).listPrompts();
    }

    @Test
    @DisplayName("tools throws with every kind advertised: failed, the rest not run; nothing registered, audits as before")
    void toolsThrowsEveryKindAdvertised() {
        when(client.listTools()).thenThrow(new RuntimeException("connection reset"));
        McpSession session = session(caps(true, true, true));
        ListingOutcomes out = manager.fetchAndCacheTools("broker", session);
        assertThat(out.of("TOOL").status()).isEqualTo(Status.FAILED);
        assertThat(out.of("PROMPT").status()).isEqualTo(Status.NOT_RUN);
        assertThat(out.of("RESOURCE").status()).isEqualTo(Status.NOT_RUN);
        assertThat(out.of("RESOURCE_TEMPLATE").status()).isEqualTo(Status.NOT_RUN);
        assertThat(session.getTools()).isNull();
        assertThat(session.getResources()).isNull();
        assertThat(session.getPrompts()).isNull();
        verify(audit).auditClientToolsListFailed(anyString(), eq("broker"), eq("connection reset"), anyLong());
        verifyNoMoreInteractions(audit);
        verify(client, never()).listResourceTemplates();
    }

    @Test
    @DisplayName("tools and prompts advertised, resources not, tools throws: resources and templates not offered, prompts not run")
    void unadvertisedStaysNotOffered() {
        when(client.listTools()).thenThrow(new RuntimeException("boom"));
        ListingOutcomes out = manager.fetchAndCacheTools("broker", session(caps(true, false, true)));
        assertThat(out.text()).isEqualTo("TOOL=FAILED;PROMPT=NOT_RUN;RESOURCE=NOT_OFFERED;RESOURCE_TEMPLATE=NOT_OFFERED");
    }

    @Test
    @DisplayName("resources answers -32601: not offered, prompts not run, and templates still listed in their own try")
    void resourcesNotSupported() {
        toolsAnswer("a");
        when(client.listResources()).thenThrow(notSupported());
        templatesAnswer();
        ListingOutcomes out = manager.fetchAndCacheTools("broker", session(caps(true, true, true)));
        assertThat(out.text()).isEqualTo("TOOL=COMPLETED:1;PROMPT=NOT_RUN;RESOURCE=NOT_OFFERED;RESOURCE_TEMPLATE=COMPLETED:1");
        verify(client, never()).listPrompts();
    }

    @Test
    @DisplayName("templates answering -32601 are not offered; templates throwing touch no other outcome")
    void templatesOwnTry() {
        toolsAnswer("a");
        resourcesAnswer();
        when(client.listResourceTemplates()).thenThrow(notSupported());
        McpSession session = session(caps(true, true, false));
        ListingOutcomes out = manager.fetchAndCacheTools("broker", session);
        assertThat(out.of("RESOURCE_TEMPLATE").status()).isEqualTo(Status.NOT_OFFERED);
        assertThat(session.getTemplates()).isEmpty();

        McpSyncClient other = mock(McpSyncClient.class);
        when(other.listTools()).thenReturn(new McpSchema.ListToolsResult(List.of(tool("a")), null));
        when(other.listResources()).thenReturn(new McpSchema.ListResourcesResult(List.of(), null));
        when(other.listResourceTemplates()).thenThrow(new RuntimeException("timeout"));
        McpSession second = new McpSession("broker", other, null, "amitdev.local");
        second.setCapabilities(caps(true, true, false));
        ListingOutcomes failed = manager.fetchAndCacheTools("broker", second);
        assertThat(failed.text()).isEqualTo("TOOL=COMPLETED:1;PROMPT=NOT_OFFERED;RESOURCE=COMPLETED:0;RESOURCE_TEMPLATE=FAILED");
    }

    @Test
    @DisplayName("resources not advertised: resources and templates not offered, and templates/list is never called")
    void resourcesNotAdvertised() {
        toolsAnswer("a");
        ListingOutcomes out = manager.fetchAndCacheTools("broker", session(caps(true, false, false)));
        assertThat(out.of("RESOURCE").status()).isEqualTo(Status.NOT_OFFERED);
        assertThat(out.of("RESOURCE_TEMPLATE").status()).isEqualTo(Status.NOT_OFFERED);
        verify(client, never()).listResourceTemplates();
        verify(client, never()).listResources();
    }

    @Test
    @DisplayName("resources/list throws: resources failed, templates not run")
    void resourcesThrows() {
        toolsAnswer("a");
        when(client.listResources()).thenThrow(new RuntimeException("502"));
        ListingOutcomes out = manager.fetchAndCacheTools("broker", session(caps(true, true, false)));
        assertThat(out.of("RESOURCE").status()).isEqualTo(Status.FAILED);
        assertThat(out.of("RESOURCE_TEMPLATE").status()).isEqualTo(Status.NOT_RUN);
        verify(client, never()).listResourceTemplates();
    }

    @Test
    @DisplayName("no capabilities: nothing completed, and every listing gets a later sequence than the one before")
    void nullCapabilities() {
        ListingOutcomes first = manager.fetchAndCacheTools("broker", session(null));
        assertThat(first.asMap().values()).allMatch(o -> o.status() == Status.NOT_RUN);
        verify(client, never()).listTools();
        ListingOutcomes second = manager.fetchAndCacheTools("broker", session(null));
        assertThat(second.sequence()).isGreaterThan(first.sequence());
        verify(audit, never()).auditClientToolsListFetched(anyString(), anyString(), anyInt(), anyList(), anyLong());
        verify(audit, never()).auditClientToolsListFailed(any(), any(), any(), anyLong());
    }
}
