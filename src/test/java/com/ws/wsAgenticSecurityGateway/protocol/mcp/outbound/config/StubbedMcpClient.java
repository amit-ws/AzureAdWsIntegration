package com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config;

import io.modelcontextprotocol.client.McpClient;
import io.modelcontextprotocol.client.McpSyncClient;
import io.modelcontextprotocol.spec.McpSchema;
import org.mockito.Answers;
import org.mockito.MockedStatic;

import java.util.List;
import java.util.Map;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.when;

/**
 * A tool server stand-in for the session manager's connect and probe: McpClient.sync gives a client whose answers
 * the test sets, so no network is used. Close it after each test.
 */
final class StubbedMcpClient implements AutoCloseable {

    static final String AGREED = "2024-11-05";
    static final String INSTRUCTIONS = "Use the quote tools for prices.";

    final McpSyncClient client = mock(McpSyncClient.class);
    final McpClient.SyncSpec spec = mock(McpClient.SyncSpec.class, Answers.RETURNS_SELF);
    private final MockedStatic<McpClient> statics = mockStatic(McpClient.class);

    StubbedMcpClient(List<McpSchema.Tool> tools) {
        McpSchema.ServerCapabilities caps = McpSchema.ServerCapabilities.builder().tools(false).build();
        McpSchema.Implementation info = new McpSchema.Implementation("broker-demo", "Broker", "1.2.0");
        McpSchema.InitializeResult init = new McpSchema.InitializeResult(AGREED, caps, info, INSTRUCTIONS);
        statics.when(() -> McpClient.sync(any(io.modelcontextprotocol.spec.McpClientTransport.class))).thenReturn(spec);
        when(spec.build()).thenReturn(client);
        when(client.initialize()).thenReturn(init);
        when(client.isInitialized()).thenReturn(true);
        when(client.getServerInfo()).thenReturn(info);
        when(client.getServerCapabilities()).thenReturn(caps);
        when(client.getServerInstructions()).thenReturn(INSTRUCTIONS);
        when(client.getCurrentInitializationResult()).thenReturn(init);
        when(client.listTools()).thenReturn(new McpSchema.ListToolsResult(tools, null));
    }

    static McpSchema.Tool tool(String name, Map<String, Object> properties) {
        return McpSchema.Tool.builder().name(name).description("Gets " + name)
                .inputSchema(new McpSchema.JsonSchema("object", properties, List.of(), null, null, null)).build();
    }

    @Override
    public void close() {
        statics.close();
    }
}
