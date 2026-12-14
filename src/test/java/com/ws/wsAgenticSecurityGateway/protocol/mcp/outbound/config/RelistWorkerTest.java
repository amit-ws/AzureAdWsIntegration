package com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config;

import io.modelcontextprotocol.client.McpClient;
import io.modelcontextprotocol.client.McpSyncClient;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.Answers;
import org.mockito.ArgumentCaptor;

import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

/**
 * Change notices re-list a server (M2 Decision 17): notices that arrive before the re-list runs make one re-list, a
 * replaced or closed session's notices are skipped, and resources and prompts notices are listened to beside tools.
 */
class RelistWorkerTest {

    private final List<Runnable> queued = new ArrayList<>();
    private final List<String> relisted = new ArrayList<>();
    private McpSession current;

    private RelistWorker worker() {
        return new RelistWorker((server, work) -> work.run(), queued::add, (server, session) -> session == current,
                (server, session, notices) -> relisted.add(server + " " + notices));
    }

    private void runQueued() {
        List<Runnable> now = new ArrayList<>(queued);
        queued.clear();
        now.forEach(Runnable::run);
    }

    private static McpSession session() {
        return new McpSession("broker", mock(McpSyncClient.class), null, "amitdev.local");
    }

    @Test
    @DisplayName("three notices before the re-list runs make one re-list, with every notice name in order")
    void threeNoticesOneRelist() {
        RelistWorker worker = worker();
        current = session();
        worker.submit("broker", current, McpSessionManager.TOOLS_CHANGED);
        worker.submit("broker", current, McpSessionManager.RESOURCES_CHANGED);
        worker.submit("broker", current, McpSessionManager.TOOLS_CHANGED);
        assertThat(queued).hasSize(1);
        runQueued();
        assertThat(relisted).containsExactly("broker [" + McpSessionManager.TOOLS_CHANGED + ", "
                + McpSessionManager.RESOURCES_CHANGED + ", " + McpSessionManager.TOOLS_CHANGED + "]");

        worker.submit("broker", current, McpSessionManager.PROMPTS_CHANGED);
        assertThat(queued).as("a notice after the re-list started queues another").hasSize(1);
    }

    @Test
    @DisplayName("a replaced or closed session's notices are skipped")
    void replacedOrClosedSkipped() {
        RelistWorker worker = worker();
        McpSession old = session();
        current = session();
        worker.submit("broker", old, McpSessionManager.TOOLS_CHANGED);
        runQueued();
        current = null; // closed
        McpSession closed = session();
        worker.submit("broker", closed, McpSessionManager.TOOLS_CHANGED);
        runQueued();
        worker.submit("broker", null, McpSessionManager.TOOLS_CHANGED);
        assertThat(queued).as("a notice before the session exists is skipped").isEmpty();
        assertThat(relisted).isEmpty();
    }

    @Test
    @DisplayName("notices from different servers re-list each server")
    void perServer() {
        RelistWorker worker = worker();
        current = session();
        worker.submit("broker", current, McpSessionManager.TOOLS_CHANGED);
        worker.submit("alpha", current, McpSessionManager.TOOLS_CHANGED);
        runQueued();
        assertThat(relisted).hasSize(2);
    }

    @Test
    @DisplayName("the client listens to tools, resources and prompts notices, each by its own name")
    @SuppressWarnings("unchecked")
    void allThreeConsumersRegistered() {
        McpClient.SyncSpec spec = mock(McpClient.SyncSpec.class, Answers.RETURNS_SELF);
        List<String> heard = new ArrayList<>();
        McpSessionManager.withChangeNotices(spec, heard::add);

        ArgumentCaptor<Consumer<List<io.modelcontextprotocol.spec.McpSchema.Tool>>> tools = ArgumentCaptor.forClass(Consumer.class);
        ArgumentCaptor<Consumer<List<io.modelcontextprotocol.spec.McpSchema.Resource>>> resources = ArgumentCaptor.forClass(Consumer.class);
        ArgumentCaptor<Consumer<List<io.modelcontextprotocol.spec.McpSchema.Prompt>>> prompts = ArgumentCaptor.forClass(Consumer.class);
        verify(spec).toolsChangeConsumer(tools.capture());
        verify(spec).resourcesChangeConsumer(resources.capture());
        verify(spec).promptsChangeConsumer(prompts.capture());
        tools.getValue().accept(List.of());
        resources.getValue().accept(List.of());
        prompts.getValue().accept(List.of());
        assertThat(heard).containsExactly(McpSessionManager.TOOLS_CHANGED, McpSessionManager.RESOURCES_CHANGED,
                McpSessionManager.PROMPTS_CHANGED);
    }
}
