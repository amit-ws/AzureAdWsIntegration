package com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.entity.GatewayServerConfigEntity;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.health.WsClientHealthProperties;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.service.ServerConfigService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;

import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.timeout;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * At the start every tool server connects at the same time, and the gateway waits for them only so long (engine plan
 * section 19, Step 50): one that can't be reached, or answers slowly, no longer holds the others or the gateway's
 * doors. Those still connecting finish in the background; one that fails is left to the gateway's own reconnects.
 */
class McpClientInitializerTest {

    private final ServerConfigService configs = mock(ServerConfigService.class);
    private final CountDownLatch slowMayFinish = new CountDownLatch(1);
    private ListAppender<ILoggingEvent> logs;

    @AfterEach
    void release() {
        slowMayFinish.countDown();
        if (logs != null) {
            ((Logger) LoggerFactory.getLogger(McpClientInitializer.class)).detachAppender(logs);
        }
    }

    private static GatewayServerConfigEntity server(String name) {
        GatewayServerConfigEntity e = new GatewayServerConfigEntity();
        e.setServerName(name);
        e.setType("http");
        e.setUrl("http://127.0.0.1:11010/mcp/");
        return e;
    }

    private static org.mockito.ArgumentMatcher<GatewayServerConfigEntity> named(String name) {
        return c -> c != null && name.equals(c.getServerName());
    }

    @Test
    @DisplayName("a slow server holds up neither the others nor the doors, and a failed one is counted for the retries")
    void boundedWait() throws Exception {
        GatewayServerConfigEntity fast = server("fast");
        GatewayServerConfigEntity slow = server("slow");
        GatewayServerConfigEntity broken = server("broken");
        when(configs.getStartupConfigs()).thenReturn(List.of(slow, fast, broken));
        doAnswer(inv -> {
            slowMayFinish.await(30, TimeUnit.SECONDS);
            return null;
        }).when(configs).connectFromConfig(argThat(named("slow")));
        doThrow(new RuntimeException("Connection refused")).when(configs).connectFromConfig(argThat(named("broken")));
        logs = new ListAppender<>();
        logs.start();
        ((Logger) LoggerFactory.getLogger(McpClientInitializer.class)).addAppender(logs);
        WsClientHealthProperties properties = new WsClientHealthProperties();
        properties.setStartupWaitSeconds(1);

        long started = System.nanoTime();
        new McpClientInitializer(configs, mock(McpSessionManager.class), properties).run(null);
        long tookMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);

        assertThat(tookMs).as("the wait ends after the startup wait, not when the slow server answers")
                .isBetween(900L, 10_000L);
        verify(configs).connectFromConfig(argThat(named("fast")));
        assertThat(logs.list).anyMatch(e -> e.getFormattedMessage().equals("Success: 1 server(s)"));
        assertThat(logs.list).anyMatch(e -> e.getFormattedMessage()
                .equals("Failed:  1 server(s); the gateway tries them again by itself"));
        assertThat(logs.list).anyMatch(e -> e.getFormattedMessage()
                .startsWith("Still connecting after 1 s: slow"));

        slowMayFinish.countDown();
        verify(configs, timeout(5_000)).connectFromConfig(argThat(named("slow")));
    }

    @Test
    @DisplayName("servers connect at the same time: three that each take a while finish in about the time of one")
    void inParallel() throws Exception {
        when(configs.getStartupConfigs()).thenReturn(List.of(server("a"), server("b"), server("c")));
        doAnswer(inv -> {
            Thread.sleep(600);
            return null;
        }).when(configs).connectFromConfig(org.mockito.ArgumentMatchers.any());
        WsClientHealthProperties properties = new WsClientHealthProperties();

        long started = System.nanoTime();
        new McpClientInitializer(configs, mock(McpSessionManager.class), properties).run(null);
        long tookMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);

        assertThat(tookMs).as("one at a time would take 1.8 s").isLessThan(1_500L);
    }
}
