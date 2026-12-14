package com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config;

import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.health.WsClientHealthProperties;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import jakarta.annotation.PreDestroy;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Future;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.DoubleSupplier;
import java.util.function.Supplier;

/**
 * Keeps every tool server that should be connected, connected (engine plan section 19, Step 50). A server the gateway
 * lost, or couldn't connect at the start or for an admin, is tried again by itself: at once when the server said it no
 * longer knows the gateway's session (it restarted), otherwise after a short wait that doubles after each failed try,
 * with some randomness so many gateways don't retry in step, up to a most (5 minutes by default). It keeps trying until
 * the server is back, unless the server refuses the gateway's sign-in or its settings aren't valid: trying again can't
 * help then, so the server waits for an admin. An admin's disconnect, disable or delete stops the tries; an admin's
 * connect replaces them. Each try uses the settings saved for the server at that moment.
 *
 * <p>A call whose session the server forgot waits for the reconnect, for a bounded time, and is sent once more on the
 * new session ({@link #renewNow}): the MCP specification has such a server refuse the call without running it.
 */
@Component
@Slf4j
public class ToolServerReconnector {

    /** Plans a try after a delay: the gateway's own threads, or by hand in a test. */
    interface Planner {
        Future<?> plan(Runnable task, long delayMillis);

        default void stop() {
        }
    }

    /** A server the gateway is reconnecting, or that waits for an admin. Guarded by itself. */
    private static final class Watch {
        final String serverName;
        String tenant;
        String state;
        int failedTries;
        Instant lostAt;
        Instant nextTryAt;
        LinkProblem problem;
        Future<?> planned;
        boolean trying;

        Watch(String serverName) {
            this.serverName = serverName;
        }
    }

    /** The last time a server was connected again after it was lost. */
    private record Reconnected(Instant at, String by, Integer tries) {
    }

    private final McpSessionManager sessions;
    private final Supplier<ToolServerConnector> connectors;
    private final WsClientHealthProperties properties;
    private final GatewayAuditService auditService;
    private final Clock clock;
    private final Planner planner;
    private final DoubleSupplier random;

    private final Map<String, Watch> watches = new ConcurrentHashMap<>();
    private final Map<String, Reconnected> history = new ConcurrentHashMap<>();

    @Autowired
    public ToolServerReconnector(McpSessionManager sessions, ObjectProvider<ToolServerConnector> connectors,
                                 WsClientHealthProperties properties, GatewayAuditService auditService) {
        this(sessions, connectors::getIfAvailable, properties, auditService, Clock.systemUTC(), ownThreads(),
                () -> ThreadLocalRandom.current().nextDouble());
    }

    ToolServerReconnector(McpSessionManager sessions, Supplier<ToolServerConnector> connectors,
                          WsClientHealthProperties properties, GatewayAuditService auditService, Clock clock,
                          Planner planner, DoubleSupplier random) {
        this.sessions = sessions;
        this.connectors = connectors;
        this.properties = properties;
        this.auditService = auditService;
        this.clock = clock;
        this.planner = planner;
        this.random = random;
    }

    private static Planner ownThreads() {
        AtomicInteger count = new AtomicInteger();
        ScheduledThreadPoolExecutor pool = new ScheduledThreadPoolExecutor(2, r -> {
            Thread t = new Thread(r, "tool-server-reconnect-" + count.incrementAndGet());
            t.setDaemon(true);
            return t;
        });
        pool.setRemoveOnCancelPolicy(true);
        return new Planner() {
            @Override
            public Future<?> plan(Runnable task, long delayMillis) {
                return pool.schedule(task, delayMillis, TimeUnit.MILLISECONDS);
            }

            @Override
            public void stop() {
                pool.shutdownNow();
            }
        };
    }

    @PreDestroy
    void stop() {
        planner.stop();
    }

    @EventListener
    public void onLinkEvent(ToolServerLinkEvent event) {
        if (event == null || event.serverName() == null || event.kind() == null) {
            return;
        }
        switch (event.kind()) {
            case LOST, CONNECT_FAILED -> lost(event.serverName(), event.tenant(), event.problem());
            case UP -> up(event.serverName(), event.how());
            case RELEASED -> release(event.serverName());
        }
    }

    /** A regular check found the server's connection closed without having been told: it is tried again. */
    public void foundClosed(String tenant, String serverName) {
        if (!watches.containsKey(serverName)) {
            lost(serverName, tenant, LinkProblem.FOUND_CLOSED);
        }
    }

    /** Whether the gateway is reconnecting the server, or it waits for an admin. */
    public boolean isWatching(String serverName) {
        return serverName != null && watches.containsKey(serverName);
    }

    /** What MCP Servers shows about the server's connection. */
    public ToolServerLink view(String serverName) {
        if (serverName == null) {
            return ToolServerLink.NONE;
        }
        Watch watch = watches.get(serverName);
        Reconnected last = history.get(serverName);
        if (watch == null && last == null) {
            return ToolServerLink.NONE;
        }
        String state = null;
        int failed = 0;
        Instant next = null;
        String problem = null;
        Instant lostAt = null;
        if (watch != null) {
            synchronized (watch) {
                state = watch.state;
                failed = watch.failedTries;
                next = watch.nextTryAt;
                problem = watch.problem != null ? watch.problem.words() : null;
                lostAt = watch.lostAt;
            }
        }
        return new ToolServerLink(state, failed, next, problem, lostAt, last != null ? last.at() : null,
                last != null ? last.by() : null, last != null ? last.tries() : null);
    }

    /**
     * Gets a working session for a call the server refused because it no longer knew the gateway's session (HTTP 404).
     * Waits for a reconnect another thread is doing, or reconnects here, for at most the configured wait. The caller
     * sends its call once more on the session returned. Throws, saying the call wasn't sent, when no session could be
     * made in time; the gateway keeps trying by itself.
     */
    public McpSession renewNow(String serverName, McpSession failed) {
        McpSession current = sessions.findSession(serverName).orElse(null);
        if (usable(current, failed)) {
            return current;
        }
        boolean locked;
        try {
            locked = sessions.tryLockServer(serverName, Math.max(1, properties.getReconnectWaitSeconds()) * 1000L);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw notSent(serverName);
        }
        if (!locked) {
            throw notSent(serverName);
        }
        try {
            current = sessions.findSession(serverName).orElse(null);
            if (usable(current, failed)) {
                return current; // another thread reconnected it while this one waited
            }
            String tenant = failed != null && failed.getWsTenantName() != null ? failed.getWsTenantName()
                    : TenantContext.get();
            Watch watch = watches.computeIfAbsent(serverName, Watch::new);
            synchronized (watch) {
                if (watch.tenant == null) {
                    watch.tenant = tenant;
                }
                if (watch.lostAt == null) {
                    watch.lostAt = clock.instant();
                }
                if (watch.problem == null) {
                    watch.problem = LinkProblem.SESSION_ENDED;
                }
                if (ToolServerLink.NEEDS_ATTENTION.equals(watch.state) || !properties.isAutoReconnect()) {
                    throw notSent(serverName);
                }
                watch.state = ToolServerLink.RECONNECTING;
                cancel(watch); // this try takes the place of the planned one
                watch.trying = true;
            }
            boolean wanted = false;
            Exception failure = null;
            try {
                wanted = connectHere(tenant, serverName);
            } catch (Exception e) {
                failure = e;
            }
            afterTry(watch, wanted, failure);
            current = sessions.findSession(serverName).orElse(null);
            if (failure == null && wanted && usable(current, failed)) {
                return current;
            }
            throw notSent(serverName);
        } finally {
            sessions.unlockServer(serverName);
        }
    }

    private static boolean usable(McpSession session, McpSession failed) {
        return session != null && session != failed && session.getTransport() != null
                && session.getTransport().isConnected();
    }

    private static SessionMissingException notSent(String serverName) {
        return new SessionMissingException("Server '" + serverName + "' lost the gateway's session and isn't "
                + "connected again yet, so the call wasn't sent; the gateway keeps reconnecting it, try again in a moment");
    }

    /** The server should be connected but isn't: plans a try, unless one is planned or running. */
    void lost(String serverName, String tenant, LinkProblem problem) {
        if (sessions.isShuttingDown()) {
            return;
        }
        LinkProblem why = problem != null ? problem : LinkProblem.SETUP_FAILED;
        Watch watch = watches.computeIfAbsent(serverName, Watch::new);
        long delay;
        synchronized (watch) {
            if (tenant != null) {
                watch.tenant = tenant;
            }
            watch.problem = why;
            if (watch.lostAt == null) {
                watch.lostAt = clock.instant();
            }
            if (!properties.isAutoReconnect() || !why.worthRetrying()) {
                needsAttention(watch, why, properties.isAutoReconnect()
                        ? "trying again can't help" : "reconnecting by itself is turned off");
                return;
            }
            watch.state = ToolServerLink.RECONNECTING;
            if (watch.planned != null || watch.trying) {
                return; // a try is already planned or running
            }
            delay = why == LinkProblem.SESSION_ENDED ? 0 : initialDelayMillis();
            plan(watch, delay);
        }
        log.warn("Tool server '{}' will be reconnected by the gateway: {} (first try in {} s)", serverName,
                why.words(), seconds(delay));
    }

    /** The server is connected again: its tries end, and a reconnect after a loss is kept for MCP Servers. */
    void up(String serverName, McpSessionManager.ConnectKind how) {
        Watch watch = watches.remove(serverName);
        if (watch == null) {
            return;
        }
        int tries;
        Instant lostAt;
        String tenant;
        synchronized (watch) {
            cancel(watch);
            tries = watch.failedTries + 1;
            lostAt = watch.lostAt;
            tenant = watch.tenant;
        }
        Instant now = clock.instant();
        boolean automatic = how == McpSessionManager.ConnectKind.AUTOMATIC;
        history.put(serverName, new Reconnected(now, automatic ? ToolServerLink.BY_GATEWAY : ToolServerLink.BY_ADMIN,
                automatic ? tries : null));
        long unavailableMs = lostAt != null ? Math.max(0, Duration.between(lostAt, now).toMillis()) : 0;
        if (!automatic) {
            log.info("Tool server '{}' was connected again by an admin after {} s", serverName,
                    seconds(unavailableMs));
            return;
        }
        log.info("Tool server '{}' reconnected by the gateway after {} {}; it was unavailable for {} s", serverName,
                tries, tries == 1 ? "try" : "tries", seconds(unavailableMs));
        McpSession session = sessions.findSession(serverName).orElse(null);
        try (McpSessionManager.TenantScope ignored = McpSessionManager.TenantScope.of(tenant)) {
            auditService.auditClientSessionReconnected(session != null ? session.getSessionId() : null, serverName,
                    tries, unavailableMs);
        } catch (RuntimeException e) {
            log.warn("The reconnect of '{}' couldn't be recorded: {}", serverName, e.getMessage());
        }
    }

    /** Nobody wants the server connected now (an admin ended its connection): its tries stop. */
    void release(String serverName) {
        Watch watch = watches.remove(serverName);
        if (watch == null) {
            return;
        }
        synchronized (watch) {
            cancel(watch);
        }
        log.info("Tool server '{}' is no longer reconnected by the gateway: an admin ended its connection",
                serverName);
    }

    private void tryNow(Watch watch) {
        String tenant;
        synchronized (watch) {
            watch.planned = null;
            if (watches.get(watch.serverName) != watch || watch.trying
                    || !ToolServerLink.RECONNECTING.equals(watch.state)) {
                return;
            }
            watch.trying = true;
            watch.nextTryAt = null;
            tenant = watch.tenant;
        }
        if (sessions.isShuttingDown()) {
            synchronized (watch) {
                watch.trying = false;
            }
            return;
        }
        boolean wanted = false;
        Exception failure = null;
        try {
            wanted = connectHere(tenant, watch.serverName);
        } catch (Exception e) {
            failure = e;
        }
        try {
            afterTry(watch, wanted, failure);
        } catch (RuntimeException e) {
            log.error("Planning the next reconnect of '{}' failed: {}", watch.serverName, e.getMessage(), e);
        }
    }

    private boolean connectHere(String tenant, String serverName) throws Exception {
        ToolServerConnector connector = connectors.get();
        if (connector == null) {
            throw new IllegalStateException("No tool server settings are available");
        }
        try (McpSessionManager.TenantScope ignored = McpSessionManager.TenantScope.of(tenant)) {
            return connector.reconnect(tenant, serverName);
        }
    }

    /** After a try: done, no longer wanted, or the next try is planned (or the server waits for an admin). */
    private void afterTry(Watch watch, boolean wanted, Exception failure) {
        long delay = -1;
        LinkProblem why = null;
        int tries;
        synchronized (watch) {
            watch.trying = false;
            if (watches.get(watch.serverName) != watch) {
                return; // connected (its UP ended the tries) or released while this try ran
            }
            if (failure == null) {
                if (!wanted) {
                    watches.remove(watch.serverName, watch);
                    log.info("Tool server '{}' is no longer reconnected by the gateway: it was removed or disabled",
                            watch.serverName);
                    return;
                }
                if (sessions.isConnected(watch.serverName)) {
                    watches.remove(watch.serverName, watch); // someone else connected it first
                    return;
                }
                failure = new IllegalStateException("The server wasn't connected after the try");
            }
            watch.failedTries++;
            tries = watch.failedTries;
            why = LinkProblem.of(failure);
            watch.problem = why;
            int most = properties.getMaxReconnectAttempts();
            if (!why.worthRetrying()) {
                needsAttention(watch, why, "trying again can't help");
                return;
            }
            if (most > 0 && tries >= most) {
                needsAttention(watch, why, "it failed " + tries + " times, the most set for the gateway");
                return;
            }
            delay = backoffMillis(tries);
            plan(watch, delay);
        }
        log.warn("Reconnecting tool server '{}' failed (try {}): {}; next try in {} s", watch.serverName, tries,
                why.words(), seconds(delay));
    }

    /** The server waits for an admin: no try is planned. Caller holds the watch. */
    private void needsAttention(Watch watch, LinkProblem why, String because) {
        cancel(watch);
        watch.state = ToolServerLink.NEEDS_ATTENTION;
        log.warn("Tool server '{}' isn't reconnected by the gateway ({}): {}. An admin needs to connect it",
                watch.serverName, because, why.words());
    }

    /** Plans the next try. Caller holds the watch. */
    private void plan(Watch watch, long delayMillis) {
        if (watch.planned != null) {
            watch.planned.cancel(false); // one chain of tries per server, never two
        }
        watch.nextTryAt = clock.instant().plusMillis(delayMillis);
        try {
            watch.planned = planner.plan(() -> tryNow(watch), delayMillis);
        } catch (RuntimeException rejected) {
            watch.planned = null; // the gateway is stopping
            watch.nextTryAt = null;
        }
    }

    /** Cancels the planned try. Caller holds the watch. */
    private static void cancel(Watch watch) {
        if (watch.planned != null) {
            watch.planned.cancel(false);
            watch.planned = null;
        }
        watch.nextTryAt = null;
    }

    private long initialDelayMillis() {
        return Math.max(1, properties.getReconnectInitialDelaySeconds()) * 1000L;
    }

    /**
     * The wait after {@code failedTries} failed tries: the first wait, doubled after each failure, up to the most;
     * half of it fixed and half random ("equal jitter"), so the wait never falls below half and gateways spread out.
     */
    long backoffMillis(int failedTries) {
        long first = initialDelayMillis();
        long most = Math.max(first, Math.max(1, properties.getReconnectMaxDelaySeconds()) * 1000L);
        int doublings = Math.min(Math.max(failedTries - 1, 0), 20);
        long base = Math.min(most, first << doublings);
        long half = base / 2;
        double r = Math.min(1.0, Math.max(0.0, random.getAsDouble()));
        return half + Math.round(r * (base - half));
    }

    private static String seconds(long millis) {
        return millis % 1000 == 0 ? String.valueOf(millis / 1000) : String.format("%.1f", millis / 1000.0);
    }
}
