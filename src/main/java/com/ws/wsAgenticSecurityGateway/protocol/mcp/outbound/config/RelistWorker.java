package com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config;

import lombok.extern.slf4j.Slf4j;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executor;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.BiPredicate;

/**
 * Re-lists a tool server after it says its tools, resources or prompts changed. Notices for one server that arrive
 * before its re-list runs are coalesced into one re-list. The re-list runs on the worker's own thread, never on the
 * client library's notification thread (blocking there can deadlock), holding the server's lock in the session manager
 * (one lock per server since engine plan Step 50), and only when the session that sent the notices is still the
 * server's current one (a replaced or closed session is skipped).
 */
@Slf4j
final class RelistWorker {

    /** Re-lists one server's session; the notice names are the ones received, in order, to be audited. */
    interface Relister {
        void relist(String serverName, McpSession session, List<String> notices);
    }

    /** Runs work for one server while holding that server's lock. */
    interface ServerGuard {
        void underLock(String serverName, Runnable work);
    }

    private record Pending(McpSession session, List<String> notices) {
    }

    private final ServerGuard guard;
    private final Executor executor;
    private final BiPredicate<String, McpSession> isCurrent;
    private final Relister relister;
    private final Map<String, Pending> pending = new HashMap<>();

    RelistWorker(ServerGuard guard, Executor executor, BiPredicate<String, McpSession> isCurrent, Relister relister) {
        this.guard = guard;
        this.executor = executor;
        this.isCurrent = isCurrent;
        this.relister = relister;
    }

    /** The worker the session manager uses: one daemon thread for every server. */
    static RelistWorker onOwnThread(ServerGuard guard, BiPredicate<String, McpSession> isCurrent, Relister relister) {
        ExecutorService thread = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "mcp-relist");
            t.setDaemon(true);
            return t;
        });
        return new RelistWorker(guard, thread, isCurrent, relister);
    }

    /** Records a notice from a session; queues a re-list unless one for that server is already waiting. */
    void submit(String serverName, McpSession session, String notice) {
        if (session == null) {
            return; // the notice came before the connect finished; the connect's own listing is authoritative
        }
        boolean queue;
        synchronized (pending) {
            Pending waiting = pending.get(serverName);
            queue = waiting == null;
            if (waiting == null || waiting.session() != session) {
                waiting = new Pending(session, new ArrayList<>());
                pending.put(serverName, waiting);
            }
            waiting.notices().add(notice);
        }
        if (queue) {
            try {
                executor.execute(() -> drain(serverName));
            } catch (RuntimeException e) {
                synchronized (pending) {
                    pending.remove(serverName);
                }
                log.warn("A change notice from server '{}' couldn't be queued: {}", serverName, e.getMessage());
            }
        }
    }

    private void drain(String serverName) {
        Pending next;
        synchronized (pending) {
            next = pending.remove(serverName);
        }
        if (next == null) {
            return;
        }
        try {
            guard.underLock(serverName, () -> {
                if (!isCurrent.test(serverName, next.session())) {
                    log.debug("Change notices from a replaced or closed session of '{}' were skipped", serverName);
                    return;
                }
                relister.relist(serverName, next.session(), List.copyOf(next.notices()));
            });
        } catch (RuntimeException e) {
            log.error("Re-listing server '{}' after its change notice failed: {}", serverName, e.getMessage(), e);
        }
    }

    void shutdown() {
        if (executor instanceof ExecutorService service) {
            service.shutdownNow();
        }
    }
}
