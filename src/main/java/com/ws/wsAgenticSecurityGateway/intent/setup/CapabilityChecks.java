package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayAgentEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.CapabilityOwnerRemovedEvent;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.CapabilitySyncEvent;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.ListingOutcome;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.ListingSequence;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.capability.A2aAgentIngestionService;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.capability.AgentCardStates;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.outbound.A2aAgentDirectory;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.source.AgentSource;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.source.DiscoveredAgent;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.McpSessionManager;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.entity.GatewayServerConfigEntity;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.repository.GatewayServerConfigRepository;
import jakarta.annotation.PreDestroy;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.context.event.EventListener;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.scheduling.support.CronExpression;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Reads every tool server's lists and every agent's card again, nightly and when an admin asks (engine plan section 19,
 * Step 40), and keeps when each was last read and when it will be read next.
 *
 * <ul>
 *   <li><b>Check again.</b> One server's lists or one agent's card, read now on an admin's request, recorded as
 *       CHECK_AGAIN. Anything changed goes back to review through the same path as any listing: the fingerprints, the
 *       label checks and the drafts.</li>
 *   <li><b>Nightly.</b> At {@code ws.gateway.capability-check.nightly} (a cron, in UTC), every agent its sources list is
 *       read again (one this gateway didn't have is taken on, one they no longer list is let go), and every connected
 *       server is listed again. Then every server or agent whose settings no longer exist, while what it declared is
 *       still kept, is marked removed (a removal lost to a failed write, a stop or a crash), recorded as
 *       NIGHTLY_REMOVE. When a source or the server settings can't be read, nothing of that kind is marked.</li>
 *   <li><b>Last and next.</b> Every listing, whatever made it, updates when its owner was last read and whether that
 *       read worked; the next read is the agent's next try when its card is being read again, else the nightly check.
 *       Kept in memory: after a restart the start-up reads fill it again.</li>
 * </ul>
 */
@Service
@Slf4j
public class CapabilityChecks {

    static final String MCP = "MCP";
    static final String A2A = "A2A";
    static final String TURNED_OFF = "The server is turned off, so its lists weren't read.";
    static final String INCOMPLETE = "Some of what it declares couldn't be read.";

    /** When an owner was last read, by what, and whether that read worked (with the plain reason when it didn't). */
    public record LastCheck(Instant at, String trigger, boolean ok, String problem) {
    }

    /**
     * The checks of one server or agent, for its page.
     *
     * @param lastCheckAt      when it was last read, or null when not since this gateway started
     * @param lastCheckTrigger what made that read (a {@link CapabilitySyncEvent.Trigger} name)
     * @param lastCheckOk      whether that read worked
     * @param lastProblem      why it didn't, in plain words
     * @param nextCheckAt      when it is read next by itself, or null when nothing is scheduled
     * @param nextCheckKind    RETRY (a card read again after a failed read) or NIGHTLY
     */
    public record CheckView(Instant lastCheckAt, String lastCheckTrigger, Boolean lastCheckOk, String lastProblem,
                            Instant nextCheckAt, String nextCheckKind) {
    }

    /** What a Check again came to: whether it read what it should, and the plain reason when it didn't. */
    public record CheckResult(boolean read, String problem, CheckView checks) {
    }

    /** What one nightly run did, for the log line and tests. */
    record Nightly(int agentsRead, int agentsFailed, int agentsLetGo, int serversListed, int serversSkipped,
                   int ownersMarkedRemoved) {
    }

    private final A2aAgentIngestionService agents;
    private final List<AgentSource> sources;
    private final A2aAgentDirectory directory;
    private final AgentRegistryService agentRegistry;
    private final McpSessionManager servers;
    private final GatewayServerConfigRepository serverConfigs;
    private final IntentCapabilitySnapshotRepository snapshots;
    private final SetupGate gate;
    private final ApplicationEventPublisher events;
    private final String cron;
    private final Map<String, LastCheck> last = new ConcurrentHashMap<>();
    private final AtomicBoolean running = new AtomicBoolean();
    private final ExecutorService worker = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "capability-nightly");
        t.setDaemon(true);
        return t;
    });

    public CapabilityChecks(A2aAgentIngestionService agents, List<AgentSource> sources, A2aAgentDirectory directory,
                            AgentRegistryService agentRegistry, McpSessionManager servers,
                            GatewayServerConfigRepository serverConfigs, IntentCapabilitySnapshotRepository snapshots,
                            SetupGate gate, ApplicationEventPublisher events,
                            @Value("${ws.gateway.capability-check.nightly:0 30 2 * * *}") String cron) {
        this.agents = agents;
        this.sources = sources;
        this.directory = directory;
        this.agentRegistry = agentRegistry;
        this.servers = servers;
        this.serverConfigs = serverConfigs;
        this.snapshots = snapshots;
        this.gate = gate;
        this.events = events;
        this.cron = cron == null ? "-" : cron.trim();
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Check again
    // ---------------------------------------------------------------------------------------------------------------

    /** Reads one of the current tenant's agents' card now; empty when the tenant has no such agent. */
    public Optional<CheckResult> checkAgent(String agentName) {
        String tenant = TenantContext.get();
        Optional<GatewayAgentEntity> agent = agentRegistry.getA2aAgent(agentName);
        if (agent.isEmpty() || agent.get().getA2aBaseUrl() == null) {
            return Optional.empty();
        }
        GatewayAgentEntity a = agent.get();
        A2aAgentIngestionService.CardOutcome outcome = agents.refresh(tenant,
                a.getId() == null ? null : a.getId().toString(), a.getAgentName(), a.getA2aBaseUrl(),
                CapabilitySyncEvent.Trigger.CHECK_AGAIN);
        return Optional.of(new CheckResult(outcome.kind() == A2aAgentIngestionService.CardOutcome.Kind.READ,
                outcome.problem(), agentChecks(tenant, a.getAgentName())));
    }

    /** Lists one of the current tenant's servers again now; empty when the tenant has no such server. */
    public Optional<CheckResult> checkServer(String serverName) {
        String tenant = TenantContext.get();
        Optional<GatewayServerConfigEntity> config = serverConfigs.findByServerNameAndWsTenantName(serverName, tenant);
        if (config.isEmpty()) {
            return Optional.empty();
        }
        if (!Boolean.TRUE.equals(config.get().getEnabled())) {
            return Optional.of(new CheckResult(false, TURNED_OFF, serverChecks(tenant, serverName)));
        }
        McpSessionManager.Relisted r = servers.recheck(serverName, CapabilitySyncEvent.Trigger.CHECK_AGAIN);
        return Optional.of(new CheckResult(r.listed() && r.problem() == null, r.problem(),
                serverChecks(tenant, serverName)));
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Last and next
    // ---------------------------------------------------------------------------------------------------------------

    /** The checks of one of a tenant's agents: its last read, and its next (a retry when one is due, else nightly). */
    public CheckView agentChecks(String tenant, String agentName) {
        LastCheck l = last.get(key(tenant, A2A, agentName));
        Optional<AgentCardStates.CardState> state = agents.cardState(agentName);
        if (state.isPresent() && state.get().state() == AgentCardStates.State.WAITING
                && state.get().nextTryAt() != null) {
            return view(l, state.get().nextTryAt(), "RETRY");
        }
        Instant nightly = nextNightly();
        return view(l, nightly, nightly == null ? null : "NIGHTLY");
    }

    /** The checks of one of a tenant's servers: its last listing, and the next nightly one. */
    public CheckView serverChecks(String tenant, String serverName) {
        Instant nightly = nextNightly();
        return view(last.get(key(tenant, MCP, serverName)), nightly, nightly == null ? null : "NIGHTLY");
    }

    private static CheckView view(LastCheck l, Instant next, String nextKind) {
        return l == null ? new CheckView(null, null, null, null, next, nextKind)
                : new CheckView(l.at(), l.trigger(), l.ok(), l.problem(), next, nextKind);
    }

    /** When the nightly check runs next (UTC), or null when it is turned off. */
    public Instant nextNightly() {
        if (cron.isEmpty() || "-".equals(cron)) {
            return null;
        }
        try {
            ZonedDateTime next = CronExpression.parse(cron).next(ZonedDateTime.now(ZoneOffset.UTC));
            return next == null ? null : next.toInstant();
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    /** Every listing, whatever made it, is an owner's latest read. Never throws. */
    @EventListener(CapabilitySyncEvent.class)
    public void onListing(CapabilitySyncEvent e) {
        try {
            if (e == null || e.owner() == null) {
                return;
            }
            boolean ok = e.outcomes().values().stream().allMatch(ListingOutcome::isComplete);
            last.put(key(e.tenant(), e.protocol(), e.owner()), new LastCheck(e.listedAt(), e.trigger().name(), ok,
                    ok ? null : problem(e)));
        } catch (RuntimeException ex) {
            log.debug("A listing's time couldn't be kept: {}", ex.getMessage());
        }
    }

    @EventListener(CapabilityOwnerRemovedEvent.class)
    public void onRemoved(CapabilityOwnerRemovedEvent e) {
        if (e != null) {
            last.remove(key(e.tenant(), e.protocol(), e.owner()));
        }
    }

    private static String problem(CapabilitySyncEvent e) {
        if (MCP.equals(e.protocol())) {
            List<String> kinds = new ArrayList<>();
            e.outcomes().forEach((kind, outcome) -> {
                if (!outcome.isComplete()) {
                    kinds.add(switch (kind) {
                        case "TOOL" -> "tools";
                        case "PROMPT" -> "prompts";
                        case "RESOURCE" -> "resources";
                        case "RESOURCE_TEMPLATE" -> "resource templates";
                        default -> kind.toLowerCase(java.util.Locale.ROOT);
                    });
                }
            });
            return kinds.isEmpty() ? INCOMPLETE : "These lists couldn't be read: " + String.join(", ", kinds) + ".";
        }
        return e.notes().isEmpty() ? INCOMPLETE : e.notes().get(0);
    }

    private static String key(String tenant, String protocol, String owner) {
        return tenant + "\u0000" + protocol + "\u0000" + owner;
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Nightly
    // ---------------------------------------------------------------------------------------------------------------

    /**
     * Starts the nightly check on its own thread, so the gateway's other timed jobs (health checks, sweeps) never wait
     * for it. A run that is still going when the next is due makes that one skip.
     */
    @Scheduled(cron = "${ws.gateway.capability-check.nightly:0 30 2 * * *}", zone = "UTC")
    public void nightly() {
        if (!running.compareAndSet(false, true)) {
            log.info("The nightly check is still running; this run is skipped");
            return;
        }
        try {
            worker.execute(this::runAndLog);
        } catch (RuntimeException e) {
            running.set(false);
            log.warn("The nightly check couldn't start: {}", e.getMessage());
        }
    }

    @PreDestroy
    void stop() {
        worker.shutdownNow();
    }

    private void runAndLog() {
        try {
            Nightly n = runNightly();
            log.info("Nightly check: {} agent card(s) read, {} couldn't be read (tried again by themselves), {} agent(s) "
                            + "no longer listed let go; {} server(s) listed again, {} not connected; {} server(s) or "
                            + "agent(s) whose settings are gone marked removed", n.agentsRead(), n.agentsFailed(),
                    n.agentsLetGo(), n.serversListed(), n.serversSkipped(), n.ownersMarkedRemoved());
        } catch (RuntimeException e) {
            log.warn("The nightly check couldn't finish: {}", e.getMessage());
        } finally {
            running.set(false);
        }
    }

    Nightly runNightly() {
        int read = 0;
        int failed = 0;
        int letGo = 0;
        List<DiscoveredAgent> listed = new ArrayList<>();
        boolean agentsKnown = true;
        for (AgentSource source : sources) {
            try {
                listed.addAll(source.discover());
            } catch (RuntimeException e) {
                agentsKnown = false;
                log.warn("Agent source '{}' couldn't list its agents for the nightly check: {}", source.name(),
                        e.getMessage());
            }
        }
        Set<String> listedNames = new HashSet<>();
        for (DiscoveredAgent agent : listed) {
            if (agent.name() == null || agent.baseUrl() == null) {
                continue;
            }
            listedNames.add(agent.name());
            try {
                A2aAgentIngestionService.CardOutcome outcome = agents.refresh(agent.tenant(), agent.agentId(),
                        agent.name(), agent.baseUrl(), CapabilitySyncEvent.Trigger.NIGHTLY);
                if (outcome.kind() == A2aAgentIngestionService.CardOutcome.Kind.FAILED) {
                    failed++;
                } else {
                    read++;
                }
            } catch (RuntimeException e) {
                failed++;
                log.warn("Agent '{}''s card couldn't be read in the nightly check: {}", agent.name(), e.getMessage());
            }
        }
        if (agentsKnown) {
            for (String name : directory.names()) {
                if (!listedNames.contains(name)) {
                    agents.deactivate(name);
                    letGo++;
                }
            }
        }
        int serversListed = 0;
        int serversSkipped = 0;
        List<GatewayServerConfigEntity> configs = null;
        try {
            configs = serverConfigs.findAll();
        } catch (RuntimeException e) {
            log.warn("The server settings couldn't be read for the nightly check: {}", e.getMessage());
        }
        if (configs != null) {
            for (GatewayServerConfigEntity c : configs) {
                if (!Boolean.TRUE.equals(c.getEnabled())) {
                    continue;
                }
                McpSessionManager.Relisted r = servers.recheck(c.getServerName(), CapabilitySyncEvent.Trigger.NIGHTLY);
                if (r.listed()) {
                    serversListed++;
                } else {
                    serversSkipped++;
                }
            }
        }
        int removed = markRemoved(agentsKnown ? listed : null, configs);
        return new Nightly(read, failed, letGo, serversListed, serversSkipped, removed);
    }

    /**
     * Marks removed every kept server or agent whose settings no longer exist. {@code agents} or {@code configs} null
     * means that kind couldn't be read: nothing of it is marked.
     */
    int markRemoved(List<DiscoveredAgent> agentsListed, List<GatewayServerConfigEntity> configs) {
        if (!gate.isOpen()) {
            return 0;
        }
        Set<String> agentKeys = new HashSet<>();
        if (agentsListed != null) {
            agentsListed.forEach(a -> agentKeys.add(a.tenant() + "\u0000" + a.name()));
        }
        Set<String> serverKeys = new HashSet<>();
        if (configs != null) {
            configs.forEach(c -> serverKeys.add(c.getWsTenantName() + "\u0000" + c.getServerName()));
        }
        int marked = 0;
        for (String tenant : snapshots.findTenants()) {
            for (Object[] row : snapshots.ownersNotRemoved(tenant)) {
                String protocol = (String) row[0];
                String owner = (String) row[1];
                boolean gone = (A2A.equals(protocol) && agentsListed != null
                        && !agentKeys.contains(tenant + "\u0000" + owner))
                        || (MCP.equals(protocol) && configs != null && !serverKeys.contains(tenant + "\u0000" + owner));
                if (!gone) {
                    continue;
                }
                try {
                    events.publishEvent(new CapabilityOwnerRemovedEvent(tenant, protocol, owner, ListingSequence.next(),
                            Instant.now(), CapabilitySyncEvent.Trigger.NIGHTLY_REMOVE));
                    marked++;
                    log.info("The nightly check marked {} '{}' of tenant '{}' removed: its settings are gone",
                            A2A.equals(protocol) ? "agent" : "server", owner, tenant);
                } catch (RuntimeException e) {
                    log.warn("'{}' couldn't be marked removed: {}", owner, e.getMessage());
                }
            }
        }
        return marked;
    }
}
