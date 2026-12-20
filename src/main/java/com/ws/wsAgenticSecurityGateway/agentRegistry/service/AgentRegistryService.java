package com.ws.wsAgenticSecurityGateway.agentRegistry.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayAgentEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayAgentSessionEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayHumanUserEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayNhiEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.repository.GatewayAgentRepository;
import com.ws.wsAgenticSecurityGateway.agentRegistry.repository.GatewayAgentSessionRepository;
import com.ws.wsAgenticSecurityGateway.agentRegistry.repository.GatewayHumanUserRepository;
import com.ws.wsAgenticSecurityGateway.agentRegistry.repository.GatewayNhiRepository;
import com.ws.wsAgenticSecurityGateway.agentRegistry.event.BlockedSessionEvent;
import com.ws.wsAgenticSecurityGateway.agentRegistry.dto.AgentDto;
import com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.model.CapabilityDescriptor;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.model.CapabilityDescriptor.CapabilityType;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.service.CapabilityRegistryService;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.context.annotation.Lazy;
import org.springframework.context.event.EventListener;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Collectors;

@Service
@Slf4j
public class AgentRegistryService {

    private final GatewayAgentRepository agentRepository;
    private final GatewayAgentSessionRepository sessionRepository;
    private final GatewayHumanUserRepository humanUserRepository;
    private final GatewayNhiRepository nhiRepository;
    private final GatewayAuditService auditService;
    private final ApplicationEventPublisher eventPublisher;

    // Read-model collaborators for the agent view (protocols + identity + capabilities in one shape). The
    // capability FILTER already depends on this service (it resolves agent ids), so it is injected @Lazy to
    // keep the agent view inside the one agent service without a bean cycle. The capability REGISTRY has no
    // back-dependency, so it is a plain injection.
    private final CapabilityRegistryService capabilityRegistryService;
    private final AgentCapabilityFilterService capabilityFilterService;

    private final ConcurrentHashMap<String, GatewayAgentEntity> agentCache = new ConcurrentHashMap<>();

    private final ConcurrentHashMap<String, UUID> sessionToAgentId = new ConcurrentHashMap<>();

    private final ConcurrentHashMap<String, UUID> sessionToHumanUserId = new ConcurrentHashMap<>();

    private final ConcurrentHashMap<String, UUID> sessionToNhiId = new ConcurrentHashMap<>();

    private final ConcurrentHashMap<String, String> sessionToAuthIdentity = new ConcurrentHashMap<>();

    private final ConcurrentHashMap<String, String> humanStatusBySubject = new ConcurrentHashMap<>();

    private final ConcurrentHashMap<String, String> nhiStatusBySubject = new ConcurrentHashMap<>();

    private final ConcurrentHashMap<UUID, String> agentStatusById = new ConcurrentHashMap<>();

    /**
     * At startup every agent session still CONNECTED in the database belongs to a previous run and is marked
     * disconnected. Only test contexts that share a dev database with a running gateway turn this off, because
     * the sweep would flip that gateway's live sessions too.
     */
    @Value("${ws.gateway.session.cleanup-on-startup:true}")
    private boolean cleanupSessionsOnStartup = true;

    public AgentRegistryService(GatewayAgentRepository agentRepository,
            GatewayAgentSessionRepository sessionRepository,
            GatewayHumanUserRepository humanUserRepository,
            GatewayNhiRepository nhiRepository,
            GatewayAuditService auditService,
            ApplicationEventPublisher eventPublisher,
            CapabilityRegistryService capabilityRegistryService,
            @Lazy AgentCapabilityFilterService capabilityFilterService) {
        this.agentRepository = agentRepository;
        this.sessionRepository = sessionRepository;
        this.humanUserRepository = humanUserRepository;
        this.nhiRepository = nhiRepository;
        this.auditService = auditService;
        this.eventPublisher = eventPublisher;
        this.capabilityRegistryService = capabilityRegistryService;
        this.capabilityFilterService = capabilityFilterService;
    }

    @EventListener(ApplicationReadyEvent.class)
    @Transactional
    public void loadFromDatabase() {
 log.info("AGENT REGISTRY — Loading from database");

        if (cleanupSessionsOnStartup) {
            sessionRepository.markAllDisconnected();
            log.info("Cleaned up orphaned sessions from previous run");
        } else {
            log.info("Startup clean-up of agent sessions is off (ws.gateway.session.cleanup-on-startup=false)");
        }

        List<GatewayAgentEntity> agents = agentRepository.findAll();
        for (GatewayAgentEntity agent : agents) {
            String key = cacheKey(agent.getAgentName(), agent.getWsTenantName());
            agentCache.put(key, agent);
            agentStatusById.put(agent.getId(), agent.getApprovalStatus());
        }

        List<GatewayHumanUserEntity> humans = humanUserRepository.findAll();
        for (GatewayHumanUserEntity h : humans) {
            if (h.getIdpSubject() != null) {
                humanStatusBySubject.put(h.getIdpSubject(), h.getStatus());
            }
        }

        List<GatewayNhiEntity> nhis = nhiRepository.findAll();
        for (GatewayNhiEntity n : nhis) {
            if (n.getIdpSubject() != null) {
                nhiStatusBySubject.put(n.getIdpSubject(), n.getStatus());
            }
        }

        log.info("Loaded {} agent profiles into cache", agents.size());
        log.info("Warmed status caches: {} humans, {} NHIs, {} agents",
                humanStatusBySubject.size(), nhiStatusBySubject.size(), agentStatusById.size());
        for (GatewayAgentEntity agent : agents) {
            log.info("- {} v{} ({}sessions, {}requests, approval={})",
                    agent.getAgentName(),
                    agent.getAgentVersion() != null ? agent.getAgentVersion() : "?",
                    agent.getTotalSessions(),
                    agent.getTotalRequests(),
                    agent.getApprovalStatus());
        }

    }

    @Transactional
    public GatewayAgentEntity discoverAgent(String name, String version,
            String protocolVersion,
            JsonNode capabilities) {
        return discoverAgent(name, version, protocolVersion, capabilities, null, null, null);
    }

    @Transactional
    public GatewayAgentEntity discoverAgent(String name, String version,
            String protocolVersion,
            JsonNode capabilities,
            String authClientId, String tokenType,
            String wsTenantName) {
        // Resolve the tenant this identity belongs to (arg → thread-bound request tenant). Identity is keyed
        // by (tenant, name) — one canonical agent per name per tenant (#2); the version reported at connect is
        // recorded as the latest-seen attribute, not part of the identity.
        String tenant = (wsTenantName != null && !wsTenantName.isBlank()) ? wsTenantName : TenantContext.get();
        String key = cacheKey(name, tenant);

        GatewayAgentEntity cached = agentCache.get(key);
        if (cached != null) {
            if ("BLOCKED".equals(cached.getApprovalStatus())) {
 log.warn("BLOCKED agent attempted connection: {} v{} (id={})",
                        name, version, cached.getId());
                throw new AgentBlockedException(
                        "Agent '" + name + "' v" + version
                                + " is blocked by admin. Contact your gateway administrator.");
            }
            if ("DEPROVISIONED".equals(cached.getStatus())) {
                throw new AgentBlockedException(
                        "Agent '" + name + "' v" + version
                                + " has been deprovisioned and can no longer connect.",
                        GatewayErrorCode.AGENT_DEPROVISIONED);
            }
            cached.setAgentVersion(version);          // latest-seen version (identity is (tenant,name))
            cached.setProtocolVersion(protocolVersion);
            cached.setCapabilities(capabilities);
            cached.setStatus("ACTIVE");
            cached.setSpeaksMcp(true);                // reached us over MCP (this is the MCP discovery path)
            if (authClientId != null) {
                cached.setAuthClientId(authClientId);
                cached.setWorkloadId(authClientId);      // verified id we bind sender-constrained OBOs to
                cached.setIdentitySource("KEYCLOAK");     // OIDC client-credentials today; SPIFFE later
            }
            if (tokenType != null) cached.setTokenType(tokenType);
            if (wsTenantName != null) cached.setWsTenantName(wsTenantName);
            GatewayAgentEntity updated = agentRepository.saveAndFlush(cached);
            agentCache.put(key, updated);
            agentStatusById.put(updated.getId(), updated.getApprovalStatus());
 log.info("Agent re-discovered: {} v{} (id={}, approval={}, authClientId={})",
                    name, version, updated.getId(), updated.getApprovalStatus(), authClientId);
            return updated;
        }

        // Tenant-scoped lookup by (tenant, name) — the canonical identity (#2). Degrade to the legacy global
        // by-name lookup only when no tenant could be resolved, so pre-tenant callers keep working unchanged.
        Optional<GatewayAgentEntity> existing = (tenant != null && !tenant.isBlank())
                ? agentRepository.findByAgentNameAndWsTenantName(name, tenant).stream().findFirst()
                : agentRepository.findByAgentName(name).stream().findFirst();

        if (existing.isPresent()) {
            GatewayAgentEntity entity = existing.get();
            if ("BLOCKED".equals(entity.getApprovalStatus())) {
                agentCache.put(key, entity);
 log.warn("BLOCKED agent attempted connection: {} v{} (id={})",
                        name, version, entity.getId());
                throw new AgentBlockedException(
                        "Agent '" + name + "' v" + version
                                + " is blocked by admin. Contact your gateway administrator.");
            }
            if ("DEPROVISIONED".equals(entity.getStatus())) {
                throw new AgentBlockedException(
                        "Agent '" + name + "' v" + version
                                + " has been deprovisioned and can no longer connect.",
                        GatewayErrorCode.AGENT_DEPROVISIONED);
            }
            entity.setAgentVersion(version);          // latest-seen version (identity is (tenant,name))
            entity.setProtocolVersion(protocolVersion);
            entity.setCapabilities(capabilities);
            entity.setStatus("ACTIVE");
            entity.setSpeaksMcp(true);                // reached us over MCP (this is the MCP discovery path)
            if (authClientId != null) {
                entity.setAuthClientId(authClientId);
                entity.setWorkloadId(authClientId);
                entity.setIdentitySource("KEYCLOAK");
            }
            if (tokenType != null) entity.setTokenType(tokenType);
            if (wsTenantName != null) entity.setWsTenantName(wsTenantName);
            GatewayAgentEntity updated = agentRepository.saveAndFlush(entity);
            agentCache.put(key, updated);
            agentStatusById.put(updated.getId(), updated.getApprovalStatus());
 log.info("Agent re-discovered (from DB): {} v{} (id={}, approval={}, authClientId={})",
                    name, version, updated.getId(), updated.getApprovalStatus(), authClientId);
            return updated;
        }

        GatewayAgentEntity newAgent = GatewayAgentEntity.builder()
                .agentName(name)
                .agentVersion(version)
                .protocolVersion(protocolVersion)
                .capabilities(capabilities)
                .status("ACTIVE")
                .approvalStatus("PENDING")
                .authClientId(authClientId)
                .workloadId(authClientId)
                .identitySource(authClientId != null ? "KEYCLOAK" : null)
                .tokenType(tokenType)
                .totalSessions(0)
                .totalRequests(0L)
                .speaksMcp(true)                          // discovered via the MCP path
                .wsTenantName(wsTenantName)
                .build();

        GatewayAgentEntity saved = agentRepository.saveAndFlush(newAgent);
        agentCache.put(key, saved);
        agentStatusById.put(saved.getId(), "PENDING");
 log.info("NEW agent discovered (PENDING approval): {} v{} (id={})",
                name, version, saved.getId());
        return saved;
    }

    /**
     * Upsert the A2A facet of the canonical agent (#2): mark it an A2A endpoint and record its base URL. Called
     * by A2A ingestion (which runs inside a tenant-scoped admin request). If no identity row exists yet for
     * (tenant, name) — a pure A2A agent that never connected over MCP — one is created (A2A-only, PENDING). An
     * agent that already exists (e.g. an MCP client that is ALSO an A2A endpoint) keeps its identity/approval;
     * only its A2A facet is (re)set.
     */
    @Transactional
    public GatewayAgentEntity registerA2aEndpoint(String agentName, String baseUrl) {
        String tenant = TenantContext.get();
        GatewayAgentEntity agent = agentCache.get(cacheKey(agentName, tenant));
        if (agent == null) {
            agent = ((tenant != null && !tenant.isBlank())
                    ? agentRepository.findByAgentNameAndWsTenantName(agentName, tenant).stream().findFirst()
                    : agentRepository.findByAgentName(agentName).stream().findFirst())
                    .orElse(null);
        }
        if (agent == null) {
            agent = GatewayAgentEntity.builder()
                    .agentName(agentName)
                    .agentVersion("1.0.0")
                    .status("ACTIVE")
                    .approvalStatus("PENDING")
                    .totalSessions(0)
                    .totalRequests(0L)
                    .speaksMcp(false)
                    .speaksA2a(true)
                    .a2aBaseUrl(baseUrl)
                    .wsTenantName(tenant)
                    .build();
        } else {
            agent.setSpeaksA2a(true);
            agent.setA2aBaseUrl(baseUrl);
        }
        GatewayAgentEntity saved = agentRepository.saveAndFlush(agent);
        agentCache.put(cacheKey(saved.getAgentName(), saved.getWsTenantName()), saved);
        agentStatusById.put(saved.getId(), saved.getApprovalStatus());
        log.info("A2A endpoint registered on canonical agent '{}' (id={}, url={})",
                agentName, saved.getId(), baseUrl);
        return saved;
    }

    /**
     * Drop the A2A facet when a downstream A2A agent is removed: clear its base URL + speaks_a2a. The identity
     * row is kept (it may still speak MCP or carry session/profile history); it simply no longer advertises an
     * A2A endpoint.
     */
    @Transactional
    public void clearA2aEndpoint(String agentName) {
        String tenant = TenantContext.get();
        GatewayAgentEntity agent = ((tenant != null && !tenant.isBlank())
                ? agentRepository.findByAgentNameAndWsTenantName(agentName, tenant).stream().findFirst()
                : agentRepository.findByAgentName(agentName).stream().findFirst())
                .orElse(null);
        if (agent == null) return;
        agent.setSpeaksA2a(false);
        agent.setA2aBaseUrl(null);
        GatewayAgentEntity saved = agentRepository.saveAndFlush(agent);
        agentCache.put(cacheKey(saved.getAgentName(), saved.getWsTenantName()), saved);
    }

    // ── A2A-endpoint reads (canonical replacement for the former gateway_a2a_agent store) ────────────────

    /** All A2A-endpoint agents across ALL tenants — for the startup AgentSource reconcile (no tenant context). */
    public List<GatewayAgentEntity> getAllA2aEndpoints() {
        return agentRepository.findBySpeaksA2aTrue();
    }

    /** A2A-endpoint agents for the current tenant (admin surface). */
    public List<GatewayAgentEntity> getA2aAgents() {
        String tenant = TenantContext.get();
        return (tenant != null && !tenant.isBlank())
                ? agentRepository.findByWsTenantNameAndSpeaksA2aTrue(tenant)
                : agentRepository.findBySpeaksA2aTrue();
    }

    /** One A2A-endpoint agent by name for the current tenant. */
    public Optional<GatewayAgentEntity> getA2aAgent(String name) {
        String tenant = TenantContext.get();
        return ((tenant != null && !tenant.isBlank())
                ? agentRepository.findByAgentNameAndWsTenantName(name, tenant).stream()
                : agentRepository.findByAgentName(name).stream())
                .filter(a -> Boolean.TRUE.equals(a.getSpeaksA2a()))
                .findFirst();
    }

    /** The agent (if any) in the current tenant already advertising this A2A base URL — for duplicate rejection. */
    public Optional<GatewayAgentEntity> getA2aAgentByUrl(String baseUrl) {
        if (baseUrl == null || baseUrl.isBlank()) return Optional.empty();
        String tenant = TenantContext.get();
        return agentRepository.findByWsTenantNameAndA2aBaseUrl(tenant, baseUrl).stream().findFirst();
    }

    @Transactional
    public GatewayAgentSessionEntity registerSession(UUID agentId, String sessionId,
            String authMethod,
            String authIdentity) {
        return registerSession(agentId, sessionId, authMethod, authIdentity, null, null, null);
    }

    @Transactional
    public GatewayAgentSessionEntity registerSession(UUID agentId, String sessionId,
            String authMethod, String authIdentity,
            String tokenType, UUID humanUserId) {
        return registerSession(agentId, sessionId, authMethod, authIdentity, tokenType, humanUserId, null, null, null);
    }

    @Transactional
    public GatewayAgentSessionEntity registerSession(UUID agentId, String sessionId,
            String authMethod, String authIdentity,
            String tokenType, UUID humanUserId, UUID nhiId) {
        return registerSession(agentId, sessionId, authMethod, authIdentity, tokenType, humanUserId, nhiId, null, null);
    }

    @Transactional
    public GatewayAgentSessionEntity registerSession(UUID agentId, String sessionId,
            String authMethod, String authIdentity,
            String tokenType, UUID humanUserId, UUID nhiId, String ipAddress,
            String wsTenantName) {
        GatewayAgentEntity agent = agentRepository.findById(agentId).orElse(null);
        if (agent == null) {
            log.warn("Cannot register session — agent not found: {}", agentId);
            return null;
        }

        GatewayAgentSessionEntity session = GatewayAgentSessionEntity.builder()
                .agent(agent)
                .sessionId(sessionId)
                .authMethod(authMethod)
                .authIdentity(authIdentity)
                .tokenType(tokenType)
                .humanUserId(humanUserId)
                .nhiId(nhiId)
                .ipAddress(ipAddress)
                .requestCount(0)
                .status("CONNECTED")
                .wsTenantName(wsTenantName)
                .build();

        GatewayAgentSessionEntity saved = sessionRepository.saveAndFlush(session);

        agentRepository.incrementSessionCount(agentId);

        GatewayAgentEntity refreshed = agentRepository.findById(agentId).orElse(null);
        if (refreshed != null) {
            agentCache.put(cacheKey(refreshed.getAgentName(), refreshed.getWsTenantName()), refreshed);
        }

        sessionToAgentId.put(sessionId, agentId);

        if (humanUserId != null) {
            sessionToHumanUserId.put(sessionId, humanUserId);
        }

        if (saved.getNhiId() != null) {
            sessionToNhiId.put(sessionId, saved.getNhiId());
        }

        if (authIdentity != null) {
            sessionToAuthIdentity.put(sessionId, authIdentity);
        }

 log.info("Agent session registered: {} → agent {} v{} (session={}, humanUser={}, authIdentity={})",
                sessionId, agent.getAgentName(), agent.getAgentVersion(), saved.getId(), humanUserId, authIdentity);
        return saved;
    }

    @Transactional
    public void disconnectSession(String sessionId) {
        sessionRepository.markDisconnected(sessionId);
        sessionToAgentId.remove(sessionId);
        sessionToHumanUserId.remove(sessionId);
        sessionToNhiId.remove(sessionId);
        sessionToAuthIdentity.remove(sessionId);
 log.info("Agent session disconnected: {}", sessionId);
    }

    /**
     * Disconnect the identity's other active sessions with this agent that opened before this one (a reconnect
     * replaces them) and return their ids, so the session door can forget exactly those and leave other people's
     * sessions with the agent alone. A session that opened after this one is left alone: two sessions opening at the
     * same moment for the same identity used to end each other, so neither could be used; now the later one stays and
     * the earlier one is replaced. "Earlier" is the opening time, then the record id, so both sides agree. If the later
     * one looks before the earlier one's record is saved, both stay open until the next reconnect or the idle clean-up;
     * nothing looks a session up by identity and agent, so that only delays the tidy-up.
     */
    @Transactional
    public List<String> disconnectExistingSessionsForIdentity(UUID agentId, UUID humanUserId, UUID nhiId,
                                                              String authIdentity, String excludeSessionId) {
        List<GatewayAgentSessionEntity> staleSessions;
        if (humanUserId != null) {
            staleSessions = sessionRepository.findActiveSessionsForAgentAndHumanUser(
                    agentId, humanUserId, excludeSessionId);
        } else if (nhiId != null) {
            staleSessions = sessionRepository.findActiveSessionsForAgentAndNhi(
                    agentId, nhiId, excludeSessionId);
        } else if (authIdentity != null) {
            staleSessions = sessionRepository.findActiveSessionsForAgentAndAuthIdentity(
                    agentId, authIdentity, excludeSessionId);
        } else {
            staleSessions = sessionRepository.findActiveSessionsForAgentExcluding(agentId, excludeSessionId);
        }
        GatewayAgentSessionEntity opening = openingSession(excludeSessionId);
        if (opening != null) {
            staleSessions = staleSessions.stream().filter(s -> openedBefore(s, opening)).toList();
        }

        for (GatewayAgentSessionEntity stale : staleSessions) {
            String staleSessionId = stale.getSessionId();
            disconnectSession(staleSessionId);
            // In the background, not in this transaction (build order step 56): a record that can't be saved, or a
            // database slow to answer, must not stop or hold the new session's opening.
            auditService.auditServerSessionDisconnected(staleSessionId,
                    stale.getAgent() != null ? stale.getAgent().getAgentName() : "unknown");
        }
        if (!staleSessions.isEmpty()) {
 log.info("Disconnected {} stale session(s) for identity (human={}, nhi={}, auth={}) + agent={}",
                    staleSessions.size(), humanUserId, nhiId, authIdentity, agentId);
        }
        return staleSessions.stream().map(GatewayAgentSessionEntity::getSessionId).toList();
    }

    /** The session being opened, read back as stored; null when it can't be read (then every other one is replaced). */
    private GatewayAgentSessionEntity openingSession(String sessionId) {
        if (sessionId == null) {
            return null;
        }
        try {
            GatewayAgentSessionEntity s = sessionRepository.findBySessionId(sessionId).orElse(null);
            return s != null && s.getConnectedAt() != null ? s : null;
        } catch (RuntimeException e) {
            log.warn("Couldn't read the opening session back ({}); replacing every other session as before",
                    e.getClass().getSimpleName());
            return null;
        }
    }

    /** Whether {@code a} opened before {@code b}: by opening time, then by record id (an order both sides share). */
    static boolean openedBefore(GatewayAgentSessionEntity a, GatewayAgentSessionEntity b) {
        if (a.getConnectedAt() == null) {
            return true; // no time kept: treated as older, as every session was before
        }
        int byTime = a.getConnectedAt().compareTo(b.getConnectedAt());
        if (byTime != 0) {
            return byTime < 0;
        }
        return a.getId() != null && b.getId() != null && a.getId().compareTo(b.getId()) < 0;
    }

    @Async("auditExecutor")
    @Transactional
    public void updateLastActivity(String sessionId) {
        try {
            sessionRepository.updateLastRequestAt(sessionId);
        } catch (Exception e) {
            log.debug("Failed to update activity for session {}: {}", sessionId, e.getMessage());
        }
    }

    @Async("auditExecutor")
    @Transactional
    public void recordRequest(String sessionId) {
        try {
            sessionRepository.incrementRequestCount(sessionId);

            UUID agentId = sessionToAgentId.get(sessionId);
            if (agentId != null) {
                agentRepository.incrementRequestCount(agentId);
            }

            UUID humanUserId = sessionToHumanUserId.get(sessionId);
            if (humanUserId != null) {
                humanUserRepository.incrementRequestCount(humanUserId);
            }

            UUID nhiId = sessionToNhiId.get(sessionId);
            if (nhiId != null) {
                nhiRepository.incrementRequestCount(nhiId);
            }
        } catch (Exception e) {
            log.debug("Failed to record agent request for session {}: {}",
                    sessionId, e.getMessage());
        }
    }

    public String getHumanStatus(String jwtSubject) {
        if (jwtSubject == null) return null;
        String cached = humanStatusBySubject.get(jwtSubject);
        if (cached != null) return cached;
        return humanUserRepository.findByIdpSubject(jwtSubject)
                .map(h -> {
                    humanStatusBySubject.put(jwtSubject, h.getStatus());
                    return h.getStatus();
                })
                .orElse(null);
    }

    public String getNhiStatus(String jwtSubject) {
        if (jwtSubject == null) return null;
        String cached = nhiStatusBySubject.get(jwtSubject);
        if (cached != null) return cached;
        return nhiRepository.findByIdpSubject(jwtSubject)
                .map(n -> {
                    nhiStatusBySubject.put(jwtSubject, n.getStatus());
                    return n.getStatus();
                })
                .orElse(null);
    }

    public String getAgentStatusForSession(String sessionId) {
        if (sessionId == null) return null;
        UUID agentId = sessionToAgentId.get(sessionId);
        if (agentId != null) {
            String status = agentStatusById.get(agentId);
            if (status != null) return status;
        }
        return sessionRepository.findAgentApprovalStatusBySessionId(sessionId)
                .orElse(null);
    }

    /**
     * The agent lifecycle {@code status} (ACTIVE / DEPROVISIONED) for a session — distinct from the approval
     * status returned by {@link #getAgentStatusForSession}. Read from the always-fresh agent cache (every
     * mutator does {@code agentCache.put}); falls back to the DB. Backs the request-time deprovision guard so
     * a deprovisioned agent is refused even on an already-open session.
     */
    public String getAgentLifecycleStatusForSession(String sessionId) {
        if (sessionId == null) return null;
        UUID agentId = sessionToAgentId.get(sessionId);
        if (agentId != null) {
            for (GatewayAgentEntity agent : agentCache.values()) {
                if (agentId.equals(agent.getId())) {
                    return agent.getStatus();
                }
            }
        }
        return sessionRepository.findAgentStatusBySessionId(sessionId).orElse(null);
    }

    public String getAgentNameForSession(String sessionId) {
        if (sessionId == null) return "unknown";
        UUID agentId = sessionToAgentId.get(sessionId);
        if (agentId != null) {
            for (GatewayAgentEntity agent : agentCache.values()) {
                if (agentId.equals(agent.getId())) {
                    return agent.getAgentName();
                }
            }
        }
        return "unknown";
    }

    public void updateHumanStatusCache(String idpSubject, String newStatus) {
        if (idpSubject != null) {
            humanStatusBySubject.put(idpSubject, newStatus);
        }
    }

    public void updateNhiStatusCache(String idpSubject, String newStatus) {
        if (idpSubject != null) {
            nhiStatusBySubject.put(idpSubject, newStatus);
        }
    }

    public UUID getAgentIdForSession(String sessionId) {
        if (sessionId == null) return null;
        return sessionToAgentId.get(sessionId);
    }

    /**
     * Link identity to a session IN-MEMORY ONLY (no DB session row) — for the stateless path (Delta 2),
     * where identity is resolved per request and there is no long-lived session. Mirrors the map population
     * {@link #registerSession} does, minus persistence.
     */
    public void linkSessionIdentity(String sessionId, UUID agentId, UUID humanUserId, UUID nhiId, String authIdentity) {
        if (sessionId == null) return;
        if (agentId != null) sessionToAgentId.put(sessionId, agentId);
        if (humanUserId != null) sessionToHumanUserId.put(sessionId, humanUserId);
        if (nhiId != null) sessionToNhiId.put(sessionId, nhiId);
        if (authIdentity != null) sessionToAuthIdentity.put(sessionId, authIdentity);
    }

    /** Drop a stateless request's in-memory identity link (no DB touch). */
    public void unlinkSession(String sessionId) {
        if (sessionId == null) return;
        sessionToAgentId.remove(sessionId);
        sessionToHumanUserId.remove(sessionId);
        sessionToNhiId.remove(sessionId);
        sessionToAuthIdentity.remove(sessionId);
    }

    @Transactional(readOnly = true)
    public String getAgentNameBySessionId(String sessionId) {
        if (sessionId == null)
            return "unknown";

        UUID agentId = sessionToAgentId.get(sessionId);
        if (agentId != null) {
            for (GatewayAgentEntity agent : agentCache.values()) {
                if (agentId.equals(agent.getId())) {
                    return agent.getAgentName();
                }
            }
        }

        return sessionRepository.findBySessionId(sessionId)
                .map(s -> s.getAgent().getAgentName())
                .orElse("unknown");
    }

    /**
     * The agent of a session of {@code tenant}, or {@code null} when that tenant has no such session (M1 review): a
     * record filed under one tenant names a session's agent only when the session is that tenant's own.
     */
    @Transactional(readOnly = true)
    public String getAgentNameForSessionInTenant(String sessionId, String tenant) {
        if (sessionId == null || tenant == null) {
            return null;
        }
        return sessionRepository.findBySessionIdAndWsTenantName(sessionId, tenant)
                .map(s -> s.getAgent() != null ? s.getAgent().getAgentName() : null)
                .orElse(null);
    }

    /**
     * The agent id for a verified agent NAME in the current tenant, or null. Used by the session-less A2A
     * path so skill capability profiles (#6) can be enforced there — MCP resolves the id from its session,
     * but A2A has none, so we resolve it from the caller's verified identity instead.
     */
    public UUID resolveAgentIdByName(String agentName) {
        if (agentName == null || agentName.isBlank()) {
            return null;
        }
        String tenant = TenantContext.get();
        List<GatewayAgentEntity> agents = (tenant != null && !tenant.isBlank())
                ? agentRepository.findByAgentNameAndWsTenantName(agentName, tenant)
                : agentRepository.findByAgentName(agentName);
        return agents.isEmpty() ? null : agents.get(0).getId();
    }

    public List<GatewayAgentEntity> getAllAgents() {
        return agentRepository.findAllByWsTenantName(TenantContext.get());
    }

    /**
     * The unified agent VIEW for the admin surface (#2/#3): each canonical agent projected into one {@link
     * AgentDto} — protocols + identity + A2A endpoint + capabilities. Exposed skills come from the capability
     * registry (by name); provisioned tools + invokable skills come from capability profiles (by id).
     * Tenant-scoped. This is a straight per-row projection — the identity table is already deduped, so there is
     * no cross-store merge or version collapse to do here.
     */
    @Transactional(readOnly = true)
    public List<AgentDto> getAgentViews() {
        List<GatewayAgentEntity> agents = getAllAgents();
        Map<UUID, Long> sessionCounts = countSessionsByAgent();
        Map<UUID, Long> connectedCounts = getConnectedSessions().stream()
                .collect(Collectors.groupingBy(s -> s.getAgent().getId(), Collectors.counting()));
        return agents.stream()
                .map(a -> toAgentView(a, sessionCounts, connectedCounts))
                .sorted(Comparator.comparing(d -> d.agentName() == null ? "" : d.agentName().toLowerCase(Locale.ROOT)))
                .collect(Collectors.toList());
    }

    /** The agent view for a single canonical agent by id (tenant-scoped). */
    @Transactional(readOnly = true)
    public Optional<AgentDto> getAgentView(UUID id) {
        Optional<GatewayAgentEntity> agent = getAgent(id);
        if (agent.isEmpty()) return Optional.empty();
        Map<UUID, Long> sessionCounts = countSessionsByAgent();
        Map<UUID, Long> connectedCounts = getConnectedSessions().stream()
                .collect(Collectors.groupingBy(s -> s.getAgent().getId(), Collectors.counting()));
        return Optional.of(toAgentView(agent.get(), sessionCounts, connectedCounts));
    }

    private AgentDto toAgentView(GatewayAgentEntity a,
                                 Map<UUID, Long> sessionCounts,
                                 Map<UUID, Long> connectedCounts) {
        List<String> protocols = new ArrayList<>();
        if (Boolean.TRUE.equals(a.getSpeaksMcp())) protocols.add("MCP");
        if (Boolean.TRUE.equals(a.getSpeaksA2a())) protocols.add("A2A");

        // Skills this agent EXPOSES (its own), from the capability registry keyed by name.
        List<String> exposedSkills = capabilityRegistryService.getCapabilitiesByServer(a.getAgentName()).stream()
                .filter(c -> c.getType() == CapabilityType.SKILL)
                .map(CapabilityDescriptor::getPublicName)
                .filter(Objects::nonNull).distinct().sorted().collect(Collectors.toList());

        // Tools it may CALL + skills it may INVOKE, from its capability profile (resolved allow-sets).
        List<String> tools = new ArrayList<>(capabilityFilterService.getAllowedCapabilities(a.getId(), "TOOL"));
        Collections.sort(tools);
        List<String> invokableSkills = new ArrayList<>(capabilityFilterService.getAllowedCapabilities(a.getId(), "SKILL"));
        Collections.sort(invokableSkills);

        boolean verified = a.getWorkloadId() != null && !a.getWorkloadId().isBlank()
                && a.getIdentitySource() != null && !a.getIdentitySource().isBlank();
        long sessions = sessionCounts.getOrDefault(a.getId(), 0L);
        long connected = connectedCounts.getOrDefault(a.getId(), 0L);
        long requests = a.getTotalRequests() != null ? a.getTotalRequests() : 0L;

        return new AgentDto(
                a.getId(), a.getAgentName(), a.getAgentVersion(), a.getProtocolVersion(),
                a.getStatus(), a.getApprovalStatus(),
                protocols,
                a.getWorkloadId(), a.getAuthClientId(), a.getIdentitySource(), verified,
                a.getA2aBaseUrl(),
                tools.size(), tools, exposedSkills.size(), exposedSkills, invokableSkills,
                sessions, requests, connected, a.getFirstSeenAt(), a.getLastSeenAt(),
                a.getCapabilities());
    }

    public Optional<GatewayAgentEntity> getAgent(UUID id) {
        return agentRepository.findById(id)
                .filter(entity -> entity.getWsTenantName() != null
                        && entity.getWsTenantName().equals(TenantContext.get()));
    }

    public List<GatewayAgentEntity> findAgentsByName(String agentName) {
        return agentRepository.findByAgentNameAndWsTenantName(agentName, TenantContext.get());
    }

    /**
     * What a list on the stateless door may show the agent its verified client id names (M1): the agent's id, when
     * it's approved and not deprovisioned; the door's refusal, as on {@code /mcp}, when it's deprovisioned or blocked;
     * otherwise nothing, and why (no such agent in the tenant, or one not approved yet, whose calls are refused too).
     * Exactly one of the three is set.
     */
    public record ListStanding(UUID agentId, GatewayErrorCode refusalCode, String refusal, String recordReason,
                               String nothingBecause) {
        public static ListStanding usable(UUID agentId) {
            return new ListStanding(agentId, null, null, null, null);
        }

        public static ListStanding refused(GatewayErrorCode code, String refusal, String recordReason) {
            return new ListStanding(null, code, refusal, recordReason, null);
        }

        public static ListStanding nothing(String because) {
            return new ListStanding(null, null, null, null, because);
        }
    }

    /**
     * The standing of the agent a request with no session acts as (the stateless door: the agent its verified client
     * id names), read without creating or changing anything, unlike {@link #discoverAgent} (M1). It reads the agent
     * discoverAgent acts on: the gateway's own copy first, as discoverAgent and the session door read it, else the
     * saved row (the first by tenant and name). So an administrator's block or deprovision counts from the moment the
     * gateway acts on it, before it's saved (M1 re-review: a call read the saved row as approved meanwhile). It's
     * judged as the session door judges a session's agent: deprovisioned first, then blocked, in the same words.
     */
    @Transactional(readOnly = true)
    public ListStanding listStanding(String name, String tenant) {
        if (name == null || name.isBlank() || tenant == null || tenant.isBlank()) {
            return ListStanding.nothing("The sign-in names no agent");
        }
        GatewayAgentEntity cached = agentCache.get(cacheKey(name, tenant));
        Optional<GatewayAgentEntity> row = cached != null ? Optional.of(cached)
                : agentRepository.findByAgentNameAndWsTenantName(name, tenant).stream().findFirst();
        if (row.isEmpty()) {
            return ListStanding.nothing("No agent is known by this client id in the tenant");
        }
        GatewayAgentEntity agent = row.get();
        if ("DEPROVISIONED".equals(agent.getStatus())) {
            return ListStanding.refused(GatewayErrorCode.AGENT_DEPROVISIONED, "Agent '" + name
                    + "' has been deprovisioned by an administrator and can no longer operate through this gateway.",
                    "Agent '" + name + "' has been deprovisioned");
        }
        if ("BLOCKED".equals(agent.getApprovalStatus())) {
            return ListStanding.refused(GatewayErrorCode.AGENT_BLOCKED,
                    "Agent '" + name + "' is blocked by admin. Contact your gateway administrator.",
                    "Agent '" + name + "' is BLOCKED");
        }
        if (!"APPROVED".equals(agent.getApprovalStatus())) {
            return ListStanding.nothing("The agent isn't approved yet");
        }
        return ListStanding.usable(agent.getId());
    }

    public List<GatewayAgentSessionEntity> getAgentSessions(UUID agentId) {
        String tenant = TenantContext.get();
        if (tenant != null) {
            return sessionRepository.findByAgentIdAndWsTenantNameOrderByConnectedAtDesc(agentId, tenant);
        }
        return sessionRepository.findByAgentIdOrderByConnectedAtDesc(agentId);
    }

    public List<GatewayAgentSessionEntity> getConnectedSessions() {
        String tenant = TenantContext.get();
        if (tenant != null) {
            return sessionRepository.findByStatusAndWsTenantName("CONNECTED", tenant);
        }
        return sessionRepository.findByStatus("CONNECTED");
    }

    public List<Map<String, Object>> getLiveSessionDetails() {
        List<GatewayAgentSessionEntity> connected = getConnectedSessions();
        List<Map<String, Object>> result = new ArrayList<>();

        for (GatewayAgentSessionEntity session : connected) {
            Map<String, Object> map = new LinkedHashMap<>();
            map.put("sessionId", session.getSessionId());
            map.put("agentId", session.getAgent().getId());
            map.put("agentName", session.getAgent().getAgentName());
            map.put("agentVersion", session.getAgent().getAgentVersion());
            map.put("approvalStatus", session.getAgent().getApprovalStatus());
            map.put("authMethod", session.getAuthMethod());
            map.put("authIdentity", session.getAuthIdentity());
            map.put("connectedAt", session.getConnectedAt());
            long connectedMs = Duration.between(
                    session.getConnectedAt(), LocalDateTime.now()).toMillis();
            map.put("connectedDurationMs", connectedMs);
            map.put("requestCount", session.getRequestCount());
            map.put("lastRequestAt", session.getLastRequestAt());
            LocalDateTime lastActivity = session.getLastRequestAt() != null
                    ? session.getLastRequestAt()
                    : session.getConnectedAt();
            long idleMs = Duration.between(lastActivity, LocalDateTime.now()).toMillis();
            map.put("idleDurationMs", Math.max(0, idleMs));
            map.put("status", session.getStatus());
            result.add(map);
        }

        return result;
    }

    public Map<UUID, Long> countSessionsByAgent() {
        String tenant = TenantContext.get();
        List<Object[]> raw = tenant != null
                ? sessionRepository.countSessionsByAgentByTenant(tenant)
                : sessionRepository.countSessionsByAgent();
        Map<UUID, Long> result = new HashMap<>();
        for (Object[] row : raw) {
            result.put((UUID) row[0], (Long) row[1]);
        }
        return result;
    }

    public long countSessionsForAgent(UUID agentId) {
        String tenant = TenantContext.get();
        if (tenant != null) {
            return sessionRepository.countByAgentIdAndWsTenantName(agentId, tenant);
        }
        return sessionRepository.countByAgentId(agentId);
    }

    public Optional<GatewayAgentSessionEntity> findSessionBySessionId(String sessionId) {
        String tenant = TenantContext.get();
        if (tenant != null) {
            return sessionRepository.findBySessionIdAndWsTenantName(sessionId, tenant);
        }
        return sessionRepository.findBySessionId(sessionId);
    }

    @Transactional
    public GatewayAgentEntity approveAgent(UUID agentId, String adminActor, String adminIp) {
        GatewayAgentEntity agent = agentRepository.findById(agentId)
                .orElseThrow(() -> new IllegalArgumentException("Agent not found: " + agentId));
        String previousApprovalStatus = agent.getApprovalStatus();
        agent.setApprovalStatus("APPROVED");
        GatewayAgentEntity updated = agentRepository.saveAndFlush(agent);
        String key = cacheKey(agent.getAgentName(), agent.getWsTenantName());
        agentCache.put(key, updated);
        agentStatusById.put(agentId, "APPROVED");
        auditService.auditAgentApproved(
                updated.getId(),
                updated.getAgentName(),
                updated.getAgentVersion(),
                previousApprovalStatus,
                adminActor,
                adminIp);
 log.info("Agent APPROVED: {} v{} (id={})",
                agent.getAgentName(), agent.getAgentVersion(), agentId);
        return updated;
    }

    @Transactional
    public AgentBlockResult blockAgent(UUID agentId, String adminActor, String adminIp) {
        GatewayAgentEntity agent = agentRepository.findById(agentId)
                .orElseThrow(() -> new IllegalArgumentException("Agent not found: " + agentId));
        String previousApprovalStatus = agent.getApprovalStatus();
        agent.setApprovalStatus("BLOCKED");
        GatewayAgentEntity updated = agentRepository.saveAndFlush(agent);
        String key = cacheKey(agent.getAgentName(), agent.getWsTenantName());
        agentCache.put(key, updated);
        agentStatusById.put(agentId, "BLOCKED");

        List<GatewayAgentSessionEntity> activeSessions =
                sessionRepository.findConnectedByAgentId(agentId);

        Set<UUID> affectedHumanIds = new LinkedHashSet<>();
        Set<UUID> affectedNhiIds = new LinkedHashSet<>();

        for (GatewayAgentSessionEntity session : activeSessions) {
            String sessionId = session.getSessionId();
            if (session.getHumanUserId() != null) affectedHumanIds.add(session.getHumanUserId());
            if (session.getNhiId() != null) affectedNhiIds.add(session.getNhiId());
            disconnectSession(sessionId);
            eventPublisher.publishEvent(new BlockedSessionEvent(sessionId, "AGENT", agent.getAgentName()));
            auditService.auditBlockedSessionTerminated(sessionId, agent.getAgentName(),
                    "AGENT", agent.getAgentName(),
                    "Admin blocked agent");
        }

        List<Map<String, Object>> affectedHumans = affectedHumanIds.stream()
                .map(hid -> humanUserRepository.findById(hid).orElse(null))
                .filter(java.util.Objects::nonNull)
                .map(h -> {
                    Map<String, Object> m = new LinkedHashMap<>();
                    m.put("id", h.getId());
                    m.put("preferredUsername", h.getPreferredUsername());
                    m.put("email", h.getEmail());
                    return m;
                }).toList();

        List<Map<String, Object>> affectedNhis = affectedNhiIds.stream()
                .map(nid -> nhiRepository.findById(nid).orElse(null))
                .filter(java.util.Objects::nonNull)
                .map(n -> {
                    Map<String, Object> m = new LinkedHashMap<>();
                    m.put("id", n.getId());
                    m.put("serviceName", n.getServiceName());
                    m.put("clientId", n.getClientId());
                    return m;
                }).toList();

        auditService.auditAgentBlocked(
                updated.getId(),
                updated.getAgentName(),
                updated.getAgentVersion(),
                previousApprovalStatus,
                adminActor,
                adminIp,
                activeSessions.size(),
                affectedHumans,
                affectedNhis);
 log.info("Agent BLOCKED: {} v{} (id={}, sessions terminated: {}, humans affected: {}, NHIs affected: {})",
                agent.getAgentName(), agent.getAgentVersion(), agentId,
                activeSessions.size(), affectedHumans.size(), affectedNhis.size());
        return new AgentBlockResult(updated, activeSessions.size(), affectedHumans, affectedNhis);
    }

    public record AgentBlockResult(
            GatewayAgentEntity agent,
            int sessionsTerminated,
            List<Map<String, Object>> affectedHumanUsers,
            List<Map<String, Object>> affectedNhis
    ) {}

    /**
     * Deprovision an agent: set its lifecycle {@code status} to DEPROVISIONED (terminal — {@code discoverAgent}
     * refuses to reactivate it) and tear down its live sessions the same way a block does (disconnect +
     * {@link BlockedSessionEvent}, so in-flight requests are refused immediately). Distinct from block, which
     * flips the reversible {@code approvalStatus}; deprovision is the decommission lifecycle state.
     */
    @Transactional
    public AgentBlockResult deprovisionAgent(UUID agentId, String adminActor, String adminIp) {
        GatewayAgentEntity agent = agentRepository.findById(agentId)
                .orElseThrow(() -> new IllegalArgumentException("Agent not found: " + agentId));
        String previousStatus = agent.getStatus();
        agent.setStatus("DEPROVISIONED");
        GatewayAgentEntity updated = agentRepository.saveAndFlush(agent);
        String key = cacheKey(agent.getAgentName(), agent.getWsTenantName());
        agentCache.put(key, updated);

        List<GatewayAgentSessionEntity> activeSessions = sessionRepository.findConnectedByAgentId(agentId);
        for (GatewayAgentSessionEntity session : activeSessions) {
            String sessionId = session.getSessionId();
            disconnectSession(sessionId);
            eventPublisher.publishEvent(new BlockedSessionEvent(sessionId, "AGENT", agent.getAgentName(),
                    GatewayErrorCode.AGENT_DEPROVISIONED));
            auditService.auditBlockedSessionTerminated(sessionId, agent.getAgentName(),
                    "AGENT", agent.getAgentName(), "Admin deprovisioned agent");
        }

        auditService.auditAgentDeprovisioned(updated.getId(), updated.getAgentName(),
                updated.getAgentVersion(), previousStatus, adminActor, adminIp, activeSessions.size());
 log.info("Agent DEPROVISIONED: {} v{} (id={}, sessions terminated: {})",
                agent.getAgentName(), agent.getAgentVersion(), agentId, activeSessions.size());
        return new AgentBlockResult(updated, activeSessions.size(), List.of(), List.of());
    }

    @Transactional
    public GatewayHumanUserEntity discoverHumanUser(
            String idpSubject, String preferredUsername, String email,
            String fullName, String givenName, String familyName,
            String idpIssuer, Boolean emailVerified,
            java.util.List<String> realmRoles, java.util.List<String> clientRoles,
            java.util.Map<String, Object> customClaims,
            java.util.Map<String, Object> rawJwtClaims,
            String ipAddress, String wsTenantName) {

        Optional<GatewayHumanUserEntity> existing = humanUserRepository.findByIdpSubject(idpSubject);
        LocalDateTime now = LocalDateTime.now();

        if (existing.isPresent()) {
            GatewayHumanUserEntity user = existing.get();
            // A gateway-minted OBO / delegated token (carries `act`/`act_chain`) proves the human's identity
            // and the delegation chain, but is NOT an authoritative source of PROFILE: it has no
            // preferred_username/email, and the roles in context belong to the PRESENTING agent. It must never
            // overwrite the profile captured at the real IdP login — otherwise a downstream hop rewrites the
            // human as "Unknown" with the agent's roles. Source-of-truth: profile ← IdP login; delegation ← OBO.
            // On a delegated hop we only refresh liveness (last seen / ip) and preserve everything else.
            boolean delegated = rawJwtClaims != null
                    && (rawJwtClaims.containsKey("act") || rawJwtClaims.containsKey("act_chain"));
            if (!delegated) {
                user.setPreferredUsername(preferredUsername);
                user.setEmail(email);
                user.setFullName(fullName);
                user.setGivenName(givenName);
                user.setFamilyName(familyName);
                user.setIdpIssuer(idpIssuer);
                user.setEmailVerified(emailVerified);
                user.setRealmRoles(realmRoles);
                user.setClientRoles(clientRoles);
                user.setCustomClaims(customClaims);
                user.setLastJwtClaims(rawJwtClaims);
            }
            user.setLastSeenAt(now);
            user.setLastIpAddress(ipAddress);
            GatewayHumanUserEntity updated = humanUserRepository.saveAndFlush(user);
            log.info("Human user {}: {} (sub={}, ip={})",
                    delegated ? "seen — delegated hop, profile preserved" : "updated",
                    updated.getPreferredUsername(), idpSubject, ipAddress);
            return updated;
        }

        GatewayHumanUserEntity newUser = GatewayHumanUserEntity.builder()
                .idpSubject(idpSubject)
                .preferredUsername(preferredUsername)
                .email(email)
                .fullName(fullName)
                .givenName(givenName)
                .familyName(familyName)
                .idpIssuer(idpIssuer)
                .emailVerified(emailVerified)
                .realmRoles(realmRoles)
                .clientRoles(clientRoles)
                .customClaims(customClaims)
                .firstSeenAt(now)
                .lastSeenAt(now)
                .totalSessions(0)
                .totalRequests(0L)
                .status("PENDING")
                .lastJwtClaims(rawJwtClaims)
                .lastIpAddress(ipAddress)
                .wsTenantName(wsTenantName)
                .build();

        GatewayHumanUserEntity saved = humanUserRepository.saveAndFlush(newUser);
        humanStatusBySubject.put(idpSubject, "PENDING");
 log.info("NEW human user discovered (PENDING approval): {} (sub={}, email={}, ip={})",
                preferredUsername, idpSubject, email, ipAddress);
        return saved;
    }

    @Transactional
    public void incrementHumanSessionCount(UUID humanUserId) {
        humanUserRepository.findById(humanUserId).ifPresent(user -> {
            user.setTotalSessions(user.getTotalSessions() + 1);
            humanUserRepository.saveAndFlush(user);
        });
    }

    public UUID getHumanUserIdForSession(String sessionId) {
        if (sessionId == null) return null;
        return sessionToHumanUserId.get(sessionId);
    }

    public boolean isHumanBlockedBySubject(String idpSubject) {
        if (idpSubject == null) return false;
        return humanUserRepository.findByIdpSubject(idpSubject)
                .map(h -> "BLOCKED".equals(h.getStatus()))
                .orElse(false);
    }

    public String getHumanBlockReasonBySubject(String idpSubject) {
        if (idpSubject == null) return "Blocked by admin";
        return humanUserRepository.findByIdpSubject(idpSubject)
                .filter(h -> "BLOCKED".equals(h.getStatus()))
                .map(h -> h.getBlockedReason() != null ? h.getBlockedReason() : "Blocked by admin")
                .orElse("Blocked by admin");
    }

    public String getNhiBlockReasonBySubject(String idpSubject) {
        if (idpSubject == null) return "Blocked by admin";
        return nhiRepository.findByIdpSubject(idpSubject)
                .filter(n -> "BLOCKED".equals(n.getStatus()))
                .map(n -> n.getBlockedReason() != null ? n.getBlockedReason() : "Blocked by admin")
                .orElse("Blocked by admin");
    }

    @Transactional
    public GatewayNhiEntity discoverNhi(
            String idpSubject, String clientId, String idpIssuer,
            java.util.List<String> realmRoles, java.util.List<String> clientRoles,
            java.util.Map<String, Object> customClaims,
            java.util.Map<String, Object> rawJwtClaims,
            String ipAddress, String wsTenantName) {

        Optional<GatewayNhiEntity> existing = nhiRepository.findByIdpSubject(idpSubject);
        LocalDateTime now = LocalDateTime.now();

        if (existing.isPresent()) {
            GatewayNhiEntity nhi = existing.get();
            if (clientId != null) nhi.setClientId(clientId);
            nhi.setServiceName(clientId != null ? clientId : idpSubject);
            nhi.setIdpIssuer(idpIssuer);
            nhi.setRealmRoles(realmRoles);
            nhi.setClientRoles(clientRoles);
            nhi.setCustomClaims(customClaims);
            nhi.setLastSeenAt(now);
            nhi.setLastJwtClaims(rawJwtClaims);
            nhi.setLastIpAddress(ipAddress);
            GatewayNhiEntity updated = nhiRepository.saveAndFlush(nhi);
            log.info("NHI updated: {} (sub={}, clientId={}, ip={})",
                    updated.getServiceName(), idpSubject, clientId, ipAddress);
            return updated;
        }

        GatewayNhiEntity newNhi = GatewayNhiEntity.builder()
                .idpSubject(idpSubject)
                .serviceName(clientId != null ? clientId : idpSubject)
                .clientId(clientId)
                .idpIssuer(idpIssuer)
                .realmRoles(realmRoles)
                .clientRoles(clientRoles)
                .customClaims(customClaims)
                .firstSeenAt(now)
                .lastSeenAt(now)
                .totalSessions(0)
                .totalRequests(0L)
                .status("PENDING")
                .lastJwtClaims(rawJwtClaims)
                .lastIpAddress(ipAddress)
                .wsTenantName(wsTenantName)
                .build();

        GatewayNhiEntity saved = nhiRepository.saveAndFlush(newNhi);
        nhiStatusBySubject.put(idpSubject, "PENDING");
 log.info("NEW NHI discovered (PENDING approval): {} (sub={}, clientId={}, ip={})",
                saved.getServiceName(), idpSubject, clientId, ipAddress);
        return saved;
    }

    @Transactional
    public void incrementNhiSessionCount(UUID nhiId) {
        nhiRepository.findById(nhiId).ifPresent(nhi -> {
            nhi.setTotalSessions(nhi.getTotalSessions() + 1);
            nhiRepository.saveAndFlush(nhi);
        });
    }

    public UUID getNhiIdForSession(String sessionId) {
        if (sessionId == null) return null;
        return sessionToNhiId.get(sessionId);
    }

    public boolean isNhiBlockedBySubject(String idpSubject) {
        if (idpSubject == null) return false;
        return nhiRepository.findByIdpSubject(idpSubject)
                .map(n -> "BLOCKED".equals(n.getStatus()))
                .orElse(false);
    }

    // Identity key is (tenant, name, version) — NOT (name, version). Two tenants may each register an agent
    // named "market-data"; keying globally would collide them onto one entity (and leak approval/policy
    // across tenants). A null/blank tenant degrades to a legacy global key so pre-tenant callers still work.
    // Unified Agent Model (#2): identity is (tenant, name) — one canonical agent per name per tenant. Version is
    // no longer part of the key, so an agent that reconnects as a new version/transport maps to the SAME entity.
    private String cacheKey(String name, String tenant) {
        String t = (tenant != null && !tenant.isBlank()) ? tenant : "-";
        return t + "|" + (name != null ? name : "unknown");
    }

    public static class AgentBlockedException extends RuntimeException {
        /** Why the agent may not connect, as the door answers and records it (Step 51). */
        private final GatewayErrorCode code;

        public AgentBlockedException(String message) {
            this(message, GatewayErrorCode.AGENT_BLOCKED);
        }

        public AgentBlockedException(String message, GatewayErrorCode code) {
            super(message);
            this.code = code != null ? code : GatewayErrorCode.AGENT_BLOCKED;
        }

        public GatewayErrorCode code() {
            return code;
        }
    }
}
