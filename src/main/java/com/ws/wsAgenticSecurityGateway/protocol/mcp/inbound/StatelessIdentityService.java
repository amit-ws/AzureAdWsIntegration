package com.ws.wsAgenticSecurityGateway.protocol.mcp.inbound;

import com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayAgentEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayHumanUserEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.intent.service.StatelessDoorChecks;
import com.ws.wsAgenticSecurityGateway.sts.service.StsRevocationService;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.security.TenantResolver;
import io.modelcontextprotocol.common.McpTransportContext;
import jakarta.annotation.PreDestroy;
import lombok.extern.slf4j.Slf4j;
import org.slf4j.MDC;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * Resolves and links identity for a STATELESS MCP request (Delta 2) — the per-request, in-memory equivalent
 * of what the session {@code initialize} + audit filter do, but with no handshake and no DB session row.
 *
 * <p>Identity is taken from the JWT (validated by {@code GatewayOAuth2Filter}, lifted onto the transport
 * context by {@code McpGatewayContextExtractor}). After {@link #bootstrap}, the synthetic-exchange flow
 * governs the request identically to session mode: tenant → STS mint, human → verified act_chain root,
 * agent → capability + governance + verified actor. {@link #cleanup} drops the per-request identity so no
 * state lingers.
 */
@Service
@Slf4j
public class StatelessIdentityService {

    private final AgentRegistryService agentRegistry;
    private final GatewayAuditService auditService;
    private final TenantResolver tenantResolver;
    private final StsRevocationService revocationService;

    /**
     * Grace before a per-request identity is evicted from the audit cache. The identity must outlive the
     * request itself, because the audit rows persist ASYNCHRONOUSLY (auditExecutor) and read the identity
     * (human, agent, tenant, roles) at persist time. Evicting synchronously on request return races that and
     * strips attribution off stateless rows. Defaults to 60s — orders of magnitude more than audit latency,
     * yet bounded (unique per-request key, self-expires → no leak).
     */
    @Value("${ws.gateway.stateless.identity-evict-grace-seconds:60}")
    private long evictGraceSeconds;

    private final ScheduledExecutorService evictionScheduler = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread t = new Thread(r, "stateless-identity-evict");
        t.setDaemon(true);
        return t;
    });

    public StatelessIdentityService(AgentRegistryService agentRegistry,
                                    GatewayAuditService auditService,
                                    TenantResolver tenantResolver,
                                    StsRevocationService revocationService) {
        this.agentRegistry = agentRegistry;
        this.auditService = auditService;
        this.tenantResolver = tenantResolver;
        this.revocationService = revocationService;
    }

    /**
     * The door's checks, in every state since M0b (intent-authZ MVP piece 14): a gateway-issued token's sender, and
     * the person's status. {@code null} only in a test that builds this class itself: the door then skips them.
     */
    private volatile StatelessDoorChecks doorChecks;

    @Autowired(required = false)
    public void setDoorChecks(StatelessDoorChecks doorChecks) {
        this.doorChecks = doorChecks;
    }

    @PreDestroy
    void shutdown() {
        evictionScheduler.shutdownNow();
    }

    /**
     * Resolve + link identity for the per-request session id. Throws {@code AgentBlockedException} if the
     * agent is blocked or deprovisioned (governance at the door).
     */
    public void bootstrap(McpTransportContext ctx, String sessionId) {
        StatelessDoorChecks checks = doorChecks; // null only in a test that builds this class itself
        String jwtSubject = str(ctx.get("jwtSubject"));
        String clientId = str(ctx.get("agentClientId"));
        String tokenType = str(ctx.get("tokenType"));
        String idpIssuer = str(ctx.get("idpIssuer"));
        Map<String, Object> rawClaims = objMap(ctx.get("rawJwtClaims"));

        // One tenant rule (M0b, step 4), as on the other doors: the tenant comes from the verified sign-in, and a
        // tenant header may only agree. A request whose tenant can't be decided is refused before anything is linked.
        TenantResolver.Decision decision = tenantResolver.decide(idpIssuer, rawClaims, tenantHeader(ctx));
        if (decision.refused()) {
            log.warn("Stateless request rejected — tenant: {} (session={}, sign-in tenant={})", decision.why(),
                    sessionId, decision.tenant());
            try {
                auditService.auditTenantRefused(sessionId, null, clientId, "stateless/mcp", "HTTP-STATELESS",
                        decision.code(), decision.why(), decision.tenant());
            } catch (RuntimeException e) {
                log.warn("Stateless: couldn't record the refusal ({})", e.getClass().getSimpleName());
            }
            throw new AgentRegistryService.AgentBlockedException(decision.message());
        }
        String tenant = decision.tenant();

        // Carry the tenant in MDC so async audit rows can resolve it even after cleanup() evicts the
        // per-request identity: the audit executor's TaskDecorator snapshots MDC at submission time, and
        // orchestration (which submits those audits) runs on THIS thread, after this put. Put before the
        // revocation gate, so its refusal is filed under the tenant too (cleanup() removes it in every case).
        MDC.put("wsTenant", tenant);

        // Honor-time revocation gate (governance at the door): refuse a revoked session, or a revoked inbound
        // OBO token jti (the jti check bites on a later hop in a multi-hop / A2A flow). Reuses the blocked-at-
        // the-door path so tool calls return an error result and prompts/resources surface a JSON-RPC error.
        String inboundJti = rawClaims != null ? str(rawClaims.get("jti")) : null;
        if (revocationService.isSessionRevoked(sessionId) || revocationService.isRevoked(inboundJti)) {
            log.warn("Stateless request rejected — revoked delegation (session={}, jti={})", sessionId, inboundJti);
            // Recorded like the other refusals at this door; a failed record never turns the refusal into an error.
            try {
                auditService.auditAgentConnectionRejected(sessionId, null, clientId, null, "stateless/mcp",
                        "HTTP-STATELESS", "Delegation revoked by an administrator (session or token on the revocation "
                                + "list)", GatewayErrorCode.TOKEN_REVOKED);
            } catch (RuntimeException e) {
                log.warn("Stateless: couldn't record the refusal ({})", e.getClass().getSimpleName());
            }
            throw new AgentRegistryService.AgentBlockedException(
                    "This delegation has been revoked by an administrator.");
        }

        // In every state (piece 14, M0b): a token bound to one agent counts only with that agent's own credential,
        // as on /mcp.
        // Checked before anything is written to the registry.
        if (checks != null) {
            checks.requireBoundPresenter(rawClaims, ctx.get("_httpHeaders"), sessionId, clientId);
        }

        // Agent — identified by the JWT client_id (the authoritative caller id in stateless mode). A deprovisioned or
        // blocked agent is refused with the words its lists get and a record, before anything is written to the
        // registry (M1 review: calls had other words and no record).
        UUID agentId = null;
        if (clientId != null) {
            refuseIfNotStanding(clientId, tenant, sessionId);
        }

        // A blocked person or service identity is refused before anything is written to the registry, as on /mcp
        // (M1 re-review: the agent's row was rewritten first). One waiting for approval is recorded first, below.
        if (checks != null) {
            checks.requireUnblockedPerson(jwtSubject, str(ctx.get("userIdentity")), sessionId, clientId);
            checks.requireUnblockedServiceIdentity(jwtSubject, clientId, sessionId);
        }

        if (clientId != null) {
            GatewayAgentEntity agent;
            try {
                agent = agentRegistry.discoverAgent(clientId, "stateless", null, null, clientId, tokenType, tenant);
            } catch (AgentRegistryService.AgentBlockedException e) {
                // Blocked or deprovisioned while this request was checked: refused in the words its lists get, with
                // the record (M1 re-review: the call got other words and no record).
                refuseIfNotStanding(clientId, tenant, sessionId);
                recordRefusal(sessionId, clientId, e.getMessage(), e.code());
                throw e;
            }
            agentId = agent.getId();
        }

        // Human — resolved only for human-delegated tokens, so the act_chain root is verified.
        UUID humanUserId = null;
        if ("HUMAN_DELEGATED".equalsIgnoreCase(tokenType) && jwtSubject != null) {
            GatewayHumanUserEntity human = agentRegistry.discoverHumanUser(
                    jwtSubject, str(ctx.get("userIdentity")), str(ctx.get("userEmail")),
                    str(ctx.get("userFullName")), str(ctx.get("userGivenName")), str(ctx.get("userFamilyName")),
                    idpIssuer, bool(ctx.get("userEmailVerified")),
                    strList(ctx.get("realmRoles")), strList(ctx.get("clientRoles")),
                    objMap(ctx.get("customClaims")), objMap(ctx.get("rawJwtClaims")),
                    str(ctx.get("clientIp")), tenant);
            humanUserId = human.getId();
        }

        // In every state (piece 14, M0b): a blocked person, or one waiting for approval, is refused, as on /mcp.
        // After discovery, so a first-time person is recorded (waiting for approval) and then refused, as /mcp does.
        // Then the service identity the call comes from, the same way (M1 review).
        if (checks != null) {
            checks.requireActivePerson(jwtSubject, str(ctx.get("userIdentity")), sessionId, clientId);
            checks.requireActiveServiceIdentity(jwtSubject, clientId, sessionId);
        }

        agentRegistry.linkSessionIdentity(sessionId, agentId, humanUserId, null, jwtSubject);
        auditService.registerSessionIdentity(sessionId, new GatewayAuditService.AuditIdentityContext(
                tokenType, str(ctx.get("userIdentity")),
                humanUserId != null ? humanUserId.toString() : null,
                "HTTP-STATELESS", jwtSubject, clientId, strList(ctx.get("agentRoles")),
                null, str(ctx.get("clientIp")), tenant));

        log.debug("Stateless identity bootstrapped: session={}, tenant={}, agent={}, human={}",
                sessionId, tenant, agentId, humanUserId);
    }

    /**
     * Refuses the call, with its record, when the agent its client id names is deprovisioned or blocked: in the words
     * its lists get, before anything is written to the registry (M1 review: calls had other words and no record).
     */
    private void refuseIfNotStanding(String clientId, String tenant, String sessionId) {
        AgentRegistryService.ListStanding standing = agentRegistry.listStanding(clientId, tenant);
        if (standing.refusalCode() != null) {
            log.warn("Stateless request rejected — {} (session={})", standing.recordReason(), sessionId);
            recordRefusal(sessionId, clientId, standing.recordReason(), standing.refusalCode());
            throw new AgentRegistryService.AgentBlockedException(standing.refusal());
        }
    }

    /** A refusal's record; one that can't be written never turns the refusal into an error. */
    private void recordRefusal(String sessionId, String clientId, String reason, GatewayErrorCode code) {
        try {
            auditService.auditAgentConnectionRejected(sessionId, null, clientId, null, "stateless/mcp",
                    "HTTP-STATELESS", reason, code);
        } catch (RuntimeException e) {
            log.warn("Stateless: couldn't record the refusal ({})", e.getClass().getSimpleName());
        }
    }

    /**
     * Drop the per-request identity. The agent-map link and MDC are read only synchronously (act_chain,
     * capability check) so they go immediately. The audit identity is read asynchronously by the audit
     * executor, so its eviction is deferred by a grace window — otherwise stateless audit rows lose their
     * human/agent/tenant attribution to an eviction-vs-persist race.
     */
    public void cleanup(String sessionId) {
        agentRegistry.unlinkSession(sessionId);
        MDC.remove("wsTenant"); // clear the request thread; already-submitted async audits kept their snapshot
        long grace = Math.max(0, evictGraceSeconds);
        try {
            evictionScheduler.schedule(() -> auditService.evictSessionIdentity(sessionId), grace, TimeUnit.SECONDS);
        } catch (Exception e) {
            // Scheduler unavailable (e.g. shutting down) — evict inline rather than leak the entry.
            auditService.evictSessionIdentity(sessionId);
        }
    }

    /** The tenant header the request carried, or {@code null}. */
    @SuppressWarnings("unchecked")
    private static String tenantHeader(McpTransportContext ctx) {
        Object headers = ctx.get("_httpHeaders");
        if (headers instanceof Map<?, ?> h) {
            Map<String, Object> hm = (Map<String, Object>) h;
            String tenant = str(hm.get("X-WS-Tenant"));
            return tenant != null ? tenant : str(hm.get("x-ws-tenant"));
        }
        return null;
    }

    private static String str(Object o) {
        return (o instanceof String s && !s.isBlank()) ? s : null;
    }

    private static Boolean bool(Object o) {
        if (o instanceof Boolean b) return b;
        if (o instanceof String s) return Boolean.parseBoolean(s);
        return null;
    }

    @SuppressWarnings("unchecked")
    private static List<String> strList(Object o) {
        return (o instanceof List<?> l) ? (List<String>) l : null;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> objMap(Object o) {
        return (o instanceof Map<?, ?> m) ? (Map<String, Object>) m : null;
    }
}
