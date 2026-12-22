package com.ws.wsAgenticSecurityGateway.sts.service;

import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskRef;
import com.ws.wsAgenticSecurityGateway.orchestration.model.Hop;
import com.ws.wsAgenticSecurityGateway.sts.model.ActChain;
import com.ws.wsAgenticSecurityGateway.sts.model.MintRequest;
import com.ws.wsAgenticSecurityGateway.sts.model.MintedToken;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;

/**
 * Bridges a hop to the STS: resolves the tenant, builds the {@code act_chain}, derives the per-hop
 * scope, mints an OBO token, and records {@code STS_TOKEN_MINTED}.
 *
 * <p>Behavior:
 * <ul>
 *   <li><b>Skip</b> (returns {@code null}) in open mode / when no tenant is resolved for the session —
 *       preserves the gateway's open-mode posture (mode=none) and keeps the MCP path unchanged there.</li>
 *   <li><b>Fail-closed</b> — when a tenant IS resolved but the mint fails, {@link StsService} throws
 *       {@link StsMintException}; the caller must deny the hop (Locked Decision 4).</li>
 * </ul>
 *
 * <p>On the external-MCP leg the minted token is an internal enforcement/audit artifact (it is not put
 * on the wire — the downstream credential stays brokered). Its value is the recorded {@code act_chain}
 * lineage + JIT scope + short TTL.
 *
 * <p>Intent (piece 6): when the hop has the person's task ({@link Hop#taskRef()}), it is sealed into the token as
 * {@code task_ref} and shown on the receipt.
 */
@Service
@Slf4j
public class HopTokenMinter {

    private final ScopeDeriver scopeDeriver;
    private final StsService stsService;
    private final GatewayAuditService auditService;
    private final StsRevocationService revocationService;

    public HopTokenMinter(ScopeDeriver scopeDeriver,
                          StsService stsService,
                          GatewayAuditService auditService,
                          StsRevocationService revocationService) {
        this.scopeDeriver = scopeDeriver;
        this.stsService = stsService;
        this.auditService = auditService;
        this.revocationService = revocationService;
    }

    /**
     * Mint a per-hop OBO token. Returns the token, or {@code null} if minting is skipped (open mode).
     * Throws {@link StsMintException} (fail-closed) if minting should happen but fails.
     */
    public MintedToken mintForHop(Hop hop, String sessionId, ActChain chain,
                                  String requestId, String correlationId, int eventSequence) {
        // Session revocation is enforced here (fail-closed) BEFORE the open-mode skip, so it is mode-independent
        // and still bites on transports that have no door filter (stdio / internal hops): once an admin revokes
        // a live session, the gateway refuses to mint any further OBO token for it, denying the current hop and
        // every later hop. This is the mint-time half of the kill switch; the honor-time filters reject at the
        // HTTP door too.
        if (revocationService.isSessionRevoked(sessionId)) {
            log.warn("[{}] Refusing to mint — agent session {} has been revoked by admin", correlationId, sessionId);
            throw new StsMintException("Agent session has been revoked");
        }

        String tenant = auditService.resolveTenant(sessionId);
        if (tenant == null || tenant.isBlank() || "unknown".equals(tenant)) {
            return null; // open mode / no tenant resolved — skip minting
        }

        String capabilityType = hop.capabilityType() != null ? hop.capabilityType().name() : "TOOL";
        String scope = scopeDeriver.derive(hop.protocol(), hop.serverName(), hop.publicName(), capabilityType);

        // Build order step 89: an approved run's approval, or the one the caller's token carried, is sealed too, and
        // the token ends no later than that run does. Build order step 90: so is what work handed to another agent
        // carries of the request's values.
        // Intent (piece 6): the person's task for this hop, sealed into the token as task_ref. Null when intent is off
        // or the hop has no task (the hop is non-null from here on: the open-mode skip above returns first).
        TaskRef taskRef = hop.taskRef();
        MintRequest request = new MintRequest(tenant, chain, hop.serverName(), scope, hop.traceId(), correlationId,
                StsService.TOKEN_SECONDS, taskRef != null ? taskRef.id() : null, taskRef != null ? taskRef.s256() : null,
                hop.runId(), hop.stepMode() != null ? hop.stepMode().door() : null, hop.approval(), hop.handedOut());
        MintedToken minted = stsService.mint(request);

        auditService.auditStsTokenMinted(correlationId, sessionId, tenant, hop.serverName(),
                hop.publicName(), capabilityType, minted, StsService.TOKEN_SECONDS, chain.toClaim(),
                requestId, LocalDateTime.now(), eventSequence, request.taskRefClaim());

        log.info("[{}] STS OBO token minted: tenant={}, aud={}, scope={}, jti={}, actChainLen={}",
                correlationId, tenant, hop.serverName(), scope, minted.jti(), chain.principals().size());
        return minted;
    }
}
