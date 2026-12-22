package com.ws.wsAgenticSecurityGateway.sts.service;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.ws.wsAgenticSecurityGateway.sts.model.ActChain;
import com.ws.wsAgenticSecurityGateway.sts.model.ApprovalClaim;
import com.ws.wsAgenticSecurityGateway.sts.model.HandedClaim;
import com.ws.wsAgenticSecurityGateway.sts.model.MintRequest;
import com.ws.wsAgenticSecurityGateway.sts.model.MintedToken;
import com.ws.wsAgenticSecurityGateway.sts.model.OboInvariants;
import com.ws.wsAgenticSecurityGateway.sts.model.Principal;
import com.ws.wsAgenticSecurityGateway.sts.model.TaskRefClaim;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * The gateway's Security Token Service: mints short-lived, scoped, {@code act_chain}-carrying OBO
 * tokens (RS256) with the tenant's active signing key.
 *
 * <p><b>Fail-closed (Locked Decision 4):</b> any failure — key unavailable or signing error — throws
 * {@link StsMintException}; the caller must deny the hop. This is deliberately NOT the codebase's
 * fail-open PDP posture.
 */
@Service
@Slf4j
public class StsService {

    /**
     * How long a token the gateway issues for one step lasts, in seconds, when the caller names no lifetime: the one
     * copy of this number (build order step 62), which the hop minter and the request state's clean-up read too.
     */
    public static final long TOKEN_SECONDS = 120;
    /** The claim carrying the person's request (run) a token's hop belongs to (M0b). */
    public static final String RUN_ID_CLAIM = "run_id";
    /** The door the person's request came through (build order step 44); read by the door registry. */
    public static final String DOOR_CLAIM = "ws_door";

    private final StsKeyService keyService;
    private final String issuerBase;
    /** Build order step 73: hears of each token handed to an agent for a person's request. Optional, for tests. */
    private volatile HandOffListener handOffs;

    public StsService(StsKeyService keyService,
                      @Value("${ws.gateway.sts.issuer-base:https://gateway.local}") String issuerBase) {
        this.keyService = keyService;
        this.issuerBase = issuerBase;
    }

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setHandOffListener(HandOffListener handOffs) {
        this.handOffs = handOffs;
    }

    /** Mint a per-hop OBO token. Fail-closed — throws {@link StsMintException} on any failure. */
    public MintedToken mint(MintRequest req) {
        RSAKey signingKey;
        try {
            signingKey = keyService.activeSigningKey(req.tenant());
        } catch (Exception e) {
            throw new StsMintException("STS signing key unavailable for tenant " + req.tenant(), e);
        }

        Instant now = Instant.now();
        long ttl = req.ttlSeconds() > 0 ? req.ttlSeconds() : TOKEN_SECONDS;
        Instant exp = now.plusSeconds(ttl);
        // Build order step 89: a token carrying an approval ends no later than the approved run does (two minutes
        // after the person's yes was claimed), and none is minted once that run is over.
        ApprovalClaim.Value approval = req.approval();
        if (approval != null) {
            Instant end = approval.untilInstant();
            if (!end.isAfter(now)) {
                throw new StsMintException("The approved run this token is for has ended");
            }
            if (end.isBefore(exp)) {
                exp = end;
            }
        }
        String jti = UUID.randomUUID().toString();

        ActChain chain = req.actChain();
        Principal root = chain != null ? chain.root() : null;

        // Hardening 10: codified OBO delegation-chain invariants. The result is embedded in the token below
        // (obo_invariants claim) so the audit receipt is faithful to the token it represents. Fail-closed when a
        // present chain is structurally corrupt (roles out of order) — such a token must never be minted.
        // all-verified / scope stay reported (the PDP lineage guardrails own the deny for an unverified chain).
        OboInvariants.Result invariants = OboInvariants.check(null, chain, req.scope());
        if (chain != null && !chain.isEmpty() && !invariants.structurallyValid()) {
            throw new StsMintException("OBO token invariants violated (fail-closed): " + invariants.violations());
        }

        String issuer = issuerBase + "/sts/" + req.tenant();
        String subject = root != null ? root.id() : "unknown";

        JWTClaimsSet.Builder claims = new JWTClaimsSet.Builder()
                .issuer(issuer)
                .subject(subject)
                .audience(req.targetServer())
                .issueTime(Date.from(now))
                .notBeforeTime(Date.from(now))
                .expirationTime(Date.from(exp))
                .jwtID(jti)
                .claim("act_chain", chain != null ? chain.toClaim() : List.of())
                .claim("scope", req.scope())
                .claim("trace_id", req.traceId())
                .claim("corr_id", req.correlationId())
                .claim("ws_tenant", req.tenant())
                .claim("obo_invariants", invariants.toClaim());
        Map<String, Object> actClaim = chain != null ? chain.toActClaim() : null;
        if (actClaim != null) {
            claims.claim("act", actClaim); // RFC 8693 nested actor claim (standards interop)
        }

        // Sender-constraint (cnf): bind an agent-to-agent OBO to its RECIPIENT — the target agent (the token's
        // audience) that receives it and presents it back on its next hop. At honor time the presenter must
        // prove that same identity (its X-Agent-Assertion), so a stolen/leaked bearer OBO is useless. Only A2A
        // hops hand a token to an agent that presents it back; an MCP-scoped token is spent by the gateway on an
        // external server that never presents it, so it carries no cnf.
        if (req.scope() != null && req.scope().startsWith("a2a:")
                && req.targetServer() != null && !req.targetServer().isBlank()) {
            claims.claim("cnf", Map.of("workload_id", req.targetServer()));
        }

        // Intent (piece 6): seal the person's task into the token, only when the hop has one, so for a step in Off the
        // claim set is exactly as before. A malformed reference can only come from a bug; it is left out (never a
        // mint failure), and the next hop then reads "no task" and is refused by the intent rules.
        Map<String, Object> taskRef = req.taskRefClaim();
        if (taskRef != null) {
            claims.claim(TaskRefClaim.NAME, taskRef);
        } else if (req.taskId() != null) {
            log.warn("Task {} not sealed into the OBO token: its reference isn't well-formed", req.taskId());
        }

        // Runs (M0b): the person's request this hop belongs to, so the next agent's steps join it. Only when the hop
        // has one, so a hop without a run mints exactly the token it minted before.
        if (req.runId() != null) {
            claims.claim(RUN_ID_CLAIM, req.runId().toString());
        }

        // Doors (build order step 44): the door the person's request came through, so the next agent's steps are
        // decided by that door's setting. Only when the hop came through one, so other hops mint the same token.
        if (req.door() != null && !req.door().isBlank()) {
            claims.claim(DOOR_CLAIM, req.door());
        }

        // Build order step 89: the approval this hop runs under, so the steps it causes are checked against it.
        if (approval != null) {
            claims.claim(ApprovalClaim.NAME, ApprovalClaim.toClaim(approval));
        }

        // Build order step 90: which of the request's values work handed to another agent carries, so that agent's
        // changes and sends use only those (with none, it may only read).
        if (req.handed() != null) {
            claims.claim(HandedClaim.NAME, HandedClaim.toClaim(req.handed()));
        }

        try {
            SignedJWT jwt = new SignedJWT(
                    new JWSHeader.Builder(JWSAlgorithm.RS256)
                            .keyID(signingKey.getKeyID())
                            .type(JOSEObjectType.JWT)
                            .build(),
                    claims.build());
            jwt.sign(new RSASSASigner(signingKey));
            handedOff(req, root, jti, now);
            log.debug("Minted STS OBO token: jti={}, tenant={}, aud={}, scope={}, exp={}",
                    jti, req.tenant(), req.targetServer(), req.scope(), exp);
            return new MintedToken(jwt.serialize(), jti, signingKey.getKeyID(),
                    JWSAlgorithm.RS256.getName(), issuer, subject, req.targetServer(),
                    req.scope(), now, exp, invariants.toClaim());
        } catch (JOSEException e) {
            throw new StsMintException("Failed to sign STS OBO token for tenant " + req.tenant(), e);
        }
    }

    /**
     * Build order step 73: a token bound to the agent that receives it (an agent-to-agent token, see {@code cnf} above)
     * and carrying a person's request is a hand-off of that request to that agent, recorded before the token leaves.
     * Fail-closed: a hand-off that can't be recorded isn't made.
     */
    private void handedOff(MintRequest req, Principal root, String jti, Instant now) {
        HandOffListener l = handOffs;
        if (l == null || req.taskId() == null || req.taskRefClaim() == null || root == null || root.id() == null
                || req.scope() == null || !req.scope().startsWith("a2a:") || req.targetServer() == null
                || req.targetServer().isBlank()) {
            return;
        }
        try {
            l.handedOff(req.tenant(), root.id(), root.idp(), req.targetServer(), req.taskId(), jti, now);
        } catch (RuntimeException e) {
            throw new StsMintException("The hand-off of a request to agent " + req.targetServer()
                    + " couldn't be recorded", e);
        }
    }
}
