package com.ws.wsAgenticSecurityGateway.security;

import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.audit.service.SignInPeople;
import jakarta.servlet.ServletRequest;
import lombok.extern.slf4j.Slf4j;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * A verified sign-in's record, written once (Step 51). The sign-in filter makes it as it checks the pass, with the time
 * it checked it. On the session door, the door marks an opening's record, which is then written once the gateway has
 * registered the session: it names the session the gateway opened (it had named whatever session the client's header
 * said, a header the gateway never reads for an opening) and the person or service identity registered for it (a
 * person's very first sign-in had been recorded before the gateway had their entry, so it named no one). Any other
 * request's record is written as the door takes the request, or as the sign-in filter lets it go where no door takes
 * it: every time for a request on no session, and once a session for a request on one, since a client presents its
 * pass on every request. The record keeps the time the pass was checked, however late it is written.
 */
@Slf4j
public final class SignInRecord {

    /** The request attribute the record is left on for the session door. */
    public static final String ATTR = "gateway.signInRecord";

    private final GatewayAuditService audit;
    private final Sessions recorded;
    private final String sessionIdSent;
    private final String clientId;
    private final String subject;
    private final List<String> roles;
    private final String tokenType;
    private final String userIdentity;
    private final Map<String, Object> rawClaims;
    private final String tenant;
    private final String sourceIp;
    private final LocalDateTime checkedAt;
    private final AtomicBoolean opening = new AtomicBoolean();
    private final AtomicBoolean written = new AtomicBoolean();

    SignInRecord(GatewayAuditService audit, Sessions recorded, String sessionIdSent, String clientId, String subject,
                 List<String> roles, String tokenType, String userIdentity, Map<String, Object> rawClaims,
                 String tenant, String sourceIp, LocalDateTime checkedAt) {
        this.audit = audit;
        this.recorded = recorded;
        this.sessionIdSent = sessionIdSent == null || sessionIdSent.isBlank() ? null : sessionIdSent;
        this.clientId = clientId;
        this.subject = subject;
        this.roles = roles;
        this.tokenType = tokenType;
        this.userIdentity = userIdentity;
        this.rawClaims = rawClaims;
        this.tenant = tenant;
        this.sourceIp = sourceIp;
        this.checkedAt = checkedAt;
    }

    /** The record left on this request, or {@code null} (sign-in off, or a door that writes its records itself). */
    public static SignInRecord on(ServletRequest request) {
        return request != null && request.getAttribute(ATTR) instanceof SignInRecord r ? r : null;
    }

    /** The door read the request as an opening: its record waits for the session the gateway opens for it. */
    public void opening() {
        opening.set(true);
    }

    /**
     * Written for the session the gateway opened, with the kind of identity the gateway settled on ({@code null}: as the
     * pass was read) and the person or service identity it registered (both {@code null}: found by the sign-in's
     * subject). Requests on the session then write no more sign-in records.
     */
    public void writeOpened(String sessionId, String settledTokenType, String humanUserId, String nhiId) {
        if (sessionId == null || !written.compareAndSet(false, true)) {
            return;
        }
        recorded.mark(sessionId);
        write(sessionId, settledTokenType != null ? settledTokenType : tokenType,
                humanUserId != null || nhiId != null ? new SignInPeople.Ids(humanUserId, nhiId) : null);
    }

    /**
     * Written unless it already was: an opening that opened no session names none; a request on no session is
     * recorded every time; one on a session once for that session.
     */
    public void finish() {
        if (written.get()) {
            return;
        }
        String sessionId = opening.get() ? null : sessionIdSent;
        if (sessionId != null && !recorded.first(sessionId)) {
            written.set(true);
            return;
        }
        if (written.compareAndSet(false, true)) {
            write(sessionId, tokenType, null);
        }
    }

    /** Whether it has been written (or needed no record). */
    public boolean done() {
        return written.get();
    }

    private void write(String sessionId, String kind, SignInPeople.Ids registered) {
        try {
            audit.auditOAuth2AuthSuccess(sessionId, clientId, subject, roles, kind, userIdentity, rawClaims, null,
                    tenant, sourceIp, checkedAt, registered);
        } catch (RuntimeException e) {
            // A record that can't be handed over is logged, never thrown into the request it belongs to.
            log.warn("Couldn't record the sign-in of {} (session {}): {}", subject, sessionId, e.getMessage());
        }
    }

    /** The sessions whose sign-in is already recorded; forgotten in full once there are very many. */
    public static final class Sessions {
        private static final int MAX = 8192;
        private final Set<String> ids = ConcurrentHashMap.newKeySet();

        boolean first(String sessionId) {
            if (ids.size() > MAX) {
                ids.clear();
            }
            return ids.add(sessionId);
        }

        void mark(String sessionId) {
            first(sessionId);
        }
    }
}
