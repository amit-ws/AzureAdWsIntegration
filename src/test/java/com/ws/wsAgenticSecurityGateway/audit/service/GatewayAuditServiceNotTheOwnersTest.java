package com.ws.wsAgenticSecurityGateway.audit.service;

import com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType;
import com.ws.wsAgenticSecurityGateway.audit.entity.GatewayAuditLog;
import com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode;
import com.ws.wsAgenticSecurityGateway.audit.repository.GatewayAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.audit.repository.PdpAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.MDC;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

/**
 * A record of a request sent on a session is filled in from the session's owner only when the owner sent it (M1, found
 * when the third review's fixes were checked). A request from another sign-in is recorded with who sent it and from
 * where; one from another tenant's sign-in with where it came from, and no one's name. Neither ever carries the
 * owner's name, person, service identity, sign-in or address: those made it read as the owner's own. A request on a
 * session the gateway no longer knows is recorded as its sender's too, under the sender's tenant (it named no one and
 * was filed under no tenant).
 */
class GatewayAuditServiceNotTheOwnersTest {

    private static final String SESSION = "s-alice";
    private static final String ALICE_PERSON = "11111111-1111-1111-1111-111111111111";

    private final GatewayAuditLogRepository repository = mock(GatewayAuditLogRepository.class);
    private final PdpAuditLogRepository ledger = mock(PdpAuditLogRepository.class);
    private final GatewayAuditService audit = new GatewayAuditService(repository, ledger);

    @BeforeEach
    void openAlicesSession() {
        audit.registerSessionIdentity(SESSION, new GatewayAuditService.AuditIdentityContext("HUMAN", "alice",
                ALICE_PERSON, "OIDC", "alice-sub", "console", List.of("user"), "22222222-2222-2222-2222-222222222222",
                "10.0.0.5", "amitdev.local"));
    }

    @AfterEach
    void clear() {
        TenantContext.clear();
        MDC.clear();
    }

    private GatewayAuditLog saved() {
        ArgumentCaptor<GatewayAuditLog> row = ArgumentCaptor.forClass(GatewayAuditLog.class);
        verify(repository).save(row.capture());
        return row.getValue();
    }

    private static void assertNothingOfTheOwners(GatewayAuditLog row) {
        assertThat(row.getHumanUserId()).as("the owner's person").isNull();
        assertThat(row.getNhiId()).as("the owner's service identity").isNull();
        assertThat(row.getAuthMethod()).as("the owner's sign-in").isNull();
        assertThat(row.getSourceIp()).as("the owner's address").isNotEqualTo("10.0.0.5");
        assertThat(row.getUserIdentity()).isNotEqualTo("alice");
        assertThat(row.getAuthIdentity()).isNotEqualTo("alice-sub");
        assertThat(row.getAgentClientId()).isNotEqualTo("console");
    }

    @Test
    @DisplayName("another sign-in's request on the session is recorded as theirs, from their address, in the "
            + "session's tenant")
    void anotherSignInsRecordIsTheirs() {
        audit.auditSessionIdentityMismatch(SESSION, "market-data", "amitdev.local",
                "http://localhost:8180/realms/ws-gateway", "alice-sub", "console",
                "http://localhost:8180/realms/ws-gateway", "mallory-sub", "news", "mallory", "mallory@example.com",
                "HUMAN", List.of("user"), "10.9.9.9", "curl/8", "5");
        GatewayAuditLog row = saved();

        assertThat(row.getEventType()).isEqualTo(AuditEventType.SESSION_IDENTITY_MISMATCH);
        assertThat(row.getSessionId()).isEqualTo(SESSION);
        assertThat(row.getUserIdentity()).isEqualTo("mallory");
        assertThat(row.getAuthIdentity()).isEqualTo("mallory-sub");
        assertThat(row.getAgentClientId()).isEqualTo("news");
        assertThat(row.getSourceIp()).isEqualTo("10.9.9.9");
        assertThat(row.getWsTenantName()).isEqualTo("amitdev.local");
        assertNothingOfTheOwners(row);
    }

    @Test
    @DisplayName("another tenant's request on the session is recorded with its address and no one's name, in the "
            + "session's tenant")
    void anotherTenantsRecordNamesNoOne() {
        audit.auditTenantRefused(SESSION, null, "market-data", "GET", "HTTP", GatewayErrorCode.TENANT_MISMATCH,
                "The session was opened under another tenant's sign-in", "amitdev.local", "10.9.9.9");
        GatewayAuditLog row = saved();

        assertThat(row.getSessionId()).isEqualTo(SESSION);
        assertThat(row.getErrorCode()).isEqualTo(GatewayErrorCode.TENANT_MISMATCH.getCode());
        assertThat(row.getSourceIp()).isEqualTo("10.9.9.9");
        assertThat(row.getWsTenantName()).isEqualTo("amitdev.local");
        assertThat(row.getUserIdentity()).isNull();
        assertThat(row.getAuthIdentity()).isNull();
        assertThat(row.getAgentClientId()).isNull();
        assertThat(row.getTokenType()).isNull();
        assertThat(row.getAgentRoles()).isNull();
        assertNothingOfTheOwners(row);
    }

    @Test
    @DisplayName("an address too long for its column is cut to fit, so the record still saves")
    void anOverlongAddressIsCutToFit() {
        String overlong = "9".repeat(500); // a forwarded address is whatever the sender put there
        audit.auditSessionIdentityMismatch(SESSION, "market-data", "amitdev.local", null, "alice-sub", "console", null,
                "mallory-sub", "news", "mallory", null, "HUMAN", null, overlong, null, "5");
        audit.auditTenantRefused(SESSION, null, "market-data", "GET", "HTTP", GatewayErrorCode.TENANT_MISMATCH,
                "The session was opened under another tenant's sign-in", "amitdev.local", overlong);

        ArgumentCaptor<GatewayAuditLog> rows = ArgumentCaptor.forClass(GatewayAuditLog.class);
        verify(repository, times(2)).save(rows.capture());
        assertThat(rows.getAllValues()).allSatisfy(row -> assertThat(row.getSourceIp()).hasSize(64));
    }

    @Test
    @DisplayName("the owner's own refusal on the session is still filled in from the session, as before")
    void theOwnersOwnRecordIsStillFilledIn() {
        audit.auditAgentConnectionRejected(SESSION, null, "market-data", null, "GET", "HTTP",
                "Agent 'market-data' is BLOCKED", GatewayErrorCode.AGENT_BLOCKED);
        GatewayAuditLog row = saved();

        assertThat(row.getUserIdentity()).isEqualTo("alice");
        assertThat(row.getAuthIdentity()).isEqualTo("alice-sub");
        assertThat(row.getHumanUserId()).isEqualTo(ALICE_PERSON);
        assertThat(row.getSourceIp()).isEqualTo("10.0.0.5");
        assertThat(row.getWsTenantName()).isEqualTo("amitdev.local");
    }

    private static final String ENDED = "This session has ended. Please reconnect the AI agent.";

    @Test
    @DisplayName("a request on a session that has ended is recorded as its sender's: their sign-in, tenant and "
            + "address, and nothing of whoever owned the session")
    void aRequestOnAnEndedSessionIsItsSenders() throws Exception {
        audit.auditServerRequestRejected(SESSION, "market-data",
                new ObjectMapper().readTree("{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"ping\"}"), ENDED,
                new GatewayAuditService.AuditIdentityContext("AUTOMATED_AGENT", "service-account-fundamentals", null,
                        "OAUTH2", "mallory-sub", "fundamentals", List.of("agent"), null, "10.9.9.9", "tenant.b"));
        GatewayAuditLog row = saved();

        assertThat(row.getEventType()).isEqualTo(AuditEventType.SERVER_REQUEST_REJECTED);
        assertThat(row.getSessionId()).isEqualTo(SESSION);
        assertThat(row.getProtocolMethod()).isEqualTo("ping");
        assertThat(row.getErrorMessage()).isEqualTo(ENDED);
        assertThat(row.getTokenType()).isEqualTo("AUTOMATED_AGENT");
        assertThat(row.getUserIdentity()).isEqualTo("service-account-fundamentals");
        assertThat(row.getAuthIdentity()).isEqualTo("mallory-sub");
        assertThat(row.getAgentClientId()).isEqualTo("fundamentals");
        assertThat(row.getAgentRoles()).containsExactly("agent");
        assertThat(row.getSourceIp()).isEqualTo("10.9.9.9");
        assertThat(row.getWsTenantName()).isEqualTo("tenant.b");
        assertThat(row.getHumanUserId()).isNull();
        assertThat(row.getNhiId()).isNull();
        assertThat(row.getSourceIp()).isNotEqualTo("10.0.0.5");
    }

    @Test
    @DisplayName("a request on a session that has ended, from a sender whose tenant isn't known, is filed under no "
            + "tenant, and an overlong address is cut to fit")
    void anEndedSessionsSenderWithNoTenant() {
        audit.auditServerRequestRejected(SESSION, null, null, ENDED,
                new GatewayAuditService.AuditIdentityContext(null, null, null, null, null, null, null, null,
                        "9".repeat(500), null));
        GatewayAuditLog row = saved();

        assertThat(row.getWsTenantName()).isEqualTo("system");
        assertThat(row.getSourceIp()).hasSize(64);
        assertThat(row.getUserIdentity()).isNull();
        assertThat(row.getAuthIdentity()).isNull();
        assertThat(row.getHumanUserId()).isNull();
    }
}
