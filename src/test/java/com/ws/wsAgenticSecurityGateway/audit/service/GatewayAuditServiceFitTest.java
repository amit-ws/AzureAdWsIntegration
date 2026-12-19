package com.ws.wsAgenticSecurityGateway.audit.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.ws.wsAgenticSecurityGateway.audit.entity.GatewayAuditLog;
import com.ws.wsAgenticSecurityGateway.audit.entity.PdpAuditLog;
import com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode;
import com.ws.wsAgenticSecurityGateway.audit.repository.GatewayAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.audit.repository.PdpAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.slf4j.MDC;
import org.springframework.test.util.ReflectionTestUtils;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

/**
 * Records fit the columns they're saved in (M1, fifth review). Much of a record comes from the request (its id,
 * method, session header, tool name), and a value longer than its column, or a NUL the database can't store, made the
 * save fail and the record was lost, so a sender could keep their own requests out of the records. Each value is now
 * cut to its column and each NUL replaced, and what a cut value said in full is kept in the record's own JSON. Also:
 * a refusal because of a request's sign-in is recorded as its sender's, a verified sign-in is recorded as its sender's,
 * and a forgotten session's identity is kept for a while for the records still being written about it.
 */
class GatewayAuditServiceFitTest {

    private static final String SESSION = "s-alice";

    private final GatewayAuditLogRepository repository = mock(GatewayAuditLogRepository.class);
    private final PdpAuditLogRepository ledger = mock(PdpAuditLogRepository.class);
    private final GatewayAuditService audit = new GatewayAuditService(repository, ledger);
    private final ObjectMapper json = new ObjectMapper();

    @BeforeEach
    void openAlicesSession() {
        audit.registerSessionIdentity(SESSION, new GatewayAuditService.AuditIdentityContext("HUMAN", "alice",
                "11111111-1111-1111-1111-111111111111", "OIDC", "alice-sub", "console", List.of("user"), null,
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

    private static GatewayAuditService.AuditIdentityContext sender(String subject, String tenant) {
        return new GatewayAuditService.AuditIdentityContext("HUMAN", "bob", null, "OIDC", subject, "news",
                List.of("user"), null, "198.51.100.7", tenant);
    }

    @Test
    @DisplayName("values the sender chose that are too long for their columns are cut to fit, so the record saves; "
            + "what they said in full is kept in the record")
    void overlongValuesAreCutToFit() {
        ObjectNode request = json.createObjectNode();
        request.put("id", "7".repeat(500));
        request.put("method", "tools/" + "x".repeat(500));

        audit.auditServerRequestRejected("s-" + "y".repeat(500), "agent-" + "z".repeat(500), request,
                "This session has ended. Please reconnect the AI agent.", sender("bob-sub", "amitdev.local"));
        GatewayAuditLog row = saved();

        assertThat(row.getSessionId()).hasSize(128);
        assertThat(row.getRequestId()).hasSize(64);
        assertThat(row.getProtocolMethod()).hasSize(128);
        assertThat(row.getAgentName()).hasSize(256);
        JsonNode kept = row.getRequestPayload().path(AuditColumns.CUT_KEY);
        assertThat(kept.path("session_id").asText()).isEqualTo("s-" + "y".repeat(500));
        assertThat(kept.path("request_id").asText()).isEqualTo("7".repeat(500));
        assertThat(kept.path("protocol_method").asText()).startsWith("tools/xxx").hasSize(506);
        assertThat(request.has(AuditColumns.CUT_KEY)).as("the request's own reading is left as it was").isFalse();
    }

    @Test
    @DisplayName("a value cut to fit is cut between characters, never inside one")
    void cutsFallBetweenCharacters() {
        String faces = "\uD83D\uDE00".repeat(300);   // 300 characters, each two UTF-16 units

        audit.auditServerRequestRejected(SESSION, faces, null, "ended", sender("bob-sub", "amitdev.local"));
        GatewayAuditLog row = saved();

        assertThat(row.getAgentName().codePointCount(0, row.getAgentName().length())).isEqualTo(256);
        assertThat(row.getAgentName()).isEqualTo("\uD83D\uDE00".repeat(256));
        assertThat(row.getRequestPayload().path(AuditColumns.CUT_KEY).path("agent_name").asText()).isEqualTo(faces);
    }

    @Test
    @DisplayName("a NUL, which the database can't store, is replaced wherever it is: in a column, in the payload's "
            + "text and in its names")
    void aNulIsReplacedEverywhere() {
        ObjectNode request = json.createObjectNode();
        request.put("id", "7\u0000");
        request.put("method", "tools/call\u0000");
        request.putObject("params").put("na\u0000me", "quo\u0000te");

        audit.auditServerRequestRejected(SESSION, "agent\u0000", request, "ended\u0000",
                sender("bob\u0000-sub", "amitdev.local"));
        GatewayAuditLog row = saved();

        assertThat(row.getAgentName()).isEqualTo("agent\uFFFD");
        assertThat(row.getProtocolMethod()).isEqualTo("tools/call\uFFFD");
        assertThat(row.getAuthIdentity()).isEqualTo("bob\uFFFD-sub");
        assertThat(row.getErrorMessage()).isEqualTo("ended\uFFFD");
        assertThat(row.getRequestPayload().toString()).doesNotContain("\\u0000").contains("na\uFFFDme")
                .contains("quo\uFFFDte");
        assertThat(request.path("params").has("na\u0000me")).as("the request's own reading is left as it was")
                .isTrue();
    }

    @Test
    @DisplayName("a value that fits is saved as it is, with nothing added to the record")
    void aValueThatFitsIsUntouched() {
        audit.auditServerRequestRejected(SESSION, "market-data", null, "ended", sender("bob-sub", "amitdev.local"));
        GatewayAuditLog row = saved();

        assertThat(row.getAgentName()).isEqualTo("market-data");
        assertThat(row.getRequestPayload() == null || !row.getRequestPayload().has(AuditColumns.CUT_KEY)).isTrue();
    }

    @Test
    @DisplayName("the decision ledger's values are cut to fit too, and kept in full in its context")
    void theDecisionLedgerFitsToo() {
        String tool = "server__" + "t".repeat(400);

        audit.auditPdpEvaluationRequested("corr-1", SESSION, "agent:" + "a".repeat(300), tool, "call\u0000",
                "server", Map.of("k", "v"), "7", "market-data", LocalDateTime.now(), 1);
        ArgumentCaptor<PdpAuditLog> row = ArgumentCaptor.forClass(PdpAuditLog.class);
        verify(ledger).save(row.capture());

        assertThat(row.getValue().getPdpSubject()).hasSize(256);
        assertThat(row.getValue().getPdpResource()).hasSize(256);
        assertThat(row.getValue().getPdpAction()).isEqualTo("call\uFFFD");
        assertThat(row.getValue().getPdpContext().path(AuditColumns.CUT_KEY).path("pdp_resource").asText())
                .isEqualTo(tool);
    }

    @Test
    @DisplayName("a refusal because of a request's sign-in is recorded as its sender's: under their tenant, naming "
            + "them and their own client, with nothing of the session owner's")
    void aSignInRefusalIsTheSenders() {
        audit.auditSignInRefused(SESSION, "7", null, "tools/call", "HTTP", GatewayErrorCode.TENANT_MISMATCH,
                "The session was opened under another tenant's sign-in", sender("bob-sub", "tenant.b"));
        GatewayAuditLog row = saved();

        assertThat(row.getWsTenantName()).isEqualTo("tenant.b");
        assertThat(row.getAuthIdentity()).isEqualTo("bob-sub");
        assertThat(row.getUserIdentity()).isEqualTo("bob");
        assertThat(row.getAgentName()).isEqualTo("news");
        assertThat(row.getAgentClientId()).isEqualTo("news");
        assertThat(row.getSourceIp()).isEqualTo("198.51.100.7");
        assertThat(row.getErrorCode()).isEqualTo(GatewayErrorCode.TENANT_MISMATCH.getCode());
        assertThat(row.getHumanUserId()).as("the owner's person").isNull();
    }

    @Test
    @DisplayName("a verified sign-in on a session is recorded as its sender's: their tenant and address, never the "
            + "session owner's")
    void aVerifiedSignInIsTheSenders() {
        audit.setSignInPeople(BOBS_TENANT_ONLY);
        audit.auditOAuth2AuthSuccess(SESSION, "news", "bob-sub", List.of("user"), HUMAN, "bob", Map.of("iss", "x"),
                null, "tenant.b", "198.51.100.7");
        GatewayAuditLog row = saved();

        assertThat(row.getWsTenantName()).isEqualTo("tenant.b");
        assertThat(row.getSourceIp()).isEqualTo("198.51.100.7");
        assertThat(row.getHumanUserId()).as("the sender's own person, never the session owner's").isEqualTo(BOB);
        assertThat(row.getAuthMethod()).isNotEqualTo("OIDC");
    }

    // ---- A sign-in record names its sender's own person (M1 final review): the fifth review stopped filling in the
    // ---- session owner's person, which also left the sender's own person off, so a tenant's share of records tied to
    // ---- a verified person (the SOC 2 / SOX evidence) dropped with every sign-in.

    private static final String HUMAN = "HUMAN_DELEGATED";
    private static final String AUTOMATED = "AUTOMATED_AGENT";
    private static final String BOB = "22222222-2222-2222-2222-222222222222";
    private static final String BOT = "33333333-3333-3333-3333-333333333333";

    /** Knows Bob, a person, and a service identity, both only in tenant.b. */
    private static final SignInPeople BOBS_TENANT_ONLY = (subject, tokenType, tenant) -> {
        if (!"tenant.b".equals(tenant)) return SignInPeople.Ids.NONE;
        if (HUMAN.equals(tokenType) && "bob-sub".equals(subject)) return new SignInPeople.Ids(BOB, null);
        if (AUTOMATED.equals(tokenType) && "bot-sub".equals(subject)) return new SignInPeople.Ids(null, BOT);
        return SignInPeople.Ids.NONE;
    };

    @Test
    @DisplayName("the sign-in at a session's opening, which names no session yet, names its sender's person")
    void anOpeningSignInNamesItsPerson() {
        audit.setSignInPeople(BOBS_TENANT_ONLY);
        audit.auditOAuth2AuthSuccess(null, "console", "bob-sub", List.of("user"), HUMAN, "bob", Map.of("iss", "x"),
                null, "tenant.b", "198.51.100.7");
        GatewayAuditLog row = saved();

        assertThat(row.getHumanUserId()).isEqualTo(BOB);
        assertThat(row.getNhiId()).isNull();
        assertThat(row.getWsTenantName()).isEqualTo("tenant.b");
    }

    @Test
    @DisplayName("a service identity's sign-in names that service identity, and no person")
    void aServiceSignInNamesItsServiceIdentity() {
        audit.setSignInPeople(BOBS_TENANT_ONLY);
        audit.auditOAuth2AuthSuccess(null, "market-data", "bot-sub", List.of(), AUTOMATED, null, Map.of("iss", "x"),
                null, "tenant.b", "198.51.100.8");
        GatewayAuditLog row = saved();

        assertThat(row.getNhiId()).isEqualTo(BOT);
        assertThat(row.getHumanUserId()).isNull();
    }

    @Test
    @DisplayName("a sender the gateway doesn't know in its own tenant gets no person, and never the session owner's")
    void anUnknownSenderGetsNoPerson() {
        audit.setSignInPeople(BOBS_TENANT_ONLY);
        audit.auditOAuth2AuthSuccess(SESSION, "news", "bob-sub", List.of("user"), HUMAN, "bob", Map.of("iss", "x"),
                null, "amitdev.local", "198.51.100.7");
        GatewayAuditLog row = saved();

        assertThat(row.getHumanUserId()).as("Bob isn't known in amitdev.local, and Alice's person is the owner's")
                .isNull();
        assertThat(row.getNhiId()).isNull();
        assertThat(row.getWsTenantName()).isEqualTo("amitdev.local");
    }

    @Test
    @DisplayName("a failed person lookup still saves the sign-in record, without a person")
    void aFailedLookupStillSavesTheRecord() {
        audit.setSignInPeople((subject, tokenType, tenant) -> {
            throw new IllegalStateException("database unavailable");
        });
        audit.auditOAuth2AuthSuccess(null, "console", "bob-sub", List.of("user"), HUMAN, "bob", Map.of("iss", "x"),
                null, "tenant.b", "198.51.100.7");
        GatewayAuditLog row = saved();

        assertThat(row.getHumanUserId()).isNull();
        assertThat(row.getAuthIdentity()).isEqualTo("bob-sub");
    }

    @Test
    @DisplayName("a session the gateway forgets keeps its identity for its last records, then lets it go")
    void aForgottenSessionsIdentityIsLetGoLater() throws Exception {
        audit.evictSessionIdentityLater(SESSION);
        audit.auditAgentConnectionRejected(SESSION, null, "market-data", null, "GET", "HTTP", "closed",
                GatewayErrorCode.AGENT_BLOCKED);
        assertThat(saved().getUserIdentity()).as("still there for its last records").isEqualTo("alice");

        ReflectionTestUtils.setField(audit, "identityEvictGraceSeconds", 0L);
        audit.evictSessionIdentityLater(SESSION);
        @SuppressWarnings("unchecked")
        Map<String, ?> identities = (Map<String, ?>) ReflectionTestUtils.getField(audit, "sessionIdentityCache");
        for (int i = 0; i < 100 && identities.containsKey(SESSION); i++) {
            Thread.sleep(20);
        }
        assertThat(identities).doesNotContainKey(SESSION);
        audit.stopIdentityEvictions();
    }
}
