package com.ws.wsAgenticSecurityGateway.audit.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.ws.wsAgenticSecurityGateway.audit.entity.GatewayAuditLog;
import com.ws.wsAgenticSecurityGateway.audit.repository.GatewayAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.audit.repository.PdpAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.sts.model.MintedToken;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.time.Instant;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

/**
 * The STS receipt (intent-authZ MVP, piece 6): it shows the task sealed into the token, and with no task it is
 * exactly as before.
 */
class GatewayAuditServiceStsReceiptTest {

    private final GatewayAuditLogRepository repository = mock(GatewayAuditLogRepository.class);
    private final GatewayAuditService audit = new GatewayAuditService(repository, mock(PdpAuditLogRepository.class));

    private JsonNode receipt(Map<String, Object> taskRef) {
        MintedToken minted = new MintedToken("jwt", "jti-1", "kid", "RS256", "https://gateway.local/sts/acme",
                "sarah", "advisor", "a2a:skill:advisor:advisor.analyze", Instant.now(),
                Instant.now().plusSeconds(120), Map.of());
        audit.auditStsTokenMinted("corr", "sess", "acme", "advisor", "advisor.analyze", "SKILL", minted, 120L,
                List.of(Map.of("type", "HUMAN", "id", "sarah")), "rid", LocalDateTime.now(), 1, taskRef);
        ArgumentCaptor<GatewayAuditLog> saved = ArgumentCaptor.forClass(GatewayAuditLog.class);
        verify(repository).save(saved.capture());
        return saved.getValue().getResponsePayload();
    }

    @Test
    @DisplayName("a sealed token's receipt shows its task: id and fingerprint, nothing else")
    void showsTheSealedTask() {
        String id = UUID.randomUUID().toString();
        String s256 = "Abc_-0123456789abcdefghijklmnopqrstuvwxyzAB";

        JsonNode taskRef = receipt(Map.of("id", id, "s256", s256)).get("task_ref");

        assertThat(taskRef.get("id").asText()).isEqualTo(id);
        assertThat(taskRef.get("s256").asText()).isEqualTo(s256);
        assertThat(taskRef.size()).isEqualTo(2);
    }

    @Test
    @DisplayName("no task: the receipt has exactly the fields it had before piece 6")
    void unchangedWithoutTask() {
        List<String> fields = new ArrayList<>();
        receipt(null).fieldNames().forEachRemaining(fields::add);

        assertThat(fields).containsExactly("jti", "trace_id", "corr_id", "kid", "alg", "tokenType", "iss", "sub",
                "aud", "scope", "ttlSeconds", "issuedAt", "expiresAt", "act_chain", "actor", "obo_invariants");
    }
}
