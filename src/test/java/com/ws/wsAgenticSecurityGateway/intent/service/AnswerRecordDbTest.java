package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.ThrowawayDatabaseTest;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditStatus;
import com.ws.wsAgenticSecurityGateway.audit.repository.GatewayAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.audit.repository.PdpAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.audit.service.AuditGapTracker;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.audit.service.MustWriteRecords;
import com.ws.wsAgenticSecurityGateway.audit.service.RunStamp;
import com.ws.wsAgenticSecurityGateway.common.crypto.SecretCryptoService;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.kind.TestKinds;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldCard;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldCheck;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldEnvelope;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldKind;
import com.ws.wsAgenticSecurityGateway.intent.model.NewHold;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskState;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.PlatformTransactionManager;

import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

/**
 * Build order step 56 against a real database: a person's answer and the change it makes to its card are kept
 * together or not at all. While the answer's record can't be saved, approving leaves the card waiting and nothing is
 * claimed; once records are saved again, the same answer claims it and both are kept.
 */
@ThrowawayDatabaseTest
class AnswerRecordDbTest {

    private static final String TASK_S256 = CanonicalJson.s256("the task's canonical bytes");
    private static final String PAUSE = """
            create or replace function ws_agentic_security.test_answers_paused() returns trigger as $$
            begin raise exception 'records paused'; end $$ language plpgsql;
            create trigger test_answers_paused before insert on ws_agentic_security.gateway_audit_log
            for each row execute function ws_agentic_security.test_answers_paused()""";
    private static final String RESUME = "drop trigger if exists test_answers_paused on ws_agentic_security.gateway_audit_log";

    @Autowired
    private HoldStore store;

    @Autowired
    private HoldKeys keys;

    @Autowired
    private JdbcTemplate jdbc;

    @Autowired
    private SecretCryptoService crypto;

    @Autowired
    private PlatformTransactionManager transactions;

    @Autowired
    private GatewayAuditLogRepository timeline;

    @Autowired
    private PdpAuditLogRepository ledger;

    private final String tenant = "test-answer-record-" + UUID.randomUUID();
    private final UUID taskId = UUID.randomUUID();
    private final TaskState state = new TaskState(true, Instant.now().plusSeconds(900));
    private final AuditGapTracker gaps = new AuditGapTracker();
    private HoldService holds;
    private GatewayAuditService audit;

    @BeforeEach
    void setUp() {
        audit = new GatewayAuditService(timeline, ledger);
        audit.setGapTracker(gaps);
        audit.setMustWriteRecords(new MustWriteRecords(transactions, gaps, Duration.ofSeconds(5)));
        IntentProperties on = new IntentProperties();
        holds = new HoldService(on, store, keys, new TaskStateRegistry(on), mock(ToolLabelCatalog.class), audit);
        holds.setKinds(TestKinds.financeEverywhere());
        holds.setAnswerTransactions(transactions, Duration.ofSeconds(5));
    }

    @AfterEach
    void cleanUp() {
        jdbc.execute(RESUME);
        jdbc.update("delete from ws_agentic_security.intent_hold where ws_tenant_name = ?", tenant);
    }

    private NewHold call() {
        String args = "{\"symbol\":\"TSLA\"}";
        return new NewHold(tenant, taskId, TASK_S256, "sub-db", "https://idp.example/realms/r", HoldKind.CALL,
                HoldCard.POLICY, List.of("POLICY"), List.of("admin-quotes"), "TOOL", "alphavantage_GLOBAL_QUOTE",
                "alphavantage", "GLOBAL_QUOTE", "MCP", "advisor", "agent-id-1", "session-1", false,
                TestHoldKeys.of(crypto, tenant).callId(taskId,
                        ("call:" + args).getBytes(java.nio.charset.StandardCharsets.UTF_8)), args,
                "{\"action\":\"toolCall\"}", new HoldEnvelope.Flags(false, null, false, false, false, "READ"), null, null,
                "an approval rule asked for this action", "corr-db", null);
    }

    private HoldCheck verified(UUID id) {
        HoldCheck check = store.verify(id);
        assertThat(check.result()).isEqualTo(HoldCheck.Result.VALID);
        return check;
    }

    private String status(UUID id) {
        return jdbc.queryForObject("select status from ws_agentic_security.intent_hold where id = ?", String.class, id);
    }

    private int answers(String correlationId) {
        return jdbc.queryForObject("select count(*) from ws_agentic_security.gateway_audit_log where correlation_id = ?",
                Integer.class, correlationId);
    }

    private Runnable answer(String correlationId) {
        return () -> audit.recordIntentApprovalNow(AuditGapTracker.Reason.ANSWER_REFUSED,
                AuditEventType.INTENT_HOLD_ANSWERED, AuditStatus.SUCCESS, tenant, "trace-db", correlationId, "amit",
                "sub-db", "alphavantage_GLOBAL_QUOTE", "alphavantage", Map.of("answer", "APPROVE"),
                "The person approved this action", LocalDateTime.now(), RunStamp.NONE);
    }

    @Test
    @DisplayName("an approval whose record can't be saved: the claim is undone and the card still waits; once records "
            + "are saved again, the same answer claims it and both are kept")
    void answerAndClaimTogether() {
        UUID id = store.create(call(), Instant.now().truncatedTo(ChronoUnit.SECONDS)).hold().id();
        String corr = "corr-" + UUID.randomUUID();

        jdbc.execute(PAUSE);
        assertThat(holds.claimForRun(verified(id), state, Instant.now(), answer(corr)))
                .isEqualTo(HoldService.Claim.NOT_RECORDED);
        assertThat(status(id)).isEqualTo("PENDING");
        assertThat(answers(corr)).isZero();
        assertThat(gaps.countsBetween(tenant, Instant.now().minusSeconds(120), Instant.now().plusSeconds(60)))
                .singleElement()
                .satisfies(c -> assertThat(c.reason()).isEqualTo(AuditGapTracker.Reason.ANSWER_REFUSED));

        jdbc.execute(RESUME);
        assertThat(holds.claimForRun(verified(id), state, Instant.now(), answer(corr)))
                .isEqualTo(HoldService.Claim.WON);
        assertThat(status(id)).isEqualTo("EXECUTING");
        assertThat(answers(corr)).isEqualTo(1);
    }
}
