package com.ws.wsAgenticSecurityGateway.intent.binding;

import com.ws.ThrowawayDatabaseTest;
import com.ws.wsAgenticSecurityGateway.common.crypto.SecretCryptoService;
import com.ws.wsAgenticSecurityGateway.intent.entity.IntentTaskEntity;
import com.ws.wsAgenticSecurityGateway.intent.kind.DoorKinds;
import com.ws.wsAgenticSecurityGateway.intent.kind.TestKinds;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolEffect;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolLabel;
import com.ws.wsAgenticSecurityGateway.intent.repository.IntentTaskRepository;
import com.ws.wsAgenticSecurityGateway.intent.service.CanonicalJson;
import com.ws.wsAgenticSecurityGateway.intent.service.TaskKeyIds;
import com.ws.wsAgenticSecurityGateway.intent.service.TaskStatusSeal;
import com.ws.wsAgenticSecurityGateway.intent.setup.FieldMarks;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.PlatformTransactionManager;

import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Build order step 97 against a real database: what a read brings back joins its request's chain in the table the
 * gateway creates, sealed with the request's key; it reads back as written, and a row changed in the table cuts the
 * chain there, so nothing past it binds and nothing more joins.
 */
@ThrowawayDatabaseTest
class BindingsDbTest {

    private static final String S = "ws_agentic_security.";
    private static final String TASK_S256 = CanonicalJson.s256("the task's canonical bytes");
    private static final String SHAPE = "{\"type\":\"object\",\"properties\":{\"tickets\":{\"type\":\"array\","
            + "\"items\":{\"type\":\"object\",\"properties\":{\"ticket_id\":{\"type\":\"string\"},"
            + "\"parent_ticket\":{\"type\":\"string\"},\"related_ticket\":{\"type\":\"string\"},"
            + "\"amount\":{\"type\":\"number\"}}}}}}";
    private static final ToolLabel FIND = new ToolLabel(CapabilityType.TOOL, "find_tickets", ToolEffect.READ, "ticket",
            false, null, null, null, false, "t");

    @Autowired
    private IntentBindingRepository rows;

    @Autowired
    private SecretCryptoService crypto;

    @Autowired
    private TaskKeyIds keyIds;

    @Autowired
    private JdbcTemplate jdbc;

    @Autowired
    private PlatformTransactionManager transactions;

    @Autowired
    private IntentTaskRepository tasks;

    private final String tenant = "test-bindings-" + UUID.randomUUID();
    private UUID taskId;
    private Bindings bindings;

    @BeforeEach
    void setUp() {
        taskId = UUID.randomUUID();
        String keyId = crypto.activeKeyId(tenant);
        LocalDateTime made = LocalDateTime.now(ZoneOffset.UTC).truncatedTo(ChronoUnit.SECONDS);
        tasks.saveAndFlush(IntentTaskEntity.builder()
                .id(taskId).wsTenantName(tenant).ownerSub("sub-db").ownerIdp("https://idp.example/realms/r")
                .frontDoorAzp("console").turnId("turn-" + taskId).wordsEnc("x").keyId(keyId).wordsS256(TASK_S256)
                .taskJson("{}").taskS256(TASK_S256).createdAt(made).expiresAt(made.plusMinutes(15)).status("ACTIVE")
                .statusKeyId(keyId).statusSeal(TaskStatusSeal.seal(crypto, keyId, taskId, TASK_S256, "ACTIVE", null,
                        null)).build());
        bindings = new Bindings(rows, crypto, keyIds, jdbc, transactions);
        FieldMarks marks = mock(FieldMarks.class);
        when(marks.systemWrittenFields(tenant, "helpdesk", "find_tickets", FieldMarks.shapeS256(SHAPE)))
                .thenReturn(Set.of("tickets[].ticket_id", "tickets[].parent_ticket", "tickets[].amount"));
        bindings.setFieldMarks(marks);
    }

    @AfterEach
    void cleanUp() {
        jdbc.update("delete from " + S + "intent_task_binding where ws_tenant_name = ?", tenant);
        jdbc.update("delete from " + S + "intent_task where ws_tenant_name = ?", tenant);
    }

    private int read() {
        Map<String, Object> ticket = new java.util.LinkedHashMap<>();
        ticket.put("ticket_id", "T-2000");
        ticket.put("parent_ticket", "T-1001");
        ticket.put("related_ticket", "T-3000");
        ticket.put("amount", 40);
        return bindings.observe(tenant, taskId, "helpdesk", "find_tickets", "corr-db", FIND,
                Map.of("ticket", "T-1001"), SHAPE, Map.of("tickets", List.of(ticket)), TestKinds.supportDesk(),
                Map.of("T-1001", Set.of("T-1001")));
    }

    @Test
    @DisplayName("the values join the table sealed and read back as written: bound with their record, or seen with why")
    void joinsAndReadsBack() {
        assertThat(read()).isEqualTo(2);
        assertThat(read()).isZero();
        List<String> sealed = jdbc.queryForList("select value_text from " + S + "intent_task_binding where task_id = ?"
                + " order by seq", String.class, taskId);
        assertThat(sealed).hasSize(2).noneMatch(v -> v.contains("T-2000") || v.contains("T-3000"));
        String record = jdbc.queryForObject("select record_text from " + S + "intent_task_binding where task_id = ? "
                + "and seq = 1", String.class, taskId);
        assertThat(record).isNotNull().doesNotContain("\"amount\"");

        Bindings.View view = bindings.view(tenant, taskId);
        assertThat(view.cut()).isZero();
        assertThat(view.bound(DoorKinds.TARGET, "T-2000")).isTrue();
        assertThat(view.roots(DoorKinds.TARGET, "T-2000", List.of("T-1001"))).containsExactly("T-1001"); // step 113
        assertThat(view.records(DoorKinds.TARGET, "T-2000")).hasSize(1);
        assertThat(view.records(DoorKinds.TARGET, "T-2000").get(0)).containsEntry("amount", "40");
        assertThat(view.seen(DoorKinds.TARGET, "T-3000")).contains(Bindings.NotBound.CUSTOMER_WRITTEN);
        assertThat(bindings.boundForPerson(tenant, taskId)).extracting(m -> m.get("value")).containsExactly("T-2000");
        assertThat(bindings.view("another-tenant", taskId).any()).isFalse();
    }

    @Test
    @DisplayName("a row changed in the table cuts the chain: nothing past it binds, the trail counts it, and nothing "
            + "more joins")
    void changedInTheTable() {
        read();
        jdbc.update("update " + S + "intent_task_binding set source_path = 'tickets[].related_ticket' where task_id = ?"
                + " and seq = 1", taskId);
        Bindings.View view = bindings.view(tenant, taskId);
        assertThat(view.cut()).isEqualTo(2);
        assertThat(view.bound(DoorKinds.TARGET, "T-2000")).isFalse();
        assertThat(bindings.trail(tenant, taskId).cut()).isEqualTo(2);
        assertThat(bindings.boundForPerson(tenant, taskId)).isEmpty();
        assertThat(read()).isZero();
        assertThat(rows.findByWsTenantNameAndTaskIdOrderBySeqAsc(tenant, taskId)).hasSize(2);
    }

    @Test
    @DisplayName("a read for a request the gateway doesn't have joins nothing")
    void noRequest() {
        assertThat(bindings.observe(tenant, UUID.randomUUID(), "helpdesk", "find_tickets", "corr-db", FIND,
                Map.of("ticket", "T-1001"), SHAPE, Map.of("tickets", List.of(Map.of("ticket_id", "T-2000"))),
                TestKinds.supportDesk(), Map.of("T-1001", Set.of("T-1001")))).isZero();
    }
}
