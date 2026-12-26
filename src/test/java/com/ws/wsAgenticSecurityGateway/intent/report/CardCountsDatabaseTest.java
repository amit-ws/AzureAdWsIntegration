package com.ws.wsAgenticSecurityGateway.intent.report;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.ThrowawayDatabaseTest;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditModule;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditStatus;
import com.ws.wsAgenticSecurityGateway.audit.entity.GatewayAuditLog;
import com.ws.wsAgenticSecurityGateway.audit.repository.GatewayAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldCard;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredHold;
import com.ws.wsAgenticSecurityGateway.intent.run.RunKey;
import com.ws.wsAgenticSecurityGateway.intent.run.RunOrigin;
import com.ws.wsAgenticSecurityGateway.intent.run.RunStore;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;

import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Build order step 115: the cards people were asked, counted on a real, freshly created database, from holds as the
 * gateway stores them: what a mocked read can't prove. A value asked for while an earlier one still waited shares its
 * card, one asked for later doesn't; each way a card ends; the run list's range and filters; the tenant.
 */
@ThrowawayDatabaseTest
class CardCountsDatabaseTest {

    private static final String SUB = "sub-cards";
    private static final ObjectMapper JSON = new ObjectMapper();

    @Autowired
    private RunStore store;
    @Autowired
    private CardCounts counts;
    @Autowired
    private RunReportService reports;
    @Autowired
    private RunReportController controller;
    @Autowired
    private com.ws.wsAgenticSecurityGateway.intent.proof.ProofService proofs;
    @Autowired
    private GatewayAuditLogRepository gatewayRows;
    @Autowired
    private JdbcTemplate jdbc;

    private final String tenant = "throwaway-cards-" + UUID.randomUUID();
    private final String other = tenant + "-other";
    private final Instant start = Instant.now().truncatedTo(ChronoUnit.SECONDS).minusSeconds(1200);

    @AfterEach
    void removeWhatWasWritten() {
        for (String table : List.of("gateway_audit_log", "intent_hold", "intent_run")) {
            jdbc.update("delete from ws_agentic_security." + table + " where ws_tenant_name in (?, ?)", tenant, other);
        }
    }

    private static LocalDateTime utc(Instant at) {
        return LocalDateTime.ofInstant(at, ZoneOffset.UTC);
    }

    /** A request's run, with what the gateway recorded of its reading (null: nothing on record). */
    private UUID request(String inTenant, String turn, String door, String mode, String read) throws Exception {
        UUID task = UUID.randomUUID();
        RunStore.RunRow run = store.findOrCreate(new RunKey(inTenant, SUB, door, turn), RunOrigin.CONSOLE, "person",
                mode, start);
        store.linkTask(run.id(), inTenant, task, start);
        if (read != null) {
            gatewayRows.saveAndFlush(GatewayAuditLog.builder().wsTenantName(inTenant)
                    .eventType(AuditEventType.INTENT_TASK_CREATED).module(AuditModule.INTENT)
                    .status(AuditStatus.SUCCESS).correlationId("c-" + turn).runId(run.id())
                    .requestPayload(JSON.readTree(read)).timestamp(LocalDateTime.now()).build());
        }
        return task;
    }

    /** One hold as stored: asked at {@code at} seconds into the test's window; answered at {@code answered}, or null. */
    private UUID hold(String inTenant, UUID task, String kind, HoldCard card, String status, String reason, int at,
                      Integer answered, int expires) {
        UUID id = UUID.randomUUID();
        jdbc.update("insert into ws_agentic_security.intent_hold (id, version, ws_tenant_name, task_id, task_s256, "
                        + "owner_sub, owner_idp, kind, card, capability_type, public_name, actor_key, hold_json, "
                        + "hold_mac, created_at, expires_at, status, status_reason, status_changed_at, add_key) "
                        + "values (?, 0, ?, ?, 'x', ?, 'idp', ?, ?, 'TOOL', 'tool', 'agent', '{}', 'x', ?, ?, ?, ?, "
                        + "?, ?)", id, inTenant, task, SUB, kind, card.name(), utc(start.plusSeconds(at)),
                utc(start.plusSeconds(expires)), status, reason,
                answered == null ? null : utc(start.plusSeconds(answered)),
                "ADD".equals(kind) ? id.toString().substring(0, 36) : null);
        return id;
    }

    private Map<String, Object> summary(String inTenant, RunFilter f) {
        return counts.summary(inTenant, utc(start.minusSeconds(60)), utc(start.plusSeconds(60)), f);
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> rows(Map<String, Object> summary, String name) {
        return (List<Map<String, Object>>) summary.get(name);
    }

    @Test
    @DisplayName("values asked for while an earlier one still waited share its card; one asked for after the answer, or "
            + "after the card ran out of time, is a new card; an action, a plan and a \"continue?\" are one card each")
    void cardsAsPeopleSawThem() throws Exception {
        UUID task = request(tenant, "turn-1", "agent-console", "ON", null);
        UUID plan = hold(tenant, task, "PLAN", HoldCard.PLAN, "DONE", null, 0, 20, 600);
        UUID a = hold(tenant, task, "ADD", HoldCard.ADD, "APPROVED", null, 100, 160, 700);
        hold(tenant, task, "ADD", HoldCard.ADD, "DONE", null, 110, 170, 710);      // joins a: it still waited
        hold(tenant, task, "ADD", HoldCard.ADD, "REJECTED", null, 165, 180, 765);  // joins too: the second one waited
        UUID late = hold(tenant, task, "ADD", HoldCard.ADD, "EXPIRED", null, 300, 901, 900); // after every answer
        UUID later = hold(tenant, task, "ADD", HoldCard.ADD, "PENDING", null, 950, null, 5000); // after it ran out
        UUID call = hold(tenant, task, "CALL", HoldCard.SEND, "REJECTED", "declined", 120, 130, 700);
        UUID more = hold(tenant, task, "BUDGET", HoldCard.BUDGET, "DONE", null, 960, 970, 5000);

        List<CardCounts.Card> cards = counts.of(tenant, List.of(task)).get(task);
        assertThat(cards).extracting(CardCounts.Card::reason).containsExactly(HoldCard.PLAN, HoldCard.ADD,
                HoldCard.SEND, HoldCard.ADD, HoldCard.ADD, HoldCard.BUDGET);
        assertThat(cards).extracting(CardCounts.Card::answer).containsExactly(CardCounts.Answer.APPROVED,
                CardCounts.Answer.APPROVED, CardCounts.Answer.DECLINED, CardCounts.Answer.UNANSWERED,
                CardCounts.Answer.WAITING, CardCounts.Answer.APPROVED);
        assertThat(cards).extracting(CardCounts.Card::hold).contains(plan, call, late, later, more);
        assertThat(a).isNotNull();
        assertThat(counts.of(other, List.of(task))).as("another tenant").isEmpty();
        assertThat(reports.page(tenant, utc(start.minusSeconds(60)), utc(start.plusSeconds(60)), null, 25, null)
                .get("runs").toString()).contains("cards=6");
    }

    @Test
    @DisplayName("times are kept to the second: a value asked for in the very second an earlier one was answered still "
            + "belongs to that card, and one asked for a second later is a new card")
    void answeredWithinTheSecond() throws Exception {
        UUID task = request(tenant, "turn-quick", "agent-console", "ON", null);
        hold(tenant, task, "ADD", HoldCard.ADD, "DONE", null, 400, 400, 1000);
        hold(tenant, task, "ADD", HoldCard.ADD, "DONE", null, 400, 402, 1000);
        assertThat(counts.of(tenant, List.of(task)).get(task)).hasSize(1);
        hold(tenant, task, "ADD", HoldCard.ADD, "DONE", null, 403, 405, 1003);
        assertThat(counts.of(tenant, List.of(task)).get(task)).hasSize(2);
    }

    @Test
    @DisplayName("the running gateway counts cards for its run list, its reports and its proof runs")
    void wired() {
        assertThat(org.springframework.test.util.ReflectionTestUtils.getField(controller, "cards")).isNotNull();
        assertThat(org.springframework.test.util.ReflectionTestUtils.getField(proofs, "cardCounts")).isNotNull();
        assertThat(org.springframework.test.util.ReflectionTestUtils.getField(proofs, "holds")).isNotNull();
    }

    @Test
    @DisplayName("each way a card ends: approved however its action went, declined, waiting, out of time (also before "
            + "the sweep says so), or closed: withdrawn, or the person meant another earlier value")
    void answers() throws Exception {
        Object[][] ends = {{"APPROVED", null, "APPROVED"}, {"EXECUTING", null, "APPROVED"}, {"DONE", null, "APPROVED"},
                {"FAILED", null, "APPROVED"}, {"OUTCOME_UNKNOWN", null, "APPROVED"},
                {"REJECTED", "declined by the person", "DECLINED"}, {"REJECTED", null, "DECLINED"},
                {"REJECTED", StoredHold.pickedOther(1), "CLOSED"}, {"CANCELLED", "newer request", "CLOSED"},
                {"EXPIRED", null, "UNANSWERED"}};
        for (Object[] e : ends) {
            UUID task = request(tenant, "turn-" + UUID.randomUUID(), "agent-console", "ON", null);
            hold(tenant, task, "CALL", HoldCard.SEND, (String) e[0], (String) e[1], 10, 20, 5000);
            assertThat(counts.of(tenant, List.of(task)).get(task)).as(e[0] + " " + e[1])
                    .extracting(c -> c.answer().name()).containsExactly((String) e[2]);
        }
        UUID open = request(tenant, "turn-open", "agent-console", "ON", null);
        hold(tenant, open, "CALL", HoldCard.SEND, "PENDING", null, 10, null, 5000);
        UUID over = request(tenant, "turn-over", "agent-console", "ON", null);
        hold(tenant, over, "CALL", HoldCard.SEND, "PENDING", null, 10, null, 30);
        Map<UUID, List<CardCounts.Card>> of = counts.of(tenant, List.of(open, over));
        assertThat(of.get(open).get(0).answer()).isEqualTo(CardCounts.Answer.WAITING);
        assertThat(of.get(over).get(0).answer()).isEqualTo(CardCounts.Answer.UNANSWERED);
    }

    @Test
    @DisplayName("over a list: by what the requests ask for, every request counted whether it asked or not, only those "
            + "that started with intent checks on, only the tenant's, narrowed by the list's own filters")
    void overAList() throws Exception {
        UUID change = request(tenant, "t-change", "agent-console", "ON", "{\"kind\":\"change\"}");
        UUID send = request(tenant, "t-send", "support-desk", "ON", "{\"kind\":\"read\",\"send\":{\"to\":\"you\"}}");
        request(tenant, "t-look", "agent-console", "ON", "{\"kind\":\"read\"}");
        UUID unread = request(tenant, "t-unread", "agent-console", "ON", "{\"kind\":\"read\",\"fallback\":true}");
        request(tenant, "t-unknown", "agent-console", "ON", null);
        request(tenant, "t-watch", "agent-console", "WATCH", "{\"kind\":\"change\"}");
        UUID theirs = request(other, "t-change", "agent-console", "ON", "{\"kind\":\"change\"}");
        hold(tenant, change, "CALL", HoldCard.CHANGE_NOT_CONFIRMED, "DONE", null, 10, 20, 600);
        hold(tenant, change, "CALL", HoldCard.SEND, "REJECTED", null, 30, 40, 600);
        hold(tenant, send, "CALL", HoldCard.SEND, "DONE", null, 10, 20, 600);
        hold(tenant, unread, "ADD", HoldCard.ADD, "EXPIRED", null, 10, 700, 600);
        hold(other, theirs, "CALL", HoldCard.SEND, "DONE", null, 10, 20, 600);

        Map<String, Object> all = summary(tenant, RunFilter.NONE);
        assertThat(rows(all, "requests")).extracting(m -> m.get("asks") + ":" + m.get("requests") + "/" + m.get("asked")
                + "/" + m.get("cards") + "/" + m.get("most")).containsExactly("act:2/2/3/2", "look:1/0/0/0",
                "unread:2/1/1/1");
        assertThat(all.get("total").toString()).contains("requests=5").contains("cards=4").contains("average=0.80");
        assertThat(rows(all, "reasons")).extracting(m -> m.get("card") + ":" + m.get("cards") + "/" + m.get("approved")
                + "/" + m.get("declined") + "/" + m.get("unanswered")).containsExactly("SEND:2/1/1/0", "ADD:1/0/0/1",
                "CHANGE_NOT_CONFIRMED:1/1/0/0");

        Map<String, Object> door = summary(tenant, RunFilter.door("support-desk"));
        assertThat(door.get("total").toString()).contains("requests=1").contains("cards=1");
        assertThat(summary(tenant, RunFilter.of(null, null, "watch", null, null, null).orElseThrow()).get("total")
                .toString()).as("Watch only asks nobody").contains("requests=0").contains("average=null");
        assertThat(summary(tenant, RunFilter.of(null, "someone-else", null, null, null, null).orElseThrow())
                .get("total").toString()).contains("requests=0");
        assertThat(summary(other, RunFilter.NONE).get("total").toString()).contains("requests=1").contains("cards=1");
        assertThat(counts.summary(tenant, utc(start.plusSeconds(60)), utc(start.plusSeconds(120)), null).get("total")
                .toString()).as("outside the range").contains("requests=0");
    }
}
