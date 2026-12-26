package com.ws.wsAgenticSecurityGateway.intent.report;

import com.ws.ThrowawayDatabaseTest;
import com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode;
import com.ws.wsAgenticSecurityGateway.audit.repository.GatewayAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.audit.repository.PdpAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentModeService;
import com.ws.wsAgenticSecurityGateway.intent.mode.ModeView;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentRules;
import com.ws.wsAgenticSecurityGateway.intent.service.IntentRuleSet;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;

import java.sql.Timestamp;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Intent activity (engine plan, section 19 step 17) on a real database: the totals, the days, the rules that fired and
 * the names come out of the real decision records and runs, for one tenant and one window only. The gateway's clock is
 * India's, the admin's days are UTC's, so a step at 03:00 in India counts on the UTC day before. An approved card's
 * run counts as an approved run, never as asked again; a decision naming two rules counts once for each; a policy id
 * that only starts like a rule's counts as another reason. In Watch only, the summary counts from the switch to Watch
 * only. The run list's per-run counts don't count an approved card's run as asked again either.
 */
@ThrowawayDatabaseTest
class IntentActivityDbTest {

    private static final ZoneId INDIA = ZoneId.of("Asia/Kolkata");
    private static final Instant NOW = Instant.parse("2026-12-14T06:00:00Z"); // 11:30 in India
    private static final Instant WATCH_SINCE = Instant.parse("2026-12-12T04:00:00Z"); // 09:30 in India

    @Autowired
    private PdpAuditLogRepository ledger;
    @Autowired
    private GatewayAuditLogRepository gatewayLog;
    @Autowired
    private IntentRuleSet rules;
    @Autowired
    private JdbcTemplate jdbc;

    private final String tenant = "activity-" + UUID.randomUUID().toString().substring(0, 8);

    private static LocalDateTime india(String dayAndTime) {
        return LocalDateTime.parse("2026-12-" + dayAndTime);
    }

    private UUID run(String username, String sub) {
        UUID id = UUID.randomUUID();
        LocalDateTime at = LocalDateTime.ofInstant(NOW, ZoneOffset.UTC);
        jdbc.update("INSERT INTO ws_agentic_security.intent_run (id, ws_tenant_name, origin, owner_sub, owner_username, "
                        + "front_door_azp, turn_id, started_at, last_activity_at, mode_at_start) "
                        + "VALUES (?, ?, 'CONSOLE', ?, ?, 'console', ?, ?, ?, 'ON')",
                id, tenant, sub, username, "turn-" + id, Timestamp.valueOf(at), Timestamp.valueOf(at));
        return id;
    }

    /** One decision record, as the gateway writes it: its time on the gateway's clock (India). */
    private final class Decision {
        private final LocalDateTime at;
        private final String mode;
        private String tenantName = tenant;
        private String type = "PDP_DECISION_RENDERED";
        private String decision = "ALLOW";
        private String policies = "admin-allow";
        private String would;
        private String wouldPolicies;
        private String source;
        private UUID run;
        private String effect = "READ";
        private String agent = "advisor";
        private String tool = "quote";

        Decision(String at, String mode) {
            this.at = india(at);
            this.mode = mode;
        }

        Decision decided(String d, String p) {
            decision = d;
            policies = p;
            return this;
        }

        Decision would(String d, String p) {
            would = d;
            wouldPolicies = p;
            return this;
        }

        Decision approved() {
            source = "APPROVED_CARD";
            return this;
        }

        Decision run(UUID r) {
            run = r;
            return this;
        }

        Decision effect(String e) {
            effect = e;
            return this;
        }

        Decision by(String a, String t) {
            agent = a;
            tool = t;
            return this;
        }

        Decision tenant(String t) {
            tenantName = t;
            return this;
        }

        Decision type(String t) {
            type = t;
            return this;
        }

        void save() {
            jdbc.update("INSERT INTO ws_agentic_security.pdp_audit_log (id, ws_tenant_name, event_type, status, severity, "
                            + "correlation_id, pdp_subject, pdp_resource, pdp_action, pdp_decision, pdp_policy_id, "
                            + "intent_mode, mode_source, run_id, step_effect, would_decision, would_policy_id, timestamp, "
                            + "schema_version) VALUES (?, ?, ?, 'SUCCESS', 'INFO', ?, ?, ?, 'toolCall', ?, ?, ?, ?, ?, ?, "
                            + "?, ?, ?, '1.0')",
                    UUID.randomUUID(), tenantName, type, "corr-" + UUID.randomUUID(), agent, tool, decision, policies,
                    mode, source, run, effect, would, wouldPolicies, Timestamp.valueOf(at));
        }
    }

    private IntentActivityService service(String state, Instant since) {
        IntentModeService modes = mock(IntentModeService.class);
        when(modes.current(tenant)).thenReturn(new ModeView(tenant, state, 3L, since, "admin", "a reason", true,
                List.of()));
        return new IntentActivityService(ledger, modes, rules, INDIA, Clock.fixed(NOW, ZoneOffset.UTC));
    }

    private void theRecords() {
        UUID dana = run("dana", "sub-dana");
        UUID unnamed = run(null, "sub-2");
        // On
        new Decision("14T10:00", "ON").run(dana).save();
        new Decision("14T10:01", "ON").decided("DENY", IntentRules.OFF_TASK).run(dana).save();
        new Decision("13T09:00", "ON").decided("DENY", IntentRules.OFF_TASK + ", " + IntentRules.LOOP).run(unnamed).save();
        new Decision("13T09:05", "ON").decided("DENY", "DEFAULT_DENY").save();
        new Decision("13T09:10", "ON").decided("REQUIRE_APPROVAL", IntentRules.CHANGE_NOT_CONFIRMED).effect("WRITE")
                .by("advisor", "place_order").save();
        new Decision("13T09:20", "ON").decided("REQUIRE_APPROVAL", IntentRules.CHANGE_NOT_CONFIRMED).approved()
                .effect("WRITE").by("advisor", "place_order").save();
        new Decision("13T09:25", "ON").decided("DENY", IntentRules.OFF_TASK).approved().save();
        new Decision("13T09:30", "ON").decided("DENY", IntentRules.OFF_TASK + "-v2").save();
        new Decision("08T05:30", "ON").save(); // the window's first quarter hour (00:00 UTC)
        // Watch only
        new Decision("12T09:00", "WATCH").would("DENY", IntentRules.LOOP).save(); // before the switch to Watch only
        new Decision("12T10:00", "WATCH").would("DENY", IntentRules.NO_VALID_TASK).run(dana).effect("SEND")
                .by("mailer", "send_report").save();
        new Decision("12T10:05", "WATCH").would("REQUIRE_APPROVAL", IntentRules.ANY_SEND).run(dana).effect("SEND")
                .by("mailer", "send_report").save();
        new Decision("12T10:10", "WATCH").decided("DENY", "admin-deny").would("DENY", "DEFAULT_DENY").save();
        new Decision("12T10:15", "WATCH").would("ERROR", null).save();
        new Decision("12T10:20", "WATCH").would("ALLOW", "admin-allow").save();
        // Off
        new Decision("11T10:00", "OFF").effect(null).save();
        new Decision("14T03:00", "OFF").effect(null).save(); // 21:30 UTC the day before
        // Not counted: another tenant, no intent state, the evaluation request, before and after the window
        new Decision("14T10:00", "ON").decided("DENY", IntentRules.OFF_TASK).tenant(tenant + "-other").save();
        new Decision("14T10:00", null).decided("DENY", IntentRules.OFF_TASK).save();
        new Decision("14T10:00", "ON").type("PDP_EVALUATION_REQUESTED").decided(null, null).save();
        new Decision("08T05:29", "ON").decided("DENY", IntentRules.LOOP).save();
        new Decision("14T11:35", "ON").decided("DENY", IntentRules.LOOP).save();
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Object o) {
        return (Map<String, Object>) o;
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> list(Object o) {
        return (List<Map<String, Object>>) o;
    }

    private static Map<String, Object> row(List<Map<String, Object>> rows, String key, Object value) {
        return rows.stream().filter(r -> value.equals(r.get(key))).findFirst()
                .orElseThrow(() -> new AssertionError("no row with " + key + " " + value + " in " + rows));
    }

    @Test
    @SuppressWarnings("unchecked")
    void totalsDaysRulesAndNames_fromTheRealRecords_forOneTenantAndWindow() {
        theRecords();

        Map<String, Object> body = service("watch", WATCH_SINCE).activity(tenant, 7, ZoneOffset.UTC);

        Map<String, Object> window = map(body.get("window"));
        assertThat(window).containsEntry("zone", "UTC").containsEntry("firstDay", "2026-12-08")
                .containsEntry("lastDay", "2026-12-14");
        Map<String, Object> totals = map(body.get("totals"));
        assertThat(map(totals.get("on"))).containsExactlyInAnyOrderEntriesOf(Map.of("checked", 9L, "allowed", 2L,
                "blocked", 5L, "asked", 1L, "approvedRuns", 1L));
        assertThat(map(totals.get("watch"))).containsEntry("checked", 6L).containsEntry("allowed", 5L)
                .containsEntry("blocked", 1L).containsEntry("asked", 0L).containsEntry("wouldBlock", 3L)
                .containsEntry("wouldAsk", 1L).containsEntry("wouldFail", 1L).containsEntry("wouldAllow", 1L)
                .containsEntry("wouldBlockRan", 2L).containsEntry("wouldAskRan", 1L);
        assertThat(map(totals.get("off"))).containsEntry("checked", 2L).containsEntry("allowed", 2L);

        List<Map<String, Object>> days = list(body.get("days"));
        assertThat(days).extracting(d -> d.get("day")).containsExactly("2026-12-08", "2026-12-09", "2026-12-10",
                "2026-12-11", "2026-12-12", "2026-12-13", "2026-12-14");
        assertThat(days).extracting(d -> d.get("checked")).containsExactly(1L, 0L, 0L, 1L, 6L, 7L, 2L);
        assertThat((List<String>) row(days, "day", "2026-12-13").get("states")).containsExactlyInAnyOrder("on", "off");
        assertThat((List<String>) row(days, "day", "2026-12-14").get("states")).containsExactly("on");
        assertThat(row(days, "day", "2026-12-12")).containsEntry("blocked", 1L).containsEntry("wouldBlock", 3L)
                .containsEntry("wouldAsk", 1L);

        List<Map<String, Object>> fired = list(body.get("rules"));
        assertThat(fired).hasSize(IntentRules.ALL.size());
        assertThat(row(fired, "id", IntentRules.CONFIRM_PLAN)).containsEntry("asked", 0L).containsEntry("wouldAsk", 0L);
        assertThat(row(fired, "id", IntentRules.QUESTION_OR_CONDITION)).containsEntry("asked", 0L)
                .containsEntry("wouldAsk", 0L);
        assertThat(row(fired, "id", IntentRules.ADD_OFFERED)).containsEntry("asked", 0L).containsEntry("wouldAsk", 0L)
                .containsEntry("kind", row(fired, "id", IntentRules.QUESTION_OR_CONDITION).get("kind"));
        assertThat(row(fired, "id", IntentRules.OFF_TASK)).containsEntry("blocked", 3L).containsEntry("asked", 0L);
        assertThat(row(fired, "id", IntentRules.LOOP)).containsEntry("blocked", 1L).containsEntry("wouldBlock", 1L);
        assertThat(row(fired, "id", IntentRules.CHANGE_NOT_CONFIRMED)).containsEntry("asked", 1L);
        assertThat(row(fired, "id", IntentRules.NO_VALID_TASK)).containsEntry("wouldBlock", 1L);
        assertThat(row(fired, "id", IntentRules.ANY_SEND)).containsEntry("wouldAsk", 1L);
        assertThat(map(body.get("otherReasons"))).containsExactlyInAnyOrderEntriesOf(Map.of("blocked", 2L,
                "asked", 0L, "wouldBlock", 1L, "wouldAsk", 0L));

        List<Map<String, Object>> agents = list(map(body.get("agents")).get("top"));
        assertThat(agents).extracting(a -> a.get("name")).containsExactly("advisor", "mailer");
        assertThat(agents.get(0)).containsEntry("checked", 15L).containsEntry("blocked", 6L)
                .containsEntry("approvedRuns", 1L).containsEntry("wouldBlock", 2L);
        List<Map<String, Object>> people = list(map(body.get("people")).get("top"));
        assertThat(row(people, "name", "dana")).containsEntry("checked", 4L);
        assertThat(row(people, "name", "sub-2")).containsEntry("checked", 1L);
        assertThat(row(people, "name", IntentActivityService.NO_PERSON)).containsEntry("checked", 12L);
        List<Map<String, Object>> effects = list(body.get("effects"));
        assertThat(effects).extracting(e -> e.get("label")).containsExactly(RunTexts.effect("READ"),
                RunTexts.effect("WRITE"), RunTexts.effect("SEND"), IntentActivityService.NOT_RECORDED);
        assertThat(effects).extracting(e -> e.get("checked")).containsExactly(11L, 2L, 2L, 2L);
        assertThat((List<String>) body.get("notes")).contains(IntentActivityService.NOTE_EFFECT);

        Map<String, Object> before = map(body.get("beforeSwitchingOn"));
        assertThat(before).containsEntry("since", WATCH_SINCE.toString()).containsEntry("capped", false)
                .containsEntry("checked", 5L).containsEntry("wouldBlock", 2L).containsEntry("wouldAsk", 1L)
                .containsEntry("wouldBlockRan", 1L).containsEntry("wouldFail", 1L);
        assertThat(row(list(before.get("rules")), "id", IntentRules.LOOP)).containsEntry("wouldBlock", 0L);
        assertThat(row(list(before.get("rules")), "id", IntentRules.NO_VALID_TASK)).containsEntry("wouldBlock", 1L);
        assertThat(map(before.get("otherReasons"))).containsEntry("wouldBlock", 1L).containsEntry("wouldAsk", 0L);
        assertThat(list(map(before.get("agents")).get("top"))).extracting(a -> a.get("name"))
                .containsExactly("mailer", "advisor");
    }

    @Test
    void anotherTenantSeesOnlyItsOwn_andOnShowsNoSummary() {
        theRecords();

        String other = tenant + "-other";
        IntentModeService modes = mock(IntentModeService.class);
        when(modes.current(other)).thenReturn(new ModeView(other, "on", 1L, NOW, "admin", "a reason", true, List.of()));
        Map<String, Object> body = new IntentActivityService(ledger, modes, rules, INDIA,
                Clock.fixed(NOW, ZoneOffset.UTC)).activity(other, 7, ZoneOffset.UTC);

        assertThat(map(map(body.get("totals")).get("on"))).containsEntry("checked", 1L).containsEntry("blocked", 1L);
        assertThat(map(map(body.get("totals")).get("watch"))).containsEntry("checked", 0L);
        assertThat(row(list(body.get("rules")), "id", IntentRules.OFF_TASK)).containsEntry("blocked", 1L);
        assertThat(body.get("beforeSwitchingOn")).isNull();
    }

    @Test
    void theRunListDoesNotCountAnApprovedCardsRunAsAskedAgain() {
        UUID runId = UUID.randomUUID();
        LocalDateTime at = LocalDateTime.ofInstant(NOW, INDIA);
        String sql = "INSERT INTO ws_agentic_security.gateway_audit_log (id, ws_tenant_name, protocol, event_type, module, "
                + "status, severity, request_id, run_id, pdp_decision, would_decision, timestamp, schema_version) "
                + "VALUES (?, ?, 'MCP', ?, 'PDP', 'SUCCESS', 'INFO', ?, ?, ?, ?, ?, '1.0')";
        for (int i = 0; i < 3; i++) {
            jdbc.update(sql, UUID.randomUUID(), tenant, "PDP_EVALUATION_REQUESTED", "req-" + i, runId, null, null,
                    Timestamp.valueOf(at));
        }
        jdbc.update(sql, UUID.randomUUID(), tenant, "PDP_DECISION_RENDERED", "req-1", runId, "REQUIRE_APPROVAL", null,
                Timestamp.valueOf(at));
        jdbc.update(sql, UUID.randomUUID(), tenant, "PDP_DECISION_RENDERED", null, runId, "REQUIRE_APPROVAL", null,
                Timestamp.valueOf(at));
        jdbc.update(sql, UUID.randomUUID(), tenant, "PDP_DECISION_RENDERED", "hold:" + UUID.randomUUID(), runId,
                "REQUIRE_APPROVAL", null, Timestamp.valueOf(at));
        jdbc.update(sql, UUID.randomUUID(), tenant, "PDP_DECISION_RENDERED", "req-2", runId, "DENY", null,
                Timestamp.valueOf(at));
        jdbc.update(sql, UUID.randomUUID(), tenant, "PDP_DECISION_RENDERED", "req-3", runId, "ALLOW", "DENY",
                Timestamp.valueOf(at));
        jdbc.update(sql, UUID.randomUUID(), tenant, "PDP_DECISION_RENDERED", "req-4", runId, "ALLOW",
                "REQUIRE_APPROVAL", Timestamp.valueOf(at));
        jdbc.update(sql, UUID.randomUUID(), tenant + "-other", "PDP_DECISION_RENDERED", "req-5", runId,
                "REQUIRE_APPROVAL", null, Timestamp.valueOf(at));

        List<Object[]> counts = gatewayLog.countRunSteps(tenant, List.of(runId));

        assertThat(counts).hasSize(1);
        assertThat(counts.get(0)[0]).isEqualTo(runId.toString());
        assertThat(Arrays.asList(counts.get(0)).subList(1, 6)).extracting(n -> ((Number) n).longValue())
                .containsExactly(3L, 1L, 2L, 1L, 1L);
    }

    /**
     * Build order step 48: the run list counts each step a door refused for who was asking once. A refused call or
     * handover counts, and so does a tool session's opening refused for the pass, the person or the service identity;
     * a blocked or removed agent's opening goes through, flagged, and the call on it is the refused step, so its record
     * isn't counted too. A list, a session's own refusal, a tenant refusal and another tenant's records aren't counted.
     */
    @Test
    void theRunListCountsEachStepRefusedAtTheDoorOnce() {
        UUID runId = UUID.randomUUID();
        LocalDateTime at = LocalDateTime.ofInstant(NOW, INDIA);
        String sql = "INSERT INTO ws_agentic_security.gateway_audit_log (id, ws_tenant_name, protocol, event_type, module, "
                + "status, severity, run_id, protocol_method, error_code, timestamp, schema_version) "
                + "VALUES (?, ?, 'MCP', ?, 'PDP', 'SUCCESS', 'INFO', ?, ?, ?, ?, '1.0')";
        Object[][] counted = {
                {"HUMAN_CONNECTION_REJECTED", "tools/call", GatewayErrorCode.HUMAN_BLOCKED},
                {"AGENT_CONNECTION_REJECTED", "message/send", GatewayErrorCode.TOKEN_REVOKED},
                {"AGENT_CONNECTION_REJECTED", "tools/call", GatewayErrorCode.AGENT_BLOCKED},
                {"NHI_CONNECTION_REJECTED", "prompts/get", GatewayErrorCode.NHI_PENDING_APPROVAL},
                {"AGENT_CONNECTION_REJECTED", "initialize", GatewayErrorCode.TOKEN_REVOKED},
                {"HUMAN_CONNECTION_REJECTED", "initialize", GatewayErrorCode.HUMAN_PENDING_APPROVAL},
                {"NHI_CONNECTION_REJECTED", "initialize", GatewayErrorCode.NHI_BLOCKED}};
        Object[][] notCounted = {
                {"AGENT_CONNECTION_REJECTED", "initialize", GatewayErrorCode.AGENT_BLOCKED},
                {"AGENT_CONNECTION_REJECTED", "initialize", GatewayErrorCode.AGENT_DEPROVISIONED},
                {"HUMAN_CONNECTION_REJECTED", "tools/list", GatewayErrorCode.HUMAN_BLOCKED},
                {"AGENT_CONNECTION_REJECTED", "tools/call", GatewayErrorCode.REQUEST_TIMEOUT},
                {"AGENT_CONNECTION_REJECTED", "tools/call", GatewayErrorCode.TENANT_MISMATCH},
                {"PDP_DECISION_RENDERED", "tools/call", GatewayErrorCode.HUMAN_BLOCKED}};
        for (Object[][] rows : new Object[][][]{counted, notCounted}) {
            for (Object[] r : rows) {
                jdbc.update(sql, UUID.randomUUID(), tenant, r[0], runId, r[1], ((GatewayErrorCode) r[2]).getCode(),
                        Timestamp.valueOf(at));
            }
        }
        jdbc.update(sql, UUID.randomUUID(), tenant + "-other", "HUMAN_CONNECTION_REJECTED", runId, "tools/call",
                GatewayErrorCode.HUMAN_BLOCKED.getCode(), Timestamp.valueOf(at));

        List<Object[]> counts = gatewayLog.countRunSteps(tenant, List.of(runId));

        assertThat(counts).hasSize(1);
        assertThat(((Number) counts.get(0)[6]).longValue()).isEqualTo(counted.length);
        assertThat(Arrays.asList(counts.get(0)).subList(1, 6)).extracting(n -> ((Number) n).longValue())
                .containsOnly(0L);
    }
}
