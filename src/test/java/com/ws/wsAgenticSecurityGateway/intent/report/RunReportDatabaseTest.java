package com.ws.wsAgenticSecurityGateway.intent.report;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.ThrowawayDatabaseTest;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditModule;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditStatus;
import com.ws.wsAgenticSecurityGateway.audit.entity.GatewayAuditLog;
import com.ws.wsAgenticSecurityGateway.audit.entity.PdpAuditLog;
import com.ws.wsAgenticSecurityGateway.audit.repository.GatewayAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.audit.repository.PdpAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureInfo;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureMethod;
import com.ws.wsAgenticSecurityGateway.intent.model.NewTask;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskMode;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskRef;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.repository.IntentTaskRepository;
import com.ws.wsAgenticSecurityGateway.intent.run.RunKey;
import com.ws.wsAgenticSecurityGateway.intent.run.RunOrigin;
import com.ws.wsAgenticSecurityGateway.intent.run.RunStore;
import com.ws.wsAgenticSecurityGateway.intent.service.TaskStore;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;

import java.io.IOException;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Run reports on a real, freshly created database (M0b step 10): what mocked reads can't prove. The run list pages by
 * (start, id) without skipping or repeating runs that started at the same moment, filters by front door and time, and
 * never crosses tenants; the per-run counts and the request come from the tenant's own records; a report settles its
 * steps from records found by run and by correlation id (a hold written without the run included) and ignores
 * another tenant's records on the same correlation id; the view record is written at once and listed; the capture time
 * is read from the request's task in the tenant only.
 */
@ThrowawayDatabaseTest
class RunReportDatabaseTest {

    private static final String SUB = "sub-reports";
    private static final String IDP = "https://idp.example/realms/r";
    private static final ObjectMapper JSON = new ObjectMapper();

    @Autowired
    private RunStore store;

    @Autowired
    private TaskStore tasks;

    @Autowired
    private RunReportService reports;

    @Autowired
    private GatewayAuditService audit;

    @Autowired
    private GatewayAuditLogRepository gatewayRows;

    @Autowired
    private PdpAuditLogRepository pdpRows;

    @Autowired
    private IntentTaskRepository taskRows;

    @Autowired
    private JdbcTemplate jdbc;

    private final String tenant = "throwaway-reports-" + UUID.randomUUID();
    private final String other = tenant + "-other";

    /** Everything this test wrote, in both its tenants, so later tests on the same database start as they expect
     *  (one adds an older version's check that every stored record must pass). */
    @AfterEach
    void removeWhatWasWritten() {
        for (String table : List.of("gateway_audit_log", "pdp_audit_log", "intent_hold", "intent_run",
                "intent_task")) {
            jdbc.update("delete from ws_agentic_security." + table + " where ws_tenant_name in (?, ?)", tenant, other);
        }
    }

    private static Instant now() {
        return Instant.now().truncatedTo(ChronoUnit.SECONDS);
    }

    private static LocalDateTime utc(Instant at) {
        return LocalDateTime.ofInstant(at, ZoneOffset.UTC);
    }

    private RunStore.RunRow run(String turn, String door, String mode, Instant at) {
        return store.findOrCreate(new RunKey(tenant, SUB, door, turn), RunOrigin.CONSOLE, "person", mode, at);
    }

    private static JsonNode json(String text) {
        try {
            return JSON.readTree(text);
        } catch (IOException e) {
            throw new IllegalArgumentException(e);
        }
    }

    private GatewayAuditLog row(String inTenant, UUID run, String corr, AuditEventType type, AuditModule module,
                                Integer seq) {
        return GatewayAuditLog.builder().wsTenantName(inTenant).eventType(type).module(module)
                .status(AuditStatus.SUCCESS).correlationId(corr).runId(run).eventSequence(seq)
                .timestamp(LocalDateTime.now()).build();
    }

    private GatewayAuditLog step(UUID run, String corr, String tool, String mode) {
        GatewayAuditLog r = row(tenant, run, corr, AuditEventType.PDP_EVALUATION_REQUESTED, AuditModule.PDP, 4);
        r.setProtocolMethod("toolCall");
        r.setAgentName("demo-advisor");
        r.setCapabilityName(tool);
        r.setServerName("alpha-vantage");
        r.setIntentMode(mode);
        r.setModeVersion(3L);
        r.setRequestPayload(json("{\"agentName\":\"demo-advisor\",\"resourceName\":\"" + tool + "\","
                + "\"resourceType\":\"TOOL\",\"serverName\":\"alpha-vantage\",\"arguments\":{\"symbol\":\"TSLA\"}}"));
        return r;
    }

    private GatewayAuditLog decision(UUID run, String corr, String decision, String policy, String would,
                                     Integer wouldUs) {
        GatewayAuditLog r = row(tenant, run, corr, AuditEventType.PDP_DECISION_RENDERED, AuditModule.PDP, 5);
        r.setStatus("ALLOW".equals(decision) ? AuditStatus.SUCCESS : AuditStatus.DENIED);
        r.setPdpDecision(decision);
        r.setPdpPolicyId(policy);
        r.setWouldDecision(would);
        r.setWouldPolicyId(would != null ? "intent-off-task" : null);
        r.setWouldDurationUs(wouldUs);
        return r;
    }

    private void save(GatewayAuditLog... rows) {
        for (GatewayAuditLog r : rows) {
            gatewayRows.saveAndFlush(r);
        }
    }

    private static List<String> ids(Map<String, Object> page) {
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> runs = (List<Map<String, Object>>) page.get("runs");
        return runs.stream().map(r -> (String) r.get("id")).toList();
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> steps(Map<String, Object> report) {
        return (List<Map<String, Object>>) report.get("steps");
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> records(Map<String, Object> step) {
        return (Map<String, Object>) step.get("records");
    }

    @Test
    @DisplayName("the run list pages newest first by start and id: runs that started at the same moment are neither "
            + "skipped nor repeated; the front door and time range filter; another tenant's runs never show")
    void pages() {
        Instant t = now();
        RunStore.RunRow a = run("turn-a", "agent-console", "ON", t.minusSeconds(300));
        RunStore.RunRow b = run("turn-b", "agent-console", "ON", t.minusSeconds(200));
        RunStore.RunRow c = run("turn-c", "agent-console", "WATCH", t.minusSeconds(200));
        RunStore.RunRow d = run("turn-d", "support-desk", "OFF", t.minusSeconds(100));
        RunStore.RunRow x = store.findOrCreate(new RunKey(other, SUB, "agent-console", "turn-x"), RunOrigin.CONSOLE,
                "person", "ON", t.minusSeconds(150));
        LocalDateTime from = utc(t.minusSeconds(3600));
        LocalDateTime to = utc(t.plusSeconds(60));

        List<String> seen = new ArrayList<>();
        RunCursor.Position before = null;
        int pages = 0;
        do {
            Map<String, Object> page = reports.page(tenant, from, to, null, 1, before);
            seen.addAll(ids(page));
            String next = (String) page.get("next");
            before = next == null ? null : RunCursor.decode(next).orElseThrow();
            pages++;
        } while (before != null && pages < 10);
        assertThat(seen).hasSize(4).doesNotHaveDuplicates().doesNotContain(x.id().toString());
        assertThat(seen.get(0)).isEqualTo(d.id().toString());
        assertThat(seen.subList(1, 3)).containsExactlyInAnyOrder(b.id().toString(), c.id().toString());
        assertThat(seen.get(3)).isEqualTo(a.id().toString());

        assertThat(ids(reports.page(tenant, from, to, "support-desk", 25, null))).containsExactly(d.id().toString());
        assertThat(ids(reports.page(tenant, utc(t.minusSeconds(250)), to, null, 25, null)))
                .hasSize(3).doesNotContain(a.id().toString());
        assertThat(ids(reports.page(other, from, to, null, 25, null))).containsExactly(x.id().toString());
        assertThat(reports.find(other, a.id())).isEmpty();
        assertThat(reports.find(tenant, a.id())).isPresent();
    }

    @Test
    @DisplayName("each listed run has its counts and its request from the tenant's own records; another tenant's "
            + "records with the same run id don't count")
    void countsAndRequest() {
        Instant t = now();
        RunStore.RunRow r = run("turn-counts", "agent-console", "WATCH", t);
        UUID id = r.id();
        GatewayAuditLog created = row(tenant, id, "c-task", AuditEventType.INTENT_TASK_CREATED, AuditModule.INTENT,
                null);
        created.setRequestPayload(json("{\"kind\":\"research\",\"companies\":[\"TSLA\"],\"moreCompanies\":0,"
                + "\"allowance\":30}"));
        save(step(id, "c-1", "get_quote", "WATCH"), decision(id, "c-1", "DENY", "p", null, null),
                step(id, "c-2", "get_quote", "WATCH"), decision(id, "c-2", "REQUIRE_APPROVAL", "p", null, null),
                step(id, "c-3", "get_quote", "WATCH"), decision(id, "c-3", "ALLOW", "p", "DENY", null), created,
                row(other, id, "c-9", AuditEventType.PDP_EVALUATION_REQUESTED, AuditModule.PDP, 4));

        Map<String, Object> page = reports.page(tenant, utc(t.minusSeconds(60)), utc(t.plusSeconds(60)), null, 25,
                null);
        @SuppressWarnings("unchecked")
        Map<String, Object> listed = ((List<Map<String, Object>>) page.get("runs")).get(0);
        assertThat(listed.get("id")).isEqualTo(id.toString());
        @SuppressWarnings("unchecked")
        Map<String, Object> request = (Map<String, Object>) listed.get("request");
        assertThat(request).containsEntry("read", true).containsEntry("allowance", 30);
        assertThat(String.valueOf(request.get("summary"))).contains("TSLA");
        assertThat(listed.get("stateAtStartLabel")).isEqualTo("Watch only");
        @SuppressWarnings("unchecked")
        Map<String, Object> counts = (Map<String, Object>) listed.get("counts");
        assertThat(counts).containsEntry("steps", 3L).containsEntry("stopped", 1L).containsEntry("asked", 1L)
                .containsEntry("wouldStop", 1L).containsEntry("wouldAsk", 0L);
    }

    @Test
    @DisplayName("a report settles its steps from the tenant's records by run and by correlation id (a hold written "
            + "without the run included), merges the decision ledger without doubling, and ignores another tenant's "
            + "records on the same correlation id; the view is recorded at once and then listed")
    void reportFromTheRecords() {
        Instant t = now();
        RunStore.RunRow r = run("turn-report", "agent-console", "ON", t);
        UUID id = r.id();
        GatewayAuditLog call = row(tenant, id, "rep-1", AuditEventType.CLIENT_TOOL_INVOCATION,
                AuditModule.MCP_OUTBOUND, 7);
        call.setServerName("alpha-vantage");
        call.setCapabilityName("get_quote");
        GatewayAuditLog hold = row(tenant, null, "rep-2", AuditEventType.INTENT_HOLD_CREATED, AuditModule.INTENT, 6);
        hold.setStatus(AuditStatus.DENIED);
        hold.setErrorCode(-33020);
        hold.setRequestPayload(json("{\"holdId\":\"243de31d-7c1a-4c55-9a0e-0d4f2a1b9c01\",\"outcome\":\"HELD\","
                + "\"kind\":\"CALL\"}"));
        GatewayAuditLog elsewhere = row(other, null, "rep-2", AuditEventType.CLIENT_TOOL_INVOCATION,
                AuditModule.MCP_OUTBOUND, 7);
        elsewhere.setServerName("demo-broker");
        elsewhere.setCapabilityName("place_order");
        save(step(id, "rep-1", "get_quote", "ON"), decision(id, "rep-1", "ALLOW", "fin-advisor-to-av", null, null), call,
                row(tenant, id, "rep-1", AuditEventType.ORCHESTRATION_RESPONSE_RETURNED,
                        AuditModule.ORCHESTRATION_LAYER, 8),
                step(id, "rep-2", "place_order", "ON"),
                decision(id, "rep-2", "REQUIRE_APPROVAL", "intent-change-in-research", null, null), hold, elsewhere);
        pdpRows.saveAndFlush(PdpAuditLog.builder().wsTenantName(tenant)
                .eventType(AuditEventType.PDP_DECISION_RENDERED).status(AuditStatus.SUCCESS).correlationId("rep-1")
                .pdpSubject("demo-advisor").pdpResource("get_quote").pdpAction("toolCall").pdpDecision("ALLOW")
                .pdpPolicyId("fin-advisor-to-av").runId(id).timestamp(LocalDateTime.now()).build());

        Map<String, Object> report = reports.report(reports.find(tenant, id).orElseThrow());
        assertThat(steps(report)).hasSize(2);
        Map<String, Object> sent = records(steps(report).stream()
                .filter(s -> "rep-1".equals(records(s).get("correlation"))).findFirst().orElseThrow());
        assertThat(sent).containsEntry("outcome", "sent").containsEntry("decision", "ALLOW")
                .containsEntry("policy", List.of("fin-advisor-to-av")).containsEntry("sent", true);
        Map<String, Object> held = records(steps(report).stream()
                .filter(s -> "rep-2".equals(records(s).get("correlation"))).findFirst().orElseThrow());
        assertThat(held).containsEntry("outcome", "held").containsEntry("holdEvent", "new")
                .containsEntry("holdCode", -33020).containsEntry("sent", false).containsEntry("sentTo", List.of());

        audit.recordRunReportAccess(AuditEventType.INTENT_RUN_REPORT_VIEWED, tenant, id, "sub-admin", "gw-admin",
                "req-view-1");
        assertThat(jdbc.queryForObject("select count(*) from ws_agentic_security.gateway_audit_log where "
                        + "ws_tenant_name = ? and run_id = ? and event_type = 'INTENT_RUN_REPORT_VIEWED' and "
                        + "user_identity = 'gw-admin' and auth_identity = 'sub-admin' and request_id = 'req-view-1'",
                Long.class, tenant, id)).isEqualTo(1L);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> events = (List<Map<String, Object>>) reports.report(
                reports.find(tenant, id).orElseThrow()).get("events");
        assertThat(events).extracting(e -> e.get("text")).contains("gw-admin viewed this report");
    }

    @Test
    @DisplayName("Watch only time: the capture time is read from the request's task in the tenant only, and the "
            + "report of a Watch run adds the checks' time")
    void captureTime() {
        Instant at = now();
        TaskSpec spec = new TaskSpec(TaskMode.READ, false, List.of(), null, null, false, null,
                new CaptureInfo(CaptureMethod.MODEL, null, "test-model", null, "p1", "v1"));
        TaskRef ref = tasks.create(new NewTask(tenant, SUB, IDP, "agent-console", "person@example.com", "person",
                "turn-cap", "look something up", spec, null), at);
        jdbc.update("update ws_agentic_security.intent_task set capture_ms = 1604, capture_mode = 'WATCH' where id = ?",
                ref.id());
        IntentTaskRepository.CaptureView capture = taskRows.findCapture(ref.id(), tenant).orElseThrow();
        assertThat(capture.getCaptureMs()).isEqualTo(1604);
        assertThat(capture.getCaptureMode()).isEqualTo("WATCH");
        assertThat(taskRows.findCapture(ref.id(), other)).isEmpty();

        RunStore.RunRow r = run("turn-cap", "agent-console", "WATCH", at);
        store.linkTask(r.id(), tenant, ref.id(), at);
        // as written: the gateway's decision record has no time column; the time is in the decision ledger
        save(step(r.id(), "cap-1", "get_quote", "WATCH"),
                decision(r.id(), "cap-1", "ALLOW", "fin-advisor-to-av", "DENY", null));
        pdpRows.saveAndFlush(PdpAuditLog.builder().wsTenantName(tenant)
                .eventType(AuditEventType.PDP_DECISION_RENDERED).status(AuditStatus.SUCCESS).correlationId("cap-1")
                .pdpSubject("demo-advisor").pdpResource("get_quote").pdpAction("toolCall").pdpDecision("ALLOW")
                .pdpPolicyId("fin-advisor-to-av").intentMode("WATCH").runId(r.id()).wouldDecision("DENY")
                .wouldPolicyId("intent-off-task").wouldDurationUs(900).timestamp(LocalDateTime.now()).build());
        Map<?, ?> watch = (Map<?, ?>) reports.report(reports.find(tenant, r.id()).orElseThrow()).get("watch");
        assertThat(watch.get("captureMs")).isEqualTo(1604);
        assertThat(watch.get("checksUs")).isEqualTo(900L);
        assertThat(watch.get("text")).isEqualTo(
                "Watch only added 1.6 s to read the request and 900 microseconds checking its steps.");
    }
}
