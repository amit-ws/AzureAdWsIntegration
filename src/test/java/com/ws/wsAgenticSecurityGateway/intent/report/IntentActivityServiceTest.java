package com.ws.wsAgenticSecurityGateway.intent.report;

import com.ws.wsAgenticSecurityGateway.audit.repository.PdpAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentModeService;
import com.ws.wsAgenticSecurityGateway.intent.mode.ModeView;
import com.ws.wsAgenticSecurityGateway.intent.service.IntentRuleSet;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.entry;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * The activity totals (build order step 17) as the admin page reads them: by intent state, by the admin's day, by
 * rule, agent, tool, person and what each step does; in Watch only, the summary to read before switching On. The
 * records' times are on the gateway's clock (India here) and folded into the admin's days.
 */
@SuppressWarnings("unchecked")
class IntentActivityServiceTest {

    private static final ZoneId GATEWAY = ZoneId.of("Asia/Kolkata");
    private static final Instant NOW = Instant.parse("2026-12-14T06:00:00Z"); // 11:30 on the gateway's clock
    private static final String TENANT = "acme";

    private final PdpAuditLogRepository ledger = mock(PdpAuditLogRepository.class);
    private final IntentModeService modes = mock(IntentModeService.class);
    private final IntentRuleSet rules = mock(IntentRuleSet.class);
    private IntentActivityService service;

    private static final IntentRuleSet.ListedRule OFF_TASK = new IntentRuleSet.ListedRule("intent-off-task",
            "Outside the request", "Blocks a step outside what the person asked for.", "Blocks", "Enforced");
    private static final IntentRuleSet.ListedRule ANY_SEND = new IntentRuleSet.ListedRule("intent-any-send",
            "Anything sent", "Asks the person before anything is sent.", "Asks the person", "Enforced");

    @BeforeEach
    void setUp() {
        service = new IntentActivityService(ledger, modes, rules, GATEWAY, Clock.fixed(NOW, ZoneOffset.UTC));
        state("on", null);
        when(rules.listedRows(eq(TENANT), any())).thenReturn(List.of(OFF_TASK, ANY_SEND));
        when(ledger.intentActivity(anyString(), any(), any())).thenReturn(List.of());
        when(ledger.intentRuleFires(anyString(), any(), any(), anyString())).thenReturn(List.of());
    }

    private void state(String state, Instant changedAt) {
        when(modes.current(TENANT)).thenReturn(new ModeView(TENANT, state, 3L, changedAt, "admin-one", null, true,
                List.of()));
    }

    /** The quarter hour of a time on the gateway's clock. */
    private static long slot(LocalDateTime gatewayTime) {
        return gatewayTime.toEpochSecond(ZoneOffset.UTC) / 900;
    }

    /**
     * One row of the activity query: checked, allowed, blocked, asked, approved runs, would block, would ask, would
     * fail, would allow, would block what ran, would ask about what ran (zeros for any left out).
     */
    private static Object[] row(String dim, Long slot, String mode, String agent, String tool, String person,
                                String effect, long... counts) {
        Object[] r = new Object[18];
        r[0] = dim;
        r[1] = slot;
        r[2] = mode;
        r[3] = agent;
        r[4] = tool;
        r[5] = person;
        r[6] = effect;
        for (int i = 0; i < 11; i++) {
            r[7 + i] = i < counts.length ? counts[i] : 0L;
        }
        return r;
    }

    private static Object[] day(LocalDateTime gatewayTime, String mode, long... counts) {
        return row("day", slot(gatewayTime), mode, null, null, null, null, counts);
    }

    private static Object[] fire(String side, String decision, String rule, long n) {
        return new Object[]{side, decision, rule, n};
    }

    private static Map<String, Object> map(Object value) {
        return (Map<String, Object>) value;
    }

    private static List<Map<String, Object>> list(Object value) {
        return (List<Map<String, Object>>) value;
    }

    @Test
    @DisplayName("the window: the admin's last 7 days, today included, read on the gateway's clock with a minute's "
            + "grace for records still being written; the listed rules are counted")
    void window() {
        Map<String, Object> a = service.activity(TENANT, 7, ZoneOffset.UTC);
        Map<String, Object> w = map(a.get("window"));
        assertThat(w).containsEntry("days", 7).containsEntry("zone", "UTC")
                .containsEntry("from", "2026-12-08T00:00:00Z").containsEntry("to", "2026-12-14T06:00:00Z")
                .containsEntry("firstDay", "2026-12-08").containsEntry("lastDay", "2026-12-14");
        verify(ledger).intentActivity(TENANT, LocalDateTime.of(2026, 12, 8, 5, 30),
                LocalDateTime.of(2026, 12, 14, 11, 31));
        verify(ledger).intentRuleFires(TENANT, LocalDateTime.of(2026, 12, 8, 5, 30),
                LocalDateTime.of(2026, 12, 14, 11, 31), "intent-off-task,intent-any-send");
        assertThat(a.get("state")).isEqualTo("on");
        assertThat(list(a.get("days"))).hasSize(7);
        assertThat(a.get("beforeSwitchingOn")).isNull();
        assertThat(IntentActivityService.days(0)).isEqualTo(1);
        assertThat(IntentActivityService.days(-5)).isEqualTo(1);
        assertThat(IntentActivityService.days(31)).isEqualTo(30);
    }

    @Test
    @DisplayName("totals by state; every day listed, empty ones as zeros; a step at 03:00 in India is still the "
            + "day before for an admin in UTC")
    void totalsAndDays() {
        when(ledger.intentActivity(anyString(), any(), any())).thenReturn(List.of(
                day(LocalDateTime.of(2026, 12, 9, 3, 0), "ON", 10, 7, 2, 1, 0),
                day(LocalDateTime.of(2026, 12, 9, 6, 0), "ON", 2, 1, 0, 0, 1),
                day(LocalDateTime.of(2026, 12, 14, 9, 0), "WATCH", 5, 4, 1, 0, 0, 2, 1, 0, 2, 1, 1),
                day(LocalDateTime.of(2026, 12, 10, 12, 0), "OFF", 3, 3)));
        Map<String, Object> a = service.activity(TENANT, 7, ZoneOffset.UTC);
        Map<String, Object> totals = map(a.get("totals"));
        assertThat(map(totals.get("on"))).containsExactly(entry("checked", 12L), entry("allowed", 8L),
                entry("blocked", 2L), entry("asked", 1L), entry("approvedRuns", 1L));
        assertThat(map(totals.get("watch"))).containsEntry("checked", 5L).containsEntry("wouldBlock", 2L)
                .containsEntry("wouldAsk", 1L).containsEntry("wouldAllow", 2L).containsEntry("wouldBlockRan", 1L)
                .containsEntry("wouldAskRan", 1L).containsEntry("blocked", 1L);
        assertThat(map(totals.get("off"))).containsEntry("checked", 3L).containsEntry("allowed", 3L)
                .doesNotContainKey("wouldBlock");

        List<Map<String, Object>> days = list(a.get("days"));
        assertThat(days).extracting(d -> d.get("day")).containsExactly("2026-12-08", "2026-12-09", "2026-12-10",
                "2026-12-11", "2026-12-12", "2026-12-13", "2026-12-14");
        assertThat(days.get(0)).containsEntry("checked", 10L).containsEntry("states", List.of("on"));
        assertThat(days.get(1)).containsEntry("checked", 2L).containsEntry("approvedRuns", 1L);
        assertThat(days.get(2)).containsEntry("checked", 3L).containsEntry("states", List.of("off"));
        assertThat(days.get(3)).containsEntry("checked", 0L).containsEntry("states", List.of());
        assertThat(days.get(6)).containsEntry("checked", 5L).containsEntry("wouldBlock", 2L)
                .containsEntry("states", List.of("watch"));

        Map<String, Object> india = service.activity(TENANT, 7, GATEWAY);
        assertThat(list(india.get("days")).get(1)).as("in India it is the 9th").containsEntry("checked", 12L);
    }

    @Test
    @DisplayName("each listed rule's blocks and asks in On, and would-blocks and would-asks in Watch only, zeros "
            + "included; whatever no rule decided is counted apart; another policy's id is not a rule")
    void rules() {
        when(ledger.intentActivity(anyString(), any(), any())).thenReturn(List.of(
                day(LocalDateTime.of(2026, 12, 13, 10, 0), "ON", 20, 10, 7, 3),
                day(LocalDateTime.of(2026, 12, 13, 11, 0), "WATCH", 9, 4, 0, 0, 0, 4, 1)));
        when(ledger.intentRuleFires(anyString(), any(), any(), anyString())).thenReturn(List.of(
                fire("ON", "DENY", "intent-off-task", 5),
                fire("ON", "REQUIRE_APPROVAL", "intent-any-send", 2),
                fire("WATCH", "DENY", "intent-off-task", 3),
                fire("ON", "DENY", null, 5),
                fire("ON", "REQUIRE_APPROVAL", null, 2),
                fire("WATCH", "DENY", null, 3),
                fire("ON", "DENY", "fin-console-to-advisor", 4),
                fire("WATCH", "ALLOW", "intent-off-task", 9),
                fire("OFF", "DENY", "intent-off-task", 9)));
        Map<String, Object> a = service.activity(TENANT, 7, ZoneOffset.UTC);
        List<Map<String, Object>> r = list(a.get("rules"));
        assertThat(r).extracting(x -> x.get("id")).containsExactly("intent-off-task", "intent-any-send");
        assertThat(r.get(0)).containsEntry("title", "Outside the request").containsEntry("kind", "Blocks")
                .containsEntry("state", "Enforced").containsEntry("blocked", 5L).containsEntry("asked", 0L)
                .containsEntry("wouldBlock", 3L).containsEntry("wouldAsk", 0L);
        assertThat(r.get(1)).containsEntry("blocked", 0L).containsEntry("asked", 2L).containsEntry("wouldBlock", 0L);
        assertThat(map(a.get("otherReasons"))).containsEntry("blocked", 2L).containsEntry("asked", 1L)
                .containsEntry("wouldBlock", 1L).containsEntry("wouldAsk", 1L);
    }

    @Test
    @DisplayName("agents, tools and people: the busiest ten by blocks and asks (then steps, then name), the rest "
            + "summed; the same name in two states is one row; a step with no person or tool says so")
    void topNames() {
        List<Object[]> rows = new ArrayList<>();
        for (int i = 1; i <= 12; i++) {
            rows.add(row("agent", null, "ON", "agent-" + (char) ('a' + i), null, null, null, 10, 10 - i % 3, i % 3));
        }
        rows.add(row("agent", null, "WATCH", "agent-b", null, null, null, 4, 4, 0, 0, 0, 3, 0));
        rows.add(row("tool", null, "ON", null, " ", null, null, 2, 2));
        rows.add(row("person", null, "ON", null, null, null, null, 6, 6));
        rows.add(row("person", null, "OFF", null, null, "pat", null, 1, 1));
        when(ledger.intentActivity(anyString(), any(), any())).thenReturn(rows);
        Map<String, Object> a = service.activity(TENANT, 7, ZoneOffset.UTC);

        Map<String, Object> agents = map(a.get("agents"));
        List<Map<String, Object>> top = list(agents.get("top"));
        assertThat(top).hasSize(10);
        assertThat(top.get(0)).containsEntry("name", "agent-b").containsEntry("checked", 14L)
                .containsEntry("blocked", 1L).containsEntry("wouldBlock", 3L);
        assertThat(top).extracting(x -> x.get("name")).startsWith("agent-b", "agent-c", "agent-f", "agent-i",
                "agent-l");
        assertThat(map(agents.get("others"))).containsEntry("names", 2).containsEntry("checked", 20L);

        assertThat(list(map(a.get("tools")).get("top")).get(0)).containsEntry("name", "Not recorded");
        assertThat(map(a.get("tools")).get("others")).isNull();
        assertThat(list(map(a.get("people")).get("top"))).extracting(x -> x.get("name"))
                .containsExactly("No person recorded", "pat");
    }

    @Test
    @DisplayName("what the steps did, in a fixed order with their plain words; a value the gateway never writes, or "
            + "none, is Not recorded, with a note")
    void effects() {
        when(ledger.intentActivity(anyString(), any(), any())).thenReturn(List.of(
                row("effect", null, "ON", null, null, null, "SEND", 4, 3, 1),
                row("effect", null, "OFF", null, null, null, "write", 2, 2),
                row("effect", null, "ON", null, null, null, null, 6, 6),
                row("effect", null, "WATCH", null, null, null, "DELETE", 1, 1)));
        Map<String, Object> a = service.activity(TENANT, 7, ZoneOffset.UTC);
        List<Map<String, Object>> e = list(a.get("effects"));
        assertThat(e).extracting(x -> x.get("label")).containsExactly("Changes something", "Sends something",
                "Not recorded");
        assertThat(e.get(0)).containsEntry("effect", "WRITE").containsEntry("checked", 2L);
        assertThat(e.get(2)).containsEntry("effect", null).containsEntry("checked", 7L);
        assertThat((List<String>) a.get("notes")).containsExactly(IntentActivityService.NOTE_EFFECT);
    }

    @Test
    @DisplayName("in Watch only: since Watch began, only Watch only's decisions, what On would have done by rule, the "
            + "five busiest agents, tools and people by would-blocks and would-asks")
    void beforeSwitchingOn() {
        Instant since = NOW.minus(Duration.ofDays(3));
        state("watch", since);
        LocalDateTime watchFrom = LocalDateTime.ofInstant(since, GATEWAY);
        List<Object[]> watchRows = new ArrayList<>(List.of(
                day(LocalDateTime.of(2026, 12, 12, 10, 0), "WATCH", 30, 25, 2, 0, 0, 6, 3, 1, 20, 5, 3),
                day(LocalDateTime.of(2026, 12, 12, 9, 0), "ON", 99, 99),
                row("agent", null, "WATCH", "quiet", null, null, null, 20, 20)));
        for (int i = 1; i <= 6; i++) {
            watchRows.add(row("agent", null, "WATCH", "agent-" + i, null, null, null, 1, 1, 0, 0, 0, i, 0));
        }
        when(ledger.intentActivity(eq(TENANT), eq(watchFrom), any())).thenReturn(watchRows);
        when(ledger.intentRuleFires(eq(TENANT), eq(watchFrom), any(), anyString())).thenReturn(List.of(
                fire("WATCH", "DENY", "intent-off-task", 4),
                fire("WATCH", "REQUIRE_APPROVAL", "intent-any-send", 3),
                fire("WATCH", "DENY", null, 4),
                fire("WATCH", "REQUIRE_APPROVAL", null, 3),
                fire("ON", "DENY", "intent-off-task", 50)));

        Map<String, Object> a = service.activity(TENANT, 7, ZoneOffset.UTC);
        assertThat(a.get("state")).isEqualTo("watch");
        Map<String, Object> b = map(a.get("beforeSwitchingOn"));
        assertThat(b).containsEntry("since", since.toString()).containsEntry("countedFrom", since.toString())
                .containsEntry("capped", false).containsEntry("checked", 30L).containsEntry("wouldBlock", 6L)
                .containsEntry("wouldAsk", 3L).containsEntry("wouldFail", 1L).containsEntry("wouldBlockRan", 5L)
                .containsEntry("wouldAskRan", 3L);
        List<Map<String, Object>> r = list(b.get("rules"));
        assertThat(r.get(0)).containsEntry("id", "intent-off-task").containsEntry("wouldBlock", 4L)
                .doesNotContainKey("blocked");
        assertThat(r.get(1)).containsEntry("wouldAsk", 3L);
        assertThat(map(b.get("otherReasons"))).containsEntry("wouldBlock", 2L).containsEntry("wouldAsk", 0L);
        List<Map<String, Object>> top = list(map(b.get("agents")).get("top"));
        assertThat(top).extracting(x -> x.get("name")).containsExactly("agent-6", "agent-5", "agent-4", "agent-3",
                "agent-2");
        assertThat(top.get(0)).containsEntry("wouldBlock", 6L).doesNotContainKey("blocked");
        assertThat(map(map(b.get("agents")).get("others"))).containsEntry("names", 2);
        assertThat((List<String>) a.get("notes")).isEmpty();
    }

    @Test
    @DisplayName("Watch only on for more than 30 days: the last 30 are counted, with a note; a starting value never "
            + "changed is counted the same, without one")
    void watchCapped() {
        state("watch", NOW.minus(Duration.ofDays(40)));
        Map<String, Object> a = service.activity(TENANT, 7, ZoneOffset.UTC);
        Map<String, Object> b = map(a.get("beforeSwitchingOn"));
        assertThat(b).containsEntry("capped", true)
                .containsEntry("countedFrom", NOW.minus(Duration.ofDays(30)).toString());
        assertThat((List<String>) a.get("notes")).containsExactly(IntentActivityService.NOTE_WATCH_CAPPED);
        verify(ledger).intentActivity(eq(TENANT), eq(LocalDateTime.ofInstant(NOW.minus(Duration.ofDays(30)),
                GATEWAY)), any());

        state("watch", null);
        Map<String, Object> starting = service.activity(TENANT, 7, ZoneOffset.UTC);
        assertThat(map(starting.get("beforeSwitchingOn"))).containsEntry("since", null).containsEntry("capped", true);
        assertThat((List<String>) starting.get("notes")).isEmpty();
    }

    @Test
    @DisplayName("not in Watch only: no summary, and the records are read once")
    void notWatching() {
        state("off", NOW.minus(Duration.ofDays(1)));
        Map<String, Object> a = service.activity(TENANT, 7, ZoneOffset.UTC);
        assertThat(a.get("beforeSwitchingOn")).isNull();
        assertThat(a.get("state")).isEqualTo("off");
        verify(ledger, times(1)).intentActivity(anyString(), any(), any());
        verify(ledger, times(1)).intentRuleFires(anyString(), any(), any(), anyString());
    }

    @Test
    @DisplayName("rows of another shape count for nothing and never fail the answer; with no rules listed, rule counts "
            + "aren't read")
    void oddRows() {
        Object[] noCounts = row("day", slot(LocalDateTime.of(2026, 12, 13, 10, 0)), "ON", null, null, null, null);
        Arrays.fill(noCounts, 7, 18, "x");
        when(ledger.intentActivity(anyString(), any(), any())).thenReturn(List.of(
                row("somewhere", null, "ON", "a", null, null, null, 5, 5),
                row("agent", null, "MAYBE", "a", null, null, null, 5, 5),
                row("day", null, "ON", null, null, null, null, 4, 4),
                noCounts));
        when(rules.listedRows(eq(TENANT), any())).thenReturn(List.of());
        Map<String, Object> a = service.activity(TENANT, 7, ZoneOffset.UTC);
        assertThat(map(map(a.get("totals")).get("on"))).containsEntry("checked", 4L);
        assertThat(list(map(a.get("agents")).get("top"))).isEmpty();
        assertThat(list(a.get("days"))).allSatisfy(d -> assertThat(d.get("checked")).isEqualTo(0L));
        verify(ledger, never()).intentRuleFires(anyString(), any(), any(), anyString());
    }
}
