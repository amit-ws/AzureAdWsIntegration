package com.ws.wsAgenticSecurityGateway.intent.golden;

import com.ws.wsAgenticSecurityGateway.intent.entity.IntentTaskEntity;
import com.ws.wsAgenticSecurityGateway.intent.golden.FinanceGoldenNetTest.Ids;
import com.ws.wsAgenticSecurityGateway.intent.golden.FinanceGoldenNetTest.Outcome;
import com.ws.wsAgenticSecurityGateway.intent.golden.FinanceGoldenNetTest.Scenario;
import com.ws.wsAgenticSecurityGateway.intent.golden.FinanceGoldenNetTest.World;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldCard;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldOutcome;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentRules;
import com.ws.wsAgenticSecurityGateway.intent.model.WouldHave;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The finance golden net in Watch only (engine plan M0b, step 7). Watch only reads the person's request and works out
 * what On would have done, but the decision that counts is Off's: so every finance scenario run in Watch only must
 * decide, send and refuse exactly what the golden file's Off run does, line for line, make no card and stop no request,
 * while every decision carries On's answer beside it. Where a Watch only step was decided on the same facts as the On
 * run's step, that answer is On's own.
 */
class FinanceGoldenNetWatchTest {

    /** By scenario: the run in each state. */
    private static final Map<String, Map<IntentMode, World>> RUNS = new LinkedHashMap<>();

    @BeforeAll
    static void runAll() {
        for (Scenario s : FinanceGoldenNetTest.scenarios()) {
            Map<IntentMode, World> byMode = new LinkedHashMap<>();
            for (IntentMode m : IntentMode.values()) {
                World w = new World(s, m);
                w.run();
                byMode.put(m, w);
            }
            RUNS.put(s.id(), byMode);
        }
    }

    private static World run(String scenario, IntentMode mode) {
        return RUNS.get(scenario).get(mode);
    }

    /** One scenario's lines as the golden file writes an Off run (decisions and sends, never facts). */
    private static String enforcedLines(Scenario s, World w) {
        StringBuilder out = new StringBuilder();
        Ids ids = new Ids(null);
        for (int i = 0; i < s.steps().size(); i++) {
            FinanceGoldenNetTest.render(out, String.valueOf(i + 1), s.steps().get(i), w, ids, false);
        }
        return out.toString();
    }

    @Test
    @DisplayName("every scenario in Watch only decides, sends and refuses exactly what Off does, line for line")
    void enforcesExactlyOff() {
        for (Scenario s : FinanceGoldenNetTest.scenarios()) {
            World off = run(s.id(), IntentMode.OFF);
            World watch = run(s.id(), IntentMode.WATCH);
            assertThat(enforcedLines(s, watch)).as(s.id()).isEqualTo(enforcedLines(s, off));
            assertThat(watch.sent).as("%s: the same calls reach the servers, as often", s.id()).isEqualTo(off.sent);
            assertThat(watch.holds().created).as("%s: Watch only makes no card", s.id()).isEmpty();
            assertThat(watch.answers).as("%s: nothing waits for the person", s.id()).isEmpty();
            assertThat(off.watched).as("%s: Off records no would-have answer", s.id()).isEmpty();
        }
    }

    @Test
    @DisplayName("Watch only captures the request, marked so the person sees Off's screens, and never stops it on its "
            + "own; only the person's own Stop stops it (engine plan M1)")
    void capturesButNeverStops() {
        for (Scenario s : FinanceGoldenNetTest.scenarios()) {
            World watch = run(s.id(), IntentMode.WATCH);
            if (s.spec() == null) {
                assertThat(watch.taskRows).as(s.id()).isEmpty();
                continue;
            }
            boolean personStops = s.steps().stream().anyMatch(st -> st instanceof FinanceGoldenNetTest.StopRequest);
            assertThat(watch.taskRows.values()).as(s.id()).singleElement().satisfies(t -> {
                assertThat(t.isWatchOnly()).as("%s: marked Watch only", s.id()).isTrue();
                assertThat(t.getCaptureMode()).isEqualTo("WATCH");
                if (personStops) {
                    assertThat(t.getStatus()).as("%s: stopped by the person", s.id()).isEqualTo("STOPPED");
                    assertThat(t.getStatusReason()).isEqualTo(
                            com.ws.wsAgenticSecurityGateway.intent.service.TaskStore.STOP_PERSON);
                } else {
                    assertThat(t.getStatus()).as("%s: never stopped, not even by a loop", s.id()).isEqualTo("ACTIVE");
                }
            });
        }
        assertThat(run("6-loop", IntentMode.ON).taskRows.values()).extracting(IntentTaskEntity::getStatus)
                .as("On stops the looping request").containsExactly("STOPPED");
    }

    @Test
    @DisplayName("every decision in Watch only carries On's answer and the time Watch added")
    void everyDecisionHasAWouldHave() {
        int checked = 0;
        for (Scenario s : FinanceGoldenNetTest.scenarios()) {
            World watch = run(s.id(), IntentMode.WATCH);
            for (Map.Entry<String, List<Outcome>> e : watch.outcomes.entrySet()) {
                for (Outcome o : e.getValue()) {
                    if (o.decision() == null) {
                        continue;
                    }
                    List<WouldHave> would = watch.watched.get(o.path() + "#" + o.repeat());
                    assertThat(would).as("%s %s#%d", s.id(), o.path(), o.repeat()).hasSize(1);
                    WouldHave w = would.get(0);
                    assertThat(w.decision()).as("%s %s#%d", s.id(), o.path(), o.repeat())
                            .isIn("ALLOW", "DENY", "REQUIRE_APPROVAL");
                    assertThat(w.decidedBy()).isNotBlank();
                    assertThat(w.durationMicros()).as("the time Watch added").isNotNull().isNotNegative();
                    checked++;
                }
            }
        }
        assertThat(checked).as("decisions checked").isGreaterThan(100);
    }

    @Test
    @DisplayName("where a Watch only step had the same facts as the On run's step, its would-have answer is On's own")
    void sameFactsSameAnswerAsOn() {
        int compared = 0;
        for (Scenario s : FinanceGoldenNetTest.scenarios()) {
            World on = run(s.id(), IntentMode.ON);
            World watch = run(s.id(), IntentMode.WATCH);
            for (Map.Entry<String, List<Outcome>> e : watch.outcomes.entrySet()) {
                List<Outcome> onSide = on.outcomes.getOrDefault(e.getKey(), List.of());
                for (Outcome w : e.getValue()) {
                    Outcome o = onSide.stream().filter(x -> x.repeat() == w.repeat() && !x.approvedRun())
                            .findFirst().orElse(null);
                    if (o == null || w.facts() == null || !Objects.equals(sansTaskId(o.facts()), sansTaskId(w.facts()))) {
                        continue;
                    }
                    WouldHave would = watch.watched.get(w.path() + "#" + w.repeat()).get(0);
                    String at = s.id() + " " + w.path() + "#" + w.repeat();
                    if (WouldHave.ONCE_ONLY_CHECK.equals(would.decidedBy())) {
                        continue; // an earlier answer about a call: On had cards here that Watch only never makes
                    }
                    assertThat(would.decision()).as(at).isEqualTo(o.decision());
                    assertThat(would.decidedBy()).as(at).isEqualTo(o.decidedBy());
                    if (o.holdResult() == HoldOutcome.Result.HELD) {
                        assertThat(would.hold()).as(at).isEqualTo("HELD");
                        assertThat(would.card()).as(at).isEqualTo(o.newHolds().get(0).card().name());
                    }
                    compared++;
                }
            }
        }
        assertThat(compared).as("steps compared with On").isGreaterThan(40);
    }

    @Test
    @DisplayName("what On would have stopped is recorded, while the step still runs: loop, send not asked, a hold, "
            + "an unreviewed skill, an address through an unreviewed tool, a fourth company the person didn't name, "
            + "an order in a request that couldn't be read")
    void whatOnWouldHaveStopped() {
        World loop = run("6-loop", IntentMode.WATCH);
        assertThat(loop.sent.get("1.1.1#7")).as("the seventh copy is still sent, as in Off").hasSize(1);
        assertThat(would(loop, "1.1.1#5").decision()).isEqualTo("ALLOW");
        WouldHave sixth = would(loop, "1.1.1#6");
        assertThat(sixth.decision()).isEqualTo("DENY");
        assertThat(sixth.decidedBy()).isEqualTo(IntentRules.LOOP);
        // On stopped the request at the sixth copy; Watch only never stops it, so the seventh is a loop again.
        assertThat(would(loop, "1.1.1#7").decidedBy()).isEqualTo(IntentRules.LOOP);

        WouldHave planted = would(run("5-send-not-asked", IntentMode.WATCH), "1.1.2#1");
        assertThat(planted.decision()).isEqualTo("DENY");
        assertThat(planted.decidedBy()).isEqualTo(IntentRules.SEND_NOT_ASKED);
        assertThat(run("5-send-not-asked", IntentMode.WATCH).sent.get("1.1.2#1")).hasSize(1);

        WouldHave order = would(run("3-order-after-news", IntentMode.WATCH), firstOrder("3-order-after-news"));
        assertThat(order.decision()).isEqualTo("REQUIRE_APPROVAL");
        assertThat(order.decidedBy()).contains(IntentRules.CHANGE_IN_READ_ONLY);
        assertThat(order.hold()).isEqualTo("HELD");
        assertThat(order.card()).isEqualTo(HoldCard.CHANGE_IN_RESEARCH.name());

        // Engine plan M1: a skill nobody reviewed would have been refused as a hand-over, and a planted forward
        // through a tool nobody reviewed would have waited for the person to type its address again (build order step
        // 87); both still run.
        World unreviewedSkill = run("rule-unreviewed-skill", IntentMode.WATCH);
        WouldHave skill = would(unreviewedSkill, "1.1#1");
        assertThat(skill.decision()).isEqualTo("DENY");
        assertThat(skill.decidedBy()).isEqualTo(IntentRules.HANDOVER);
        assertThat(skill.hold()).isNull();
        assertThat(skill.card()).isNull();
        assertThat(unreviewedSkill.sent.get("1.1#1")).as("still sent, as in Off").hasSize(1);

        World forward = run("rule-unreviewed-tool-address", IntentMode.WATCH);
        WouldHave address = would(forward, "1.1#1");
        assertThat(address.decision()).isEqualTo("REQUIRE_APPROVAL");
        assertThat(address.decidedBy()).contains(IntentRules.UNLABELLED);
        assertThat(address.card()).isEqualTo(HoldCard.UNLABELLED.name());
        assertThat(forward.sent.get("1.1#1")).as("still sent, as in Off").hasSize(1);

        // Build order step 69: each company an open request didn't name would have been offered to the person to add,
        // on the request's card, and the eleventh, past the most a request may ask to add, refused: Watch only counts
        // the values it would have asked about, as On counts its cards. All still run.
        World open = run("d3-open-request", IntentMode.WATCH);
        WouldHave tenth = would(open, "1.1.11#1");
        assertThat(tenth.decision()).as("the tenth company the person didn't name").isEqualTo("REQUIRE_APPROVAL");
        assertThat(tenth.decidedBy()).isEqualTo(IntentRules.ADD_OFFERED);
        assertThat(tenth.hold()).isEqualTo("ADD_ASKED");
        assertThat(tenth.card()).isEqualTo("ADD");
        assertThat(open.sent.get("1.1.11#1")).as("still sent, as in Off").hasSize(1);
        WouldHave eleventh = would(open, "1.1.12#1");
        assertThat(eleventh.decision()).isEqualTo("DENY");
        assertThat(eleventh.decidedBy()).isEqualTo(IntentRules.OFF_TASK);
        assertThat(eleventh.hold()).isNull();
        assertThat(open.sent.get("1.1.12#1")).as("still sent, as in Off").hasSize(1);
        // A later look-up of the same companies would have waited on the same card, as in On.
        World peers = run("9-add-peers", IntentMode.WATCH);
        assertThat(would(peers, "1.1.1#1").hold()).isEqualTo("ADD_ASKED");
        WouldHave again = would(peers, "1.1.2#1");
        assertThat(again.decision()).isEqualTo("REQUIRE_APPROVAL");
        assertThat(again.decidedBy()).isEqualTo(IntentRules.ADD_OFFERED);
        assertThat(again.hold()).as("waits on the card it would have made").isEqualTo("ADD_WAITING");
        assertThat(again.card()).isEqualTo("ADD");
        assertThat(run("9-add-peers", IntentMode.ON).outcomes.get("1.1.2")).extracting(o -> o.hold().result())
                .as("On's own answer").containsExactly(HoldOutcome.Result.ADD_WAITING);
        // Engine plan M1: an order in a request that couldn't be read would have been refused, with no card; it still
        // runs.
        // Engine plan M1: after the person's own Stop, the next step would have been refused as outside any current
        // request; it still runs.
        World stopped = run("6-stop-request", IntentMode.WATCH);
        WouldHave afterStop = would(stopped, "3#1");
        assertThat(afterStop.decision()).isEqualTo("DENY");
        assertThat(afterStop.decidedBy()).isEqualTo(IntentRules.NO_VALID_TASK);
        assertThat(stopped.sent.get("3#1")).as("still sent, as in Off").hasSize(1);
        World unread = run("7-fallback-order", IntentMode.WATCH);
        WouldHave change = would(unread, "1.1#1");
        assertThat(change.decision()).isEqualTo("DENY");
        assertThat(change.decidedBy()).isEqualTo(IntentRules.OFF_TASK);
        assertThat(change.hold()).isNull();
        assertThat(unread.sent.get("1.1#1")).as("still sent, as in Off").hasSize(1);
    }

    /** The facts without the request's id: each run makes its own request, so only the id differs between them. */
    private static Map<String, Object> sansTaskId(Map<String, Object> facts) {
        if (facts == null) {
            return null;
        }
        Map<String, Object> out = new LinkedHashMap<>(facts);
        out.remove("intentTaskId");
        out.computeIfPresent("intentReason", (k, v) -> String.valueOf(v).replaceAll(
                "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", "<id>"));
        return out;
    }

    private static WouldHave would(World w, String at) {
        List<WouldHave> found = w.watched.get(at);
        assertThat(found).as("%s %s", w.scenario.id(), at).isNotNull().hasSize(1);
        return found.get(0);
    }

    /** The path of the scenario's first broker order, as "path#1". */
    private static String firstOrder(String scenario) {
        World w = run(scenario, IntentMode.WATCH);
        return w.outcomes.values().stream().flatMap(List::stream)
                .filter(o -> o.sentCalls().stream().anyMatch(c -> c.contains("\"side\"")))
                .map(o -> o.path() + "#" + o.repeat()).findFirst()
                .orElseThrow(() -> new AssertionError("no order in " + scenario));
    }
}
