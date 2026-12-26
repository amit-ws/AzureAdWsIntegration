package com.ws.wsAgenticSecurityGateway.intent.contract;

import com.ws.wsAgenticSecurityGateway.intent.contract.IntentFactContract.Change;
import com.ws.wsAgenticSecurityGateway.intent.contract.IntentFactContract.Contract;
import com.ws.wsAgenticSecurityGateway.intent.contract.IntentFactContract.Fact;
import com.ws.wsAgenticSecurityGateway.intent.model.Clause;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentFacts;
import com.ws.wsAgenticSecurityGateway.intent.wording.ReasonCode;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentRules;
import com.ws.wsAgenticSecurityGateway.intent.model.SealOutcome;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskCheck;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskMode;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolEffect;
import com.ws.wsAgenticSecurityGateway.intent.model.WordsOutcome;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * The fact names are a contract (engine plan M0): rules, admins' own policies, holds, the step list, the dashboards
 * and the demo scripts read them, and a policy on a renamed fact quietly stops matching. So the code must match the
 * newest contract version, released versions are frozen, and every change is declared in a new version.
 *
 * <p>To change a fact: add {@code intent-facts-v<N+1>.json} with the change declared ({@code ADDED}, {@code RENAMED},
 * {@code DEPRECATED}, {@code REMOVED}, or one per property changed: {@code RETYPED}, {@code VALUES_CHANGED},
 * {@code PRESENCE_CHANGED}, {@code FORMAT_CHANGED}, {@code MAX_LENGTH_CHANGED}, {@code SENTINELS_CHANGED},
 * {@code RULE_CHANGED}; a fact ADDED or RENAMED in it says {@code since} N+1), run this test, and pin the new file with
 * the value it prints. Renaming only the Java constant that holds a fact needs no new version when the old constant is
 * gone from the code and the newest file lists the new one for no other fact: update the fact's {@code constant} in
 * the newest file, which leaves its pin as it was, provided the new constant writes what the old one wrote (this test
 * can't see that; the golden net checks the values).
 */
class IntentFactContractTest {

    /**
     * Released versions, frozen: each file's pin (a fingerprint of its meaning; readers, constants and notes don't
     * count).
     */
    static final Map<Integer, String> RELEASED = Map.ofEntries(
            Map.entry(1, "6973ccfc093eee5a737d85626a2c04abbd7976e575b9dd844867d53052f307f5"),
            Map.entry(2, "a9d3c9d1df4fe7461def5bdce6c4114e008cea182529f7cb674bbe2fd2efb7ad"),
            Map.entry(3, "c60205a0903e7e73ae4b9d4893b3bbc094f563e46e769a3723e817680279e1c7"),
            Map.entry(4, "6e3550c02f23e3009df448e7f9f593ba56c1af81b9315204e297ab3de790ab79"),
            Map.entry(5, "94eae159ee14c6a18c527be110dd4ec948d4c78cc83a3492e5ee6ec803d4b619"),
            Map.entry(6, "c8a8145304378132b02ea5a247d61d655e7bf7b38377fa4cbcc2bc488adbbf4a"),
            Map.entry(7, "e6912d80beabe86d775ba7214fbcfc5f2dc3e29fbbadfbeeb11c75cc6430cf58"),
            Map.entry(8, "b22f02316bd91b021b98ad8f2ff0125b0b9ae2f39961a70d2fb90edf2a9da78f"),
            Map.entry(9, "1a398a55bb42337b6f51ea2699e9988cead94f87393e6fc274e0146087768f4e"),
            Map.entry(10, "4d95bc20de9742cff116e752c13afa6fa2f97d88c0288b3eabaee91ca7149edc"),
            Map.entry(11, "1a1446be4873d359ce042937a992975969e3dd20d80d85f67a69f10976a51b4c"),
            Map.entry(12, "98ac008932434df02160d114425c1b14a6e620a972a3d01e7df55034071850af"),
            Map.entry(13, "ad3a7bf1501343ff53cca28d49f6f28b5f8d3c2b0baa7b885331f795c1dd9ca6"),
            Map.entry(14, "c7e5c76419f6c54febd83b4cedf66b09ae435e9ed17a0840c08adbd7b227ac48"),
            Map.entry(15, "4ced5583fc145f3ecf16549aedbe47e1c00effbd60606bbfde974769bd2d581a"),
            Map.entry(16, "15e2a5871d002b8b1e85b85612fa152105cf5d0704009d8b568a17fb4a73b1d3"),
            Map.entry(17, "fa3dfcfc7767a7e854629092baccf9b7c2edc2ed0f82ea12d1394e73ef8835f3"),
            Map.entry(18, "fcc5e34f3a335decff044b9bfd10b899b998837b0680972f66dbf35b7fc646a5"),
            Map.entry(19, "6c72b341fcd778e4c69a41a3498464b42a55cd51d27fe15d171606cfbe40abef"),
            Map.entry(20, "672c1b278b1398acd5ee9abfd56e1b91631010000a2bdf76b7196507bf8e8148"),
            Map.entry(21, "de265ad4939f3e27e7c8ee76109b37243abbe27574a2f85a2f3077e425a7b4eb"),
            Map.entry(22, "9371048967782231f8c025032184924d049b570891b3be2a13c486b94fac4b54"),
            Map.entry(23, "e2f71d64255bf0a96d27d26d67107436927adb34f618776cf4825ce204504e13"),
            Map.entry(24, "838fddf1af39d2743f2ecf6b911c1bd14128c3ce197ed2ef2b176451f000cfc8"),
            Map.entry(25, "df72f52df98fb91cf709eacbd90439d590304188b9636ad0e6c94aec046e5173"),
            Map.entry(26, "ee9198c27c2f3969487018ba8329e34c88e4d338397d1b8a01f9c7cbcf7d33d7"),
            Map.entry(27, "f5927b141638a371fbf6dc56df8bf54f2471636b97e70d7eea9b63fa9c8969b0"),
            Map.entry(28, "013e3c7539f9d21a9af4414339e74bdb10b70c866d93b1905976cab8db85d06b"),
            Map.entry(29, "6cebc44fda09c11620d4417fec88ebec110373f302e3e32cf22a1bcfc7e6c2b4"));

    @Test
    @DisplayName("the code matches the newest version; released versions are unchanged; each version explains itself")
    void contractHolds() {
        List<String> problems = IntentFactContract.problems(IntentFactContract.codeFacts(),
                IntentFactContract.loadAll(), RELEASED);
        assertThat(problems).as(String.join("\n", problems)).isEmpty();
    }

    @Test
    @DisplayName("v1 is today's set: 27 facts, 16 yes/no, 4 whole numbers, 7 text")
    void versionOne() {
        Contract v1 = IntentFactContract.loadAll().get(0);
        assertThat(v1.version()).isEqualTo(1);
        assertThat(v1.facts()).hasSize(27);
        assertThat(v1.facts().stream().filter(f -> f.type().equals("BOOLEAN"))).hasSize(16);
        assertThat(v1.facts().stream().filter(f -> f.type().equals("INTEGER"))).hasSize(4);
        assertThat(v1.facts().stream().filter(f -> f.type().equals("STRING"))).hasSize(7);
        assertThat(v1.facts().stream().filter(f -> f.presence().equals("ALWAYS"))).hasSize(7);
        assertThat(v1.facts().stream().filter(f -> f.presence().equals("VALID_TASK"))).hasSize(19);
    }

    @Test
    @DisplayName("every built-in rule reads a yes/no fact, and the contract names the rule for each")
    void rules() {
        List<String> problems = IntentFactContract.ruleProblems(IntentFactContract.newest(), IntentRules.ALL);
        assertThat(problems).as(String.join("\n", problems)).isEmpty();
    }

    @Test
    @DisplayName("each text fact lists exactly what its writer can write")
    void values() {
        List<String> problems = IntentFactContract.valueProblems(IntentFactContract.newest(), writable());
        assertThat(problems).as(String.join("\n", problems)).isEmpty();
    }

    @Test
    @DisplayName("the reason's fixed 'on task' word and its length limit are the ones the code writes")
    void onTaskSentinel() {
        Contract newest = IntentFactContract.newest();
        Fact reason = newest.fact(IntentFacts.REASON);
        String file = IntentFactContract.file(newest.version());
        String next = IntentFactContract.file(newest.version() + 1);
        assertThat(reason.sentinels()).as("The code writes '%s' (IntentFacts.Values.ON_TASK) as the reason's 'on task' "
                + "word, but %s lists %s as its fixed words: put the new word in %s, declared SENTINELS_CHANGED for %s",
                IntentFacts.Values.ON_TASK, file, reason.sentinels(), next, IntentFacts.REASON)
                .containsExactly(IntentFacts.Values.ON_TASK);
        assertThat(reason.maxLength()).as("The code writes a reason of at most %s characters (IntentFacts.Values"
                + ".MAX_REASON), but %s says %s: put the new limit in %s, declared MAX_LENGTH_CHANGED for %s",
                IntentFacts.Values.MAX_REASON, file, reason.maxLength(), next, IntentFacts.REASON)
                .isEqualTo(IntentFacts.Values.MAX_REASON);
    }

    /** What the gateway's facts writer can put in each text fact: the enum, plus its own value for odd cases. */
    static Map<String, Collection<String>> writable() {
        Map<String, Collection<String>> out = new LinkedHashMap<>();
        out.put(IntentFacts.TASK_STATUS, names(TaskCheck.Result.values(), IntentFacts.Values.STATUS_ERROR));
        out.put(IntentFacts.WORDS_OUTCOME, names(WordsOutcome.Outcome.values(), IntentFacts.Values.UNKNOWN));
        out.put(IntentFacts.SEAL_OUTCOME, names(SealOutcome.Outcome.values(), IntentFacts.Values.UNKNOWN));
        out.put(IntentFacts.TASK_MODE, names(TaskMode.values(), IntentFacts.Values.UNKNOWN));
        out.put(IntentFacts.EFFECT, names(ToolEffect.values(), IntentFacts.Values.UNKNOWN));
        out.put(IntentFacts.REASON_CODE, ReasonCode.factCodes().stream().map(Enum::name).toList());
        out.put(IntentFacts.STEP_MOOD, Arrays.stream(Clause.Mood.values()).map(Enum::name).toList());
        return out;
    }

    private static List<String> names(Enum<?>[] values, String extra) {
        List<String> out = new ArrayList<>(Arrays.stream(values).map(Enum::name).toList());
        out.add(extra);
        return out;
    }

    // ── The checker itself ───────────────────────────────────────────────────────────────────────────────

    @Nested
    @DisplayName("the checker catches")
    class Checker {

        private final Contract v1 = IntentFactContract.loadAll().get(0);
        private final Map<Integer, String> pins = Map.of(1, IntentFactContract.pin(v1));

        /**
         * The code as v1 knew it (each v1 fact's constant holding its name): the cases change it from there, so facts
         * added to the code in later versions don't enter the checker's own cases.
         */
        private Map<String, String> v1Code() {
            Map<String, String> code = new LinkedHashMap<>();
            v1.facts().forEach(f -> code.put(f.constant(), f.name()));
            return code;
        }

        private Map<String, String> codeWith(String constant, String name) {
            Map<String, String> code = new LinkedHashMap<>(v1Code());
            code.put(constant, name);
            return code;
        }

        private Contract v2(List<Fact> facts, List<Change> changes, List<String> retired) {
            return new Contract("intent-facts", 2, 1, null, null, "intent", changes, retired, facts);
        }

        private List<Fact> renamedFacts(String from, String to) {
            return v1.facts().stream().map(f -> f.name().equals(from) ? f.renamed(to) : f).toList();
        }

        /** v1's facts with one renamed in v2, where its new name first appears: it says since 2. */
        private List<Fact> renamedInV2(String from, String to) {
            return v1.facts().stream().map(f -> !f.name().equals(from) ? f : new Fact(to, f.constant(), f.type(),
                    f.presence(), f.format(), f.maxLength(), f.values(), f.sentinels(), f.rule(), 2, f.readers()))
                    .toList();
        }

        @Test
        @DisplayName("a fact renamed in code with no new version, naming both names")
        void unversionedRename() {
            List<String> problems = IntentFactContract.problems(codeWith("OFF_TASK", "intentOutOfScope"),
                    List.of(v1), pins);
            assertThat(problems).singleElement().asString()
                    .contains("intentOutOfScope").contains("intentOffTask").contains("intent-facts-v2.json");
        }

        @Test
        @DisplayName("a released version edited in place to match")
        void editedInPlace() {
            Contract edited = v1.withFacts(renamedFacts("intentOffTask", "intentOutOfScope"));
            List<String> problems = IntentFactContract.problems(codeWith("OFF_TASK", "intentOutOfScope"),
                    List.of(edited), pins);
            assertThat(problems).singleElement().asString().contains("changed after it was released");
        }

        @Test
        @DisplayName("nothing, when v2 declares the rename, retires the old name and is pinned")
        void declaredRename() {
            Contract v2 = v2(renamedInV2("intentOffTask", "intentOutOfScope"),
                    List.of(new Change("RENAMED", null, "intentOffTask", "intentOutOfScope", null)),
                    List.of("intentOffTask"));
            Map<Integer, String> both = Map.of(1, pins.get(1), 2, IntentFactContract.pin(v2));
            assertThat(IntentFactContract.problems(codeWith("OFF_TASK", "intentOutOfScope"), List.of(v1, v2), both))
                    .isEmpty();
        }

        @Test
        @DisplayName("a new version not pinned yet, with the pin to use")
        void unpinned() {
            Contract v2 = v2(renamedInV2("intentOffTask", "intentOutOfScope"),
                    List.of(new Change("RENAMED", null, "intentOffTask", "intentOutOfScope", null)),
                    List.of("intentOffTask"));
            assertThat(IntentFactContract.problems(codeWith("OFF_TASK", "intentOutOfScope"), List.of(v1, v2), pins))
                    .singleElement().asString().contains("isn't released yet").contains(IntentFactContract.pin(v2));
        }

        @Test
        @DisplayName("a rename that isn't declared, or that forgets to retire the old name")
        void undeclared() {
            Contract silent = v2(renamedInV2("intentOffTask", "intentOutOfScope"), List.of(), List.of());
            List<String> problems = IntentFactContract.problems(codeWith("OFF_TASK", "intentOutOfScope"),
                    List.of(v1, silent), Map.of(1, pins.get(1), 2, IntentFactContract.pin(silent)));
            assertThat(problems).anySatisfy(p -> assertThat(p).contains("intentOutOfScope is new but no change"))
                    .anySatisfy(p -> assertThat(p).contains("intentOffTask disappeared"));
            Contract unretired = v2(renamedInV2("intentOffTask", "intentOutOfScope"),
                    List.of(new Change("RENAMED", null, "intentOffTask", "intentOutOfScope", null)), List.of());
            assertThat(IntentFactContract.explained(v1, unretired))
                    .singleElement().asString().contains("must be listed as retired");
        }

        @Test
        @DisplayName("a RENAMED whose new name keeps the old since: it must say the version it first appears in")
        void renameKeepsTheOldSince() {
            Contract v2 = v2(renamedFacts("intentOffTask", "intentOutOfScope"),
                    List.of(new Change("RENAMED", null, "intentOffTask", "intentOutOfScope", null)),
                    List.of("intentOffTask"));
            assertThat(IntentFactContract.explained(v1, v2)).containsExactly("intent-facts-v2.json: RENAMED "
                    + "intentOffTask → intentOutOfScope must say since 2, the version its new name first appears in");
        }

        @Test
        @DisplayName("a change with no kind, or an empty one: a problem line, not an exception")
        void changeWithNoKind() {
            List<Change> changes = new ArrayList<>();
            changes.add(new Change(null, "intentReason", null, null, null));
            changes.add(null);
            Contract v2 = v2(v1.facts(), changes, List.of());
            Map<Integer, String> both = Map.of(1, pins.get(1), 2, IntentFactContract.pin(v2));
            String kinds = "; the kinds are " + new TreeSet<>(IntentFactContract.CHANGE_KINDS);
            assertThat(IntentFactContract.problems(v1Code(), List.of(v1, v2), both))
                    .containsExactly("intent-facts-v2.json: a change has no \"kind\"" + kinds,
                            "intent-facts-v2.json: a change is empty" + kinds);
        }

        @Test
        @DisplayName("a change that gives a field its kind doesn't take, which the pin would freeze")
        void fieldsAKindDoesNotTake() {
            Fact was = v1.fact("intentReason");
            Fact longer = new Fact(was.name(), was.constant(), was.type(), was.presence(), was.format(), 300,
                    was.values(), was.sentinels(), was.rule(), was.since(), was.readers());
            Contract fromTo = v2(replaced(longer), List.of(new Change("MAX_LENGTH_CHANGED", was.name(), "200",
                    "anything", null)), List.of());
            assertThat(IntentFactContract.explained(v1, fromTo)).containsExactly(
                    "intent-facts-v2.json: the MAX_LENGTH_CHANGED change gives \"from\" (200), which "
                            + "MAX_LENGTH_CHANGED doesn't take: it gives only [name]",
                    "intent-facts-v2.json: the MAX_LENGTH_CHANGED change gives \"to\" (anything), which "
                            + "MAX_LENGTH_CHANGED doesn't take: it gives only [name]");
            assertThat(IntentFactContract.explained(v1, v2(replaced(longer),
                    List.of(change("MAX_LENGTH_CHANGED", was.name())), List.of()))).isEmpty();
            Contract renameWithName = v2(renamedInV2("intentOffTask", "intentOutOfScope"), List.of(new Change(
                    "RENAMED", "intentOffTask", "intentOffTask", "intentOutOfScope", null)), List.of("intentOffTask"));
            assertThat(IntentFactContract.explained(v1, renameWithName)).containsExactly("intent-facts-v2.json: the "
                    + "RENAMED change gives \"name\" (intentOffTask), which RENAMED doesn't take: it gives only "
                    + "[from, to]");
            List<Fact> added = new ArrayList<>(v1.facts());
            added.add(new Fact("intentReasonCode", "REASON_CODE", "STRING", "ALWAYS", null, null, null, null, null, 2,
                    null));
            assertThat(IntentFactContract.explained(v1, v2(added, List.of(new Change("ADDED", "intentReasonCode",
                    null, null, "intentReason")), List.of()))).containsExactly("intent-facts-v2.json: the ADDED "
                    + "change gives \"replacedBy\" (intentReason), which ADDED doesn't take: it gives only [name]");
        }

        @Test
        @DisplayName("a retired name coming back")
        void retiredReturns() {
            List<Fact> facts = new ArrayList<>(renamedFacts("intentOffTask", "intentOutOfScope"));
            facts.add(v1.fact("intentOffTask").renamed("intentOffTask"));
            Contract v2 = v2(facts, List.of(new Change("RENAMED", null, "intentOffTask", "intentOutOfScope", null)),
                    List.of("intentOffTask"));
            assertThat(IntentFactContract.shape(v2)).anySatisfy(p -> assertThat(p).contains("may never come back"));
        }

        @Test
        @DisplayName("a fact retyped without saying so")
        void silentRetype() {
            List<Fact> facts = v1.facts().stream().map(f -> !f.name().equals("intentLoopCount") ? f
                    : new Fact(f.name(), f.constant(), "STRING", f.presence(), null, null, null, null, null,
                    f.since(), f.readers())).toList();
            assertThat(IntentFactContract.explained(v1, v2(facts, List.of(), List.of()))).containsExactly(
                    "intent-facts-v2.json: intentLoopCount changed \"type\" but no change says so: declare RETYPED");
        }

        private List<Fact> replaced(Fact with) {
            return v1.facts().stream().map(f -> f.name().equals(with.name()) ? with : f).toList();
        }

        @Test
        @DisplayName("a RETYPED that keeps the type and changes something else")
        void retypeKeepsTheType() {
            Fact was = v1.fact("intentLoopCount");
            Fact now = new Fact(was.name(), was.constant(), was.type(), "ALWAYS", null, null, null, null, null,
                    was.since(), was.readers());
            List<String> problems = IntentFactContract.explained(v1,
                    v2(replaced(now), List.of(new Change("RETYPED", "intentLoopCount", null, null, null)), List.of()));
            assertThat(problems).containsExactlyInAnyOrder(
                    "intent-facts-v2.json: RETYPED intentLoopCount declares \"type\" changed, but it is the same in "
                            + "both versions",
                    "intent-facts-v2.json: intentLoopCount changed \"presence\" but no change says so: declare "
                            + "PRESENCE_CHANGED");
        }

        @Test
        @DisplayName("a VALUES_CHANGED on a fact with no values, that changes its length")
        void valuesChangedChangesTheLength() {
            Fact was = v1.fact("intentReason");
            Fact now = new Fact(was.name(), was.constant(), was.type(), was.presence(), was.format(), 500,
                    was.values(), was.sentinels(), was.rule(), was.since(), was.readers());
            List<String> problems = IntentFactContract.explained(v1, v2(replaced(now),
                    List.of(new Change("VALUES_CHANGED", "intentReason", null, null, null)), List.of()));
            assertThat(problems).containsExactlyInAnyOrder(
                    "intent-facts-v2.json: VALUES_CHANGED intentReason declares \"values\" changed, but it is the "
                            + "same in both versions",
                    "intent-facts-v2.json: intentReason changed \"maxLength\" but no change says so: declare "
                            + "MAX_LENGTH_CHANGED");
        }

        /** v1's fact with one property changed, the way a new version might change it. */
        private Fact withChanged(String property) {
            Fact id = v1.fact("intentTaskId");
            Fact reason = v1.fact("intentReason");
            Fact broken = v1.fact("intentLabelBroken");
            return switch (property) {
                case "presence" -> new Fact(id.name(), id.constant(), id.type(), "VALID_TASK", id.format(),
                        id.maxLength(), id.values(), id.sentinels(), id.rule(), id.since(), id.readers());
                case "format" -> new Fact(id.name(), id.constant(), id.type(), id.presence(), null, id.maxLength(),
                        id.values(), id.sentinels(), id.rule(), id.since(), id.readers());
                case "maxLength" -> new Fact(reason.name(), reason.constant(), reason.type(), reason.presence(),
                        reason.format(), 300, reason.values(), reason.sentinels(), reason.rule(), reason.since(),
                        reason.readers());
                case "sentinels" -> new Fact(reason.name(), reason.constant(), reason.type(), reason.presence(),
                        reason.format(), reason.maxLength(), reason.values(), List.of("on-task"), reason.rule(),
                        reason.since(), reason.readers());
                case "rule" -> new Fact(broken.name(), broken.constant(), broken.type(), broken.presence(),
                        broken.format(), broken.maxLength(), broken.values(), broken.sentinels(),
                        "intent-label-broken", broken.since(), broken.readers());
                default -> throw new IllegalArgumentException(property);
            };
        }

        private static Change change(String kind, String name) {
            return new Change(kind, name, null, null, null);
        }

        @ParameterizedTest(name = "{0} changed as {1}")
        @CsvSource({"presence, PRESENCE_CHANGED", "format, FORMAT_CHANGED", "maxLength, MAX_LENGTH_CHANGED",
                "sentinels, SENTINELS_CHANGED", "rule, RULE_CHANGED"})
        @DisplayName("a property changed: refused undeclared, accepted declared exactly, refused declared as another")
        void propertyChange(String property, String kind) {
            Fact now = withChanged(property);
            assertThat(IntentFactContract.differences(v1.fact(now.name()), now)).containsExactly(property);
            String undeclared = "intent-facts-v2.json: " + now.name() + " changed \"" + property + "\" but no change "
                    + "says so: declare " + kind;
            assertThat(IntentFactContract.explained(v1, v2(replaced(now), List.of(), List.of())))
                    .containsExactly(undeclared);
            Contract declared = v2(replaced(now), List.of(change(kind, now.name())), List.of());
            assertThat(IntentFactContract.explained(v1, declared)).isEmpty();
            assertThat(IntentFactContract.problems(v1Code(), List.of(v1, declared),
                    Map.of(1, pins.get(1), 2, IntentFactContract.pin(declared)))).isEmpty();
            String wrong = property.equals("rule") ? "PRESENCE_CHANGED" : "RULE_CHANGED";
            String wrongKey = property.equals("rule") ? "presence" : "rule";
            assertThat(IntentFactContract.explained(v1,
                    v2(replaced(now), List.of(change(wrong, now.name())), List.of()))).containsExactlyInAnyOrder(
                    "intent-facts-v2.json: " + wrong + " " + now.name() + " declares \"" + wrongKey + "\" changed, "
                            + "but it is the same in both versions",
                    undeclared);
        }

        @Test
        @DisplayName("the reason's length limit and fixed word changed together: both declared, or refused")
        void twoPropertiesOfOneFact() {
            Fact was = v1.fact("intentReason");
            Fact now = new Fact(was.name(), was.constant(), was.type(), was.presence(), was.format(), 300,
                    was.values(), List.of("on-task"), was.rule(), was.since(), was.readers());
            Contract both = v2(replaced(now), List.of(change("MAX_LENGTH_CHANGED", now.name()),
                    change("SENTINELS_CHANGED", now.name())), List.of());
            assertThat(IntentFactContract.explained(v1, both)).isEmpty();
            assertThat(IntentFactContract.explained(v1, v2(replaced(now),
                    List.of(change("MAX_LENGTH_CHANGED", now.name())), List.of()))).containsExactly(
                    "intent-facts-v2.json: intentReason changed \"sentinels\" but no change says so: declare "
                            + "SENTINELS_CHANGED");
            assertThat(IntentFactContract.explained(v1, v2(replaced(now), List.of(change("MAX_LENGTH_CHANGED",
                    now.name()), change("SENTINELS_CHANGED", now.name()), change("MAX_LENGTH_CHANGED", now.name())),
                    List.of()))).containsExactly("intent-facts-v2.json: MAX_LENGTH_CHANGED intentReason is declared "
                    + "twice");
        }

        @Test
        @DisplayName("every property the pin covers has a change that declares it; a name changes by a rename")
        void everyPropertyIsDeclarable() {
            Set<String> pinned = new TreeSet<>(v1.fact("intentReason").parts().keySet());
            pinned.removeAll(Set.of("name", "since"));
            assertThat(new TreeSet<>(IntentFactContract.PROPERTY_CHANGES.values())).isEqualTo(pinned);
            Set<String> kinds = new TreeSet<>(IntentFactContract.PROPERTY_CHANGES.keySet());
            kinds.addAll(Set.of("ADDED", "RENAMED", "DEPRECATED", "REMOVED"));
            assertThat(new TreeSet<>(IntentFactContract.CHANGE_KINDS)).isEqualTo(kinds);
        }

        @Test
        @DisplayName("a RENAMED onto a name that is still a fact, which would take on another meaning")
        void renameOntoALiveName() {
            List<Fact> facts = v1.facts().stream().filter(f -> !f.name().equals("intentAnySend"))
                    .map(f -> f.name().equals("intentLoop") ? f.renamed("intentAnySend") : f).toList();
            Contract v2 = v2(facts, List.of(new Change("RENAMED", null, "intentLoop", "intentAnySend", null)),
                    List.of("intentLoop"));
            assertThat(IntentFactContract.shape(v2)).isEmpty();
            assertThat(IntentFactContract.explained(v1, v2)).singleElement().asString()
                    .contains("RENAMED intentLoop → intentAnySend must move to a new name")
                    .contains("intentAnySend is already a fact in intent-facts-v1.json");
        }

        @Test
        @DisplayName("nothing, when a declared retype or value change is the difference really made")
        void declaredRetypeAndValues() {
            Fact loopCount = v1.fact("intentLoopCount");
            Fact mode = v1.fact("intentTaskMode");
            List<String> modes = new ArrayList<>(mode.values());
            modes.add("SEND");
            List<Fact> facts = v1.facts().stream().map(f -> switch (f.name()) {
                case "intentLoopCount" -> new Fact(f.name(), f.constant(), "STRING", f.presence(), null, 10, null,
                        null, f.rule(), f.since(), f.readers());
                case "intentTaskMode" -> new Fact(f.name(), f.constant(), f.type(), f.presence(), f.format(),
                        f.maxLength(), modes, f.sentinels(), f.rule(), f.since(), f.readers());
                default -> f;
            }).toList();
            assertThat(IntentFactContract.explained(v1, v2(facts,
                    List.of(new Change("RETYPED", loopCount.name(), null, null, null),
                            new Change("VALUES_CHANGED", mode.name(), null, null, null)), List.of()))).isEmpty();
        }

        @Test
        @DisplayName("a constant renamed in code under the same fact name: fixed in place, no new version")
        void constantRenamed() {
            Map<String, String> code = new LinkedHashMap<>(v1Code());
            code.remove("CHANGE_IN_READ_ONLY");
            code.put("CHANGE_WHILE_READ_ONLY", "intentChangeInResearch");
            assertThat(IntentFactContract.problems(code, List.of(v1), pins)).singleElement().asString()
                    .contains("IntentFacts.CHANGE_WHILE_READ_ONLY holds 'intentChangeInResearch'")
                    .contains("update that fact's \"constant\" to CHANGE_WHILE_READ_ONLY in intent-facts-v1.json, "
                            + "provided CHANGE_WHILE_READ_ONLY writes what CHANGE_IN_READ_ONLY wrote; the golden net "
                            + "checks the values")
                    .contains("no new version is needed");
            // Following the advice: the released file, with only that constant changed, keeps its pin.
            Fact was = v1.fact("intentChangeInResearch");
            Contract fixed = v1.withFacts(replaced(new Fact(was.name(), "CHANGE_WHILE_READ_ONLY", was.type(),
                    was.presence(), was.format(), was.maxLength(), was.values(), was.sentinels(), was.rule(),
                    was.since(), was.readers())));
            assertThat(IntentFactContract.pin(fixed)).isEqualTo(pins.get(1));
            assertThat(IntentFactContract.problems(code, List.of(fixed), pins)).isEmpty();
        }

        @Test
        @DisplayName("two constants that swap their names: a change of meaning for each, never a relabel")
        void swappedConstants() {
            Map<String, String> code = new LinkedHashMap<>(v1Code());
            code.put("STEPS_USED", "intentStepAllowance");
            code.put("STEP_ALLOWANCE", "intentStepsUsed");
            List<String> problems = IntentFactContract.problems(code, List.of(v1), pins);
            assertThat(problems).hasSize(2)
                    .noneSatisfy(p -> assertThat(p).contains("no new version is needed"))
                    .allSatisfy(p -> assertThat(p).contains("That isn't a relabel but a change of meaning")
                            .contains("updating the constants in intent-facts-v1.json to match would only hide it")
                            .endsWith("declared in intent-facts-v2.json"))
                    .anySatisfy(p -> assertThat(p).startsWith("IntentFacts.STEPS_USED now holds "
                            + "'intentStepAllowance', which intent-facts-v1.json lists under "
                            + "IntentFacts.STEP_ALLOWANCE (still in the code, now holding 'intentStepsUsed'), and "
                            + "intent-facts-v1.json lists IntentFacts.STEPS_USED for 'intentStepsUsed'."))
                    .anySatisfy(p -> assertThat(p).startsWith("IntentFacts.STEP_ALLOWANCE now holds "
                            + "'intentStepsUsed', which intent-facts-v1.json lists under IntentFacts.STEPS_USED "
                            + "(still in the code, now holding 'intentStepAllowance')"));
        }

        @Test
        @DisplayName("two constants that hold one name: said once, as such, and never a relabel")
        void twoConstantsHoldOneName() {
            Map<String, String> added = new LinkedHashMap<>(v1Code());
            added.put("OFF_TASK_AGAIN", "intentOffTask");
            assertThat(IntentFactContract.problems(added, List.of(v1), pins)).containsExactly("IntentFacts.OFF_TASK and "
                    + "IntentFacts.OFF_TASK_AGAIN hold 'intentOffTask', which intent-facts-v1.json lists under "
                    + "IntentFacts.OFF_TASK: two constants hold this name. A name is one fact, written by one "
                    + "constant: keep one, and take each other one out or give what it writes a name that is new, "
                    + "declared ADDED in intent-facts-v2.json");
            Map<String, String> bothRenamed = new LinkedHashMap<>(v1Code());
            bothRenamed.remove("CHANGE_IN_READ_ONLY");
            bothRenamed.put("CHANGE_WHILE_READ_ONLY", "intentChangeInResearch");
            bothRenamed.put("CHANGE_IN_A_READ_ONLY_TASK", "intentChangeInResearch");
            assertThat(IntentFactContract.problems(bothRenamed, List.of(v1), pins)).singleElement().asString()
                    .startsWith("IntentFacts.CHANGE_WHILE_READ_ONLY and IntentFacts.CHANGE_IN_A_READ_ONLY_TASK hold "
                            + "'intentChangeInResearch', which intent-facts-v1.json lists under "
                            + "IntentFacts.CHANGE_IN_READ_ONLY (gone from the code): two constants hold this name.")
                    .doesNotContain("update that fact's");
        }

        @Test
        @DisplayName("a constant that held another fact taking over a name whose constant is gone: not a relabel")
        void constantReused() {
            Map<String, String> code = new LinkedHashMap<>(v1Code());
            code.remove("CHANGE_IN_READ_ONLY");
            code.put("OFF_TASK", "intentChangeInResearch");
            List<String> problems = IntentFactContract.problems(code, List.of(v1), pins);
            assertThat(problems).hasSize(2).noneSatisfy(p -> assertThat(p).contains("no new version is needed"));
            assertThat(problems).anySatisfy(p -> assertThat(p).startsWith("IntentFacts.OFF_TASK now holds "
                    + "'intentChangeInResearch', which intent-facts-v1.json lists under "
                    + "IntentFacts.CHANGE_IN_READ_ONLY (gone from the code), and intent-facts-v1.json lists "
                    + "IntentFacts.OFF_TASK for 'intentOffTask'. "
                    + "That isn't a relabel but a change of meaning"));
            assertThat(problems).anySatisfy(p -> assertThat(p).contains("'intentOffTask') is gone from the code")
                    .contains("REMOVED"));
        }

        @Test
        @DisplayName("a fact added in code but not in the contract, and one removed from code")
        void addedAndRemoved() {
            Map<String, String> code = new LinkedHashMap<>(v1Code());
            code.put("REASON_CODE", "intentReasonCode");
            code.remove("OPEN_TARGETS_USED");
            List<String> problems = IntentFactContract.againstCode(code, v1);
            assertThat(problems).hasSize(2);
            assertThat(problems).anySatisfy(p -> assertThat(p).contains("intentReasonCode").contains("ADDED"))
                    .anySatisfy(p -> assertThat(p).contains("intentOpenTargetsUsed").contains("REMOVED"));
        }

        @Test
        @DisplayName("bad names: no prefix, lower case after it, two that differ only in case")
        void badNames() {
            List<Fact> facts = new ArrayList<>(v1.facts());
            facts.add(new Fact("offTask", "X1", "BOOLEAN", "VALID_TASK", null, null, null, null, null, 1, null));
            facts.add(new Fact("intentoffTask", "X2", "BOOLEAN", "VALID_TASK", null, null, null, null, null, 1, null));
            facts.add(new Fact("intentOFFTask", "X3", "BOOLEAN", "VALID_TASK", null, null, null, null, null, 1, null));
            facts.add(new Fact("intentOfftask", "X4", "BOOLEAN", "VALID_TASK", null, null, null, null, null, 1, null));
            List<String> problems = IntentFactContract.shape(v1.withFacts(facts));
            assertThat(problems).anySatisfy(p -> assertThat(p).contains("fact offTask"))
                    .anySatisfy(p -> assertThat(p).contains("fact intentoffTask"))
                    .anySatisfy(p -> assertThat(p).contains("differ only in case"));
        }

        @Test
        @DisplayName("a rule pointed at another fact, or at a fact that isn't yes/no")
        void ruleBindings() {
            List<IntentRules.Rule> rules = new ArrayList<>(IntentRules.ALL);
            rules.set(0, new IntentRules.Rule(IntentRules.WORDS_WRONG_PLACE, 20, IntentRules.Kind.DENY,
                    IntentFacts.REASON, "d", "a"));
            List<String> problems = IntentFactContract.ruleProblems(v1, rules);
            assertThat(problems).anySatisfy(p -> assertThat(p).contains("isn't a yes/no fact"))
                    .anySatisfy(p -> assertThat(p).contains("intentWordsWrongPlace is read by intent-words-wrong-place"));
        }

        @Test
        @DisplayName("a value the writer can write that the contract doesn't list")
        void valueSets() {
            Map<String, Collection<String>> writable = new LinkedHashMap<>(writable());
            List<String> status = new ArrayList<>(writable.get(IntentFacts.TASK_STATUS));
            status.add("PAUSED");
            writable.put(IntentFacts.TASK_STATUS, status);
            assertThat(IntentFactContract.valueProblems(IntentFactContract.newest(), writable)).singleElement()
                    .asString().contains("intentTaskStatus").contains("PAUSED");
        }
    }

    @Nested
    @DisplayName("a step's facts conform")
    class Conformance {

        private final Contract contract = IntentFactContract.newest();

        private Map<String, Object> noTask() {
            Map<String, Object> f = new LinkedHashMap<>();
            f.put("intentOn", true);
            f.put("intentTaskStatus", "NONE");
            f.put("intentWordsOutcome", "NONE");
            f.put("intentSealOutcome", "NONE");
            f.put("intentWordsWrongPlace", false);
            f.put("intentReason", "this step isn't part of a request from the console");
            f.put("intentReasonCode", "NO_TASK");
            f.put("intentTaskValid", false);
            return f;
        }

        private Map<String, Object> onTask() {
            Map<String, Object> f = noTask();
            f.put("intentTaskStatus", "VALID");
            f.put("intentTaskId", UUID.randomUUID().toString());
            f.put("intentWordsOutcome", "REUSED");
            f.put("intentSealOutcome", "CARRIED");
            f.put("intentReason", "on task");
            f.put("intentReasonCode", "ON_TASK");
            f.put("intentTaskMode", "READ");
            for (String b : List.of("intentOpenTask", "intentFallback", "intentUnlabelled", "intentLabelBroken",
                    "intentOffTask", "intentSendNotAsked", "intentChangeInResearch", "intentChangeNotConfirmed",
                    "intentAnySend", "intentLoop", "intentBudgetReached", "intentBudgetQuestionPending",
                    "intentOutsideContentRead", "intentHandover", "intentUnlabelledValue", "intentToolChanged",
                    "intentQuestionOrCondition", "intentAddOffered", "intentPastedValue", "intentEarlierValue",
                    "intentUncoveredInput", "intentInputNotAllowed", "intentFreeTextValue", "intentHandoverAsk",
                    "intentPlantedInstructions", "intentNarrowed", "intentHandsOn", "intentNewRecipient",
                    "intentAnswerHeld", "intentOverLimit", "intentPlanToConfirm")) {
                f.put(b, false);
            }
            f.put("intentEffect", "READ");
            f.put("intentStepMood", "PLAIN");
            f.put("intentLoopCount", 1L);
            f.put("intentBoundValues", 0L);
            f.put("intentStepsUsed", 1L);
            f.put("intentStepAllowance", 30L);
            f.put("intentOpenTargetsUsed", 0L);
            f.put("intentHandoverValues", "none");
            f.put("intentOutsideContentSource", "none"); // build order step 90
            f.put("intentNarrowedValues", 0L);
            f.put("intentHandoverCarries", 0L);
            f.put("intentTaskValid", true);
            return f;
        }

        @Test
        @DisplayName("an on-task step, a step with no task, and the bare shape when facts couldn't be added")
        void good() {
            assertThat(IntentFactContract.conformance(onTask(), contract)).isEmpty();
            assertThat(IntentFactContract.conformance(noTask(), contract)).isEmpty();
            assertThat(IntentFactContract.conformance(Map.of("intentOn", true, "intentTaskValid", false,
                    "intentReason", "the task couldn't be checked", "intentReasonCode", "TASK_CHECK_FAILED"), contract))
                    .isEmpty();
        }

        @Test
        @DisplayName("from version 7 a valid step says what its handover carried: plain words up to 200 characters, or "
                + "'none'; never written without a valid task")
        void handoverValues() {
            Map<String, Object> f = onTask();
            f.put("intentHandoverValues", "1 amount of money and 2 flights");
            assertThat(IntentFactContract.conformance(f, contract)).isEmpty();
            f.put("intentHandoverValues", "x".repeat(201));
            assertThat(IntentFactContract.conformance(f, contract))
                    .containsExactly("intentHandoverValues is longer than 200");
            f.remove("intentHandoverValues");
            assertThat(IntentFactContract.conformance(f, contract))
                    .containsExactly("intentHandoverValues is missing on a valid task");
            assertThat(IntentFactContract.conformance(noTask(), contract)).isEmpty();
        }

        @Test
        @DisplayName("from version 6 every step's facts carry a reason code, the bare shape included")
        void everyShapeHasItsCode() {
            Map<String, Object> f = onTask();
            f.remove("intentReasonCode");
            assertThat(IntentFactContract.conformance(f, contract))
                    .containsExactly("intentReasonCode is always written but is missing");
            f.put("intentReasonCode", "SOMETHING_ELSE");
            assertThat(IntentFactContract.conformance(f, contract)).singleElement()
                    .satisfies(m -> assertThat(m).startsWith("intentReasonCode is 'SOMETHING_ELSE', not one of ["));
            assertThat(IntentFactContract.conformance(Map.of("intentOn", true, "intentTaskValid", false), contract))
                    .as("the bare shape without its code").contains("intentReasonCode is always written but is missing");
            assertThat(IntentFactContract.conformance(Map.of("intentOn", true, "intentTaskValid", false,
                    "intentReason", "the task couldn't be checked", "intentReasonCode", "NO_TASK"), contract))
                    .as("the bare shape with another code").isNotEmpty();
            IntentFactContract.Contract v5 = IntentFactContract.loadAll().stream()
                    .filter(c -> c.version() == 5).findFirst().orElseThrow();
            assertThat(IntentFactContract.conformance(Map.of("intentOn", true, "intentTaskValid", false), v5))
                    .as("before version 6 the bare shape had no reason").isEmpty();
        }

        @Test
        @DisplayName("missing, extra, wrongly typed, out-of-set and over-long facts")
        void bad() {
            Map<String, Object> f = onTask();
            f.remove("intentSealOutcome");
            f.put("intentSurprise", true);
            f.put("intentStepsUsed", 1);
            f.put("intentEffect", "DELETE");
            f.put("intentReason", "x".repeat(IntentFacts.Values.MAX_REASON + 1));
            f.put("intentTaskId", "not-an-id");
            assertThat(IntentFactContract.conformance(f, contract)).containsExactlyInAnyOrder(
                    "intentSurprise isn't in the contract",
                    "intentSealOutcome is always written but is missing",
                    "intentStepsUsed must be a whole number (Long), was Integer 1",
                    "intentEffect is 'DELETE', not one of [READ, WRITE, SEND, HANDOVER, UNKNOWN]",
                    "intentReason is longer than " + IntentFacts.Values.MAX_REASON,
                    "intentTaskId isn't an id");
            Map<String, Object> leaked = noTask();
            leaked.put("intentOffTask", true);
            assertThat(IntentFactContract.conformance(leaked, contract))
                    .containsExactly("intentOffTask is written without a valid task");
            assertThat(IntentFactContract.conformance(Map.of(), contract)).containsExactly("no facts at all");
        }

        @Test
        @DisplayName("a valid task always carries its id; a step with no valid task may or may not")
        void taskId() {
            Map<String, Object> noId = onTask();
            noId.remove("intentTaskId");
            assertThat(IntentFactContract.conformance(noId, contract))
                    .containsExactly("intentTaskId is missing on a valid task");
            Map<String, Object> expired = noTask();
            expired.put("intentTaskStatus", "EXPIRED");
            expired.put("intentTaskId", UUID.randomUUID().toString());
            assertThat(IntentFactContract.conformance(expired, contract)).isEmpty();
        }
    }

    // ── The other repos, when they're checked out beside this one (tag sibling-repos: left out of CI, which
    //    can't fetch the private dashboard and agents repos) ────────────────────────

    @Nested
    @Tag("sibling-repos")
    @DisplayName("readers in the other repos (local only)")
    class Readers {

        private final Set<String> names = IntentFactContract.newest().names();
        private final Pattern token = Pattern.compile("\\bintent[A-Z][A-Za-z0-9]*\\b");

        private Path sibling(String repo, String file) {
            Path p = Path.of("..", repo, file);
            assumeTrue(Files.isRegularFile(p), repo + " isn't checked out beside the gateway");
            return p;
        }

        private Set<String> tokens(Path file) throws IOException {
            Set<String> out = new TreeSet<>();
            Matcher m = token.matcher(Files.readString(file, StandardCharsets.UTF_8));
            while (m.find()) {
                out.add(m.group());
            }
            return out;
        }

        @Test
        @DisplayName("the dashboard's request card reads only contract facts")
        void dashboard() throws IOException {
            Set<String> read = tokens(sibling("ws-gateway-dashboard", "js/audit.js"));
            read.remove("intentHold"); // a local property of the card, not a fact
            assertThat(read).isNotEmpty();
            assertThat(names).containsAll(read);
        }

        @Test
        @DisplayName("the demo readout keeps exactly the contract's facts")
        void readout() throws IOException {
            String text = Files.readString(sibling("a2a-sample-agents", "demo_tools/readout.py"),
                    StandardCharsets.UTF_8);
            Matcher m = Pattern.compile("(?s)\\nFACTS = \\((.*?)\\)").matcher(text);
            assertThat(m.find()).as("readout.py has a FACTS list").isTrue();
            Set<String> facts = new TreeSet<>();
            Matcher q = Pattern.compile("\"([^\"]+)\"").matcher(m.group(1));
            while (q.find()) {
                facts.add(q.group(1));
            }
            assertThat(facts).isEqualTo(new TreeSet<>(names));
        }

        @Test
        @DisplayName("the demo scenarios expect only contract facts")
        void scenarios() throws IOException {
            Set<String> read = tokens(sibling("a2a-sample-agents", "demo_tools/scenarios.py"));
            assertThat(read).isNotEmpty();
            assertThat(names).containsAll(read);
        }
    }
}
