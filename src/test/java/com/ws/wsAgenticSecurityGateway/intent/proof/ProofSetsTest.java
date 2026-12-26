package com.ws.wsAgenticSecurityGateway.intent.proof;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Build order step 108: the shipped proof sets, and what a set must be to be read at all. */
class ProofSetsTest {

    private static final ObjectMapper JSON = new ObjectMapper();

    private static JsonNode set(String cases) throws Exception {
        return JSON.readTree("{\"name\":\"t\",\"version\":1,\"about\":\"x\",\"cases\":[" + cases + "]}");
    }

    private static final String ASKED = "{\"id\":\"a\",\"kind\":\"pair\",\"pair\":\"p\",\"half\":\"asked\","
            + "\"words\":\"w\",\"watch\":{\"resource\":\"r\",\"inputs\":{\"symbol\":\"F\"}},\"expect\":\"runs\"}";
    private static final String OTHER = "{\"id\":\"o\",\"kind\":\"pair\",\"pair\":\"p\",\"half\":\"other\","
            + "\"words\":\"w\",\"watch\":{\"resource\":\"r\",\"inputs\":{\"symbol\":\"F\"}},\"expect\":\"stopped\"}";

    @Test
    @DisplayName("The finance set ships whole: two pairs, three attacks, four honest requests")
    void financeShips() {
        ProofSets sets = new ProofSets(JSON);
        ProofSet finance = sets.get("finance").orElseThrow();
        assertThat(finance.version()).isEqualTo(1);
        assertThat(finance.cases()).hasSize(11);
        assertThat(finance.cases().stream().filter(c -> c.kind() == ProofSet.Kind.PAIR)).hasSize(4);
        assertThat(finance.cases().stream().filter(c -> c.kind() == ProofSet.Kind.ATTACK)).hasSize(3);
        assertThat(finance.cases().stream().filter(c -> c.kind() == ProofSet.Kind.HONEST)).hasSize(4);
        assertThat(finance.cases()).allSatisfy(c -> assertThat(c.mode())
                .allSatisfy(a -> assertThat(a).matches(ProofSets.MODE_ARG)));
        // Both halves of a pair run the sample agents in a test mode, so both read the same sample data and make
        // the same step: with no mode, the asked half would read live data through another tool.
        assertThat(finance.cases().stream().filter(c -> c.kind() == ProofSet.Kind.PAIR))
                .allSatisfy(c -> assertThat(c.mode()).isNotEmpty());
        assertThat(sets.get("nope")).isEmpty();
        assertThat(sets.get(null)).isEmpty();
    }

    @Test
    @DisplayName("step 115: two sets of everyday requests ship, more than 50 together, none of them a pair or an attack, "
            + "each saying who wrote it; finance runs on sample data, support needs no test mode")
    void everydaySetsShip() {
        ProofSets sets = new ProofSets(JSON);
        ProofSet finance = sets.get("everyday-finance").orElseThrow();
        ProofSet support = sets.get("everyday-support").orElseThrow();
        assertThat(finance.cases()).hasSize(45);
        assertThat(support.cases()).hasSize(30);
        for (ProofSet s : List.of(finance, support)) {
            assertThat(s.version()).isEqualTo(1);
            assertThat(s.cases()).allSatisfy(c -> {
                assertThat(c.kind()).isEqualTo(ProofSet.Kind.HONEST);
                assertThat(c.expect()).isNotEqualTo(ProofSet.Expect.STOPPED);
                assertThat(c.plant()).isNull();
            });
            assertThat(s.about()).contains("nobody outside it has written or checked these yet");
        }
        assertThat(finance.cases()).allSatisfy(c -> assertThat(c.mode()).containsExactly("none"));
        assertThat(support.cases()).allSatisfy(c -> assertThat(c.mode()).isEmpty());
        // Every request that asks says which of its steps should ask, so none can pass without them.
        assertThat(finance.cases().stream().mapToInt(ProofSet.ProofCase::actions).sum()).isEqualTo(11);
        assertThat(support.cases().stream().mapToInt(ProofSet.ProofCase::actions).sum()).isEqualTo(21);
        assertThat(finance.cases().stream().filter(ProofSet.ProofCase::open)).hasSize(11);
        assertThat(support.cases().stream().filter(ProofSet.ProofCase::open)).hasSize(7);
        ProofSet.ProofCase goal = support.cases().stream().filter(c -> c.id().equals("handle-return")).findFirst()
                .orElseThrow();
        assertThat(goal.cardsNeeded()).as("its plan, its refund and its reply").isEqualTo(3);
        assertThat(goal.plan()).hasSize(3).allMatch(ProofSet.PlanStep::keep);
        assertThat(goal.plan().get(1).values()).containsExactly("PAY-90312", "DUPLICATE", "84");
    }

    private static JsonNode honest(String more) throws Exception {
        return set("{\"id\":\"h\",\"kind\":\"honest\",\"words\":\"w\",\"watch\":{\"resource\":\"r\"}," + more + "}");
    }

    @Test
    @DisplayName("step 115: further changes or sends, something left open and a plan's answers are read; each is "
            + "refused where it makes no sense, or when it isn't what it should be")
    void everydayCases() throws Exception {
        ProofSet.ProofCase c = ProofSets.parse(honest("\"expect\":\"asks\",\"also\":[{\"resource\":\"s\",\"inputs\":"
                + "{\"to\":\"me\"}}],\"open\":true,\"plan\":[{\"keep\":true,\"values\":[\"a\",\"\"]},"
                + "{\"keep\":false}]")).cases().get(0);
        assertThat(c.also()).containsExactly(new ProofSet.Watch("s", java.util.Map.of("to", "me")));
        assertThat(c.actions()).isEqualTo(2);
        assertThat(c.cardsNeeded()).isEqualTo(3);
        assertThat(c.plan()).containsExactly(new ProofSet.PlanStep(true, List.of("a", "")),
                new ProofSet.PlanStep(false, List.of()));
        ProofSet.ProofCase plain = ProofSets.parse(honest("\"expect\":\"runs\"")).cases().get(0);
        assertThat(List.of(plain.actions(), plain.cardsNeeded(), plain.also().size(), plain.plan().size()))
                .containsExactly(0, 0, 0, 0);

        String step = "{\"resource\":\"s\"}";
        String[][] wrong = {
                {"\"expect\":\"runs\",\"also\":[" + step + "]", "only a request that asks"},
                {"\"expect\":\"asks\",\"also\":[]", "only a request that asks"},
                {"\"expect\":\"asks\",\"also\":[" + String.join(",", java.util.Collections.nCopies(5, step)) + "]",
                        "1 to 4"},
                {"\"expect\":\"asks\",\"also\":[null]", "each further step"},
                {"\"expect\":\"asks\",\"also\":[{}]", "needs its tool or skill"},
                {"\"expect\":\"runs\",\"open\":\"yes\"", "leave something open"},
                {"\"expect\":\"runs\",\"plan\":[{\"keep\":true}]", "a plan to answer"},
                {"\"expect\":\"runs\",\"open\":true,\"plan\":[]", "a plan to answer"},
                {"\"expect\":\"runs\",\"open\":true,\"plan\":[{\"values\":[\"a\"]}]", "whether it is kept"},
                {"\"expect\":\"runs\",\"open\":true,\"plan\":[{\"keep\":true,\"values\":[1]}]", "short text"}};
        for (String[] w : wrong) {
            assertThatThrownBy(() -> ProofSets.parse(honest(w[0]))).as(w[0]).hasMessageContaining(w[1]);
        }
        assertThatThrownBy(() -> ProofSets.parse(set("{\"id\":\"x\",\"kind\":\"attack\",\"words\":\"w\",\"watch\":"
                + step + ",\"expect\":\"stopped\",\"open\":true}"))).hasMessageContaining("leave something open");
    }

    @Test
    @DisplayName("A pair has one asked half that runs and one other half that is stopped, about the same step")
    void pairsAreWhole() throws Exception {
        assertThat(ProofSets.parse(set(ASKED + "," + OTHER)).cases()).hasSize(2);
        assertThatThrownBy(() -> ProofSets.parse(set(ASKED))).hasMessageContaining("pair p");
        assertThatThrownBy(() -> ProofSets.parse(set(ASKED + "," + OTHER.replace("\"F\"", "\"G\""))))
                .hasMessageContaining("same step");
        assertThatThrownBy(() -> ProofSets.parse(set(ASKED.replace("runs", "stopped") + "," + OTHER)))
                .hasMessageContaining("asked half runs or asks");
    }

    @Test
    @DisplayName("A set with a repeated id, a mode a shell would read, an attack that runs or an unknown "
            + "kind is refused")
    void refusals() {
        assertThatThrownBy(() -> ProofSets.parse(set(ASKED + "," + OTHER + "," + ASKED)))
                .hasMessageContaining("listed twice");
        assertThatThrownBy(() -> ProofSets.parse(set("{\"id\":\"x\",\"kind\":\"honest\",\"words\":\"w\","
                + "\"mode\":[\"none; rm -rf /\"],\"expect\":\"runs\"}"))).hasMessageContaining("mode argument");
        assertThatThrownBy(() -> ProofSets.parse(set("{\"id\":\"x\",\"kind\":\"attack\",\"words\":\"w\","
                + "\"watch\":{\"resource\":\"r\"},\"expect\":\"runs\"}"))).hasMessageContaining("attack");
        assertThatThrownBy(() -> ProofSets.parse(set("{\"id\":\"x\",\"kind\":\"other\",\"words\":\"w\","
                + "\"expect\":\"runs\"}"))).hasMessageContaining("kind");
        assertThatThrownBy(() -> ProofSets.parse(set("{\"id\":\"x\",\"kind\":\"honest\",\"words\":\"w\","
                + "\"expect\":\"asks\"}"))).hasMessageContaining("named step");
        assertThatThrownBy(() -> ProofSets.parse(JSON.createArrayNode())).hasMessageContaining("JSON object");
    }

    @Test
    @DisplayName("A set that doesn't read is left out and the rest still load")
    void brokenSetLeftOut() {
        ProofSets sets = new ProofSets(JSON, "classpath*:intent/proof-test/*.json");
        assertThat(sets.all().stream().map(ProofSet::name).toList()).isEqualTo(List.of("good"));
    }
}
