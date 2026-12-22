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
