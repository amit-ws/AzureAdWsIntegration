package com.ws.wsAgenticSecurityGateway.intent.capture;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.core.io.ClassPathResource;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The clause scanner's cue words (build order steps 67 and 68): one file per language, checked strictly as the gateway
 * starts, every problem listed, and fingerprinted into what a request is read with.
 */
class GrammarTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    /** Words a business uses for its own actions and values: they come from its config pack, never this file. */
    private static final Pattern DOMAIN = Pattern.compile("\\b(share|shares|price|prices|market|markets|news|symbol"
            + "|symbols|ticker|stock|stocks|buy|sell|trade|invest|portfolio|order|refund|flight|ticket|email)\\b");

    private static byte[] english() throws IOException {
        try (InputStream in = new ClassPathResource(Grammar.ENGLISH).getInputStream()) {
            return in.readAllBytes();
        }
    }

    private static ObjectNode englishTree() throws IOException {
        return (ObjectNode) MAPPER.readTree(english());
    }

    private static Grammar parse(ObjectNode tree) throws IOException {
        return Grammar.parse(MAPPER.writeValueAsBytes(tree), "test");
    }

    @Test
    @DisplayName("the English cue words load, with the fingerprint of the file")
    void english_loads() throws IOException {
        Grammar g = Grammar.english();
        assertThat(g.source()).isEqualTo(Grammar.ENGLISH);
        assertThat(g.digest()).matches("[A-Za-z0-9_-]{43}");
        assertThat(Grammar.parse(english(), "again").digest()).isEqualTo(g.digest());
        assertThat(g.reach()).isBetween(3, 30);
        assertThat(g.negators()).contains(List.of("do", "not"), List.of("don't"), List.of("never"));
        assertThat(g.negators().get(0)).as("longest first").hasSize(3);
        assertThat(g.answer("no")).isTrue();
        assertThat(g.answer("never")).isFalse();
        assertThat(g.grammarWord("except")).isTrue();
        assertThat(g.notName("i")).isTrue();
        // Questions and conditions (build order step 68).
        assertThat(g.questionWord("why")).isTrue();
        assertThat(g.questionAuxiliary("did")).isTrue();
        assertThat(g.subjectAuxiliary("can")).isTrue();
        assertThat(g.requestModal("could")).isTrue();
        assertThat(g.addressee("you")).isTrue();
        assertThat(g.subject("we")).isTrue();
        assertThat(g.politeOpener("please")).isTrue();
        assertThat(g.conditions()).contains(List.of("if"), List.of("as", "soon", "as"), List.of("unless"));
        assertThat(g.conditions().get(0)).as("longest first").hasSizeGreaterThan(1);
        assertThat(g.askingWords()).contains(List.of("check"), List.of("find", "out"));
        assertThat(g.conditionReach()).isBetween(3, 30);
        assertThat(g.moodWord("assuming")).isTrue();
        assertThat(g.grammarWord("assuming")).as("the negation part reads names as it did").isFalse();
        assertThat(g.lists()).containsKeys("negators", "questionWords", "conditions", "pointers", "choosers", "clarifiers");
        assertThat(g.language()).isEqualTo("en");
        assertThat(Grammar.english()).as("loaded once").isSameAs(g);
    }

    @Test
    @DisplayName("words that only point at something said before name nothing: at least one of them points, and the "
            + "rest only come before or between such words (build order step 113)")
    void points() throws IOException {
        Grammar g = Grammar.english();
        for (String words : List.of("it", "It", "that", "this one", "that one", "those", "the same", "both of them",
                "of it", "her", "for them", "to him", " \u201cit\u201d ", "it.", "first one", "the last one",
                "that other one", "this and that")) {
            assertThat(g.points(words)).as(words).isTrue();
        }
        for (String words : new String[]{null, "", " ", "?", "the", "for the", "a", "please", "Acme", "that company",
                "that order", "that Acme one", "order", "it-1", "it2", "ITT", "the last", "first", "her manager", "10 of it"}) {
            assertThat(g.points(words)).as(String.valueOf(words)).isFalse();
        }
        // With the door's own words for its values, "that order" points too; "the order" only says what sort is meant.
        Set<String> own = Set.of("order", "orders", "company");
        for (String words : List.of("that order", "Those orders", "her last order", "this order and that one", "it")) {
            assertThat(g.points(words, own)).as(words).isTrue();
            assertThat(g.namesNone(words, own)).as(words).isTrue();
        }
        for (String words : List.of("the order", "an order", "my last order", "orders", "the company")) {
            assertThat(g.points(words, own)).as(words).isFalse();
            assertThat(g.namesNone(words, own)).as(words).isTrue();
        }
        for (String words : new String[]{null, "", "the", "the last", "that ticket", "that Acme order", "order 5",
                "that order from Monday"}) {
            assertThat(g.points(words, own)).as(String.valueOf(words)).isFalse();
            assertThat(g.namesNone(words, own)).as(String.valueOf(words)).isFalse();
        }
        assertThat(g.points("that order", null)).isFalse();
        ObjectNode missing = englishTree();
        missing.remove("pointers");
        assertThatThrownBy(() -> parse(missing)).hasMessageContaining("pointers is missing or empty");
        ObjectNode phrase = englishTree();
        ((ArrayNode) phrase.get("pointers")).add("that one");
        assertThatThrownBy(() -> parse(phrase)).hasMessageContaining("pointers has \"that one\"");
        assertThat(g.clarifiers()).contains(List.of("i", "mean"));
        ObjectNode none = englishTree();
        none.remove("clarifiers");
        assertThatThrownBy(() -> parse(none)).hasMessageContaining("clarifiers is missing or empty");
    }

    @Test
    @DisplayName("a changed file has another fingerprint")
    void fingerprint() throws IOException {
        ObjectNode tree = englishTree();
        String before = parse(tree).digest();
        ((ArrayNode) tree.get("fillers")).add("thee");
        assertThat(parse(tree).digest()).isNotEqualTo(before);
    }

    @Test
    @DisplayName("no word for a business's own actions or values is in the cue words: those come from config packs")
    void neutral() throws IOException {
        String text = new String(english(), StandardCharsets.UTF_8);
        ObjectNode tree = (ObjectNode) MAPPER.readTree(text);
        tree.remove("about");
        assertThat(DOMAIN.matcher(MAPPER.writeValueAsString(tree)).find()).isFalse();
    }

    @Test
    @DisplayName("every problem in a broken file is listed, and the file isn't used")
    void broken() throws IOException {
        ObjectNode tree = englishTree();
        tree.put("format", 1);
        tree.put("language", "fr");
        ((ArrayNode) tree.get("negators")).add("Don't");
        ((ArrayNode) tree.get("negators")).add("never");
        ((ArrayNode) tree.get("excluders")).add("not");
        ((ArrayNode) tree.get("answers")).add("maybe");
        tree.putArray("fillers");
        tree.put("reach", 2);
        tree.put("quantifierReach", 9);
        assertThatThrownBy(() -> parse(tree)).isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("format must be 3")
                .hasMessageContaining("language must be en")
                .hasMessageContaining("negators has \"Don't\"")
                .hasMessageContaining("negators names \"never\" twice")
                .hasMessageContaining("\"not\" is both a negator and an excluder")
                .hasMessageContaining("the answer word \"maybe\" isn't a negator")
                .hasMessageContaining("fillers is missing or empty")
                .hasMessageContaining("reach must be a whole number from 3 to 30")
                .hasMessageContaining("quantifierReach must be a whole number from 1 to 5");
    }

    @Test
    @DisplayName("the question and condition words are checked as strictly: each auxiliary in one list, a request "
            + "modal is a subject auxiliary, an addressee is a subject, the condition reach in range (build order step 68)")
    void moodsChecked() throws IOException {
        ObjectNode tree = englishTree();
        ((ArrayNode) tree.get("questionAuxiliaries")).add("can");
        ((ArrayNode) tree.get("requestModals")).add("shall");
        ((ArrayNode) tree.get("addressees")).add("thou");
        ((ArrayNode) tree.get("conditions")).add("If");
        tree.putArray("leadIns");
        tree.put("conditionReach", 2);
        assertThatThrownBy(() -> parse(tree)).isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("\"can\" is both a question auxiliary and a subject auxiliary")
                .hasMessageContaining("the request modal \"shall\" isn't a subject auxiliary")
                .hasMessageContaining("the addressee \"thou\" isn't a subject")
                .hasMessageContaining("conditions has \"If\"")
                .hasMessageContaining("leadIns is missing or empty")
                .hasMessageContaining("conditionReach must be a whole number from 3 to 30");
        ObjectNode missing = englishTree();
        missing.remove("conditionEnds");
        assertThatThrownBy(() -> parse(missing)).hasMessageContaining("conditionEnds is missing or empty");
    }

    @Test
    @DisplayName("an unknown field, a missing list or a file that isn't JSON is refused")
    void strict() throws IOException {
        ObjectNode extra = englishTree();
        extra.put("negations", "x");
        assertThatThrownBy(() -> parse(extra)).isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("not a cue word file");
        ObjectNode missing = englishTree();
        missing.remove("boundaries");
        assertThatThrownBy(() -> parse(missing)).hasMessageContaining("boundaries is missing or empty");
        assertThatThrownBy(() -> Grammar.parse("[]".getBytes(StandardCharsets.UTF_8), "x"))
                .isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> Grammar.parse("null".getBytes(StandardCharsets.UTF_8), "x"))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("empty");
        assertThatThrownBy(() -> Grammar.load("intent/engine/no-such-grammar.json"))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("missing");
    }
}
