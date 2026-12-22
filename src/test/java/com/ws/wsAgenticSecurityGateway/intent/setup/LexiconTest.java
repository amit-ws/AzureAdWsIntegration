package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.ws.wsAgenticSecurityGateway.intent.setup.Lexicon.Flag;
import com.ws.wsAgenticSecurityGateway.intent.setup.Lexicon.Place;
import com.ws.wsAgenticSecurityGateway.intent.setup.Lexicon.RoleWords;
import com.ws.wsAgenticSecurityGateway.intent.setup.Lexicon.Verb;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The label drafter's English word list (build order step 36; engine plan section 8, labelling step 2): what each
 * word says in a name and in a description, which endings are read, and a strict check that refuses a broken list
 * with every problem named.
 */
class LexiconTest {

    private static final Lexicon EN = Lexicon.english();

    private static Lexicon parse(String json) {
        return Lexicon.parse(new ByteArrayInputStream(json.getBytes(StandardCharsets.UTF_8)), "test");
    }

    /** A minimal valid list, with one field replaced. */
    private static String list(String field, String value) {
        String verbs = field.equals("verbs") ? value : "{\"read\":[\"get\"],\"change\":[\"create\"],\"send\":[\"send\"]}";
        String extra = field.equals("extra") ? value : "";
        return "{\"format\":" + (field.equals("format") ? value : "1") + ",\"language\":\"en\",\"about\":\"x\","
                + "\"verbs\":" + verbs + "," + extra
                + "\"preambles\":[\"to\"],\"politeOpenings\":[\"please\"],\"questionOpenings\":[\"what\"],"
                + "\"flags\":{\"delete\":[\"delete\"],\"money\":[\"fee\"],\"privilege\":[\"role\"],"
                + "\"contact\":[\"phone\"]},\"outside\":[\"web\"],"
                + "\"roles\":{\"recipient\":[\"to\"],\"destination\":[\"url\"],\"quantity\":[\"qty\"],"
                + "\"newValue\":[\"status\"],\"target\":[\"id\"],\"weakTarget\":[\"name\"],\"scope\":[\"date\"],"
                + "\"query\":[\"query\"],\"payload\":[\"body\"],\"pageSize\":[\"limit\"],\"format\":[\"format\"],"
                + "\"audience\":[\"crew\"]}}";
    }

    @Test
    @DisplayName("the English list loads, and a verb says what a tool does in a name and in a description")
    void verbsByPlace() {
        assertThat(EN.verb("get", Place.NAME)).contains(Verb.READ);
        assertThat(EN.verb("create", Place.DESCRIPTION)).contains(Verb.CHANGE);
        assertThat(EN.verb("send", Place.NAME)).contains(Verb.SEND);
        assertThat(EN.verb("Gets", Place.DESCRIPTION)).as("third-person form, any case").contains(Verb.READ);
        assertThat(EN.verb("unknownword", Place.NAME)).isEmpty();
        assertThat(EN.verb(null, Place.NAME)).isEmpty();
    }

    @Test
    @DisplayName("'return' reads in a description and changes in a name; 'accept' says nothing in a description")
    void placeOnlyLists() {
        assertThat(EN.verb("returns", Place.DESCRIPTION)).contains(Verb.READ);
        assertThat(EN.verb("return", Place.NAME)).contains(Verb.CHANGE);
        assertThat(EN.verb("accepts", Place.DESCRIPTION)).as("opens a sentence about inputs").isEmpty();
        assertThat(EN.verb("accept", Place.NAME)).contains(Verb.CHANGE);
    }

    @Test
    @DisplayName("only the base and s forms are read: d, ed and ing forms are mostly adjectives")
    void endings() {
        assertThat(EN.verb("updates", Place.NAME)).contains(Verb.CHANGE);
        assertThat(EN.verb("updated", Place.NAME)).isEmpty();
        assertThat(EN.verb("moving", Place.DESCRIPTION)).isEmpty();
        assertThat(EN.flags("deleted")).as("list_deleted_items carries no delete flag").isEmpty();
        assertThat(EN.flags("deletes")).containsExactly(Flag.DELETE);
    }

    @Test
    @DisplayName("flag, outside-content and role words")
    void otherLists() {
        assertThat(EN.flags("refund")).containsExactly(Flag.MONEY);
        assertThat(EN.flags("role")).containsExactly(Flag.PRIVILEGE);
        assertThat(EN.flags("email")).containsExactly(Flag.CONTACT);
        assertThat(EN.flags("purge")).containsExactly(Flag.DELETE);
        assertThat(EN.flags(null)).isEmpty();
        assertThat(EN.outside("comments")).isTrue();
        assertThat(EN.outside("headline")).isTrue();
        assertThat(EN.outside("table")).isFalse();
        assertThat(EN.role(RoleWords.RECIPIENT, "to")).isTrue();
        assertThat(EN.role(RoleWords.TARGET, "ids")).isTrue();
        assertThat(EN.role(RoleWords.TARGET, "name")).isFalse();
        assertThat(EN.role(RoleWords.WEAK_TARGET, "name")).isTrue();
        assertThat(EN.questionOpening("What")).isTrue();
    }

    @Test
    @DisplayName("preambles and polite openings are matched longest first")
    void openings() {
        List<List<String>> pre = EN.preambles();
        assertThat(pre.get(0).size()).isGreaterThanOrEqualTo(pre.get(pre.size() - 1).size());
        assertThat(pre).contains(List.of("use", "this", "tool", "to"), List.of("this", "api"));
        assertThat(EN.politeOpenings()).contains(List.of("could", "you"));
    }

    @Test
    @DisplayName("the English list holds no word twice across verb lists and no verb in two classes")
    void englishIsConsistent() {
        assertThat(EN.source()).isEqualTo(Lexicon.ENGLISH);
        for (String w : List.of("get", "create", "send", "delete", "share", "post")) {
            assertThat(EN.verb(w, Place.NAME)).as(w).isPresent();
        }
    }

    @Test
    @DisplayName("a valid minimal list loads")
    void minimal() {
        Lexicon l = parse(list("", ""));
        assertThat(l.verb("gets", Place.NAME)).contains(Verb.READ);
    }

    @Test
    @DisplayName("a broken list is refused with every problem named")
    void refusals() {
        assertThatThrownBy(() -> parse(list("format", "2"))).hasMessageContaining("format must be 1");
        assertThatThrownBy(() -> parse(list("verbs", "{\"read\":[\"Get\"],\"change\":[\"x\"],\"send\":[\"y\"]}")))
                .hasMessageContaining("Get");
        assertThatThrownBy(() -> parse(list("verbs",
                "{\"read\":[\"set\"],\"change\":[\"set\"],\"send\":[\"y\"]}")))
                .hasMessageContaining("claimed by two verb lists");
        assertThatThrownBy(() -> parse(list("verbs", "{\"read\":[],\"change\":[\"x\"],\"send\":[\"y\"]}")))
                .hasMessageContaining("verbs.read");
        assertThatThrownBy(() -> parse(list("extra", "\"descriptionNotVerbs\":[\"nothere\"],")))
                .hasMessageContaining("'nothere' is not a listed verb");
        assertThatThrownBy(() -> parse(list("extra", "\"unknownField\":1,")))
                .hasMessageContaining("is not a word list");
        assertThatThrownBy(() -> parse("{\"format\":1,\"format\":1}")).hasMessageContaining("is not a word list");
        assertThatThrownBy(() -> Lexicon.load("intent/engine/no-such-list.json")).hasMessageContaining("missing");
    }
}
