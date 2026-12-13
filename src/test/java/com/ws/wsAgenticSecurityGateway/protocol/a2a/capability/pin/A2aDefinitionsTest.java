package com.ws.wsAgenticSecurityGateway.protocol.a2a.capability.pin;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.DeclaredCapability;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.PinFormat;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.Projection;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Iterator;
import java.util.Set;
import java.util.TreeSet;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** The agent-card projections: effective modes and security, what is recorded beside the pin, and strict reading. */
class A2aDefinitionsTest {

    private static final Path DIR = Path.of("src/test/resources/capability/pin");

    private static String raw(String file) throws Exception {
        return Files.readString(DIR.resolve(file), StandardCharsets.UTF_8);
    }

    private static DeclaredCapability row(Projection p, String key) {
        return p.items().stream().filter(c -> c.upstreamKey().equals(key)).findFirst().orElseThrow();
    }

    /** The top-level members whose values differ between two definitions. */
    private static Set<String> changed(ObjectNode a, ObjectNode b) {
        Set<String> names = new TreeSet<>();
        for (Iterator<String> it = a.fieldNames(); it.hasNext(); ) {
            names.add(it.next());
        }
        for (Iterator<String> it = b.fieldNames(); it.hasNext(); ) {
            names.add(it.next());
        }
        names.removeIf(n -> java.util.Objects.equals(a.get(n), b.get(n)));
        return names;
    }

    @Test
    void effectiveModesAndSecurity() throws Exception {
        Projection p = A2aDefinitions.of("secured", raw("card-v03-security.json"));
        assertThat(p.items()).extracting(DeclaredCapability::format)
                .containsExactly(PinFormat.A2A_CARD, PinFormat.A2A_SKILL, PinFormat.A2A_SKILL);
        assertThat(row(p, "read").definitionText()).isEqualTo("{\"description\":\"Reads.\",\"id\":\"read\","
                + "\"inputModes\":[\"text/plain\"],\"name\":\"Read\",\"outputModes\":[\"application/json\"],"
                + "\"security\":[{\"oauth\":[\"read\",\"write\"]}],\"tags\":[\"a\"]}");
        assertThat(row(p, "list").definitionText()).isEqualTo("{\"description\":\"Lists.\",\"id\":\"list\","
                + "\"inputModes\":[\"text/plain\"],\"name\":\"List\",\"outputModes\":[\"text/csv\"],"
                + "\"security\":[{\"oauth\":[\"read\"]}],\"tags\":[\"b\"]}");
        assertThat(row(p, "card").definitionText()).isEqualTo("{\"capabilities\":{},\"defaultInputModes\":[\"text/plain\"],"
                + "\"defaultOutputModes\":[\"application/json\"],\"description\":\"A v0.3 card with security.\","
                + "\"name\":\"Secured Agent\",\"protocolVersion\":\"0.3.0\",\"security\":[{\"oauth\":[\"read\"]}],"
                + "\"securitySchemes\":{\"oauth\":{\"flows\":{\"clientCredentials\":{\"scopes\":{\"read\":\"Read\"},"
                + "\"tokenUrl\":\"https://auth.example.org/token\"}},\"type\":\"oauth2\"}},\"url\":\"https://secured.example.org/\"}");
        assertThat(row(p, "read").publishedName()).isEqualTo("secured.read");
        assertThat(row(p, "card").publishedName()).isNull();
    }

    @Test
    void versionBumpKeepsThePinAndMovesTheDeclaredDigest() throws Exception {
        ObjectNode card = A2aDefinitions.read(raw("card-market-data.json"));
        Projection before = A2aDefinitions.of("market-data", card.deepCopy());
        card.put("version", "9.9.9");
        Projection after = A2aDefinitions.of("market-data", card);
        for (int i = 0; i < before.items().size(); i++) {
            assertThat(after.items().get(i).pin()).isEqualTo(before.items().get(i).pin());
        }
        assertThat(row(after, "card").declaredS256()).isNotEqualTo(row(before, "card").declaredS256());
        assertThat(row(after, "card").recorded().get("version").textValue()).isEqualTo("9.9.9");
        assertThat(row(before, "card").recorded().get("signatureStatus").textValue()).isEqualTo("UNSIGNED");
    }

    @Test
    void signaturesStayOutOfThePinAndOnlyTheirHeadersAreRecorded() throws Exception {
        ObjectNode signed = A2aDefinitions.read(raw("card-signed.json"));
        DeclaredCapability card = row(A2aDefinitions.of("signed", signed.deepCopy()), "card");
        assertThat(card.definition().has("signatures")).isFalse();
        assertThat(card.definitionText()).doesNotContain("\"signatures\"").doesNotContain("2.0.0").doesNotContain("ES256");
        JsonNode recorded = card.recorded();
        assertThat(recorded.get("signatureStatus").textValue()).isEqualTo("SIGNED_NOT_CHECKED");
        assertThat(recorded.get("signatures").get(0).toString())
                .isEqualTo("{\"alg\":\"ES256\",\"kid\":\"key-1\",\"typ\":\"JOSE\",\"jku\":\"https://keys.example.org/jwks.json\"}");
        signed.remove("signatures");
        DeclaredCapability unsigned = row(A2aDefinitions.of("signed", signed), "card");
        assertThat(unsigned.pin()).isEqualTo(card.pin());
        assertThat(unsigned.declaredS256()).isNotEqualTo(card.declaredS256());
    }

    @Test
    void unreadableSignatureIsSaidSo() throws Exception {
        ObjectNode signed = A2aDefinitions.read(raw("card-signed.json"));
        ((ObjectNode) signed.get("signatures").get(0)).put("protected", "not base64 json!");
        assertThat(row(A2aDefinitions.of("s", signed.deepCopy()), "card").recorded().get("signatureStatus").textValue())
                .isEqualTo("SIGNATURE_UNREADABLE");
        signed.put("signatures", "one string");
        assertThat(row(A2aDefinitions.of("s", signed), "card").recorded().get("signatureStatus").textValue())
                .isEqualTo("SIGNATURE_UNREADABLE");
    }

    @Test
    void emptyTagsCountAsAbsent() throws Exception {
        ObjectNode card = A2aDefinitions.read(raw("card-signed.json"));
        String withEmptyTags = row(A2aDefinitions.of("s", card.deepCopy()), "summarise").pin();
        ((ObjectNode) card.get("skills").get(0)).remove("tags");
        assertThat(row(A2aDefinitions.of("s", card), "summarise").pin()).isEqualTo(withEmptyTags);
    }

    @Test
    void nonAsciiTextKeptAsRawUtf8() throws Exception {
        DeclaredCapability analyze = row(A2aDefinitions.of("advisor", raw("card-advisor.json")), "analyze");
        assertThat(analyze.definitionText()).contains("how is IBM doing — price").doesNotContain("\\u2014");
    }

    @Test
    void namesRepeatedAreRefused() throws Exception {
        String twice = raw("card-duplicate-names.txt");
        assertThatThrownBy(() -> A2aDefinitions.of("t", twice)).isInstanceOf(A2aDefinitions.NamesRepeated.class)
                .hasMessage("The agent's card names a member more than once, so it wasn't pinned.");
        assertThatThrownBy(() -> A2aDefinitions.of("t", "{\"name\":\"a\"} trailing"))
                .isInstanceOf(A2aDefinitions.UnreadableCard.class).hasMessage("The agent's card couldn't be read.");
        assertThatThrownBy(() -> A2aDefinitions.of("t", "[1]")).isInstanceOf(A2aDefinitions.UnreadableCard.class);
        assertThatThrownBy(() -> A2aDefinitions.of("t", (String) null)).isInstanceOf(A2aDefinitions.UnreadableCard.class);
    }

    @Test
    void theSameCardElsewhereGivesTheSamePins() throws Exception {
        Projection here = A2aDefinitions.of("news", raw("card-news.json"));
        Projection there = A2aDefinitions.of("headlines-copy", raw("card-news.json"));
        assertThat(there.items()).extracting(DeclaredCapability::pin)
                .containsExactlyElementsOf(here.items().stream().map(DeclaredCapability::pin).toList());
        assertThat(there.items().get(1).publishedName()).isNotEqualTo(here.items().get(1).publishedName());
    }

    @Test
    void cardPostedWithoutDefaultModesDiffersOnlyInTheModes() throws Exception {
        ObjectNode served = A2aDefinitions.read(raw("card-market-data.json"));
        ObjectNode posted = served.deepCopy();
        posted.remove("defaultInputModes");
        posted.remove("defaultOutputModes");
        Projection a = A2aDefinitions.of("market-data", served);
        Projection b = A2aDefinitions.of("market-data", posted);
        assertThat(changed(row(a, "card").definition(), row(b, "card").definition()))
                .containsExactly("defaultInputModes", "defaultOutputModes");
        assertThat(a.items().size()).isGreaterThan(1).isEqualTo(b.items().size());
        for (int i = 1; i < a.items().size(); i++) {
            assertThat(changed(a.items().get(i).definition(), b.items().get(i).definition()))
                    .containsExactly("inputModes", "outputModes");
        }
    }

    @Test
    void skillsWithoutAnIdAndRepeatedIds() throws Exception {
        ObjectNode card = A2aDefinitions.read(raw("card-v03-security.json"));
        com.fasterxml.jackson.databind.node.ArrayNode skills = (com.fasterxml.jackson.databind.node.ArrayNode) card.get("skills");
        skills.addObject().put("name", "No id");
        skills.addObject().put("id", "read").put("name", "Read again").put("description", "Later.");
        Projection p = A2aDefinitions.of("secured", card);
        assertThat(p.items()).extracting(DeclaredCapability::upstreamKey).containsExactly("card", "read", "list");
        assertThat(row(p, "read").definitionText()).contains("Read again");
        assertThat(p.notes()).containsExactly("A skill without an id was left out.",
                "A key was listed more than once, and the last one counts: read");
    }
}
