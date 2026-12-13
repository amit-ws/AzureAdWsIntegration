package com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.DoubleNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.Test;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** RFC 8785's own vectors: Appendix B's numbers, the §3.2.3 sample byte for byte, its key sorting, and the escapes. */
class Rfc8785Test {

    private static final Path DIR = Path.of("src/test/resources/capability/pin");
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final JsonNodeFactory NODES = JsonNodeFactory.instance;

    @Test
    void appendixBNumbers() throws Exception {
        List<String> rows = new ArrayList<>();
        for (String line : Files.readAllLines(DIR.resolve("rfc8785-numbers.tsv"), StandardCharsets.UTF_8)) {
            if (line.isBlank() || line.startsWith("#")) {
                continue;
            }
            String[] cols = line.split("\t");
            double value = Double.longBitsToDouble(Long.parseUnsignedLong(cols[0], 16));
            if (cols[1].equals("error")) {
                assertThatThrownBy(() -> Rfc8785.text(DoubleNode.valueOf(value)))
                        .isInstanceOf(IllegalArgumentException.class).hasMessageNotContaining("NaN");
            } else {
                assertThat(Rfc8785.text(DoubleNode.valueOf(value))).as(cols[0]).isEqualTo(cols[1]);
            }
            rows.add(cols[0]);
        }
        assertThat(rows).hasSizeGreaterThan(30).contains("0000000000000001", "444b1ae4d6e2ef50", "7fffffffffffffff");
    }

    @Test
    void sampleByteForByte() throws Exception {
        JsonNode sample = JSON.readTree(Files.readString(DIR.resolve("rfc8785-sample.json"), StandardCharsets.UTF_8));
        byte[] expected = Files.readAllBytes(DIR.resolve("rfc8785-sample.canonical"));
        assertThat(Rfc8785.bytes(sample)).isEqualTo(expected);
    }

    @Test
    void sortsKeysByUtf16CodeUnits() throws Exception {
        // RFC 8785 §3.2.3's sorting example: the surrogate pair of U+1F600 sorts before U+FB33.
        String text = "{\"\\u20ac\":\"Euro Sign\",\"\\r\":\"Carriage Return\",\"\\ufb33\":\"Hebrew Letter Dalet With Dagesh\","
                + "\"1\":\"One\",\"\\ud83d\\ude00\":\"Emoji: Grinning Face\",\"\\u0080\":\"Control\","
                + "\"\\u00f6\":\"Latin Small Letter O With Diaeresis\"}";
        JsonNode sorted = JSON.readTree(Rfc8785.text(JSON.readTree(text)));
        List<String> values = new ArrayList<>();
        sorted.elements().forEachRemaining(v -> values.add(v.textValue()));
        assertThat(values).containsExactly("Carriage Return", "One", "Control", "Latin Small Letter O With Diaeresis",
                "Euro Sign", "Emoji: Grinning Face", "Hebrew Letter Dalet With Dagesh");
    }

    @Test
    void escapes() {
        ObjectNode o = NODES.objectNode();
        o.put("s", "a\"b\\c\b\t\n\f\r\u0000\u001f/\u007f\u2028\u2029é😀");
        assertThat(Rfc8785.text(o)).isEqualTo(
                "{\"s\":\"a\\\"b\\\\c\\b\\t\\n\\f\\r\\u0000\\u001f/\u007f\u2028\u2029é😀\"}");
    }

    @Test
    void zeroOfEitherSignAndNumberKinds() {
        assertThat(Rfc8785.text(DoubleNode.valueOf(-0.0))).isEqualTo("0");
        assertThat(Rfc8785.text(NODES.numberNode(9007199254740993L))).isEqualTo("9007199254740992");
        assertThat(Rfc8785.text(NODES.numberNode(new BigInteger("100000000000000000000000")))).isEqualTo("1e+23");
        assertThat(Rfc8785.text(NODES.numberNode(new BigDecimal("4.50")))).isEqualTo("4.5");
        assertThat(Rfc8785.text(NODES.numberNode(7))).isEqualTo("7");
        assertThat(Rfc8785.text(NODES.numberNode(-1.5e-7))).isEqualTo("-1.5e-7");
    }

    @Test
    void notFiniteRefused() {
        assertThatThrownBy(() -> Rfc8785.text(DoubleNode.valueOf(Double.NaN))).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> Rfc8785.text(NODES.numberNode(new BigDecimal("1e400"))))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void loneSurrogateRefused() {
        for (String text : List.of("\ud83d", "a\ude00b", "\ud83dx", "x\ud83d")) {
            ObjectNode o = NODES.objectNode();
            o.put("s", text);
            assertThatThrownBy(() -> Rfc8785.text(o)).isInstanceOf(IllegalArgumentException.class)
                    .hasMessage("Text with a lone surrogate has no standard JSON form");
        }
        ObjectNode key = NODES.objectNode();
        key.put("\ude00", 1);
        assertThatThrownBy(() -> Rfc8785.text(key)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void arraysKeepTheirSequenceAndNoWhitespace() throws Exception {
        assertThat(Rfc8785.text(JSON.readTree("{ \"b\" : [3, 1, {\"z\": null, \"a\": false}], \"a\": {} }")))
                .isEqualTo("{\"a\":{},\"b\":[3,1,{\"a\":false,\"z\":null}]}");
    }
}
