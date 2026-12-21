package com.ws.wsAgenticSecurityGateway.intent.capture;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Build order step 77: the reader's answer is read strictly by the form it was asked with. One object with exactly
 * the form's fields, none twice, each of the form's type; anything else doesn't fit, and the request falls back.
 */
class CaptureFormTest {

    private static final CaptureForm FINANCE = CaptureFormGeneratorTest.gen().form(CaptureFormGeneratorTest.finance());
    private static final CaptureForm LEGACY = CaptureFormGeneratorTest.gen().legacy("instructions",
            CaptureFormGeneratorTest.resource("intent/capture-schema-v1.json"), "capture-v1");

    static final String SELL = "{\"mode\":\"CHANGE\",\"targets\":[{\"quote\":\"Intel\",\"value\":\"INTC\"}],"
            + "\"unnamedTargets\":false,\"direction\":{\"value\":\"SELL\",\"quote\":\"sell\"},\"quantity\":{\"quote\":"
            + "\"3\"},\"sendAsked\":false,\"recipient\":null}";

    @Test
    @DisplayName("An answer in the form's fields reads into every part of a reading")
    void reads() {
        assertThat(FINANCE.read(SELL)).isEqualTo(new CaptureOutput(CaptureOutput.CHANGE,
                List.of(new CaptureOutput.Target("INTC", "Intel")), false, new CaptureOutput.Pick("SELL", "sell"),
                new CaptureOutput.Quote("3"), false, null));
        assertThat(FINANCE.read("{\"recipient\":{\"quote\":\"me\"},\"sendAsked\":true,\"quantity\":null,"
                + "\"direction\":null,\"unnamedTargets\":true,\"targets\":[],\"mode\":\"READ\"}"))
                .as("in any order").isEqualTo(new CaptureOutput(CaptureOutput.READ, List.of(), true, null, null, true,
                        new CaptureOutput.Quote("me")));
        assertThat(FINANCE.read(" \n" + SELL + "\n ")).as("space around it").isNotNull();
    }

    @Test
    @DisplayName("Anything that doesn't fit the form exactly reads as nothing")
    void strict() {
        for (String bad : List.of(
                SELL.replace(",\"recipient\":null", ""),
                SELL.replace("\"recipient\":null", "\"recipient\":null,\"note\":\"x\""),
                SELL.replace("{\"mode\":\"CHANGE\",", "{\"mode\":\"CHANGE\",\"mode\":\"CHANGE\","),
                SELL + " {}",
                SELL + "x",
                "[" + SELL + "]",
                "\"CHANGE\"",
                "",
                "not json",
                SELL.replace("\"unnamedTargets\":false", "\"unnamedTargets\":\"false\""),
                SELL.replace("\"sendAsked\":false", "\"sendAsked\":0"),
                SELL.replace("[{\"quote\":\"Intel\",\"value\":\"INTC\"}]", "{\"quote\":\"Intel\",\"value\":\"INTC\"}"),
                SELL.replace("[{\"quote\":\"Intel\",\"value\":\"INTC\"}]", "[\"INTC\"]"),
                SELL.replace("\"value\":\"INTC\"}", "\"value\":\"INTC\",\"why\":\"x\"}"),
                SELL.replace("{\"quote\":\"Intel\",\"value\":\"INTC\"}", "{\"value\":\"INTC\"}"),
                SELL.replace("\"value\":\"INTC\"", "\"value\":5"),
                SELL.replace("{\"value\":\"SELL\",\"quote\":\"sell\"}", "\"SELL\""),
                SELL.replace("{\"value\":\"SELL\",\"quote\":\"sell\"}", "{\"value\":\"SELL\"}"),
                SELL.replace("{\"quote\":\"3\"}", "3"),
                SELL.replace("{\"quote\":\"3\"}", "{\"quote\":3}"),
                SELL.replace("\"recipient\":null", "\"recipient\":\"me\""),
                SELL.replace("\"mode\":\"CHANGE\"", "\"mode\":1"),
                SELL.replace("\"direction\"", "\"side\""))) {
            assertThat(FINANCE.read(bad)).as(bad).isNull();
        }
        assertThat(FINANCE.read(null)).isNull();
    }

    @Test
    @DisplayName("A mode the form doesn't have, and parts left empty, read as missing; the checks refuse them")
    void missing() {
        CaptureOutput write = FINANCE.read(SELL.replace("\"mode\":\"CHANGE\"", "\"mode\":\"WRITE\""));
        assertThat(write).isNotNull();
        assertThat(write.mode()).isNull();
        assertThat(FINANCE.read(SELL.replace("\"mode\":\"CHANGE\"", "\"mode\":null")).mode()).isNull();
        CaptureOutput empty = FINANCE.read(SELL.replace("[{\"quote\":\"Intel\",\"value\":\"INTC\"}]", "null")
                .replace("\"unnamedTargets\":false", "\"unnamedTargets\":null")
                .replace("\"sendAsked\":false", "\"sendAsked\":null"));
        assertThat(empty.targets()).isNull();
        assertThat(empty.unnamedTargets()).isNull();
        assertThat(empty.sendAsked()).isNull();
    }

    @Test
    @DisplayName("The legacy form reads answers in its own names: \"WRITE\" is a change and \"side\" its direction")
    void legacyNames() {
        String legacy = SELL.replace("\"CHANGE\"", "\"WRITE\"").replace("\"direction\"", "\"side\"");
        CaptureOutput read = LEGACY.read(legacy);
        assertThat(read).isEqualTo(FINANCE.read(SELL));
        assertThat(CaptureFormGenerator.readLegacy(legacy)).isEqualTo(read);
        assertThat(LEGACY.read(SELL)).as("the generated form's names don't fit the legacy form").isNull();
        assertThat(LEGACY.read(legacy.replace("\"WRITE\"", "\"CHANGE\"")).mode()).isNull();
        assertThat(LEGACY.modeWord(CaptureOutput.CHANGE)).isEqualTo("WRITE");
        assertThat(FINANCE.modeWord(CaptureOutput.CHANGE)).isEqualTo("CHANGE");
        assertThat(FINANCE.modeWord("other")).isNull();
        assertThat(FINANCE.fieldOf("other")).isNull();
    }

    @Test
    @DisplayName("A form without a part reads answers without it")
    void fewerParts() {
        CaptureForm desk = CaptureFormGeneratorTest.gen().form(CaptureFormGeneratorTest.desk());
        CaptureOutput read = desk.read("{\"mode\":\"READ\",\"targets\":[{\"quote\":\"T-1001\",\"value\":\"T-1001\"}],"
                + "\"unnamedTargets\":false,\"sendAsked\":false,\"recipient\":null}");
        assertThat(read).isEqualTo(new CaptureOutput(CaptureOutput.READ, List.of(new CaptureOutput.Target("T-1001",
                "T-1001")), false, null, null, false, null));
        assertThat(desk.read(SELL)).isNull();
    }
}
