package com.ws.wsAgenticSecurityGateway.intent.wording;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.util.EnumMap;
import java.util.Map;
import java.util.Optional;

/**
 * The finance demo's words, read from the config pack the gateway ships (build order step 52), as a door that has the
 * pack approved reads them: for tests that check the finance demo's sentences are worded exactly as before.
 */
public final class FinanceWording {

    /** Where the shipped pack is on the class path. */
    public static final String PACK = "/intent/packs/finance/pack.json";

    private static volatile Wording words;

    private FinanceWording() {
    }

    /** The finance pack's words: every WORDING item, as a door with all of them in force reads them. */
    public static Wording get() {
        Wording w = words;
        if (w == null) {
            w = read();
            words = w;
        }
        return w;
    }

    /** A renderer that words every door, and no door, with the finance pack's words. */
    public static WordingRenderer renderer() {
        return WordingRenderer.always(get());
    }

    /** The pack's WORDING items by key, as written in the pack. */
    public static Map<String, JsonNode> items() {
        Map<String, JsonNode> out = new java.util.LinkedHashMap<>();
        for (JsonNode item : pack().path("items")) {
            if ("WORDING".equals(item.path("section").asText())) {
                out.put(item.path("key").asText(), item.path("body"));
            }
        }
        return out;
    }

    private static JsonNode pack() {
        try (InputStream in = FinanceWording.class.getResourceAsStream(PACK)) {
            if (in == null) {
                throw new IllegalStateException("The finance pack isn't on the class path: " + PACK);
            }
            return new ObjectMapper().readTree(in);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static Wording read() {
        Map<WordingKey, Wording.Text> texts = new EnumMap<>(WordingKey.class);
        for (Map.Entry<String, JsonNode> e : items().entrySet()) {
            Optional<WordingKey> key = WordingKey.of(e.getKey());
            if (key.isEmpty()) {
                throw new IllegalStateException("The finance pack has a wording key the gateway doesn't know: "
                        + e.getKey());
            }
            String text = e.getValue().path("text").asText(null);
            String one = e.getValue().path("textOne").asText(null);
            texts.put(key.get(), new Wording.Text(text, key.get().one() ? one : null));
        }
        return Wording.of(texts, "finance");
    }
}
