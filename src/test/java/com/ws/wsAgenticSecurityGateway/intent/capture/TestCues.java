package com.ws.wsAgenticSecurityGateway.intent.capture;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.intent.kind.TestKinds;
import com.ws.wsAgenticSecurityGateway.intent.model.Clause;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.util.ArrayList;
import java.util.List;

/**
 * The action words of a config pack on the class path, for tests (build order step 67): each direction's words with its
 * direction and each action's own words, as a door reads them once its actions are in force; and, since build order
 * step 79, every word the pack gives the request reader ({@link DoorWords}). The pack store's own reading of a door is
 * tested beside it (PackStoreTest).
 */
public final class TestCues {

    private TestCues() {
    }

    /** The finance demo's action words, from the config pack the gateway ships. */
    public static List<ClauseScanner.ActionWord> finance() {
        return of(TestKinds.FINANCE);
    }

    /** The travel desk test pack's action words. */
    public static List<ClauseScanner.ActionWord> travelDesk() {
        return of(TestKinds.TRAVEL_DESK);
    }

    public static List<ClauseScanner.ActionWord> of(String resource) {
        List<ClauseScanner.ActionWord> out = new ArrayList<>();
        for (JsonNode item : pack(resource).path("items")) {
            if (!"ACTION".equals(item.path("section").asText())) {
                continue;
            }
            JsonNode body = item.path("body");
            Clause.Effect effect = Clause.Effect.valueOf(body.path("effect").asText());
            String action = item.path("key").asText();
            body.path("directions").fields().forEachRemaining(d -> d.getValue().forEach(
                    w -> out.add(new ClauseScanner.ActionWord(w.asText(), effect, d.getKey(), action))));
            body.path("words").forEach(w -> out.add(new ClauseScanner.ActionWord(w.asText(), effect, null, action)));
        }
        return List.copyOf(out);
    }

    /**
     * The words a config pack on the class path gives the request reader (build order step 79): its action words, and
     * the words its request forms list for a request open to values it doesn't name.
     */
    public static DoorWords words(String resource) {
        List<JsonNode> forms = new ArrayList<>();
        for (JsonNode item : pack(resource).path("items")) {
            if ("FORM".equals(item.path("section").asText())) {
                forms.add(item.path("body"));
            }
        }
        return new DoorWords(of(resource), forms);
    }

    /** The finance demo's words for the request reader, from the config pack the gateway ships. */
    public static DoorWords financeWords() {
        return words(TestKinds.FINANCE);
    }

    /** The travel desk test pack's words for the request reader. */
    public static DoorWords travelDeskWords() {
        return words(TestKinds.TRAVEL_DESK);
    }

    static JsonNode pack(String resource) {
        try (InputStream in = TestCues.class.getClassLoader().getResourceAsStream(resource)) {
            if (in == null) {
                throw new IllegalArgumentException("No pack at " + resource);
            }
            return new ObjectMapper().readTree(in);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
