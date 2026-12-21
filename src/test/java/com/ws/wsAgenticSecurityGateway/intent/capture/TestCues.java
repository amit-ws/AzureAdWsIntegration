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
 * direction and each action's own words, as a door reads them once its actions are in force. The pack store's own
 * reading of a door is tested beside it (PackStoreTest).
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
        JsonNode root;
        try (InputStream in = TestCues.class.getClassLoader().getResourceAsStream(resource)) {
            if (in == null) {
                throw new IllegalArgumentException("No pack at " + resource);
            }
            root = new ObjectMapper().readTree(in);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        List<ClauseScanner.ActionWord> out = new ArrayList<>();
        for (JsonNode item : root.path("items")) {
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
}
