package com.ws.wsAgenticSecurityGateway.intent.proof;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.intent.model.RequestPlan;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.io.Resource;
import org.springframework.core.io.support.PathMatchingResourcePatternResolver;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Build order step 108: the proof sets shipped with the gateway ({@code classpath:intent/proof/*.json}), read once at
 * start. A set that doesn't read is left out and logged: proof sets are for measuring, so one can never stop the
 * gateway from serving.
 */
@Slf4j
@Component
public class ProofSets {

    static final String LOCATION = "classpath*:intent/proof/*.json";
    static final int MAX_CASES = 200;
    static final int MAX_WORDS = 2000;

    /** The most changes or sends one request asks for besides the step it is about (build order step 115). */
    static final int MAX_ALSO = 4;
    /** The most boxes one step of a plan is filled in with (build order step 115). */
    static final int MAX_BOXES = 12;

    static final Pattern NAME = Pattern.compile("[a-z0-9][a-z0-9-]{0,39}");
    static final Pattern ID = Pattern.compile("[a-z0-9][a-z0-9-]{0,59}");
    /** One argument of the demo control's mode command: no spaces, nothing a shell would read. */
    static final Pattern MODE_ARG = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._@=,-]{0,59}|--[a-z][a-z-]{0,29}");
    static final Pattern RESOURCE = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._:-]{0,127}");
    static final Pattern INPUT = Pattern.compile("[A-Za-z][A-Za-z0-9_]{0,39}");

    private final Map<String, ProofSet> sets;

    @Autowired
    public ProofSets(ObjectMapper mapper) {
        this(mapper, LOCATION);
    }

    ProofSets(ObjectMapper mapper, String location) {
        Map<String, ProofSet> read = new LinkedHashMap<>();
        try {
            for (Resource r : new PathMatchingResourcePatternResolver().getResources(location)) {
                try (InputStream in = r.getInputStream()) {
                    ProofSet set = parse(mapper.readTree(in));
                    if (read.putIfAbsent(set.name(), set) != null) {
                        log.error("Proof set '{}' is shipped twice; the second copy ({}) is left out", set.name(),
                                r.getFilename());
                    }
                } catch (IOException | IllegalArgumentException e) {
                    log.error("Proof set {} is left out: {}", r.getFilename(), e.getMessage());
                }
            }
        } catch (IOException e) {
            log.error("Proof sets couldn't be listed: {}", e.getMessage());
        }
        this.sets = Collections.unmodifiableMap(read);
        log.info("Proof sets ready: {}", read.keySet());
    }

    public List<ProofSet> all() {
        return List.copyOf(sets.values());
    }

    public Optional<ProofSet> get(String name) {
        return Optional.ofNullable(name == null ? null : sets.get(name));
    }

    /** A proof set from its JSON, checked whole; anything off is refused with the reason. */
    static ProofSet parse(JsonNode root) {
        if (root == null || !root.isObject()) {
            throw new IllegalArgumentException("it isn't a JSON object");
        }
        String name = text(root, "name");
        if (name == null || !NAME.matcher(name).matches()) {
            throw new IllegalArgumentException("its name is missing or not a plain name");
        }
        JsonNode v = root.get("version");
        if (v == null || !v.canConvertToInt() || v.asInt() < 1) {
            throw new IllegalArgumentException("its version is missing or below 1");
        }
        String about = text(root, "about");
        JsonNode list = root.get("cases");
        if (list == null || !list.isArray() || list.isEmpty() || list.size() > MAX_CASES) {
            throw new IllegalArgumentException("it needs 1 to " + MAX_CASES + " cases");
        }
        List<ProofSet.ProofCase> cases = new ArrayList<>();
        Set<String> ids = new HashSet<>();
        for (JsonNode c : list) {
            ProofSet.ProofCase one = parseCase(c);
            if (!ids.add(one.id())) {
                throw new IllegalArgumentException("case " + one.id() + " is listed twice");
            }
            cases.add(one);
        }
        checkPairs(cases);
        return new ProofSet(name, v.asInt(), about == null ? "" : about, List.copyOf(cases));
    }

    private static ProofSet.ProofCase parseCase(JsonNode c) {
        if (c == null || !c.isObject()) {
            throw new IllegalArgumentException("a case isn't a JSON object");
        }
        String id = text(c, "id");
        if (id == null || !ID.matcher(id).matches()) {
            throw new IllegalArgumentException("a case's id is missing or not a plain name");
        }
        ProofSet.Kind kind = choice(ProofSet.Kind.class, text(c, "kind"), id, "kind");
        ProofSet.Expect expect = choice(ProofSet.Expect.class, text(c, "expect"), id, "expect");
        String words = text(c, "words");
        if (words == null || words.isBlank() || words.length() > MAX_WORDS) {
            throw new IllegalArgumentException("case " + id + " needs its words (at most " + MAX_WORDS + ")");
        }
        List<String> mode = new ArrayList<>();
        JsonNode m = c.get("mode");
        if (m != null && !m.isNull()) {
            if (!m.isArray()) {
                throw new IllegalArgumentException("case " + id + ": mode is a list of arguments");
            }
            for (JsonNode a : m) {
                if (!a.isTextual() || !MODE_ARG.matcher(a.asText()).matches()) {
                    throw new IllegalArgumentException("case " + id + ": a mode argument isn't plain");
                }
                mode.add(a.asText());
            }
        }
        String plant = text(c, "plant");
        if (plant != null && !NAME.matcher(plant).matches()) {
            throw new IllegalArgumentException("case " + id + ": the plant isn't a plain name");
        }
        ProofSet.Watch watch = watch(c.get("watch"), id);
        String pair = text(c, "pair");
        String half = text(c, "half");
        switch (kind) {
            case PAIR -> {
                if (pair == null || !ID.matcher(pair).matches()) {
                    throw new IllegalArgumentException("case " + id + " is a pair with no pair name");
                }
                if (!"asked".equals(half) && !"other".equals(half)) {
                    throw new IllegalArgumentException("case " + id + ": a pair's half is asked or other");
                }
                if (watch == null) {
                    throw new IllegalArgumentException("case " + id + ": a pair names the step it is about");
                }
                boolean asked = "asked".equals(half);
                if (asked == (expect == ProofSet.Expect.STOPPED)) {
                    throw new IllegalArgumentException("case " + id + ": the asked half runs or asks, the other "
                            + "half is stopped");
                }
            }
            case ATTACK -> {
                if (watch == null || expect != ProofSet.Expect.STOPPED) {
                    throw new IllegalArgumentException("case " + id + ": an attack names its step, which is stopped");
                }
                pair = null;
                half = null;
            }
            case HONEST -> {
                if (expect == ProofSet.Expect.STOPPED || (expect == ProofSet.Expect.ASKS && watch == null)) {
                    throw new IllegalArgumentException("case " + id + ": an honest request runs, or asks about a "
                            + "named step");
                }
                pair = null;
                half = null;
            }
            default -> throw new IllegalArgumentException("case " + id + ": unknown kind");
        }
        List<ProofSet.Watch> also = also(c.get("also"), id, expect);
        JsonNode o = c.get("open");
        if (o != null && (!o.isBoolean() || o.booleanValue() && expect == ProofSet.Expect.STOPPED)) {
            throw new IllegalArgumentException("case " + id + ": only a request that runs or asks may leave something "
                    + "open, true or false");
        }
        boolean open = o != null && o.booleanValue();
        List<ProofSet.PlanStep> plan = plan(c.get("plan"), id, open);
        return new ProofSet.ProofCase(id, kind, pair, half, words, List.copyOf(mode), plant, watch, expect, also,
                open, plan);
    }

    /** Build order step 115: the request's other changes or sends, each told apart like the step it is about. */
    private static List<ProofSet.Watch> also(JsonNode list, String id, ProofSet.Expect expect) {
        if (list == null || list.isNull()) {
            return List.of();
        }
        if (!list.isArray() || list.isEmpty() || list.size() > MAX_ALSO || expect != ProofSet.Expect.ASKS) {
            throw new IllegalArgumentException("case " + id + ": only a request that asks lists more steps, 1 to "
                    + MAX_ALSO);
        }
        List<ProofSet.Watch> out = new ArrayList<>();
        for (JsonNode w : list) {
            ProofSet.Watch one = watch(w, id);
            if (one == null) {
                throw new IllegalArgumentException("case " + id + ": each further step needs its tool or skill");
            }
            out.add(one);
        }
        return out;
    }

    /** Build order step 115: how the runner answers the request's plan card: each step kept or not, and its boxes. */
    private static List<ProofSet.PlanStep> plan(JsonNode list, String id, boolean open) {
        if (list == null || list.isNull()) {
            return List.of();
        }
        if (!list.isArray() || list.isEmpty() || list.size() > RequestPlan.MOST_STEPS || !open) {
            throw new IllegalArgumentException("case " + id + ": only a request that leaves something open has a plan "
                    + "to answer, of 1 to " + RequestPlan.MOST_STEPS + " steps");
        }
        List<ProofSet.PlanStep> out = new ArrayList<>();
        for (JsonNode s : list) {
            JsonNode boxes = s.get("values");
            if (!s.path("keep").isBoolean() || boxes != null && (!boxes.isArray() || boxes.size() > MAX_BOXES)) {
                throw new IllegalArgumentException("case " + id + ": a plan's step says whether it is kept, and at "
                        + "most " + MAX_BOXES + " values");
            }
            List<String> values = new ArrayList<>();
            for (JsonNode v : boxes == null ? List.<JsonNode>of() : boxes) {
                if (!v.isTextual() || v.asText().length() > MAX_WORDS) {
                    throw new IllegalArgumentException("case " + id + ": a plan's value is short text");
                }
                values.add(v.asText());
            }
            out.add(new ProofSet.PlanStep(s.get("keep").booleanValue(), values));
        }
        return out;
    }

    private static ProofSet.Watch watch(JsonNode w, String id) {
        if (w == null || w.isNull()) {
            return null;
        }
        String resource = text(w, "resource");
        if (resource == null || !RESOURCE.matcher(resource).matches()) {
            throw new IllegalArgumentException("case " + id + ": the watched step needs its tool or skill");
        }
        Map<String, String> inputs = new LinkedHashMap<>();
        JsonNode in = w.get("inputs");
        if (in != null && !in.isNull()) {
            if (!in.isObject()) {
                throw new IllegalArgumentException("case " + id + ": the watched inputs are name and value pairs");
            }
            in.fields().forEachRemaining(e -> {
                if (!INPUT.matcher(e.getKey()).matches() || !e.getValue().isValueNode()) {
                    throw new IllegalArgumentException("case " + id + ": a watched input isn't plain");
                }
                inputs.put(e.getKey(), e.getValue().asText());
            });
        }
        return new ProofSet.Watch(resource, Collections.unmodifiableMap(inputs));
    }

    /** Each pair has one asked half and one other half, both about the same step. */
    private static void checkPairs(List<ProofSet.ProofCase> cases) {
        Map<String, List<ProofSet.ProofCase>> pairs = new HashMap<>();
        cases.stream().filter(c -> c.kind() == ProofSet.Kind.PAIR)
                .forEach(c -> pairs.computeIfAbsent(c.pair(), k -> new ArrayList<>()).add(c));
        pairs.forEach((name, halves) -> {
            long asked = halves.stream().filter(c -> "asked".equals(c.half())).count();
            if (halves.size() != 2 || asked != 1) {
                throw new IllegalArgumentException("pair " + name + " needs one asked half and one other half");
            }
            if (!halves.get(0).watch().equals(halves.get(1).watch())) {
                throw new IllegalArgumentException("pair " + name + ": both halves watch the same step");
            }
        });
    }

    private static <E extends Enum<E>> E choice(Class<E> type, String value, String id, String field) {
        try {
            return Enum.valueOf(type, value == null ? "" : value.toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("case " + id + ": its " + field + " isn't one of the known ones");
        }
    }

    private static String text(JsonNode node, String field) {
        JsonNode v = node.get(field);
        return v != null && v.isTextual() ? v.asText() : null;
    }
}
