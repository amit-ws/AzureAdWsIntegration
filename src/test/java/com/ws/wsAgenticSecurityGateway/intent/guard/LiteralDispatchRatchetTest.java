package com.ws.wsAgenticSecurityGateway.intent.guard;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.intent.pack.PackValidator;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * No literal dispatch (engine plan M6): the engine never picks what to do by a name a config pack defines. A pack's
 * kinds, actions, request forms, approvals and relations, and the values an action's words are listed by (such as an
 * order's directions), are the pack's own: engine code that compares a value with one of them, or switches on one,
 * works for that pack only and breaks the next. The engine may name its closed catalogues (the texts, limits, parts of
 * a request form, action fields, effects, rules and formats every pack shares), and nothing else.
 *
 * <p>The names come from every shipped pack and the made-up test packs; the engine is the same set of files the
 * neutrality ratchet reads. A string literal counts when its whole value is such a name, in any case; comments don't.
 * Today's engine still names some, each listed in the allow file ({@value #ALLOW}: path, name, count and a reason
 * citing the plan item that takes it out). The test fails when a count goes up, and when one goes down, so the allow
 * file always says exactly what is left; on failure it prints the allow file to copy in, with any new name left out.
 */
class LiteralDispatchRatchetTest {

    static final String ALLOW = "src/test/resources/intent/guard/literal-dispatch-allow.tsv";
    static final List<String> PACK_FOLDERS = List.of("src/main/resources/intent/packs",
            "src/test/resources/intent/testpacks");
    static final Set<String> NAMED_SECTIONS = Set.of("KIND", "ACTION", "FORM", "APPROVAL", "RELATION");
    private static final Pattern PLAN_ITEM = Pattern.compile("\\bM\\d+[a-z]?\\b");

    record Key(String path, String name) implements Comparable<Key> {
        @Override
        public int compareTo(Key o) {
            int c = path.compareTo(o.path);
            return c != 0 ? c : name.compareTo(o.name);
        }
    }

    record Allowed(int count, String reason) {
    }

    // ── What packs define ────────────────────────────────────────────────────────────────────────────────

    /** The names packs define, by lower case, each as a pack writes it; catalogue names left out. */
    static Map<String, String> packNames() {
        Set<String> catalogue = new TreeSet<>(String.CASE_INSENSITIVE_ORDER);
        catalogue.addAll(PackValidator.catalogueNames());
        Map<String, String> out = new TreeMap<>();
        ObjectMapper json = new ObjectMapper();
        for (String folder : PACK_FOLDERS) {
            for (Path f : packFiles(Path.of(folder))) {
                JsonNode root;
                try {
                    root = json.readTree(Files.readString(f, StandardCharsets.UTF_8));
                } catch (IOException e) {
                    throw new UncheckedIOException(e);
                }
                for (JsonNode item : root.path("items")) {
                    List<String> names = new ArrayList<>();
                    if (NAMED_SECTIONS.contains(item.path("section").asText())) {
                        names.add(item.path("key").asText());
                    }
                    for (Iterator<Map.Entry<String, JsonNode>> it = item.path("body").fields(); it.hasNext(); ) {
                        Map.Entry<String, JsonNode> field = it.next();
                        if (item.path("section").asText().equals("ACTION") && field.getValue().isObject()) {
                            field.getValue().fieldNames().forEachRemaining(names::add);
                        }
                    }
                    for (String n : names) {
                        if (!n.isBlank() && !catalogue.contains(n)) {
                            out.putIfAbsent(n.toLowerCase(Locale.ROOT), n);
                        }
                    }
                }
            }
        }
        return out;
    }

    private static List<Path> packFiles(Path folder) {
        if (!Files.isDirectory(folder)) {
            throw new IllegalStateException("Pack folder missing: " + folder);
        }
        try (Stream<Path> s = Files.walk(folder, 2)) {
            return s.filter(p -> p.getFileName().toString().equals("pack.json")).sorted().toList();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    // ── What the engine names ────────────────────────────────────────────────────────────────────────────

    /** The literals of one source whose whole value is a pack's name: name to the lines it is on. */
    static Map<String, List<Integer>> hits(String source, Map<String, String> names) {
        Map<String, List<Integer>> out = new TreeMap<>();
        for (NeutralityRatchetTest.Literal l : NeutralityRatchetTest.lex(source).literals()) {
            String name = names.get(l.value().strip().toLowerCase(Locale.ROOT));
            if (name != null) {
                out.computeIfAbsent(name, k -> new ArrayList<>()).add(l.line());
            }
        }
        return out;
    }

    /** Today's hits across the engine, by file (under the main Java root) and name. */
    static Map<Key, List<Integer>> scanEngine(Map<String, String> names) throws IOException {
        Path root = Path.of(NeutralityRatchetTest.JAVA_ROOT);
        Map<Key, List<Integer>> out = new TreeMap<>();
        for (Path f : NeutralityRatchetTest.engineJava(root)) {
            String rel = root.relativize(f).toString().replace('\\', '/');
            hits(Files.readString(f, StandardCharsets.UTF_8), names).forEach((name, lines) ->
                    out.put(new Key(rel, name), lines));
        }
        return out;
    }

    static Map<Key, Allowed> parseAllow(List<String> lines, List<String> problems) {
        Map<Key, Allowed> out = new TreeMap<>();
        for (int i = 0; i < lines.size(); i++) {
            String line = lines.get(i);
            if (line.isBlank() || line.startsWith("#")) {
                continue;
            }
            String[] c = line.split("\t");
            if (c.length != 4 || !c[2].matches("[1-9][0-9]*")) {
                problems.add("allow line " + (i + 1) + " isn't path, name, count, reason: " + line);
                continue;
            }
            if (!PLAN_ITEM.matcher(c[3]).find()) {
                problems.add("allow line " + (i + 1) + " needs a reason that cites a plan item (M<n>): " + line);
            }
            if (!Files.isRegularFile(Path.of(NeutralityRatchetTest.JAVA_ROOT).resolve(c[0]))) {
                problems.add("allow line " + (i + 1) + " names a file that isn't there: " + c[0]);
            }
            if (out.put(new Key(c[0], c[1]), new Allowed(Integer.parseInt(c[2]), c[3])) != null) {
                problems.add("allow line " + (i + 1) + " repeats " + c[0] + " " + c[1]);
            }
        }
        return out;
    }

    /** Every difference between what the engine names and what the allow file allows, in plain lines. */
    static List<String> compare(Map<Key, List<Integer>> now, Map<Key, Allowed> allow) {
        List<String> out = new ArrayList<>();
        Set<Key> keys = new TreeSet<>(now.keySet());
        keys.addAll(allow.keySet());
        for (Key k : keys) {
            int count = now.getOrDefault(k, List.of()).size();
            Allowed a = allow.get(k);
            int allowed = a == null ? 0 : a.count();
            if (count > allowed) {
                out.add("RISE " + k.path() + " names \"" + k.name() + "\" " + count + " times (allowed " + allowed
                        + ") on lines " + now.get(k) + ": pick by the pack's items instead, or list it in " + ALLOW
                        + " with the plan item that takes it out");
            } else if (count < allowed) {
                out.add("FALL " + k.path() + " names \"" + k.name() + "\" " + count + " times (allowed " + allowed
                        + "): lower its allow line");
            }
        }
        return out;
    }

    /** The allow file as it should be: falls lowered (or taken out), rises left out. */
    static String allowCopy(Map<Key, List<Integer>> now, Map<Key, Allowed> allow, List<String> header) {
        StringBuilder sb = new StringBuilder();
        header.forEach(h -> sb.append(h).append('\n'));
        allow.forEach((k, a) -> {
            int count = Math.min(a.count(), now.getOrDefault(k, List.of()).size());
            if (count > 0) {
                sb.append(k.path()).append('\t').append(k.name()).append('\t').append(count).append('\t')
                        .append(a.reason()).append('\n');
            }
        });
        return sb.toString();
    }

    // ── Tests ────────────────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("The engine names no pack's names beyond its allow list, and the list says exactly what is left")
    void noLiteralDispatch() throws IOException {
        List<String> lines = Files.readAllLines(Path.of(ALLOW), StandardCharsets.UTF_8);
        List<String> problems = new ArrayList<>();
        Map<Key, Allowed> allow = parseAllow(lines, problems);
        Map<Key, List<Integer>> now = scanEngine(packNames());
        List<String> diff = compare(now, allow);
        List<String> all = new ArrayList<>(problems);
        all.addAll(diff);
        if (!all.isEmpty()) {
            List<String> header = lines.stream().filter(l -> l.startsWith("#")).toList();
            throw new AssertionError(String.join("\n", all) + "\n\nThe allow file with falls lowered and rises left "
                    + "out:\n" + allowCopy(now, allow, header));
        }
    }

    @Test
    @DisplayName("Pack names come from every pack; the catalogue the engine shares with packs is left out")
    void packNamesAreRead() {
        Map<String, String> names = packNames();
        assertThat(names.values()).contains("company", "order", "research", "look-up", "BUY", "SELL", "ticket",
                "refund", "notify", "found-tickets", "email-address");
        assertThat(names.keySet()).doesNotContain("send", "read", "change", "email", "number", "amount", "target",
                "money", "directions", "request-read", "named-most");
    }

    @Test
    @DisplayName("A literal counts when its whole value is a name, in any case; comments and longer text don't")
    void whatCounts() {
        Map<String, String> names = Map.of("buy", "BUY", "order", "order", "look-up", "look-up");
        String src = String.join("\n",
                "class X {",
                "  boolean a(String s) { return \"BUY\".equals(s); } // \"BUY\" in a comment",
                "  String b(String s) { switch (s) { case \"order\" -> { return \"Buy\"; } default -> { } } return null; }",
                "  /* \"look-up\" */ String c = \"look-up later\";",
                "  String d = \"\"\"",
                "      order",
                "      \"\"\";",
                "  String e = \" look-up \";",
                "}");
        Map<String, List<Integer>> hits = hits(src, names);
        assertThat(hits).containsOnlyKeys("BUY", "order", "look-up");
        assertThat(hits.get("BUY")).containsExactly(2, 3);
        assertThat(hits.get("order")).containsExactly(3, 5);
        assertThat(hits.get("look-up")).containsExactly(8);

        Map<Key, List<Integer>> now = Map.of(new Key("a/X.java", "BUY"), List.of(2, 3));
        assertThat(compare(now, Map.of(new Key("a/X.java", "BUY"), new Allowed(2, "M12")))).isEmpty();
        assertThat(compare(now, Map.of())).singleElement().asString().startsWith("RISE a/X.java names \"BUY\" 2");
        assertThat(compare(now, Map.of(new Key("a/X.java", "BUY"), new Allowed(3, "M12")))).singleElement()
                .asString().startsWith("FALL");
        assertThat(allowCopy(now, Map.of(new Key("a/X.java", "BUY"), new Allowed(3, "M12 reason")), List.of("# h")))
                .isEqualTo("# h\na/X.java\tBUY\t2\tM12 reason\n");

        List<String> problems = new ArrayList<>();
        parseAllow(List.of("intent/nope.java\tBUY\t1\tno plan item", "bad line"), problems);
        assertThat(problems).hasSize(3);
    }
}
