package com.ws.wsAgenticSecurityGateway.intent.guard;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.function.Predicate;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Finance words may only leave the engine (engine plan M0). The engine must end up domain-neutral: finance belongs in
 * a finance pack, not in engine Java. Today's engine still has finance in it, so this test pins today's count of
 * finance words per file and fails when any count goes up. When a milestone removes some, the baseline is lowered in
 * the same change. A word's total over all files may not go back up (CI compares the totals, see below); a row may go
 * up only as far as other rows of the same word go down.
 *
 * <p>Token-aware, not grep: Java is split into identifiers, string literals and comments, words are split at camel
 * case and underscores, and only whole words count. So {@code sideDoor}, {@code findAllByOrderBy...},
 * {@code naturalOrder()}, {@code @Order} and "in order to" are not finance, while {@code isTickerShaped} and
 * {@code "intent-change-in-research"} are. Engine words that only look like finance (send, email, quantity, amount,
 * currency, exchange, account, broker...) are never counted.
 *
 * <p>Baseline: {@value #BASELINE}. Rows: path (under the main Java root, or under main resources for engine resource
 * files), stream (id, str, shape, com, res), token, count (the digits 0-9 only), and an optional {@code # reason}. The
 * test never writes a file; on failure it prints the baseline to copy in. That copy records falls only, after a change
 * to the token table too: a rise is left out of it and listed apart, so it has to be taken out again, or listed in the
 * allow file ({@value #ALLOW}) with the plan item behind it. A row on a line the test can't read gets no RISE line and
 * isn't listed apart as a rise or an allow line: the problem for that line already names it. The copy leaves that row
 * out too and says so up front, since pasting it would delete the row: such a line is fixed by hand.
 *
 * <p>This test holds the code to the baseline file by file, so a row raised by hand in the same change passes it. CI
 * holds the baseline itself ({@value #CI_CHECK}, which reads the same file: {@link #ciReadsThisBaseline} checks
 * that): for each word (stream and token), the total over all files may not be higher than at the merge base with
 * the default branch, nor than at the previous push, each where the baseline is there, nor than in the baseline's
 * first version (the commit that first added it at its path). So a finance word that must stay goes in the allow
 * file, never in the baseline. Rows moved by hand to the file their words moved to, as when a file is renamed or
 * split, keep every total and pass when they are taken out and put back in the same push. What that leaves uncovered,
 * such as a raise back up to a level the totals fell from, in a push whose own failed run was left as it was, is
 * listed in the script. {@link #ciReadsThisBaseline} also checks the workflow ({@value #WORKFLOW}) runs that check
 * after the script's self-tests, even when a step before it failed: the self-tests check the workflow more closely,
 * but nothing would run them if their own step were taken out, while this test runs in the build.
 */
class NeutralityRatchetTest {

    static final String JAVA_ROOT = "src/main/java/com/ws/wsAgenticSecurityGateway";
    static final String RESOURCES = "src/main/resources";
    static final String BASELINE = "src/test/resources/intent/guard/neutrality-baseline.tsv";
    static final String ALLOW = "src/test/resources/intent/guard/neutrality-allow.tsv";
    /** CI's check of the baseline's totals, which names the baseline and allow files itself. */
    static final String CI_CHECK = ".github/scripts/neutrality_rises.py";
    /** The workflow that runs that check, and its self-tests first, on every push. */
    static final String WORKFLOW = ".github/workflows/ci.yml";
    static final String INTENT_IMPORT = "com.ws.wsAgenticSecurityGateway.intent.";

    // ── The token table ──────────────────────────────────────────────────────────────────────────────────

    /** Finance, wherever it appears: identifiers, strings and comments. */
    static final Set<String> STRONG = Set.of(
            "ticker", "tickers", "stock", "stocks", "company", "companies",
            "buy", "buys", "buying", "bought", "buyer", "buyers",
            "sell", "sells", "selling", "sold", "seller", "sellers",
            "purchase", "purchases", "purchasing", "trade", "trades", "trading", "trader", "traders",
            "research", "portfolio", "portfolios", "brokerage", "alphavantage", "nasdaq", "nyse",
            "equity", "equities", "dividend", "dividends", "earnings", "fundamentals",
            "invest", "invests", "investing", "investment", "investments", "investor", "investors",
            "advisor", "advisors", "adviser", "advisers",
            "aapl", "tsla", "msft", "nvda", "nke", "amzn", "googl",
            "apple", "tesla", "nvidia", "nike", "ford", "lookups");

    /** Finance in identifiers and strings, but only in context (see {@link #CONTEXT_RULES}). */
    static final Set<String> CONTEXT = Set.of("side", "sides", "order", "orders");

    /** Finance only in what people read: string literals. */
    static final Set<String> STRING_ONLY = Set.of(
            "share", "shares", "lookup", "price", "prices", "market", "markets", "news", "rival", "rivals",
            "competitor", "competitors", "competition", "peer", "peers", "makers", "manufacturers", "firms", "brands",
            "symbol", "symbols", "console");

    /** Engine words that only look like finance. Never counted; the table may not list them. */
    static final Set<String> NEVER = Set.of(
            "send", "email", "money", "reply", "update", "address", "switch", "quote", "quotes", "quantity",
            "amount", "amounts", "currency", "exchange", "account", "financial", "holding", "broker", "brokers",
            "finance", "meta", "microsoft", "amazon", "google");

    /** When a word is not finance: before one of these words, or after one of these. */
    record ContextRule(Set<String> words, Set<String> notBefore, Set<String> notAfter) {
    }

    static final List<ContextRule> CONTEXT_RULES = List.of(
            new ContextRule(Set.of("side", "sides"), Set.of("door", "doors", "effect", "effects"),
                    Set.of("other", "server", "client")),
            new ContextRule(Set.of("order", "orders"), Set.of("by", "ordered", "map"),
                    Set.of("natural", "in", "reverse", "insertion", "evaluation")),
            new ContextRule(Set.of("share", "shares"), Set.of("me"), Set.of()),
            new ContextRule(Set.of("symbol", "symbols"), Set.of(), Set.of("currency")),
            new ContextRule(Set.of("trade", "trades"), Set.of("off", "offs"), Set.of()));

    /** Value shapes that are finance's: a literal that starts like a ticker-code pattern. */
    static final Map<String, Pattern> SHAPES = Map.of("ticker-code", Pattern.compile("^\\^\\[A-Z\\]\\[A-Z0-9\\]\\{"));

    static final Set<String> JAVA_KEYWORDS = Set.of("abstract", "assert", "boolean", "break", "byte", "case",
            "catch", "char", "class", "const", "continue", "default", "do", "double", "else", "enum", "extends",
            "final", "finally", "float", "for", "goto", "if", "implements", "import", "instanceof", "int",
            "interface", "long", "native", "new", "package", "private", "protected", "public", "return", "short",
            "static", "strictfp", "super", "switch", "synchronized", "this", "throw", "throws", "transient", "try",
            "void", "volatile", "while", "true", "false", "null", "var", "record", "yield", "sealed", "permits");

    static final List<String> STREAMS = List.of("id", "str", "shape", "com", "res");

    /** A fingerprint of the table, kept in the baseline so a changed table regenerates the baseline with it. */
    static String tokenTableHash() {
        StringBuilder sb = new StringBuilder();
        sb.append("strong=").append(new TreeSet<>(STRONG)).append('\n');
        sb.append("context=").append(new TreeSet<>(CONTEXT)).append('\n');
        sb.append("string=").append(new TreeSet<>(STRING_ONLY)).append('\n');
        sb.append("never=").append(new TreeSet<>(NEVER)).append('\n');
        for (ContextRule r : CONTEXT_RULES) {
            sb.append("rule=").append(new TreeSet<>(r.words())).append('|').append(new TreeSet<>(r.notBefore()))
                    .append('|').append(new TreeSet<>(r.notAfter())).append('\n');
        }
        new TreeMap<>(SHAPES).forEach((k, v) -> sb.append("shape=").append(k).append('|').append(v.pattern())
                .append('\n'));
        try {
            return "sha256:" + HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(sb.toString().getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    // ── Lexing ───────────────────────────────────────────────────────────────────────────────────────────

    /** A piece of text from one stream on one line; context rules never look across pieces. */
    record Segment(int line, String stream, String text) {
    }

    /** A string literal's value, for the shape checks. */
    record Literal(int line, String value) {
    }

    record Lexed(List<Segment> segments, List<Literal> literals) {
    }

    private static final Pattern ANNOTATION_TYPE = Pattern.compile("@\\s*[A-Za-z_$][A-Za-z0-9_$.]*");
    private static final Pattern UNICODE_ESCAPE = Pattern.compile("(\\\\+)u+([0-9a-fA-F]{4})");

    /**
     * Splits Java source into code, string and comment text, line by line. Not a parser: enough to tell the three
     * apart (a {@code //} inside a string is not a comment, a {@code '"'} doesn't open a string, text blocks and
     * escapes are handled). In strings, a regex escape such as {@code \\b} is dropped with its letter, so
     * {@code "\\bbuy\\b"} reads "buy"; every other escape is a word break.
     */
    static Lexed lex(String source) {
        String src = source.replace("\r\n", "\n").replace('\r', '\n');
        checkUnicodeEscapes(src);
        List<Segment> segments = new ArrayList<>();
        List<Literal> literals = new ArrayList<>();
        StringBuilder code = new StringBuilder();
        StringBuilder comment = new StringBuilder();
        StringBuilder text = new StringBuilder();
        StringBuilder value = new StringBuilder();
        int line = 1;
        int literalLine = 1;
        String mode = "CODE";
        int i = 0;
        int n = src.length();
        while (i < n) {
            char c = src.charAt(i);
            switch (mode) {
                case "CODE" -> {
                    if (src.startsWith("//", i)) {
                        mode = "LINE_COMMENT";
                        i += 2;
                    } else if (src.startsWith("/*", i)) {
                        mode = "BLOCK_COMMENT";
                        i += 2;
                    } else if (src.startsWith("\"\"\"", i)) {
                        mode = "TEXT_BLOCK";
                        literalLine = line;
                        i += 3;
                    } else if (c == '"') {
                        mode = "STRING";
                        literalLine = line;
                        i++;
                    } else if (c == '\'') {
                        mode = "CHAR";
                        code.append(' ');
                        i++;
                    } else if (c == '\n') {
                        flushCode(segments, line, code);
                        line++;
                        i++;
                    } else {
                        code.append(c);
                        i++;
                    }
                }
                case "LINE_COMMENT" -> {
                    if (c == '\n') {
                        flush(segments, line, "com", comment);
                        flushCode(segments, line, code);
                        line++;
                        mode = "CODE";
                    } else {
                        comment.append(c);
                    }
                    i++;
                }
                case "BLOCK_COMMENT" -> {
                    if (src.startsWith("*/", i)) {
                        flush(segments, line, "com", comment);
                        mode = "CODE";
                        i += 2;
                    } else if (c == '\n') {
                        flush(segments, line, "com", comment);
                        flushCode(segments, line, code);
                        line++;
                        i++;
                    } else {
                        comment.append(c);
                        i++;
                    }
                }
                case "STRING", "TEXT_BLOCK" -> {
                    boolean block = mode.equals("TEXT_BLOCK");
                    if (block && src.startsWith("\"\"\"", i)) {
                        flush(segments, line, "str", text);
                        literals.add(new Literal(literalLine, value.toString()));
                        value.setLength(0);
                        mode = "CODE";
                        code.append(' ');
                        i += 3;
                    } else if (c == '\\' && i + 1 < n) {
                        i = escape(src, i, text, value);
                    } else if (!block && c == '"') {
                        flush(segments, line, "str", text);
                        literals.add(new Literal(literalLine, value.toString()));
                        value.setLength(0);
                        mode = "CODE";
                        code.append(' ');
                        i++;
                    } else if (c == '\n') {
                        flush(segments, line, "str", text); // a text block: one piece per line
                        flushCode(segments, line, code);
                        value.append('\n');
                        line++;
                        i++;
                    } else {
                        text.append(c);
                        value.append(c);
                        i++;
                    }
                }
                case "CHAR" -> {
                    if (c == '\\' && i + 1 < n) {
                        i += 2;
                    } else {
                        if (c == '\'') {
                            mode = "CODE";
                        } else if (c == '\n') {
                            line++;
                        }
                        i++;
                    }
                }
                default -> throw new IllegalStateException(mode);
            }
        }
        flush(segments, line, "com", comment);
        flush(segments, line, "str", text);
        flushCode(segments, line, code);
        return new Lexed(segments, literals);
    }

    /** One escape inside a string; returns where to go on. */
    private static int escape(String src, int i, StringBuilder text, StringBuilder value) {
        char next = src.charAt(i + 1);
        if (next == '\\' && i + 2 < src.length() && Character.isLetter(src.charAt(i + 2))) {
            // A regex escape written in source (\\b, \\s, \\p{Lu}): dropped with its letter, as a word break.
            int j = i + 3;
            char letter = src.charAt(i + 2);
            if ((letter == 'p' || letter == 'P') && j < src.length() && src.charAt(j) == '{') {
                int close = src.indexOf('}', j);
                j = close > 0 ? close + 1 : j;
            }
            text.append(' ');
            value.append('\\').append(src, i + 2, j);
            return j;
        }
        text.append(' ');
        switch (next) {
            case 'n' -> value.append('\n');
            case 't' -> value.append('\t');
            case 'r' -> value.append('\r');
            case 'b' -> value.append('\b');
            case 'f' -> value.append('\f');
            case 's' -> value.append(' ');
            case '"', '\'', '\\' -> value.append(next);
            default -> {
                // unicode and octal escapes: not needed for the shape checks
            }
        }
        return i + 2;
    }

    /**
     * Java turns unicode escapes into characters before reading the source, so one that makes a quote, a backslash,
     * a comment mark or a line break would change what the lexer must see. Refuse such files rather than miscount.
     */
    static void checkUnicodeEscapes(String src) {
        Matcher m = UNICODE_ESCAPE.matcher(src);
        while (m.find()) {
            if (m.group(1).length() % 2 == 0) {
                continue; // an escaped backslash followed by "u", not an escape
            }
            char ch = (char) Integer.parseInt(m.group(2), 16);
            if ("\"'\\/*\n\r".indexOf(ch) >= 0) {
                throw new IllegalStateException("A unicode escape for '" + ch + "' changes how Java reads this file; "
                        + "the ratchet can't scan it. Write the character itself.");
            }
        }
    }

    private static void flush(List<Segment> out, int line, String stream, StringBuilder sb) {
        if (!sb.isEmpty()) {
            out.add(new Segment(line, stream, sb.toString()));
            sb.setLength(0);
        }
    }

    /** Code text for one line, without package and import lines and without annotation type names. */
    private static void flushCode(List<Segment> out, int line, StringBuilder sb) {
        if (sb.isEmpty()) {
            return;
        }
        String t = sb.toString();
        sb.setLength(0);
        String trimmed = t.strip();
        if (trimmed.startsWith("package ") || trimmed.startsWith("import ")) {
            return;
        }
        out.add(new Segment(line, "id", ANNOTATION_TYPE.matcher(t).replaceAll(" ")));
    }

    // ── Words ────────────────────────────────────────────────────────────────────────────────────────────

    private static final Pattern WORD = Pattern.compile("[A-Za-z][A-Za-z0-9]*");
    private static final Pattern PART = Pattern.compile("[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|[0-9]+");

    /** Words split at camel case and anything that isn't a letter or digit, lower-cased. */
    static List<String> words(String text) {
        List<String> out = new ArrayList<>();
        Matcher w = WORD.matcher(text);
        while (w.find()) {
            Matcher p = PART.matcher(w.group());
            while (p.find()) {
                out.add(p.group().toLowerCase(java.util.Locale.ROOT));
            }
        }
        return out;
    }

    static boolean excluded(List<String> words, int i) {
        String w = words.get(i);
        String prev = i > 0 ? words.get(i - 1) : "";
        String next = i + 1 < words.size() ? words.get(i + 1) : "";
        for (ContextRule r : CONTEXT_RULES) {
            if (r.words().contains(w) && (r.notBefore().contains(next) || r.notAfter().contains(prev))) {
                return true;
            }
        }
        return false;
    }

    static boolean counts(String stream, String w) {
        return switch (stream) {
            case "id" -> STRONG.contains(w) || CONTEXT.contains(w);
            case "str", "res" -> STRONG.contains(w) || CONTEXT.contains(w) || STRING_ONLY.contains(w);
            case "com" -> STRONG.contains(w);
            default -> false;
        };
    }

    /** The finance hits in one piece of text. */
    static List<String> hits(String stream, String text) {
        List<String> words = words(text);
        List<String> out = new ArrayList<>();
        for (int i = 0; i < words.size(); i++) {
            if (counts(stream, words.get(i)) && !excluded(words, i)) {
                out.add(words.get(i));
            }
        }
        return out;
    }

    // ── Scanning ─────────────────────────────────────────────────────────────────────────────────────────

    /** One baseline key. */
    record Key(String path, String stream, String token) implements Comparable<Key> {
        @Override
        public int compareTo(Key o) {
            int c = path.compareTo(o.path);
            if (c == 0) {
                c = Integer.compare(STREAMS.indexOf(stream), STREAMS.indexOf(o.stream));
            }
            return c != 0 ? c : token.compareTo(o.token);
        }

        String row(int count) {
            return path + "\t" + stream + "\t" + token + "\t" + count;
        }
    }

    /** Every hit in one Java file, by key, with the lines it is on. */
    static Map<Key, List<Integer>> scanJava(String path, String source) {
        Map<Key, List<Integer>> out = new TreeMap<>();
        Lexed lexed = lex(source);
        for (Segment s : lexed.segments()) {
            for (String w : hits(s.stream(), s.text())) {
                out.computeIfAbsent(new Key(path, s.stream(), w), k -> new ArrayList<>()).add(s.line());
            }
        }
        for (Literal l : lexed.literals()) {
            SHAPES.forEach((name, p) -> {
                if (p.matcher(l.value()).find()) {
                    out.computeIfAbsent(new Key(path, "shape", name), k -> new ArrayList<>()).add(l.line());
                }
            });
        }
        return out;
    }

    /** Every hit in one engine resource file: plain text, every tier counts. */
    static Map<Key, List<Integer>> scanResource(String path, String text) {
        Map<Key, List<Integer>> out = new TreeMap<>();
        String[] lines = text.replace("\r\n", "\n").split("\n", -1);
        for (int i = 0; i < lines.length; i++) {
            for (String w : hits("res", lines[i])) {
                out.computeIfAbsent(new Key(path, "res", w), k -> new ArrayList<>()).add(i + 1);
            }
        }
        return out;
    }

    /**
     * The engine: everything under intent, orchestration and pdp; every other main file that imports intent; the
     * token minter, the token service, the audit service and the built-in recognisers; and engine resources.
     */
    static List<Path> engineJava(Path root) throws IOException {
        Set<Path> files = new TreeSet<>();
        for (String dir : List.of("intent", "orchestration", "pdp")) {
            Path d = root.resolve(dir);
            if (!Files.isDirectory(d)) {
                throw new IllegalStateException("Engine folder missing: " + d);
            }
            files.addAll(javaFiles(d));
        }
        for (String fixed : List.of("sts/service/StsService.java", "sts/service/HopTokenMinter.java",
                "audit/service/GatewayAuditService.java", "postprocessor/classifier/BuiltInRecognizers.java",
                "postprocessor/classifier/ValueShapes.java")) {
            Path f = root.resolve(fixed);
            if (!Files.isRegularFile(f)) {
                throw new IllegalStateException("Engine file missing: " + f);
            }
            files.add(f);
        }
        for (Path f : javaFiles(root)) {
            String src = Files.readString(f, StandardCharsets.UTF_8);
            if (src.contains("import " + INTENT_IMPORT) || src.contains("import static " + INTENT_IMPORT)) {
                files.add(f);
            }
        }
        return new ArrayList<>(files);
    }

    private static List<Path> javaFiles(Path dir) throws IOException {
        try (Stream<Path> s = Files.walk(dir)) {
            return s.filter(p -> p.toString().endsWith(".java") && Files.isRegularFile(p)).sorted().toList();
        }
    }

    /** Today's hits across the whole engine. */
    static Map<Key, List<Integer>> scanEngine() throws IOException {
        Path root = Path.of(JAVA_ROOT);
        Map<Key, List<Integer>> out = new TreeMap<>();
        for (Path f : engineJava(root)) {
            String rel = root.relativize(f).toString().replace('\\', '/');
            out.putAll(scanJava(rel, Files.readString(f, StandardCharsets.UTF_8)));
        }
        Path resources = Path.of(RESOURCES);
        Path engine = resources.resolve("intent/engine");
        if (Files.isDirectory(engine)) {
            try (Stream<Path> s = Files.walk(engine)) {
                for (Path f : s.filter(Files::isRegularFile).sorted().toList()) {
                    String rel = resources.relativize(f).toString().replace('\\', '/');
                    out.putAll(scanResource(rel, Files.readString(f, StandardCharsets.UTF_8)));
                }
            }
        }
        return out;
    }

    // ── The baseline ─────────────────────────────────────────────────────────────────────────────────────

    /**
     * A parsed baseline. {@code unreadable} holds the rows of lines that couldn't be read but still name a path, a
     * stream and a token: they are in {@code problems}, and no RISE or rise is reported for them.
     */
    record Baseline(String hash, Map<String, Integer> totals, Map<Key, Integer> rows, Set<Key> unreadable,
                    List<String> problems) {
    }

    record AllowEntry(Key key, int count, String reason) {
    }

    private static final Pattern PLAN_ITEM = Pattern.compile("\\bM\\d+[a-z]?\\b");
    private static final Pattern COUNT = Pattern.compile("[0-9]+");

    /**
     * A count as the baseline writes it: the digits 0-9 only, the way CI's check reads it too (Integer.parseInt alone
     * takes other scripts' digits). Null when it isn't one, or is too big for an int.
     */
    static Integer count(String s) {
        if (!COUNT.matcher(s).matches()) {
            return null;
        }
        try {
            return Integer.parseInt(s);
        } catch (NumberFormatException e) {
            return null;
        }
    }

    static Baseline parseBaseline(List<String> lines) {
        String hash = null;
        Map<String, Integer> totals = null;
        Map<Key, Integer> rows = new LinkedHashMap<>();
        Set<Key> unreadable = new TreeSet<>();
        List<String> problems = new ArrayList<>();
        boolean format = false;
        Key last = null;
        for (int i = 0; i < lines.size(); i++) {
            String line = lines.get(i);
            if (line.isBlank()) {
                continue;
            }
            if (line.startsWith("#")) {
                String[] h = line.substring(1).strip().split("\t");
                switch (h[0].strip()) {
                    case "format" -> format = h.length > 1 && h[1].strip().equals("1");
                    case "tokens" -> hash = h.length > 1 ? h[1].strip() : null;
                    case "totals" -> {
                        totals = new LinkedHashMap<>();
                        for (int j = 1; j < h.length; j++) {
                            String[] kv = h[j].strip().split("=");
                            Integer total = kv.length == 2 ? count(kv[1]) : null;
                            if (total == null) {
                                problems.add("baseline line " + (i + 1) + " has a total that isn't stream=count in "
                                        + "the digits 0-9: " + line);
                            } else {
                                totals.put(kv[0], total);
                            }
                        }
                    }
                    default -> {
                    }
                }
                continue;
            }
            String[] c = line.split("\t");
            if (c.length < 4 || (c.length > 4 && !c[4].startsWith("#")) || !STREAMS.contains(c[1])) {
                problems.add("baseline line " + (i + 1) + " isn't path, stream, token, count [, # reason]: " + line);
                if (c.length >= 3 && STREAMS.contains(c[1])) {
                    unreadable.add(new Key(c[0], c[1], c[2]));
                }
                continue;
            }
            Key k = new Key(c[0], c[1], c[2]);
            Integer count = count(c[3]);
            if (count == null) {
                problems.add("baseline line " + (i + 1) + " has no count in the digits 0-9: " + line);
                unreadable.add(k);
                continue;
            }
            if (count < 1) {
                problems.add("baseline line " + (i + 1) + " counts " + count + ": delete the row instead");
            }
            if (rows.containsKey(k)) {
                problems.add("baseline line " + (i + 1) + " repeats " + k.row(count));
            } else if (last != null && k.compareTo(last) < 0) {
                problems.add("baseline line " + (i + 1) + " is out of order: " + line);
            }
            rows.putIfAbsent(k, count);
            last = k;
        }
        if (!format) {
            problems.add("the baseline must say '# format\t1'");
        }
        if (totals == null) {
            problems.add("the baseline must carry '# totals'");
        } else {
            Map<String, Integer> actual = totalsOf(rows);
            if (!actual.equals(totals)) {
                problems.add("the baseline's totals " + totals + " don't match its rows " + actual);
            }
        }
        return new Baseline(hash, totals, rows, unreadable, problems);
    }

    static List<AllowEntry> parseAllow(List<String> lines, List<String> problems) {
        List<AllowEntry> out = new ArrayList<>();
        for (int i = 0; i < lines.size(); i++) {
            String line = lines.get(i);
            if (line.isBlank() || line.startsWith("#")) {
                continue;
            }
            String[] c = line.split("\t");
            if (c.length != 5 || !STREAMS.contains(c[1]) || !c[3].matches("[1-9][0-9]*")) {
                problems.add("allow line " + (i + 1) + " isn't path, stream, token, count, reason: " + line);
                continue;
            }
            if (!PLAN_ITEM.matcher(c[4]).find()) {
                problems.add("allow line " + (i + 1) + " needs a reason that cites a plan item (M<n>): " + line);
            }
            out.add(new AllowEntry(new Key(c[0], c[1], c[2]), Integer.parseInt(c[3]), c[4]));
        }
        return out;
    }

    static Map<String, Integer> totalsOf(Map<Key, Integer> rows) {
        Map<String, Integer> t = new LinkedHashMap<>();
        STREAMS.forEach(s -> t.put(s, 0));
        rows.forEach((k, v) -> t.merge(k.stream(), v, Integer::sum));
        return t;
    }

    /** Today's counts after the allowed residue is taken off; unused allowances are problems. */
    static Map<Key, Integer> counted(Map<Key, List<Integer>> hits, List<AllowEntry> allow, List<String> problems) {
        Map<Key, Integer> out = new TreeMap<>();
        hits.forEach((k, lines) -> out.put(k, lines.size()));
        for (AllowEntry a : allow) {
            int have = out.getOrDefault(a.key(), 0);
            if (have < a.count()) {
                problems.add("allowed " + a.key().row(a.count()) + " but the code has " + have
                        + ": lower or delete the allow entry");
                continue;
            }
            if (have == a.count()) {
                out.remove(a.key());
            } else {
                out.put(a.key(), have - a.count());
            }
        }
        return out;
    }

    /**
     * The counts to print as the baseline to copy in. They record falls only: a count above the committed one is
     * printed at the committed value and a word new to a file not at all, so pasting the copy can't wave a rise
     * through. That holds when the token table changed too: the words a new table counts for the first time are
     * rises like any other, listed apart by {@link #rises}.
     */
    static Map<Key, Integer> copyIn(Map<Key, Integer> now, Baseline baseline) {
        Map<Key, Integer> out = new TreeMap<>();
        now.forEach((k, v) -> {
            int kept = Math.min(v, baseline.rows().getOrDefault(k, 0));
            if (kept > 0) {
                out.put(k, kept);
            }
        });
        return out;
    }

    /**
     * How far each count is above the committed one (all of it, for a word new to a file); the copy leaves it out. A
     * row on a line that couldn't be read isn't one: its problem line names it.
     */
    static Map<Key, Integer> rises(Map<Key, Integer> now, Baseline baseline) {
        Map<Key, Integer> out = new TreeMap<>();
        now.forEach((k, v) -> {
            int over = v - baseline.rows().getOrDefault(k, 0);
            if (over > 0 && !baseline.unreadable().contains(k)) {
                out.put(k, over);
            }
        });
        return out;
    }

    /** Rises as allow lines, the reason left to fill in: until it names the plan item ({@code M<n>}) it's refused. */
    static String allowLines(Map<Key, Integer> rises) {
        StringBuilder sb = new StringBuilder();
        rises.forEach((k, v) -> sb.append(k.row(v)).append("\twhy it stays, and the plan item behind it\n"));
        return sb.toString();
    }

    /**
     * What the ratchet prints when it fails: the problems, then the baseline to copy in and the rises it leaves out, as
     * allow lines. It also leaves out the rows on lines that couldn't be read, and says so before the copy.
     */
    static String report(List<String> problems, Map<Key, Integer> now, Baseline baseline, String hash) {
        Map<Key, Integer> rises = rises(now, baseline);
        int unreadable = baseline.unreadable().size();
        return String.join("\n", problems) + "\n\nThe baseline to copy in (" + BASELINE + "). It records falls only: "
                + "a rise above stays until it's taken out or allowed."
                + (unreadable == 0 ? "" : " It also leaves out the " + unreadable + " row(s) on lines that couldn't be "
                + "read (named above): fix those lines by hand instead of pasting this copy, since pasting it deletes "
                + "those rows and the next run would report their words as rises.")
                + "\n" + regenerate(copyIn(now, baseline), hash)
                + (rises.isEmpty() ? "" : "\nLeft out of that copy: " + rises.size() + " rise(s). Take each out "
                + "again, or add it to the allow file (" + ALLOW + ") with its reason and the plan item (M<n>) "
                + "behind it. Raising the baseline instead passes this test, but CI fails when a word's total over "
                + "all files is higher than at the merge base with the default branch, at the previous push or in "
                + "the baseline's first version. Rows moved with their words, as for a renamed or split file, keep "
                + "the totals when they are taken out and put back in the same push: move them to the new path by "
                + "hand.\n"
                + allowLines(rises));
    }

    /** The baseline file for these counts. */
    static String regenerate(Map<Key, Integer> now, String hash) {
        StringBuilder sb = new StringBuilder();
        sb.append("# NeutralityRatchetTest baseline: finance words left in engine code. Rows may only be lowered or "
                + "deleted.\n");
        sb.append("# format\t1\n");
        sb.append("# tokens\t").append(hash).append('\n');
        sb.append("# totals");
        totalsOf(now).forEach((s, v) -> sb.append('\t').append(s).append('=').append(v));
        sb.append('\n');
        now.forEach((k, v) -> sb.append(k.row(v)).append('\n'));
        return sb.toString();
    }

    /** Every way today's code and the baseline disagree. */
    static List<String> compare(Baseline baseline, Map<Key, Integer> now, Map<Key, List<Integer>> hits, String hash,
                                Predicate<String> fileExists) {
        List<String> out = new ArrayList<>(baseline.problems());
        if (!hash.equals(baseline.hash())) {
            out.add("token list changed (baseline " + baseline.hash() + ", test " + hash + "): commit the new table "
                    + "and the regenerated baseline together");
        }
        for (Map.Entry<Key, Integer> e : now.entrySet()) {
            Key k = e.getKey();
            if (baseline.unreadable().contains(k)) {
                continue; // its line couldn't be read, which a problem above already says
            }
            int was = baseline.rows().getOrDefault(k, 0);
            if (e.getValue() > was) {
                out.add("RISE " + k.path() + " " + k.stream() + " '" + k.token() + "': " + was + " → " + e.getValue()
                        + " at line(s) " + hits.getOrDefault(k, List.of())
                        + ". Finance words may only leave the engine: put it in the finance setup instead, or, if it"
                        + " must stay, list it in the allow file with the plan item (M<n>) behind it");
            } else if (e.getValue() < was) {
                out.add("fall not recorded: write the row " + k.row(e.getValue()));
            }
        }
        for (Map.Entry<Key, Integer> e : baseline.rows().entrySet()) {
            Key k = e.getKey();
            if (now.containsKey(k)) {
                continue;
            }
            if (!fileExists.test(k.path())) {
                out.add("stale row, its file is gone: delete " + k.row(e.getValue()));
            } else {
                out.add("fall not recorded: delete the row " + k.row(e.getValue()));
            }
        }
        return out;
    }

    private static List<String> readLines(String path) {
        try {
            return Files.readAllLines(Path.of(path), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static boolean engineFileExists(String rel) {
        return Files.isRegularFile(Path.of(JAVA_ROOT).resolve(rel)) || Files.isRegularFile(Path.of(RESOURCES)
                .resolve(rel));
    }

    // ── The test ─────────────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("finance words in engine code never go up; a fall is recorded in the same change")
    void ratchet() throws IOException {
        Map<Key, List<Integer>> hits = scanEngine();
        List<String> problems = new ArrayList<>();
        List<AllowEntry> allow = parseAllow(readLines(ALLOW), problems);
        Map<Key, Integer> now = counted(hits, allow, problems);
        Baseline baseline = parseBaseline(readLines(BASELINE));
        problems.addAll(compare(baseline, now, hits, tokenTableHash(), NeutralityRatchetTest::engineFileExists));
        assertThat(problems).as("%s", report(problems, now, baseline, tokenTableHash())).isEmpty();
    }

    @Test
    @DisplayName("CI's check of the baseline's totals reads this baseline, names this allow file, and runs on every "
            + "push after its self-tests")
    void ciReadsThisBaseline() throws IOException {
        String script = Files.readString(Path.of(CI_CHECK), StandardCharsets.UTF_8);
        for (Map.Entry<String, String> constant : Map.of("BASELINE", BASELINE, "ALLOW", ALLOW).entrySet()) {
            Matcher m = Pattern.compile("(?m)^" + constant.getKey() + " = \"([^\"\\n]*)\"$").matcher(script);
            List<String> named = new ArrayList<>();
            while (m.find()) {
                named.add(m.group(1));
            }
            assertThat(named).as("%s must set %s once, to this test's %s. The script reads the baseline and names "
                    + "the allow file at its own paths, so a file moved in the test alone would leave CI on the old "
                    + "path: move it in both", CI_CHECK, constant.getKey(), constant.getKey())
                    .containsExactly(constant.getValue());
        }
        // The workflow runs it on every push, after its self-tests and even when a step before it failed.
        List<String> workflow = Files.readAllLines(Path.of(WORKFLOW), StandardCharsets.UTF_8).stream()
                .map(String::strip).toList();
        int selfTests = workflow.indexOf("run: python3 -B -m unittest discover -s .github/scripts -p 'test_*.py'");
        int check = workflow.indexOf("run: python3 -B " + CI_CHECK + " \"$DEFAULT_BRANCH\" \"$BEFORE\"");
        assertThat(selfTests).as("%s must run the self-tests of the scripts in .github/scripts", WORKFLOW)
                .isNotNegative();
        assertThat(check).as("%s must run %s after those self-tests", WORKFLOW, CI_CHECK).isGreaterThan(selfTests);
        int start = check;
        int end = check + 1;
        while (start > 0 && !workflow.get(start).startsWith("- ")) {
            start--;
        }
        while (end < workflow.size() && !workflow.get(end).startsWith("- ")) {
            end++;
        }
        assertThat(workflow.subList(start, end)).as("%s's step must run even when a step before it failed", CI_CHECK)
                .contains("if: ${{ !cancelled() }}");
    }

    @Test
    @DisplayName("the scan sees the engine: intent, orchestration, pdp, the fixed files and intent's importers")
    void scope() throws IOException {
        List<Path> files = engineJava(Path.of(JAVA_ROOT));
        Path root = Path.of(JAVA_ROOT);
        List<String> rel = files.stream().map(f -> root.relativize(f).toString().replace('\\', '/')).toList();
        assertThat(rel.stream().filter(p -> p.startsWith("intent/"))).hasSizeGreaterThan(50);
        assertThat(rel).contains("orchestration/HopOrchestrator.java", "pdp/service/CedarPolicyEngine.java",
                "sts/service/HopTokenMinter.java", "sts/service/StsService.java",
                "audit/service/GatewayAuditService.java", "postprocessor/classifier/BuiltInRecognizers.java",
                "postprocessor/classifier/ValueShapes.java", "protocol/a2a/inbound/A2aMessageMapper.java");
        assertThat(rel).doesNotContain("admin/DashboardController.java");
    }

    // ── The ratchet's own checks ─────────────────────────────────────────────────────────────────────────

    @Nested
    @DisplayName("the token table")
    class Table {

        @Test
        @DisplayName("no word is both finance and never-finance, and no Java keyword is listed")
        void disjoint() {
            Set<String> all = new TreeSet<>();
            all.addAll(STRONG);
            all.addAll(CONTEXT);
            all.addAll(STRING_ONLY);
            assertThat(STRONG.size() + CONTEXT.size() + STRING_ONLY.size()).isEqualTo(all.size());
            assertThat(all).doesNotContainAnyElementsOf(NEVER).doesNotContainAnyElementsOf(JAVA_KEYWORDS);
            assertThat(STRONG).hasSize(63);
            assertThat(STRING_ONLY).hasSize(22);
        }

        @Test
        @DisplayName("every context word has a rule and every rule word is listed")
        void rulesCover() {
            Set<String> ruled = CONTEXT_RULES.stream().flatMap(r -> r.words().stream()).collect(Collectors.toSet());
            assertThat(ruled).containsAll(CONTEXT);
        }
    }

    @Nested
    @DisplayName("the lexer")
    class LexerChecks {

        private Map<String, Integer> tally(String source) {
            Map<String, Integer> out = new TreeMap<>();
            scanJava("X.java", source).forEach((k, v) -> out.put(k.stream() + ":" + k.token(), v.size()));
            return out;
        }

        @Test
        @DisplayName("camel case, underscores and hyphens split into the same words")
        void splitting() {
            assertThat(words("isTickerShaped")).containsExactly("is", "ticker", "shaped");
            assertThat(words("intentChangeInResearch")).containsExactly("intent", "change", "in", "research");
            assertThat(words("intent-change-in-research")).containsExactly("intent", "change", "in", "research");
            assertThat(words("MAX_COMPANIES_SHOWN")).containsExactly("max", "companies", "shown");
            assertThat(words("HTTPServerError")).containsExactly("http", "server", "error");
        }

        @Test
        @DisplayName("each stream is read for itself: identifiers, strings, comments")
        void streams() {
            String src = """
                    class A {
                        // the company asked
                        boolean isTickerShaped = true; /* buy it */
                        String s = "a news story";
                    }
                    """;
            assertThat(tally(src)).containsExactly(Map.entry("com:buy", 1), Map.entry("com:company", 1),
                    Map.entry("id:ticker", 1), Map.entry("str:news", 1));
        }

        @Test
        @DisplayName("whole words only: no hit inside another word")
        void wholeWords() {
            assertThat(tally("class A { int pdpEventsLast24h; String s = \"stocking\"; }")).isEmpty();
        }

        @Test
        @DisplayName("not finance: side door, order-by queries, natural order, @Order, 'in order to', trade-offs")
        void notFinance() {
            String src = """
                    @Order(1)
                    class PlaygroundSideDoorGuard {
                        List<X> findAllByOrderByCreatedAtDesc();
                        Comparator<X> c = Comparator.naturalOrder();
                        String s = "the other side reported a problem, in order to help";
                        String t = "a trade-off";
                    }
                    """;
            assertThat(tally(src)).isEmpty();
        }

        @Test
        @DisplayName("finance: the order side, a ticker, research rule ids, buy cues in a regex")
        void finance() {
            String src = """
                    class A {
                        String side = spec.side();
                        String rule = "intent-change-in-research";
                        Pattern p = Pattern.compile("\\\\bbuy\\\\b|\\\\p{Lu}sell");
                    }
                    """;
            assertThat(tally(src)).containsEntry("id:side", 2).containsEntry("str:research", 1)
                    .containsEntry("str:buy", 1).containsEntry("str:sell", 1);
        }

        @Test
        @DisplayName("a // inside a string isn't a comment; a quote in a char doesn't open a string")
        void tricky() {
            String src = """
                    class A {
                        String url = "http://example.com/stock";
                        char q = '"'; int research = 1;
                    }
                    """;
            assertThat(tally(src)).containsExactly(Map.entry("id:research", 1), Map.entry("str:stock", 1));
        }

        @Test
        @DisplayName("package and import lines and annotation names are skipped; annotation arguments are read")
        void skipped() {
            String src = """
                    package com.example.stock;
                    import com.example.ticker.Tool;
                    @Research(note = "a ticker")
                    class A {}
                    """;
            assertThat(tally(src)).containsExactly(Map.entry("str:ticker", 1));
        }

        @Test
        @DisplayName("text blocks are strings, read line by line")
        void textBlocks() {
            String src = "class A {\n    String p = \"\"\"\n        list the companies\n        side by side\n"
                    + "        \"\"\";\n}\n";
            Map<Key, List<Integer>> hits = scanJava("X.java", src);
            assertThat(hits.get(new Key("X.java", "str", "companies"))).containsExactly(3);
            assertThat(hits.get(new Key("X.java", "str", "side"))).containsExactly(4, 4);
        }

        @Test
        @DisplayName("a ticker-code pattern is a shape hit")
        void shape() {
            String src = "class A { static final String P = \"^[A-Z][A-Z0-9]{0,9}([.-][A-Z0-9]{1,4}){0,2}$\"; }";
            assertThat(tally(src)).containsExactly(Map.entry("shape:ticker-code", 1));
        }

        @Test
        @DisplayName("lines are counted right through comments, strings and text blocks")
        void lines() {
            String src = "class A {\n/* one\n two */\nString a = \"x\";\n// three\nint stock;\n}\n";
            assertThat(scanJava("X.java", src).get(new Key("X.java", "id", "stock"))).containsExactly(6);
        }

        @Test
        @DisplayName("a unicode escape that changes how Java reads the file is refused; \\u0000 is fine")
        void unicodeEscapes() {
            checkUnicodeEscapes("char c = '\\u0000';");
            checkUnicodeEscapes("String s = \"\\\\u0022\";");
            org.assertj.core.api.Assertions.assertThatThrownBy(() -> checkUnicodeEscapes("String s = \\u0022x\";"))
                    .isInstanceOf(IllegalStateException.class);
        }
    }

    @Nested
    @DisplayName("the baseline rules")
    class Rules {

        private final String hash = tokenTableHash();
        private final Key side = new Key("intent/A.java", "id", "side");
        private final Key buy = new Key("intent/A.java", "str", "buy");

        private Baseline baseline(String... rows) {
            Map<Key, Integer> parsed = new TreeMap<>();
            for (String r : rows) {
                String[] c = r.split("\t");
                parsed.put(new Key(c[0], c[1], c[2]), Integer.parseInt(c[3]));
            }
            List<String> lines = new ArrayList<>(List.of(regenerate(parsed, hash).split("\n")));
            return parseBaseline(lines);
        }

        private Map<Key, List<Integer>> hits(Object... keyAndLines) {
            Map<Key, List<Integer>> out = new TreeMap<>();
            for (int i = 0; i < keyAndLines.length; i += 2) {
                @SuppressWarnings("unchecked")
                List<Integer> lines = (List<Integer>) keyAndLines[i + 1];
                out.put((Key) keyAndLines[i], lines);
            }
            return out;
        }

        private List<String> problems(Baseline b, Map<Key, List<Integer>> hits) {
            List<String> problems = new ArrayList<>();
            Map<Key, Integer> now = counted(hits, List.of(), problems);
            problems.addAll(compare(b, now, hits, hash, p -> true));
            return problems;
        }

        @Test
        @DisplayName("equal counts pass")
        void equal() {
            assertThat(problems(baseline(side.row(2)), hits(side, List.of(3, 9)))).isEmpty();
        }

        @Test
        @DisplayName("a count going up fails, with the lines")
        void rise() {
            assertThat(problems(baseline(side.row(2)), hits(side, List.of(3, 9, 12)))).singleElement().asString()
                    .startsWith("RISE intent/A.java id 'side': 2 → 3").contains("[3, 9, 12]");
        }

        @Test
        @DisplayName("the baseline printed to copy in records falls only, after a token table change too; rises are "
                + "listed apart")
        void copyInRecordsFallsOnly() {
            Baseline b = baseline(side.row(2), buy.row(3));
            Key sell = new Key("intent/B.java", "id", "sell");
            Map<Key, Integer> now = new TreeMap<>(Map.of(side, 5, buy, 1, sell, 2));
            assertThat(copyIn(now, b)).isEqualTo(Map.of(side, 2, buy, 1));
            assertThat(rises(now, b)).isEqualTo(Map.of(side, 3, sell, 2));
            Baseline oldTable = parseBaseline(List.of("# format\t1", "# tokens\tsha256:old",
                    "# totals\tid=2\tstr=0\tshape=0\tcom=0\tres=0", side.row(2)));
            assertThat(copyIn(now, oldTable)).isEqualTo(Map.of(side, 2));
            assertThat(rises(now, oldTable)).isEqualTo(Map.of(side, 3, buy, 1, sell, 2));
            assertThat(report(List.of(), now, b, hash)).contains("Left out of that copy: 2 rise(s).")
                    .doesNotContain("couldn't be read");
        }

        @Test
        @DisplayName("rises are printed as allow lines, refused until their reason names the plan item")
        void risesAsAllowLines() {
            List<String> problems = new ArrayList<>();
            List<AllowEntry> printed = parseAllow(List.of(allowLines(Map.of(side, 3)).split("\n")), problems);
            assertThat(printed).singleElement().satisfies(a -> {
                assertThat(a.key()).isEqualTo(side);
                assertThat(a.count()).isEqualTo(3);
            });
            assertThat(problems).singleElement().asString().contains("cites a plan item");
        }

        @Test
        @DisplayName("a word new to a file fails")
        void newKey() {
            assertThat(problems(baseline(side.row(1)), hits(side, List.of(3), buy, List.of(4))))
                    .singleElement().asString().startsWith("RISE intent/A.java str 'buy': 0 → 1");
        }

        @Test
        @DisplayName("a fall must be written down: the lower row, or the row deleted")
        void fall() {
            assertThat(problems(baseline(side.row(2), buy.row(1)), hits(side, List.of(3))))
                    .containsExactlyInAnyOrder("fall not recorded: write the row intent/A.java\tid\tside\t1",
                            "fall not recorded: delete the row intent/A.java\tstr\tbuy\t1");
        }

        @Test
        @DisplayName("a row for a file that's gone is stale")
        void stale() {
            List<String> problems = new ArrayList<>();
            problems.addAll(compare(baseline(side.row(1)), Map.of(), Map.of(), hash, p -> false));
            assertThat(problems).singleElement().asString().startsWith("stale row");
        }

        @Test
        @DisplayName("bad files: wrong totals, out of order, repeated, zero counts, missing header")
        void badFiles() {
            Baseline wrongTotals = parseBaseline(List.of("# format\t1", "# tokens\t" + hash,
                    "# totals\tid=5\tstr=0\tshape=0\tcom=0\tres=0", side.row(2)));
            assertThat(wrongTotals.problems()).singleElement().asString().contains("totals");
            Baseline disorder = parseBaseline(List.of("# format\t1", "# tokens\t" + hash,
                    "# totals\tid=2\tstr=1\tshape=0\tcom=0\tres=0", "intent/B.java\tid\tside\t2", buy.row(1)));
            assertThat(disorder.problems()).singleElement().asString().contains("out of order");
            Baseline repeated = parseBaseline(List.of("# format\t1", "# tokens\t" + hash,
                    "# totals\tid=3\tstr=0\tshape=0\tcom=0\tres=0", side.row(1), side.row(2)));
            assertThat(repeated.problems()).anySatisfy(p -> assertThat(p).contains("repeats"));
            Baseline zero = parseBaseline(List.of("# format\t1", "# tokens\t" + hash,
                    "# totals\tid=0\tstr=0\tshape=0\tcom=0\tres=0", side.row(0)));
            assertThat(zero.problems()).anySatisfy(p -> assertThat(p).contains("delete the row instead"));
            Baseline headless = parseBaseline(List.of(side.row(1)));
            assertThat(headless.problems()).hasSize(2);
        }

        @Test
        @DisplayName("counts and totals are the digits 0-9 only, as CI's check reads them: other digits and signs fail")
        void digitsOnly() {
            Baseline arabicIndic = parseBaseline(List.of("# format\t1", "# tokens\t" + hash,
                    "# totals\tid=3\tstr=0\tshape=0\tcom=0\tres=0", "intent/A.java\tid\tside\t٣"));
            assertThat(arabicIndic.problems())
                    .anySatisfy(p -> assertThat(p).startsWith("baseline line 4 has no count in the digits 0-9"));
            assertThat(arabicIndic.rows()).doesNotContainKey(side);
            Baseline signed = parseBaseline(List.of("# format\t1", "# tokens\t" + hash,
                    "# totals\tid=3\tstr=0\tshape=0\tcom=0\tres=0", "intent/A.java\tid\tside\t+3"));
            assertThat(signed.problems())
                    .anySatisfy(p -> assertThat(p).startsWith("baseline line 4 has no count in the digits 0-9"));
            Baseline total = parseBaseline(List.of("# format\t1", "# tokens\t" + hash,
                    "# totals\tid=٣\tstr=0\tshape=0\tcom=0\tres=0", side.row(3)));
            assertThat(total.problems()).anySatisfy(p -> assertThat(p).startsWith("baseline line 3 has a total"));
            assertThat(count("0042")).isEqualTo(42);
            assertThat(count("2147483648")).isNull();
        }

        @Test
        @DisplayName("a row on an unreadable line is named once, by its line: no RISE, no rise listed apart, no allow line")
        void unreadableRowsAreNotRises() {
            Baseline b = parseBaseline(List.of("# format\t1", "# tokens\t" + hash,
                    "# totals\tid=0\tstr=0\tshape=0\tcom=0\tres=0", "intent/A.java\tid\tside\t٣",
                    "intent/A.java\tstr\tbuy"));
            Map<Key, List<Integer>> hits = hits(side, List.of(3, 9, 12), buy, List.of(4));
            assertThat(problems(b, hits)).containsExactly(
                    "baseline line 4 has no count in the digits 0-9: intent/A.java\tid\tside\t٣",
                    "baseline line 5 isn't path, stream, token, count [, # reason]: intent/A.java\tstr\tbuy");
            Map<Key, Integer> now = counted(hits, List.of(), new ArrayList<>());
            assertThat(rises(now, b)).isEmpty();
            assertThat(allowLines(rises(now, b))).isEmpty();
            // The copy leaves those rows out too, and says so before it: pasting it would delete them.
            assertThat(copyIn(now, b)).isEmpty();
            assertThat(report(problems(b, hits), now, b, hash)).contains("It also leaves out the 2 row(s) on lines "
                    + "that couldn't be read (named above): fix those lines by hand instead of pasting this copy")
                    .doesNotContain("Left out of that copy");
            // A readable row next to them still rises as before.
            Key sell = new Key("intent/B.java", "id", "sell");
            assertThat(problems(b, hits(side, List.of(3), sell, List.of(7)))).contains(
                    "RISE intent/B.java id 'sell': 0 → 1 at line(s) [7]. Finance words may only leave the engine: put "
                            + "it in the finance setup instead, or, if it must stay, list it in the allow file with "
                            + "the plan item (M<n>) behind it");
        }

        @Test
        @DisplayName("a changed token table fails until the baseline is regenerated with it")
        void tokenTable() {
            Baseline old = parseBaseline(List.of("# format\t1", "# tokens\tsha256:old",
                    "# totals\tid=1\tstr=0\tshape=0\tcom=0\tres=0", side.row(1)));
            List<String> problems = compare(old, Map.of(side, 1), hits(side, List.of(1)), hash, p -> true);
            assertThat(problems).singleElement().asString().startsWith("token list changed");
        }

        @Test
        @DisplayName("allowed residue is taken off; an allowance the code doesn't use fails; reasons cite a plan item")
        void allow() {
            List<String> problems = new ArrayList<>();
            List<AllowEntry> allow = parseAllow(List.of("# header", side.row(1) + "\tM7: kept as an alias"), problems);
            assertThat(problems).isEmpty();
            Map<Key, Integer> now = counted(hits(side, List.of(3, 4)), allow, problems);
            assertThat(now).containsExactly(Map.entry(side, 1));
            counted(hits(buy, List.of(1)), allow, problems);
            assertThat(problems).singleElement().asString().contains("lower or delete the allow entry");
            List<String> noReason = new ArrayList<>();
            parseAllow(List.of(side.row(1) + "\tbecause"), noReason);
            assertThat(noReason).singleElement().asString().contains("cites a plan item");
        }
    }
}
