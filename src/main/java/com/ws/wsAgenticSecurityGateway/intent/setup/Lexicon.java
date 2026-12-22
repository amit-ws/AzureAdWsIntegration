package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.json.JsonMapper;
import org.springframework.core.io.ClassPathResource;

import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * The English words the label drafter reads in what tools and skills declare (engine plan section 8, labelling step 2),
 * from {@value #ENGLISH}. Domain words never belong here: they go in a config pack.
 *
 * <p>Each listed word is also read with s, es or ies: a verb's third-person form ("Gets the order" reads like
 * "get_order") and a noun's plural. Other endings (d, ed, ing) are not read: in names and at the start of a sentence
 * they are mostly adjectives ("updated_since", "Moving averages"), so "list_deleted_items" carries no delete flag and
 * changes nothing. The file is checked strictly when it is loaded: an unknown field, a word that isn't lower case
 * letters, an empty list, or one form claimed by two verb lists in one place refuses it with every problem listed.
 */
public final class Lexicon {

    /** The English word list. */
    public static final String ENGLISH = "intent/engine/lexicon-en.json";

    /** The only file format this loader reads. */
    static final int FORMAT = 1;

    /** What a verb says a tool does. */
    public enum Verb { READ, CHANGE, SEND }

    /** Where a word was read. */
    public enum Place { NAME, DESCRIPTION }

    /** A flag a name can raise (section 8: only names and typed inputs raise one; a description adds evidence). */
    public enum Flag { DELETE, MONEY, PRIVILEGE, CONTACT }

    /** The role word lists, in the file's order. */
    public enum RoleWords {
        RECIPIENT, DESTINATION, QUANTITY, NEW_VALUE, TARGET, WEAK_TARGET, SCOPE, QUERY, PAYLOAD, PAGE_SIZE, FORMAT,
        /** Build order step 84: a group a send's server tells ("audience", "crew"). */
        AUDIENCE
    }

    private static final Pattern WORD = Pattern.compile("[a-z][a-z']{0,39}");
    private static final Pattern PHRASE = Pattern.compile("[a-z][a-z' ]{0,79}[a-z]|[a-z]");
    private static final Set<Character> VOWELS = Set.of('a', 'e', 'i', 'o', 'u');

    private static final ObjectMapper MAPPER = JsonMapper.builder()
            .enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .build();

    record RawVerbs(List<String> read, List<String> change, List<String> send) {
    }

    record RawFlags(List<String> delete, List<String> money, List<String> privilege, List<String> contact) {
    }

    record RawRoles(List<String> recipient, List<String> destination, List<String> quantity, List<String> newValue,
                    List<String> target, List<String> weakTarget, List<String> scope, List<String> query,
                    List<String> payload, List<String> pageSize, List<String> format, List<String> audience) {
    }

    record RawFile(Integer format, String language, String about, RawVerbs verbs, RawVerbs descriptionVerbs,
                   RawVerbs nameVerbs, List<String> descriptionNotVerbs, List<String> preambles,
                   List<String> politeOpenings,
                   List<String> questionOpenings, RawFlags flags, List<String> outside, RawRoles roles) {
    }

    private final Map<Place, Map<String, Verb>> verbs;
    private final Map<String, Set<Flag>> flags;
    private final Set<String> outside;
    private final Map<RoleWords, Set<String>> roles;
    private final List<List<String>> preambles;
    private final List<List<String>> politeOpenings;
    private final Set<String> questionOpenings;
    private final String source;

    private Lexicon(Map<Place, Map<String, Verb>> verbs, Map<String, Set<Flag>> flags, Set<String> outside,
                    Map<RoleWords, Set<String>> roles, List<List<String>> preambles,
                    List<List<String>> politeOpenings, Set<String> questionOpenings, String source) {
        this.verbs = verbs;
        this.flags = flags;
        this.outside = outside;
        this.roles = roles;
        this.preambles = preambles;
        this.politeOpenings = politeOpenings;
        this.questionOpenings = questionOpenings;
        this.source = source;
    }

    /** Where the words came from, for evidence and logs. */
    public String source() {
        return source;
    }

    /** What a word says a tool does, read in this place; empty for any other word. */
    public Optional<Verb> verb(String word, Place place) {
        if (word == null) {
            return Optional.empty();
        }
        return Optional.ofNullable(verbs.get(place).get(word.toLowerCase(Locale.ROOT)));
    }

    /** The flags a word in a name raises. Never null. */
    public Set<Flag> flags(String word) {
        return word == null ? Set.of() : flags.getOrDefault(word.toLowerCase(Locale.ROOT), Set.of());
    }

    /** Whether a word marks a result that may carry text written by someone else. */
    public boolean outside(String word) {
        return word != null && outside.contains(word.toLowerCase(Locale.ROOT));
    }

    /** Whether a word of an input's name is one of a role list's words. */
    public boolean role(RoleWords list, String word) {
        return word != null && roles.get(list).contains(word.toLowerCase(Locale.ROOT));
    }

    /** The preambles, longest first, each as its words. */
    public List<List<String>> preambles() {
        return preambles;
    }

    /** The polite openings of a request example, longest first, each as its words. */
    public List<List<String>> politeOpenings() {
        return politeOpenings;
    }

    /** Whether a word opens a question. */
    public boolean questionOpening(String word) {
        return word != null && questionOpenings.contains(word.toLowerCase(Locale.ROOT));
    }

    // ── Loading and checking ─────────────────────────────────────────────────────────────────────────

    /** Loads and checks the English word list. */
    public static Lexicon english() {
        return load(ENGLISH);
    }

    /**
     * Loads and checks a word list from the classpath.
     *
     * @throws IllegalStateException if it is missing, can't be read, or anything in it is wrong (every problem listed)
     */
    public static Lexicon load(String resourcePath) {
        ClassPathResource resource = new ClassPathResource(resourcePath);
        if (!resource.exists()) {
            throw new IllegalStateException("The word list " + resourcePath + " is missing");
        }
        try (InputStream in = resource.getInputStream()) {
            return parse(in, resourcePath);
        } catch (IOException e) {
            throw new IllegalStateException("The word list " + resourcePath + " could not be read: " + e.getMessage(),
                    e);
        }
    }

    static Lexicon parse(InputStream in, String source) {
        RawFile file;
        try {
            file = MAPPER.readValue(in, RawFile.class);
        } catch (IOException e) {
            throw new IllegalStateException("The word list " + source + " is not a word list: " + e.getMessage(), e);
        }
        List<String> problems = new ArrayList<>();
        if (file == null) {
            throw new IllegalStateException("The word list " + source + " is empty");
        }
        if (file.format() == null || file.format() != FORMAT) {
            problems.add("format must be " + FORMAT);
        }
        if (!"en".equals(file.language())) {
            problems.add("language must be en");
        }
        Map<Place, Map<String, Verb>> verbs = new EnumMap<>(Place.class);
        verbs.put(Place.NAME, new HashMap<>());
        verbs.put(Place.DESCRIPTION, new HashMap<>());
        if (file.verbs() == null) {
            problems.add("verbs is missing");
        } else {
            addVerbs(file.verbs(), "verbs", EnumSet.allOf(Place.class), verbs, problems, true);
        }
        if (file.descriptionVerbs() != null) {
            addVerbs(file.descriptionVerbs(), "descriptionVerbs", EnumSet.of(Place.DESCRIPTION), verbs, problems,
                    false);
        }
        if (file.nameVerbs() != null) {
            addVerbs(file.nameVerbs(), "nameVerbs", EnumSet.of(Place.NAME), verbs, problems, false);
        }
        // Verbs that open a description sentence about the tool's inputs, not its effect ("Accepts a name and ...").
        if (file.descriptionNotVerbs() != null) {
            for (String w : words(file.descriptionNotVerbs(), "descriptionNotVerbs", problems, false)) {
                if (verbForms(w).stream().noneMatch(f -> verbs.get(Place.DESCRIPTION).containsKey(f))) {
                    problems.add("descriptionNotVerbs: '" + w + "' is not a listed verb");
                }
                verbForms(w).forEach(f -> verbs.get(Place.DESCRIPTION).remove(f));
            }
        }
        Map<String, Set<Flag>> flags = new HashMap<>();
        if (file.flags() == null) {
            problems.add("flags is missing");
        } else {
            addFlag(flags, Flag.DELETE, file.flags().delete(), "flags.delete", problems);
            addFlag(flags, Flag.MONEY, file.flags().money(), "flags.money", problems);
            addFlag(flags, Flag.PRIVILEGE, file.flags().privilege(), "flags.privilege", problems);
            addFlag(flags, Flag.CONTACT, file.flags().contact(), "flags.contact", problems);
        }
        Set<String> outside = new HashSet<>();
        for (String w : words(file.outside(), "outside", problems, true)) {
            outside.addAll(nounForms(w));
        }
        Map<RoleWords, Set<String>> roles = new EnumMap<>(RoleWords.class);
        RawRoles r = file.roles();
        if (r == null) {
            problems.add("roles is missing");
            for (RoleWords list : RoleWords.values()) {
                roles.put(list, Set.of());
            }
        } else {
            roles.put(RoleWords.RECIPIENT, roleForms(r.recipient(), "roles.recipient", problems));
            roles.put(RoleWords.DESTINATION, roleForms(r.destination(), "roles.destination", problems));
            roles.put(RoleWords.QUANTITY, roleForms(r.quantity(), "roles.quantity", problems));
            roles.put(RoleWords.NEW_VALUE, roleForms(r.newValue(), "roles.newValue", problems));
            roles.put(RoleWords.TARGET, roleForms(r.target(), "roles.target", problems));
            roles.put(RoleWords.WEAK_TARGET, roleForms(r.weakTarget(), "roles.weakTarget", problems));
            roles.put(RoleWords.SCOPE, roleForms(r.scope(), "roles.scope", problems));
            roles.put(RoleWords.QUERY, roleForms(r.query(), "roles.query", problems));
            roles.put(RoleWords.PAYLOAD, roleForms(r.payload(), "roles.payload", problems));
            roles.put(RoleWords.PAGE_SIZE, roleForms(r.pageSize(), "roles.pageSize", problems));
            roles.put(RoleWords.FORMAT, roleForms(r.format(), "roles.format", problems));
            roles.put(RoleWords.AUDIENCE, roleForms(r.audience(), "roles.audience", problems));
        }
        List<List<String>> preambles = phrases(file.preambles(), "preambles", problems);
        List<List<String>> polite = phrases(file.politeOpenings(), "politeOpenings", problems);
        Set<String> questions = new HashSet<>(words(file.questionOpenings(), "questionOpenings", problems, true));
        if (!problems.isEmpty()) {
            throw new IllegalStateException("The word list " + source + " is refused: " + String.join("; ", problems));
        }
        Map<Place, Map<String, Verb>> frozen = new EnumMap<>(Place.class);
        verbs.forEach((p, m) -> frozen.put(p, Map.copyOf(m)));
        Map<String, Set<Flag>> frozenFlags = new HashMap<>();
        flags.forEach((w, f) -> frozenFlags.put(w, Collections.unmodifiableSet(EnumSet.copyOf(f))));
        return new Lexicon(Collections.unmodifiableMap(frozen), Map.copyOf(frozenFlags), Set.copyOf(outside),
                Collections.unmodifiableMap(roles), preambles, polite, Set.copyOf(questions), source);
    }

    private static void addVerbs(RawVerbs raw, String field, Set<Place> places, Map<Place, Map<String, Verb>> verbs,
                                 List<String> problems, boolean allRequired) {
        Map<Verb, List<String>> byVerb = new EnumMap<>(Verb.class);
        byVerb.put(Verb.READ, words(raw.read(), field + ".read", problems, allRequired));
        byVerb.put(Verb.CHANGE, words(raw.change(), field + ".change", problems, allRequired));
        byVerb.put(Verb.SEND, words(raw.send(), field + ".send", problems, allRequired));
        Map<Place, Map<String, Verb>> added = new EnumMap<>(Place.class);
        for (Place p : places) {
            added.put(p, new HashMap<>());
        }
        Set<String> clashes = new LinkedHashSet<>();
        byVerb.forEach((verb, words) -> {
            for (String w : words) {
                for (String form : verbForms(w)) {
                    for (Place p : places) {
                        Verb before = added.get(p).putIfAbsent(form, verb);
                        if (before != null && before != verb) {
                            clashes.add(form + " (" + before.name().toLowerCase(Locale.ROOT) + " and "
                                    + verb.name().toLowerCase(Locale.ROOT) + ")");
                        }
                    }
                }
            }
        });
        if (!clashes.isEmpty()) {
            problems.add(field + ": a form is claimed by two verb lists: " + String.join(", ", clashes));
        }
        // A place-only list overrides the shared one for its own place ("return" reads in a description).
        added.forEach((p, m) -> verbs.get(p).putAll(m));
    }

    private static void addFlag(Map<String, Set<Flag>> flags, Flag flag, List<String> raw, String field,
                                List<String> problems) {
        for (String w : words(raw, field, problems, true)) {
            for (String form : nounForms(w)) {
                flags.computeIfAbsent(form, k -> EnumSet.noneOf(Flag.class)).add(flag);
            }
        }
    }

    private static Set<String> roleForms(List<String> raw, String field, List<String> problems) {
        Set<String> out = new HashSet<>();
        for (String w : words(raw, field, problems, true)) {
            out.addAll(nounForms(w));
        }
        return Set.copyOf(out);
    }

    private static List<String> words(List<String> raw, String field, List<String> problems, boolean required) {
        if (raw == null || raw.isEmpty()) {
            if (required) {
                problems.add(field + " is missing or empty");
            }
            return List.of();
        }
        List<String> out = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        for (String w : raw) {
            if (w == null || !WORD.matcher(w).matches()) {
                problems.add(field + ": '" + w + "' is not one lower-case word");
            } else if (!seen.add(w)) {
                problems.add(field + ": '" + w + "' is listed twice");
            } else {
                out.add(w);
            }
        }
        return out;
    }

    private static List<List<String>> phrases(List<String> raw, String field, List<String> problems) {
        if (raw == null || raw.isEmpty()) {
            problems.add(field + " is missing or empty");
            return List.of();
        }
        List<List<String>> out = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        for (String p : raw) {
            if (p == null || !PHRASE.matcher(p).matches() || p.contains("  ")) {
                problems.add(field + ": '" + p + "' is not lower-case words with single spaces");
            } else if (!seen.add(p)) {
                problems.add(field + ": '" + p + "' is listed twice");
            } else {
                out.add(List.of(p.split(" ")));
            }
        }
        out.sort(Comparator.comparingInt((List<String> l) -> l.size()).reversed());
        return List.copyOf(out);
    }

    /** A verb as the drafter reads it: the base form ("get") and the third-person form ("gets"). */
    static Set<String> verbForms(String w) {
        return nounForms(w);
    }

    /** A word with s, es or ies. */
    static Set<String> nounForms(String w) {
        Set<String> out = new LinkedHashSet<>();
        out.add(w);
        int n = w.length();
        char last = w.charAt(n - 1);
        if (last == 'y' && n > 1 && !VOWELS.contains(w.charAt(n - 2))) {
            out.add(w.substring(0, n - 1) + "ies");
        } else if (last == 's' || last == 'x' || last == 'z' || last == 'o' || w.endsWith("ch") || w.endsWith("sh")) {
            out.add(w + "es");
        } else {
            out.add(w + "s");
        }
        return out;
    }
}
