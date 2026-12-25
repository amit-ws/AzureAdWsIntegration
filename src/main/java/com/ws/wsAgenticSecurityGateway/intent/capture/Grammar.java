package com.ws.wsAgenticSecurityGateway.intent.capture;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.json.JsonMapper;
import org.springframework.core.io.ClassPathResource;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * The cue words the request reader's clause scanner reads in a person's words (engine plan M9b), from {@value #ENGLISH}:
 * what says an action is not to be done ("don't", "never") and what leaves values out ("except", "without") (build
 * order step 67); what makes a sentence a question ("did we", "why", a question mark) or asks for something politely
 * ("can you"), and what sets a condition ("if", "once", "unless") (build order step 68); and the grammar around them
 * (fillers, boundaries, limits, list words, lead-ins). Grammar only: the words people use for each business's actions
 * come from its config pack, never from here.
 *
 * <p>The file is checked strictly when it is loaded, once, as the gateway starts: an unknown field, an entry that isn't
 * lower case words, a list that is empty or names an entry twice, a phrase that is both a negator and an excluder, an
 * auxiliary in both auxiliary lists, a request modal that isn't a subject auxiliary, an addressee that isn't a subject,
 * or a reach out of range refuses it with every problem listed, and the gateway doesn't start.
 */
public final class Grammar {

    /** Where the English cue words live. */
    public static final String ENGLISH = "intent/engine/grammar-en.json";

    static final int FORMAT = 3;
    private static final Pattern PHRASE = Pattern.compile("[a-z&][a-z'&-]{0,29}(?: [a-z&][a-z'&-]{0,29}){0,3}");
    private static final Pattern WORD = Pattern.compile("[a-z&][a-z'&-]{0,29}");
    private static final ObjectMapper MAPPER = JsonMapper.builder()
            .enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
            .enable(DeserializationFeature.FAIL_ON_NULL_FOR_PRIMITIVES)
            .build();

    /** The file as written. */
    record RawFile(Integer format, String language, String about, List<String> negators, List<String> excluders,
                   List<String> quantifiedExcluders, List<String> universal, List<String> notNegations,
                   List<String> answers, List<String> neutralizers, List<String> opinionWords, List<String> fillers,
                   List<String> boundaries, List<String> limits, List<String> listWords, List<String> notNames,
                   List<String> questionWords, List<String> questionAuxiliaries, List<String> subjectAuxiliaries,
                   List<String> requestModals, List<String> subjects, List<String> addressees, List<String> leadIns,
                   List<String> politeOpeners, List<String> embeddedQuestions, List<String> askingWords,
                   List<String> conditions, List<String> conditionEnds, Integer reach, Integer quantifierReach,
                   Integer conditionReach, List<String> pointers, List<String> choosers,
                   List<String> clarifiers) {
    }

    private final String source;
    private final String digest;
    private final List<List<String>> negators;
    private final List<List<String>> excluders;
    private final List<List<String>> quantifiedExcluders;
    private final List<List<String>> notNegations;
    private final List<List<String>> boundaries;
    private final List<List<String>> limits;
    private final Set<String> universal;
    private final Set<String> answers;
    private final Set<String> neutralizers;
    private final Set<String> opinionWords;
    private final Set<String> fillers;
    private final Set<String> listWords;
    private final Set<String> notNames;
    private final Set<String> pointers;
    private final Set<String> choosers;
    private final List<List<String>> clarifiers;
    private final Set<String> grammarWords;
    private final int reach;
    private final int quantifierReach;
    private final Set<String> questionWords;
    private final Set<String> questionAuxiliaries;
    private final Set<String> subjectAuxiliaries;
    private final Set<String> requestModals;
    private final Set<String> subjects;
    private final Set<String> addressees;
    private final Set<String> politeOpeners;
    private final List<List<String>> leadIns;
    private final List<List<String>> embeddedQuestions;
    private final List<List<String>> askingWords;
    private final List<List<String>> conditions;
    private final List<List<String>> conditionEnds;
    private final Set<String> moodWords;
    private final int conditionReach;
    private final RawFile file;

    private Grammar(String source, String digest, RawFile f) {
        this.source = source;
        this.digest = digest;
        this.negators = phrases(f.negators());
        this.excluders = phrases(f.excluders());
        this.quantifiedExcluders = phrases(f.quantifiedExcluders());
        this.notNegations = phrases(f.notNegations());
        this.boundaries = phrases(f.boundaries());
        this.limits = phrases(f.limits());
        this.universal = Set.copyOf(f.universal());
        this.answers = Set.copyOf(f.answers());
        this.neutralizers = Set.copyOf(f.neutralizers());
        this.opinionWords = Set.copyOf(f.opinionWords());
        this.fillers = Set.copyOf(f.fillers());
        this.listWords = Set.copyOf(f.listWords());
        this.notNames = Set.copyOf(f.notNames());
        this.pointers = Set.copyOf(f.pointers());
        this.choosers = Set.copyOf(f.choosers());
        this.clarifiers = phrases(f.clarifiers());
        Set<String> all = new HashSet<>();
        for (List<String> list : List.of(f.negators(), f.excluders(), f.quantifiedExcluders(), f.universal(),
                f.notNegations(), f.answers(), f.neutralizers(), f.opinionWords(), f.fillers(), f.boundaries(),
                f.limits(),
                f.listWords(), f.notNames())) {
            for (String entry : list) {
                all.addAll(List.of(entry.split(" ")));
            }
        }
        this.grammarWords = Set.copyOf(all);
        this.reach = f.reach();
        this.quantifierReach = f.quantifierReach();
        this.questionWords = Set.copyOf(f.questionWords());
        this.questionAuxiliaries = Set.copyOf(f.questionAuxiliaries());
        this.subjectAuxiliaries = Set.copyOf(f.subjectAuxiliaries());
        this.requestModals = Set.copyOf(f.requestModals());
        this.subjects = Set.copyOf(f.subjects());
        this.addressees = Set.copyOf(f.addressees());
        this.politeOpeners = Set.copyOf(f.politeOpeners());
        this.leadIns = phrases(f.leadIns());
        this.embeddedQuestions = phrases(f.embeddedQuestions());
        this.askingWords = phrases(f.askingWords());
        this.conditions = phrases(f.conditions());
        this.conditionEnds = phrases(f.conditionEnds());
        // The question and condition words never name a value either; kept apart from the negation part's own words,
        // so what it reads as a name stays as it was (build order step 67).
        Set<String> mood = new HashSet<>(all);
        for (List<String> list : List.of(f.questionWords(), f.questionAuxiliaries(), f.subjectAuxiliaries(),
                f.requestModals(), f.subjects(), f.addressees(), f.leadIns(), f.politeOpeners(),
                f.embeddedQuestions(), f.askingWords(), f.conditions(), f.conditionEnds())) {
            for (String entry : list) {
                mood.addAll(List.of(entry.split(" ")));
            }
        }
        this.moodWords = Set.copyOf(mood);
        this.conditionReach = f.conditionReach();
        this.file = f;
    }

    // ── Loading and checking ─────────────────────────────────────────────────────────────────────────

    /** The English cue words, loaded and checked once. */
    private static volatile Grammar english;

    /** Loads and checks the English cue words, once: they never change while the gateway runs. */
    public static Grammar english() {
        Grammar g = english;
        if (g == null) {
            synchronized (Grammar.class) {
                g = english;
                if (g == null) {
                    g = load(ENGLISH);
                    english = g;
                }
            }
        }
        return g;
    }

    /**
     * Loads and checks cue words from the classpath.
     *
     * @throws IllegalStateException if the file is missing, can't be read, or anything in it is wrong (every problem
     *                               listed)
     */
    public static Grammar load(String resourcePath) {
        ClassPathResource resource = new ClassPathResource(resourcePath);
        if (!resource.exists()) {
            throw new IllegalStateException("The cue words " + resourcePath + " are missing");
        }
        try (InputStream in = resource.getInputStream()) {
            return parse(in.readAllBytes(), resourcePath);
        } catch (IOException e) {
            throw new IllegalStateException("The cue words " + resourcePath + " could not be read: " + e.getMessage(),
                    e);
        }
    }

    static Grammar parse(byte[] bytes, String source) {
        RawFile f;
        try {
            f = MAPPER.readValue(new ByteArrayInputStream(bytes), RawFile.class);
        } catch (IOException e) {
            throw new IllegalStateException("The cue words " + source + " are not a cue word file: " + e.getMessage(),
                    e);
        }
        if (f == null) {
            throw new IllegalStateException("The cue words " + source + " are empty");
        }
        List<String> problems = new ArrayList<>();
        if (f.format() == null || f.format() != FORMAT) {
            problems.add("format must be " + FORMAT);
        }
        if (!"en".equals(f.language())) {
            problems.add("language must be en");
        }
        check(f.negators(), "negators", PHRASE, problems);
        check(f.excluders(), "excluders", PHRASE, problems);
        check(f.quantifiedExcluders(), "quantifiedExcluders", PHRASE, problems);
        check(f.notNegations(), "notNegations", PHRASE, problems);
        check(f.boundaries(), "boundaries", PHRASE, problems);
        check(f.limits(), "limits", PHRASE, problems);
        check(f.universal(), "universal", WORD, problems);
        check(f.answers(), "answers", WORD, problems);
        check(f.neutralizers(), "neutralizers", WORD, problems);
        if (f.answers() != null && f.negators() != null) {
            for (String a : f.answers()) {
                if (!f.negators().contains(a)) {
                    problems.add("the answer word \"" + a + "\" isn't a negator");
                }
            }
        }
        check(f.opinionWords(), "opinionWords", WORD, problems);
        check(f.fillers(), "fillers", WORD, problems);
        check(f.listWords(), "listWords", WORD, problems);
        check(f.notNames(), "notNames", WORD, problems);
        check(f.pointers(), "pointers", WORD, problems); // build order step 113
        check(f.choosers(), "choosers", WORD, problems);
        check(f.clarifiers(), "clarifiers", PHRASE, problems);
        if (f.negators() != null && f.excluders() != null) {
            for (String n : f.negators()) {
                if (f.excluders().contains(n)) {
                    problems.add("\"" + n + "\" is both a negator and an excluder");
                }
            }
        }
        if (f.reach() == null || f.reach() < 3 || f.reach() > 30) {
            problems.add("reach must be a whole number from 3 to 30");
        }
        if (f.quantifierReach() == null || f.quantifierReach() < 1 || f.quantifierReach() > 5) {
            problems.add("quantifierReach must be a whole number from 1 to 5");
        }
        // Questions and conditions (build order step 68).
        check(f.questionWords(), "questionWords", WORD, problems);
        check(f.questionAuxiliaries(), "questionAuxiliaries", WORD, problems);
        check(f.subjectAuxiliaries(), "subjectAuxiliaries", WORD, problems);
        check(f.requestModals(), "requestModals", WORD, problems);
        check(f.subjects(), "subjects", WORD, problems);
        check(f.addressees(), "addressees", WORD, problems);
        check(f.politeOpeners(), "politeOpeners", WORD, problems);
        check(f.leadIns(), "leadIns", PHRASE, problems);
        check(f.embeddedQuestions(), "embeddedQuestions", PHRASE, problems);
        check(f.askingWords(), "askingWords", PHRASE, problems);
        check(f.conditions(), "conditions", PHRASE, problems);
        check(f.conditionEnds(), "conditionEnds", PHRASE, problems);
        if (f.questionAuxiliaries() != null && f.subjectAuxiliaries() != null) {
            for (String a : f.questionAuxiliaries()) {
                if (f.subjectAuxiliaries().contains(a)) {
                    problems.add("\"" + a + "\" is both a question auxiliary and a subject auxiliary");
                }
            }
        }
        if (f.requestModals() != null && f.subjectAuxiliaries() != null) {
            for (String m : f.requestModals()) {
                if (!f.subjectAuxiliaries().contains(m)) {
                    problems.add("the request modal \"" + m + "\" isn't a subject auxiliary");
                }
            }
        }
        if (f.addressees() != null && f.subjects() != null) {
            for (String a : f.addressees()) {
                if (!f.subjects().contains(a)) {
                    problems.add("the addressee \"" + a + "\" isn't a subject");
                }
            }
        }
        if (f.conditionReach() == null || f.conditionReach() < 3 || f.conditionReach() > 30) {
            problems.add("conditionReach must be a whole number from 3 to 30");
        }
        if (!problems.isEmpty()) {
            throw new IllegalStateException("The cue words " + source + " can't be used: "
                    + String.join("; ", problems));
        }
        return new Grammar(source, s256(bytes), f);
    }

    /** The SHA-256 of the file's bytes, in base64url without padding. */
    private static String s256(byte[] bytes) {
        try {
            return Base64.getUrlEncoder().withoutPadding()
                    .encodeToString(MessageDigest.getInstance("SHA-256").digest(bytes));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is missing", e);
        }
    }

    private static void check(List<String> list, String field, Pattern shape, List<String> problems) {
        if (list == null || list.isEmpty()) {
            problems.add(field + " is missing or empty");
            return;
        }
        Set<String> seen = new LinkedHashSet<>();
        for (String entry : list) {
            if (entry == null || !shape.matcher(entry).matches()) {
                problems.add(field + " has \"" + entry + "\", which isn't "
                        + (shape == WORD ? "one lower case word" : "lower case words"));
            } else if (!seen.add(entry)) {
                problems.add(field + " names \"" + entry + "\" twice");
            }
        }
    }

    /** Each phrase as its words, longest first, so the longest cue at a place wins. */
    private static List<List<String>> phrases(List<String> raw) {
        List<List<String>> out = new ArrayList<>();
        for (String p : raw) {
            out.add(List.of(p.toLowerCase(Locale.ROOT).split(" ")));
        }
        out.sort(Comparator.comparingInt((List<String> p) -> p.size()).reversed());
        return List.copyOf(out);
    }

    // ── What it holds ────────────────────────────────────────────────────────────────────────────────

    /** Where the words came from, for logs. */
    public String source() {
        return source;
    }

    /** The fingerprint of the file the words came from, sealed into each request's reading fingerprint. */
    public String digest() {
        return digest;
    }

    List<List<String>> negators() {
        return negators;
    }

    List<List<String>> excluders() {
        return excluders;
    }

    List<List<String>> quantifiedExcluders() {
        return quantifiedExcluders;
    }

    List<List<String>> notNegations() {
        return notNegations;
    }

    List<List<String>> boundaries() {
        return boundaries;
    }

    List<List<String>> limits() {
        return limits;
    }

    boolean universal(String word) {
        return universal.contains(word);
    }

    /** Whether a one-word negator, followed by punctuation, answers a question ("No, cancel it") rather than negates. */
    boolean answer(String word) {
        return answers.contains(word);
    }

    boolean neutralizer(String word) {
        return neutralizers.contains(word);
    }

    boolean opinion(String word) {
        return opinionWords.contains(word);
    }

    boolean filler(String word) {
        return fillers.contains(word);
    }

    boolean listWord(String word) {
        return listWords.contains(word);
    }

    boolean notName(String word) {
        return notNames.contains(word);
    }

    /** As {@link #points(String, Set)}, with none of a door's own words. */
    public boolean points(String words) {
        return points(words, Set.of());
    }

    /**
     * Build order step 113: whether these words only point at something said before ("it", "that one", "both of them"),
     * so they name nothing: at least one of them points, and every other one only comes before or between such words,
     * picks one among several ("the last one"), or is one of the door's own words for what sort of thing is meant
     * ("that ticket").
     *
     * @param nouns the door's own words for its values, in small letters
     */
    public boolean points(String words, Set<String> nouns) {
        return namesNone(words, nouns, false);
    }

    /**
     * Build order step 113: whether these words name no value: they only point at something said before, or only say
     * what sort of thing is meant in the door's own words ("the ticket").
     *
     * @param nouns the door's own words for its values, in small letters
     */
    public boolean namesNone(String words, Set<String> nouns) {
        return namesNone(words, nouns, true);
    }

    private boolean namesNone(String words, Set<String> nouns, boolean nounsAlone) {
        if (words == null) {
            return false;
        }
        boolean any = false;
        for (String w : words.replace('\u2019', '\'').toLowerCase(Locale.ROOT).split("[^\\p{L}\\p{N}']+")) {
            if (w.isEmpty()) {
                continue;
            }
            if (pointers.contains(w)) {
                any = true;
            } else if (!fillers.contains(w) && !choosers.contains(w) && !listWords.contains(w)) {
                if (nouns == null || !nouns.contains(w)) {
                    return false;
                }
                any |= nounsAlone;
            }
        }
        return any;
    }

    /** Build order step 113: phrases that say what pointing words mean when a value comes right after ("I mean"). */
    List<List<String>> clarifiers() {
        return clarifiers;
    }

    /** Whether a word is one of the grammar's own words (any list), which never names a value. */
    boolean grammarWord(String word) {
        return grammarWords.contains(word);
    }

    int reach() {
        return reach;
    }

    int quantifierReach() {
        return quantifierReach;
    }

    // ── Questions and conditions (build order step 68) ───────────────────────────────────────────────

    /** Whether a word opens a question at a sentence's start ("why", "how"). */
    boolean questionWord(String word) {
        return questionWords.contains(word);
    }

    /** Whether an auxiliary opens a question at a sentence's start before anything but an action word ("did"). */
    boolean questionAuxiliary(String word) {
        return questionAuxiliaries.contains(word);
    }

    /** Whether an auxiliary opens a question at a sentence's start only before a subject ("do we", "can I"). */
    boolean subjectAuxiliary(String word) {
        return subjectAuxiliaries.contains(word);
    }

    /** Whether a subject auxiliary asks for something before an addressee ("can you"). */
    boolean requestModal(String word) {
        return requestModals.contains(word);
    }

    boolean subject(String word) {
        return subjects.contains(word);
    }

    /** Whether a word speaks to the assistant ("you"). */
    boolean addressee(String word) {
        return addressees.contains(word);
    }

    /** Whether a word that starts a sentence asks for something, whatever mark ends it ("please"). */
    boolean politeOpener(String word) {
        return politeOpeners.contains(word);
    }

    List<List<String>> leadIns() {
        return leadIns;
    }

    List<List<String>> embeddedQuestions() {
        return embeddedQuestions;
    }

    List<List<String>> askingWords() {
        return askingWords;
    }

    List<List<String>> conditions() {
        return conditions;
    }

    List<List<String>> conditionEnds() {
        return conditionEnds;
    }

    /** Whether a word is any of the grammar's own words, the question and condition words too. */
    boolean moodWord(String word) {
        return moodWords.contains(word);
    }

    /** The most words a condition's text keeps. */
    int conditionReach() {
        return conditionReach;
    }

    /**
     * The cue words as the file lists them, each list in its order, for the admin's read-only view (build order step
     * 68): what reads as "don't", as a question and as a condition. Changing them is the setup drafter's (engine plan
     * M13).
     */
    public Map<String, List<String>> lists() {
        Map<String, List<String>> out = new LinkedHashMap<>();
        out.put("negators", List.copyOf(file.negators()));
        out.put("excluders", List.copyOf(file.excluders()));
        out.put("quantifiedExcluders", List.copyOf(file.quantifiedExcluders()));
        out.put("notNegations", List.copyOf(file.notNegations()));
        out.put("questionWords", List.copyOf(file.questionWords()));
        out.put("questionAuxiliaries", List.copyOf(file.questionAuxiliaries()));
        out.put("subjectAuxiliaries", List.copyOf(file.subjectAuxiliaries()));
        out.put("requestModals", List.copyOf(file.requestModals()));
        out.put("politeOpeners", List.copyOf(file.politeOpeners()));
        out.put("embeddedQuestions", List.copyOf(file.embeddedQuestions()));
        out.put("askingWords", List.copyOf(file.askingWords()));
        out.put("conditions", List.copyOf(file.conditions()));
        out.put("pointers", List.copyOf(file.pointers()));
        out.put("choosers", List.copyOf(file.choosers()));
        out.put("clarifiers", List.copyOf(file.clarifiers()));
        return out;
    }

    /** The language of the words ("en"). */
    public String language() {
        return file.language();
    }
}
