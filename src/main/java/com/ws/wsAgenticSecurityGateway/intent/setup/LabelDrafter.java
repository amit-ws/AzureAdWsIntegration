package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.model.InputSchemas;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelRiskTier;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelRole;
import com.ws.wsAgenticSecurityGateway.intent.model.ScopeSet;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolEffect;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolLabel;
import com.ws.wsAgenticSecurityGateway.intent.setup.LabelDraft.Confidence;
import com.ws.wsAgenticSecurityGateway.intent.setup.LabelDraft.Evidence;
import com.ws.wsAgenticSecurityGateway.intent.setup.LabelDraft.InputRole;
import com.ws.wsAgenticSecurityGateway.intent.setup.LabelDraft.Role;
import com.ws.wsAgenticSecurityGateway.intent.setup.Lexicon.Flag;
import com.ws.wsAgenticSecurityGateway.intent.setup.Lexicon.Place;
import com.ws.wsAgenticSecurityGateway.intent.setup.Lexicon.RoleWords;
import com.ws.wsAgenticSecurityGateway.intent.setup.Lexicon.Verb;
import com.ws.wsAgenticSecurityGateway.postprocessor.classifier.DeclaredTextScan;
import com.ws.wsAgenticSecurityGateway.postprocessor.classifier.ValueShapes;

import java.util.ArrayList;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Drafts a label for one version of one tool or skill from what it declares (build order step 36; engine plan section
 * 8, labelling steps 1, 2, 4 and 5). Plain code, no AI and no state: the same declaration always gives the same draft,
 * and a draft decides nothing until an admin approves it.
 *
 * <p><b>What it does.</b> Each source of signals gives at most one effect, its strictest: the tool's name (its first
 * listed verb, or a delete flag), its description (the first word of each sentence, after any lead-in words such as
 * 'This tool' or 'Also', and the first word after a short heading ending in a colon), a skill's examples and tags,
 * the server's hints, and a config pack's label written for this exact version of this tool of this server or agent.
 * The draft takes the strictest effect of all (read, then change, then send). Absent hints are no signal; a present
 * hint only tightens: the server's read-only hint can agree with a read but never makes a tool one by itself. When
 * sources disagree, or nothing says what the tool does, a person has to answer before approving.
 *
 * <p><b>Inputs.</b> Each input gets a role from its name, type, format, listed values and examples; when signals point
 * to several roles, the strictest wins (recipient or destination, amount, new value, target, scope, query, payload).
 * Delete, money, privilege and contact flags come only from the tool's and inputs' names and from typed amount or
 * currency inputs; the same words in a description are shown as evidence and raise nothing.
 *
 * <p><b>Handovers</b> (build order step 39). A skill of an agent with a gateway profile hands work to that agent,
 * which acts through the gateway: it is drafted as a handover whatever its words say, since the gateway knows it from
 * its own setup. Its words then say what the agent would do: they set its risk and stay as evidence, and never make it
 * a read, a change or a send. A config pack that says otherwise is asked about, and the stricter reading is drafted.
 *
 * <p><b>How sure.</b> HIGH needs agreeing signals that include one the server doesn't write: a config pack's label
 * for this exact version, or the trusted-server mark two admins set on the server (build order step 39), which vouches
 * for what the server says about its tools. A handover drafted from the gateway profile is HIGH unless a question is
 * open. MEDIUM: two or more signals the server wrote agree. LOW: one signal, none, or any question. So a write that
 * claims to be a read everywhere it can is never HIGH, unless two admins marked its server trusted.
 *
 * <p><b>Risk.</b> None for a read, medium for a change, high for a change with a money, delete, privilege or contact
 * flag, for a send and for a tool nothing says anything about; never lower than the config pack's. A handover is medium,
 * or high when its words say the agent would send something or carry one of those flags.
 */
public final class LabelDrafter {

    /**
     * Raised whenever drafting changes, so kept drafts are written again (2: handovers and trusted servers; 3, build
     * order step 84: a send's audience input, and the values a scope input's schema lists; 4, build order step 104: a
     * "read-only: no" hint backs a send).
     */
    public static final int VERSION = 4;

    private static final ObjectMapper JSON = new ObjectMapper();

    /** Splits a name at underscores, hyphens, dots, spaces, slashes, case changes and letter-digit changes. */
    private static final Pattern NAME_SPLIT = Pattern.compile(
            "[_\\-.\\s/:]+|(?<=\\p{Ll})(?=\\p{Lu})|(?<=\\p{Lu})(?=\\p{Lu}\\p{Ll})"
                    + "|(?<=\\p{L})(?=\\p{N})|(?<=\\p{N})(?=\\p{L})");
    /** How many preambles and lead-in words in a row are skipped before a sentence's first verb. */
    static final int MAX_LEAD_INS = 4;
    /** Where a sentence ends: a full stop, question or exclamation mark before a space, or a line break. */
    private static final Pattern SENTENCE_END = Pattern.compile("(?<=[.!?])\\s+|[\\r\\n]+");
    private static final Pattern WORD = Pattern.compile("[\\p{L}][\\p{L}'’]*");
    /** Two or more values in capitals joined by "or", "|" or commas, such as "OPEN or CLOSED". */
    private static final Pattern CAPITALS_CHOICE = Pattern.compile(
            "\\b[A-Z][A-Z0-9_]{0,30}\\b(?:\\s*(?:,\\s*(?:or\\s+)?|\\s+or\\s+|\\s*\\|\\s*)\\b[A-Z][A-Z0-9_]{0,30}\\b)+");
    private static final Pattern QUOTED = Pattern.compile("[\"“]([^\"”\\s][^\"”]{0,63})[\"”]");
    private static final Pattern EXAMPLE_CUE = Pattern.compile("(?i)\\b(?:for example|for instance|example|e\\.g\\.?|"
            + "such as|like)\\b");
    private static final Pattern EXAMPLE_AFTER = Pattern.compile(
            "(?i)(?:for example|for instance|examples?|e\\.g\\.?)\\s*[:,]?\\s*(.{1,120})");
    private static final Pattern NAME_EQUALS = Pattern.compile("[A-Za-z_][A-Za-z0-9_]{0,63}=([^\\s,;\"']{1,64})");
    /** A value that names one record: letters or digits, some capitals or digits, no spaces. */
    private static final Pattern IDENTIFIER = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._:/#-]{0,63}");
    private static final Pattern COMMA_LIST = Pattern.compile("(?i)comma[- ]separated|comma[- ]delimited|list of|"
            + "one or more");
    private static final Set<String> ID_FORMATS = Set.of("uuid");
    private static final Set<String> TIME_FORMATS = Set.of("date", "date-time", "time", "duration");
    private static final Set<String> LINK_FORMATS = Set.of("uri", "url", "uri-reference", "iri", "hostname");

    /** Where a signal came from. */
    enum Source {
        NAME("its name", false), DESCRIPTION("its description", false), EXAMPLES("its examples", true),
        TAGS("its tags", true), HINTS("the server's hints", true), REFERENCE("the config pack", false),
        PROFILE("its agent's gateway profile", false),
        /** Build order step 85: what it is, for a prompt, resource or address template, which only ever reads. */
        KIND("what it is", false);

        final String words;
        /** Whether the words name more than one thing ("the server's hints say", "its name says"). */
        final boolean plural;

        Source(String words, boolean plural) {
            this.words = words;
            this.plural = plural;
        }
    }

    /** A source as a question names it, with the word read: "its name ('add')". */
    record Said(String words, boolean plural) {
    }

    /** "A", "A and B", "A, B and C". */
    static String listed(List<Said> who) {
        List<String> w = who.stream().map(Said::words).toList();
        if (w.size() <= 1) {
            return w.isEmpty() ? "" : w.get(0);
        }
        return String.join(", ", w.subList(0, w.size() - 1)) + " and " + w.get(w.size() - 1);
    }

    /** "its name ('put') says", "the server's hints say", "its name ('add') and its description ('add') say". */
    static String say(List<Said> who) {
        boolean plural = who.size() > 1 || (who.size() == 1 && who.get(0).plural());
        return listed(who) + (plural ? " say" : " says");
    }

    /**
     * What one tool or skill declares, as the gateway keeps it (M2), and what the gateway's own setup says about its
     * server or agent (build order step 39).
     *
     * @param handsOver a skill of an agent with a gateway profile: it hands work to that agent
     * @param trusted   a tool of a server two admins marked trusted at the address it is kept at
     */
    public record Declared(String protocol, String owner, CapabilityType type, String key, String pinFormat,
                           String pin, String definitionJson, boolean handsOver, boolean trusted) {

        /** What it declares, with nothing known about its server or agent. */
        public Declared(String protocol, String owner, CapabilityType type, String key, String pinFormat, String pin,
                        String definitionJson) {
            this(protocol, owner, type, key, pinFormat, pin, definitionJson, false, false);
        }
    }

    private final Lexicon words;
    private final Map<String, Reference> references = new HashMap<>();

    /** A config pack's label for one exact version, with where it came from. */
    record Reference(LabelPack.PackLabel label, String source, String packName) {
    }

    public LabelDrafter(Lexicon words, List<LabelPack> packs) {
        this.words = words;
        for (LabelPack pack : packs == null ? List.<LabelPack>of() : packs) {
            for (LabelPack.PackLabel p : pack.labels()) {
                references.putIfAbsent(referenceKey(p.protocol(), p.owner(), p.type(), p.key(), p.pin()),
                        new Reference(p, pack.source(), pack.displayName()));
            }
        }
    }

    private static String referenceKey(String protocol, String owner, CapabilityType type, String key, String pin) {
        return protocol + '\u0000' + owner + '\u0000' + type + '\u0000' + key + '\u0000' + pin;
    }

    /** Drafts a label. Never throws for anything a server or agent declares. */
    public LabelDraft draft(Declared d) {
        return draft(d, references.get(referenceKey(d.protocol(), d.owner(), d.type(), d.key(), d.pin())));
    }

    /**
     * Drafts a label with a label from an imported setup file as its reference, in place of any config pack's (build
     * order step 38): read like a config pack's label for this exact version, so the tool's own signals still count,
     * the stricter wins, and where they disagree the draft asks. Never throws for anything a server or agent declares.
     *
     * @param imported the imported label, written for exactly this version
     * @param source   where it came from, kept as the draft's reference source
     */
    public LabelDraft draftImported(Declared d, LabelPack.PackLabel imported, String source) {
        return draft(d, new Reference(imported, source, IMPORTED_FILE));
    }

    /** How a draft names an imported setup file in its evidence and questions. */
    static final String IMPORTED_FILE = "imported setup file";

    /**
     * Drafts a tool or skill again with the label in force for this exact version as its reference (build order step
     * 43), read like a config pack's label: the tool's own signals still count, the stricter wins, and where they
     * disagree the draft asks, so drafting again never loosens what an admin approved. The draft starts with that
     * label's note. Never throws for anything a server or agent declares.
     *
     * @param inForce the label in force, written for exactly this version
     * @param source  where it came from, kept as the draft's reference source
     */
    public LabelDraft draftAgain(Declared d, LabelPack.PackLabel inForce, String source) {
        return draft(d, new Reference(inForce, source, IN_FORCE));
    }

    /** How a draft names the label in force in its evidence and questions. */
    static final String IN_FORCE = "label in force";

    private LabelDraft draft(Declared d, Reference reference) {
        JsonNode def;
        try {
            def = d.definitionJson() == null ? null : JSON.readTree(d.definitionJson());
        } catch (Exception e) {
            def = null;
        }
        Run run = new Run(d);
        if (def == null || !def.isObject()) {
            run.question("The gateway couldn't read what this " + run.what + " declares, so nothing can be drafted "
                    + "from it. Check the server or agent.");
            return run.finish(null);
        }
        run.def = def;
        if (ReviewRules.readsOnly(d.type())) {
            run.readReads();
        } else if (d.type() == CapabilityType.SKILL) {
            run.readSkill();
            if (d.handsOver()) {
                run.profile();
            }
        } else {
            run.readTool();
            if (d.trusted()) {
                run.trusted();
            }
        }
        run.reference(reference);
        ToolEffect effect = run.effect();
        run.roles(effect);
        run.cautions();
        return run.finish(effect);
    }

    /** One draft being written. */
    private final class Run {
        final Declared declared;
        final String what;
        JsonNode def;
        final Map<Source, ToolEffect> effects = new EnumMap<>(Source.class);
        final Map<Source, String> effectWords = new EnumMap<>(Source.class);
        /**
         * For a handover: what its own words say the agent would do, by source. They set its risk, never its effect.
         */
        final Map<Source, ToolEffect> would = new EnumMap<>(Source.class);
        /** Two admins marked the server trusted: its own signals count as the independent one. */
        boolean trusted;
        boolean hintSaysRead;
        /**
         * The server's hint that the tool isn't read-only (build order step 104). A change and a send both act on the
         * world, so the hint backs a send that nothing says also changes something, and is a change otherwise.
         */
        boolean hintSaysNotRead;
        /** The server's hint that the tool reaches outside systems: its answer may carry outside content. */
        boolean outside;
        /**
         * Outside-content words and where each was read: they mark what a read returns (or a tool nothing says anything
         * about); on a change or a send they usually say what it does ("sends an email"), so they add evidence only.
         */
        final Map<String, String> outsideWords = new LinkedHashMap<>();
        /** On a change, the one required input left when nothing names a target: asked about, never assigned. */
        String writeFallback;
        final Set<Flag> flags = EnumSet.noneOf(Flag.class);
        final List<Evidence> evidence = new ArrayList<>();
        final Set<String> questions = new LinkedHashSet<>();
        final List<InputRole> roles = new ArrayList<>();
        Reference reference;
        String targetArg;
        boolean targetIsList;
        String actionArg;
        String quantityArg;
        String recipientArg;
        /** Whether the target came from a name (strong) rather than an example or as the one required input left. */
        boolean targetStrong;

        Run(Declared declared) {
            this.declared = declared;
            this.what = ReviewRules.kindWord(declared.type());
        }

        void question(String q) {
            questions.add(q);
        }

        void evidence(String signal, String says, String text, String where, boolean fromServer) {
            evidence.add(new Evidence(signal, says, clip(text), where, fromServer));
        }

        // ── Reading what it declares ──────────────────────────────────────────────────────────────────

        void readTool() {
            nameVerbs(java.util.Arrays.asList(declared.key(), text(def.get("title")),
                    text(def.path("annotations").get("title"))));
            description(text(def.get("description")));
            hints(def.get("annotations"));
            outsideWords(nameParts(declared.key()), "its name");
        }

        /**
         * Build order step 85: a prompt is only fetched and a resource only read, so what it is decides that it reads,
         * whatever its words say. What it returns comes from its server, so it carries outside content. Its inputs
         * are a prompt's arguments or the parts of an address template, read like a tool's.
         */
        void readReads() {
            setEffect(Source.KIND, ToolEffect.READ, null);
            String how = declared.type() == CapabilityType.PROMPT ? " is only fetched, never run"
                    : " is only read, never run";
            evidence("KIND", ToolEffect.READ.name(), ReviewRules.withArticle(what) + how, "what it is", false);
            outside = true;
            evidence("OUTSIDE", "OUTSIDE", "what it returns comes from its server", "what it is", false);
            JsonNode schema = ReviewRules.schemaOf(def);
            com.fasterxml.jackson.databind.node.ObjectNode withInputs =
                    ((com.fasterxml.jackson.databind.node.ObjectNode) def).deepCopy();
            withInputs.set("inputSchema", schema != null ? schema : InputSchemas.none());
            def = withInputs;
        }

        void readSkill() {
            nameVerbs(java.util.Arrays.asList(declared.key(), text(def.get("name"))));
            description(text(def.get("description")));
            JsonNode examples = def.get("examples");
            if (examples != null && examples.isArray()) {
                ToolEffect strictest = null;
                String word = null;
                for (JsonNode e : examples) {
                    Optional<ToolEffect> eff = exampleEffect(text(e));
                    if (eff.isPresent() && (strictest == null || rank(eff.get()) > rank(strictest))) {
                        strictest = eff.get();
                        word = text(e);
                    }
                }
                if (strictest != null) {
                    setEffect(Source.EXAMPLES, strictest, word);
                    evidence("VERB", strictest.name(), word, "examples", true);
                }
            }
            JsonNode tags = def.get("tags");
            if (tags != null && tags.isArray()) {
                for (JsonNode t : tags) {
                    String tag = text(t);
                    List<String> parts = nameParts(tag);
                    for (String p : parts) {
                        Optional<Verb> v = words.verb(p, Place.NAME);
                        if (v.isPresent()) {
                            setEffect(Source.TAGS, effectOf(v.get()), tag);
                            evidence("VERB", effectOf(v.get()).name(), tag, "tags", true);
                            break;
                        }
                    }
                    for (String p : parts) {
                        for (Flag f : words.flags(p)) {
                            evidence("WORD", f.name(), tag, "tags (a tag raises no flag)", true);
                        }
                    }
                    outsideWords(parts, "its tags");
                }
            }
            outsideWords(nameParts(declared.key()), "its name");
        }

        /** The first listed verb of the names, in order; and every flag of every part. */
        void nameVerbs(List<String> names) {
            boolean found = false;
            for (int i = 0; i < names.size(); i++) {
                String name = names.get(i);
                if (name == null || name.isBlank()) {
                    continue;
                }
                String where = i == 0 ? "its name" : "its title";
                List<String> parts = nameParts(name);
                if (!found) {
                    for (String p : parts) {
                        Optional<Verb> v = words.verb(p, Place.NAME);
                        if (v.isPresent()) {
                            setEffect(Source.NAME, effectOf(v.get()), p);
                            evidence("VERB", effectOf(v.get()).name(), p, where, true);
                            found = true;
                            break;
                        }
                    }
                }
                if (i == 0) {
                    for (String p : parts) {
                        for (Flag f : words.flags(p)) {
                            flag(f, p, where);
                            if (f == Flag.DELETE) {
                                // deleting is a change, whatever else the name says
                                setEffect(Source.NAME, ToolEffect.WRITE, p);
                            }
                        }
                    }
                }
            }
        }

        void flag(Flag f, String word, String where) {
            if (flags.add(f) || evidence.stream().noneMatch(e -> e.signal().equals("FLAG")
                    && e.says().equals(f.name()) && e.where().equals(where))) {
                evidence("FLAG", f.name(), word, where, true);
            }
        }

        void description(String text) {
            if (text == null || text.isBlank()) {
                return;
            }
            ToolEffect strictest = null;
            String word = null;
            boolean first = true;
            for (String sentence : SENTENCE_END.split(text)) {
                // After the first, a sentence counts only when it opens with a capital letter: a split after
                // "e.g." or "vs." leaves a lower case remainder that is no sentence ("... (open vs. closed)").
                boolean counts = first || opensWithCapital(sentence);
                first = false;
                if (!counts) {
                    continue;
                }
                List<String> leads = new ArrayList<>();
                leadingVerb(sentenceWords(sentence), Place.DESCRIPTION).ifPresent(leads::add);
                int colon = colonWithin(sentence, 6);
                if (colon >= 0) {
                    // Build order step 84: a short heading's word ("Test tool: notify the crew") never hides the verb
                    // after it; both count and the stricter wins, as across sentences.
                    leadingVerb(sentenceWords(sentence.substring(colon + 1)), Place.DESCRIPTION).ifPresent(leads::add);
                }
                for (String lead : leads) {
                    ToolEffect e = effectOf(words.verb(lead, Place.DESCRIPTION).orElseThrow());
                    if (strictest == null || rank(e) > rank(strictest)) {
                        strictest = e;
                        word = lead;
                    }
                }
            }
            if (strictest != null) {
                setEffect(Source.DESCRIPTION, strictest, word);
                evidence("VERB", strictest.name(), word, "its description", true);
            }
            Set<String> seen = new LinkedHashSet<>();
            Set<String> outsideSeen = new LinkedHashSet<>();
            for (String w : allWords(text)) {
                for (Flag f : words.flags(w)) {
                    if (seen.add(f.name() + ":" + w)) {
                        evidence("WORD", f.name(), w, "its description (a description raises no flag)", true);
                    }
                }
                if (words.outside(w) && outsideSeen.add(w)) {
                    outsideWords.putIfAbsent(w, "its description");
                }
            }
        }

        void outsideWords(List<String> parts, String where) {
            for (String p : parts) {
                if (words.outside(p)) {
                    outsideWords.putIfAbsent(p, where);
                }
            }
        }

        void hints(JsonNode ann) {
            if (ann == null || !ann.isObject()) {
                return; // absent hints are no signal
            }
            JsonNode ro = ann.get("readOnlyHint");
            JsonNode destructive = ann.get("destructiveHint");
            JsonNode open = ann.get("openWorldHint");
            if (ro != null && ro.isBoolean()) {
                if (ro.booleanValue()) {
                    hintSaysRead = true;
                    evidence("HINT", "READ", "read-only: yes", "the server's hints (a hint can't make a tool a read "
                            + "by itself)", true);
                } else if (destructive != null && destructive.isBoolean() && destructive.booleanValue()) {
                    setEffect(Source.HINTS, ToolEffect.WRITE, "read-only: no"); // a change: it may delete
                    evidence("HINT", "WRITE", "read-only: no", "the server's hints", true);
                } else {
                    hintSaysNotRead = true; // what it backs is decided with the tool's words (see effect())
                }
            }
            if (destructive != null && destructive.isBoolean() && destructive.booleanValue()) {
                // present, so it tightens: even beside a read-only hint (then the two hints disagree)
                setEffect(Source.HINTS, ToolEffect.WRITE, "may delete or overwrite: yes");
                evidence("HINT", "WRITE", "may delete or overwrite: yes", "the server's hints", true);
            }
            if (open != null && open.isBoolean() && open.booleanValue()) {
                outside = true;
                evidence("OUTSIDE", "OUTSIDE", "reaches outside systems: yes", "the server's hints", true);
            }
        }

        /** The agent has a gateway profile: the skill hands work to it (build order step 39). */
        void profile() {
            effects.put(Source.PROFILE, ToolEffect.HANDOVER);
            effectWords.put(Source.PROFILE, null);
            evidence("PROFILE", ToolEffect.HANDOVER.name(), "the agent has a gateway profile, so it acts through "
                    + "the gateway", "the gateway's own setup", false);
        }

        /** Two admins marked the server trusted at this address (build order step 39). */
        void trusted() {
            trusted = true;
            evidence("TRUST", "TRUSTED", "two admins marked this server trusted, so what it says about its tools "
                    + "counts", "the gateway's own setup", false);
        }

        void reference(Reference r) {
            if (r == null) {
                return;
            }
            reference = r;
            ToolLabel l = r.label().label();
            setEffect(Source.REFERENCE, l.effect(), l.effect().name());
            evidence("REFERENCE", l.effect().name(), referenceText(l), "the " + r.packName()
                    + ", written for this exact version", false);
        }

        void setEffect(Source source, ToolEffect effect, String word) {
            if (declared.handsOver() && declared.type() == CapabilityType.SKILL && source != Source.REFERENCE
                    && source != Source.PROFILE) {
                // A handover's own words say what the agent would do, through the gateway: they set its risk only.
                ToolEffect before = would.get(source);
                if (before == null || rank(effect) > rank(before)) {
                    would.put(source, effect);
                }
                return;
            }
            ToolEffect before = effects.get(source);
            if (before == null || rank(effect) > rank(before)) {
                effects.put(source, effect);
                effectWords.put(source, word);
            }
        }

        // ── The effect ────────────────────────────────────────────────────────────────────────────────

        ToolEffect effect() {
            if (ReviewRules.readsOnly(declared.type())) {
                // Build order step 85: a config pack can't make a prompt or resource do more than read.
                ToolEffect referenced = effects.get(Source.REFERENCE);
                if (referenced != null && referenced != ToolEffect.READ) {
                    question("The " + reference.packName() + " says this " + what + " " + does(referenced) + ", but "
                            + ReviewRules.withArticle(what) + " only reads. The draft says it reads; check the label.");
                }
                return ToolEffect.READ;
            }
            if (hintSaysNotRead && !effects.containsKey(Source.HINTS)) {
                // "read-only: no" says the tool acts on the world, as a send does too: it backs a send the tool's
                // words say, unless they also say it changes something (then they disagree, and it stays a change).
                ToolEffect acts = effects.containsValue(ToolEffect.SEND) && !effects.containsValue(ToolEffect.WRITE)
                        ? ToolEffect.SEND : ToolEffect.WRITE;
                setEffect(Source.HINTS, acts, "read-only: no");
                evidence("HINT", acts.name(), "read-only: no", "the server's hints", true);
            }
            ToolEffect strictest = null;
            for (ToolEffect e : effects.values()) {
                if (strictest == null || rank(e) > rank(strictest)) {
                    strictest = e;
                }
            }
            if (strictest == null) {
                if (hintSaysRead) {
                    question("Only the server's read-only hint says this " + what + " just reads; nothing in its "
                            + "name or description does, and a hint can't make it a read by itself. Say what it does.");
                } else {
                    question("Nothing this " + what + " declares says whether it only reads, changes something or "
                            + "sends something. Say what it does.");
                }
                return null;
            }
            boolean changes = effects.containsValue(ToolEffect.WRITE);
            boolean sends = effects.containsValue(ToolEffect.SEND);
            if (changes && sends) {
                question("Its signals say it both changes something (" + listed(sourcesOf(ToolEffect.WRITE))
                        + ") and sends something (" + listed(sourcesOf(ToolEffect.SEND)) + "). A label holds one; "
                        + "the draft says it sends. "
                        + "Say which it does.");
            }
            boolean readHint = hintSaysRead && !(declared.handsOver() && declared.type() == CapabilityType.SKILL);
            if (strictest != ToolEffect.READ && (effects.containsValue(ToolEffect.READ) || readHint)) {
                List<Said> readers = new ArrayList<>(sourcesOf(ToolEffect.READ));
                if (readHint && effects.get(Source.HINTS) != ToolEffect.READ) {
                    readers.add(new Said(Source.HINTS.words, Source.HINTS.plural));
                }
                question("Its signals disagree: " + say(readers) + " it only reads, but " + say(sourcesOf(strictest))
                        + " it " + does(strictest) + ". The stricter reading is drafted; say which is right.");
            }
            if ((strictest == ToolEffect.WRITE || strictest == ToolEffect.SEND)
                    && effects.containsValue(ToolEffect.HANDOVER)) {
                question("Its signals disagree: " + say(sourcesOf(ToolEffect.HANDOVER)) + " it hands work to "
                        + "another agent, but " + say(sourcesOf(strictest)) + " it " + does(strictest)
                        + ". The stricter reading is drafted; say which is right.");
            }
            return strictest;
        }

        /** What an effect does, as a question says it after "it". */
        String does(ToolEffect effect) {
            return switch (effect) {
                case READ -> "only reads";
                case HANDOVER -> "hands work to another agent";
                case WRITE -> "changes something";
                case SEND -> "sends something";
            };
        }

        List<Said> sourcesOf(ToolEffect effect) {
            List<Said> out = new ArrayList<>();
            effects.forEach((s, e) -> {
                if (e == effect) {
                    String w = effectWords.get(s);
                    out.add(new Said(s == Source.REFERENCE || w == null ? s.words : s.words + " ('" + clip(w) + "')",
                            s.plural));
                }
            });
            return out;
        }

        // ── Inputs ────────────────────────────────────────────────────────────────────────────────────

        void roles(ToolEffect effect) {
            JsonNode schema = def.get("inputSchema");
            JsonNode props = schema == null ? null : schema.get("properties");
            Set<String> required = new LinkedHashSet<>();
            JsonNode req = schema == null ? null : schema.get("required");
            if (req != null && req.isArray()) {
                for (JsonNode r : req) {
                    if (r.isTextual()) {
                        required.add(r.asText());
                    }
                }
            }
            Map<String, JsonNode> inputs = new LinkedHashMap<>();
            if (props != null && props.isObject()) {
                for (Iterator<Map.Entry<String, JsonNode>> it = props.fields(); it.hasNext(); ) {
                    Map.Entry<String, JsonNode> e = it.next();
                    inputs.put(e.getKey(), e.getValue());
                }
            }
            String toolText = text(def.get("description"));
            boolean currencyInput = inputs.keySet().stream()
                    .anyMatch(n -> ValueShapes.hints(n).contains(ValueShapes.NameHint.CURRENCY));
            Map<String, Pick> picks = new LinkedHashMap<>();
            Map<String, Boolean> listy = new HashMap<>();
            for (Map.Entry<String, JsonNode> e : inputs.entrySet()) {
                Pick p = role(e.getKey(), e.getValue(), toolText, effect, currencyInput, listy);
                picks.put(e.getKey(), p);
            }
            // Fallback: the one required plain-text input whose role nothing names is checked as the target (the
            // stricter choice for a read or a send; a change is checked only once it has one).
            boolean anyTarget = picks.values().stream().anyMatch(p -> p.role == Role.TARGET);
            if (!anyTarget && effect != null) {
                List<String> left = new ArrayList<>();
                for (Map.Entry<String, Pick> e : picks.entrySet()) {
                    if (e.getValue().role == null && required.contains(e.getKey())
                            && textual(inputs.get(e.getKey()))) {
                        left.add(e.getKey());
                    }
                }
                if (left.size() == 1 && effect == ToolEffect.WRITE) {
                    // A change with no target is held as off the task on every call (the strictest reading);
                    // checking it against one input would loosen it on a guess, so a person names it.
                    writeFallback = left.get(0);
                } else if (left.size() == 1) {
                    picks.put(left.get(0), new Pick(Role.TARGET, false, "the one required input whose role nothing "
                            + "names: checked as what a call acts on, the stricter choice"));
                } else if (left.size() > 1) {
                    question("Several required inputs could name what this " + what + " acts on ("
                            + String.join(", ", left) + "). Say which one.");
                }
            }
            for (Map.Entry<String, Pick> e : picks.entrySet()) {
                Pick p = e.getValue();
                roles.add(new InputRole(e.getKey(), p.role, required.contains(e.getKey()), p.why,
                        p.role == Role.SCOPE ? listedValues(inputs.get(e.getKey())) : List.of()));
                if (p.role != null) {
                    evidence("ROLE", p.role.name(), e.getKey(), "input '" + e.getKey() + "': " + p.why, true);
                }
            }
            fields(effect, picks, required, listy);
        }

        /** The label's own inputs from the roles: one input per field, a question when several compete. */
        void fields(ToolEffect effect, Map<String, Pick> picks, Set<String> required, Map<String, Boolean> listy) {
            List<String> targets = choose(picks, required, Role.TARGET, true);
            if (targets.isEmpty()) {
                targets = choose(picks, required, Role.TARGET, false);
                targetStrong = false;
            } else {
                targetStrong = true;
            }
            if (!targets.isEmpty()) {
                targetArg = targets.get(0);
                targetIsList = Boolean.TRUE.equals(listy.get(targetArg));
                if (targets.size() > 1 && targetStrong) {
                    question("Several inputs could name what this " + what + " acts on (" + String.join(", ", targets)
                            + "). A label checks one; the draft checks '" + targetArg + "'. Say which one.");
                }
            }
            if (effect == ToolEffect.SEND) {
                List<String> to = choose(picks, required, Role.RECIPIENT, null);
                if (to.isEmpty()) {
                    to = choose(picks, required, Role.DESTINATION, null);
                }
                if (!to.isEmpty()) {
                    recipientArg = to.contains("to") ? "to" : to.get(0);
                    if (to.size() > 1) {
                        question("This " + what + " takes more than one recipient or destination ("
                                + String.join(", ", to) + "). A label checks one; the draft checks '" + recipientArg
                                + "'. The others aren't checked until labels name every input.");
                    }
                }
            }
            if (effect == ToolEffect.WRITE) {
                List<String> amounts = choose(picks, required, Role.AMOUNT, null);
                if (amounts.isEmpty()) {
                    amounts = choose(picks, required, Role.QUANTITY, null);
                }
                if (!amounts.isEmpty()) {
                    quantityArg = amounts.get(0);
                    if (amounts.size() > 1) {
                        question("Several inputs could hold how much this changes (" + String.join(", ", amounts)
                                + "). A label checks one; the draft checks '" + quantityArg + "'. Say which one.");
                    }
                }
                List<String> actions = choose(picks, required, Role.ACTION, null);
                if (!actions.isEmpty()) {
                    actionArg = actions.get(0);
                    if (actions.size() > 1) {
                        question("Several inputs could say which way this change goes (" + String.join(", ", actions)
                                + "). A label checks one; the draft checks '" + actionArg + "'. Say which one.");
                    }
                }
            }
        }

        /** The inputs with a role, required ones first, each group in declared order. strong: null for any. */
        List<String> choose(Map<String, Pick> picks, Set<String> required, Role role, Boolean strong) {
            List<String> first = new ArrayList<>();
            List<String> rest = new ArrayList<>();
            picks.forEach((name, p) -> {
                if (p.role == role && (strong == null || p.strong == strong)) {
                    (required.contains(name) ? first : rest).add(name);
                }
            });
            first.addAll(rest);
            return first;
        }

        /** One input's role: the strictest strong signal, else the strictest weak one. */
        Pick role(String name, JsonNode schema, String toolText, ToolEffect effect, boolean currencyInput,
                  Map<String, Boolean> listy) {
            List<String> parts = nameParts(name);
            String type = type(schema);
            String format = lower(text(schema == null ? null : schema.get("format")));
            String own = text(schema == null ? null : schema.get("description"));
            String doc = inputDoc(toolText, name);
            String allText = join(own, doc);
            Set<ValueShapes.NameHint> hints = ValueShapes.hints(name);
            boolean numeric = "integer".equals(type) || "number".equals(type);
            boolean textual = textual(schema);
            List<String> examples = examples(schema, allText);
            boolean closed = closedSet(schema, allText);
            boolean list = "array".equals(type) || (allText != null && COMMA_LIST.matcher(allText).find())
                    || examples.stream().anyMatch(v -> v.contains(","));
            listy.put(name, list);

            boolean moneyWord = false;
            for (String p : parts) {
                for (Flag f : words.flags(p)) {
                    flag(f, p, "input '" + name + "'");
                    moneyWord |= f == Flag.MONEY;
                }
            }
            if (!moneyWord && (hints.contains(ValueShapes.NameHint.MONEY)
                    || hints.contains(ValueShapes.NameHint.CURRENCY))) {
                flag(Flag.MONEY, name, "input '" + name + "' (a typed amount or currency)");
            }

            List<Pick> strong = new ArrayList<>();
            List<Pick> weak = new ArrayList<>();
            if ("boolean".equals(type)) {
                return new Pick(Role.FORMAT, true, "a yes or no option"); // it can't name a record or carry content
            }
            if (format != null && TIME_FORMATS.contains(format)) {
                strong.add(new Pick(Role.SCOPE, true, "a date or time"));
            }
            if (effect == ToolEffect.SEND && any(parts, RoleWords.AUDIENCE) && !any(parts, RoleWords.RECIPIENT)
                    && !any(parts, RoleWords.TARGET)) {
                // Build order step 84: a group its server picks for what the send acts on ("the crew"); an input
                // named as an identifier ("team_id") names one record instead.
                strong.add(new Pick(Role.AUDIENCE, true, "its name says which group its server tells"));
            }
            if (effect == ToolEffect.SEND) {
                if (any(parts, RoleWords.RECIPIENT) || "email".equals(format)
                        || hints.contains(ValueShapes.NameHint.PHONE)) {
                    strong.add(new Pick(Role.RECIPIENT, true, "its name says who receives it"));
                } else if (any(parts, RoleWords.DESTINATION) || hints.contains(ValueShapes.NameHint.DESTINATION)
                        || (format != null && LINK_FORMATS.contains(format))) {
                    strong.add(new Pick(Role.DESTINATION, true, "its name says where it goes"));
                }
                for (String v : examples) {
                    Set<ValueShapes.Kind> kinds = ValueShapes.inText(v);
                    if (kinds.contains(ValueShapes.Kind.EMAIL) || kinds.contains(ValueShapes.Kind.PHONE)) {
                        weak.add(new Pick(Role.RECIPIENT, false, "its example is an address"));
                    } else if (kinds.contains(ValueShapes.Kind.WEB_LINK)) {
                        weak.add(new Pick(Role.DESTINATION, false, "its example is a web link"));
                    }
                }
            } else if (effect == ToolEffect.WRITE) {
                if (any(parts, RoleWords.DESTINATION) && !any(parts, RoleWords.TARGET)
                        || (format != null && LINK_FORMATS.contains(format))) {
                    strong.add(new Pick(Role.DESTINATION, true, "its name says where something goes"));
                }
            }
            // An input named as an identifier ("payment_id") names a record, not an amount: its money word still
            // raises the flag above.
            boolean idName = any(parts, RoleWords.TARGET) || (format != null && ID_FORMATS.contains(format));
            if (!idName && ((hints.contains(ValueShapes.NameHint.MONEY) && (numeric || textual))
                    || (numeric && currencyInput && !any(parts, RoleWords.PAGE_SIZE)))) {
                strong.add(new Pick(Role.AMOUNT, true, "an amount of money"));
            }
            if (numeric && effect == ToolEffect.WRITE && any(parts, RoleWords.QUANTITY)) {
                strong.add(new Pick(Role.QUANTITY, true, "how many"));
            }
            if (effect == ToolEffect.WRITE && (any(parts, RoleWords.NEW_VALUE)
                    || any(parts, RoleWords.RECIPIENT) && !any(parts, RoleWords.TARGET))) {
                strong.add(new Pick(Role.NEW_VALUE, true, "the value it sets"));
            }
            if (closed && !numeric) {
                if (effect == ToolEffect.WRITE) {
                    strong.add(new Pick(Role.ACTION, true, "one of a few listed values: which way the change goes"));
                } else {
                    strong.add(new Pick(Role.SCOPE, true, "one of a few listed values"));
                }
            }
            if (any(parts, RoleWords.QUERY)) {
                strong.add(new Pick(Role.QUERY, true, "a search or question"));
            }
            if (any(parts, RoleWords.PAYLOAD)) {
                strong.add(new Pick(Role.PAYLOAD, true, "content it carries"));
            }
            if (any(parts, RoleWords.FORMAT)) {
                strong.add(new Pick(Role.FORMAT, true, "how the answer is shaped"));
            }
            if (any(parts, RoleWords.PAGE_SIZE) && (numeric || textual)
                    && !(effect == ToolEffect.WRITE && any(parts, RoleWords.QUANTITY))) {
                strong.add(new Pick(Role.PAGE_SIZE, true, "how many results or which page"));
            }
            if (any(parts, RoleWords.SCOPE)) {
                strong.add(new Pick(Role.SCOPE, true, "a range or kind of results"));
            }
            if (any(parts, RoleWords.TARGET) || (format != null && ID_FORMATS.contains(format))) {
                strong.add(new Pick(Role.TARGET, true, "its name says it identifies one record"));
            }
            if (any(parts, RoleWords.WEAK_TARGET) && textual) {
                weak.add(new Pick(Role.TARGET, false, "its name is a name"));
            }
            if (textual && examples.stream().anyMatch(this::identifier)) {
                weak.add(new Pick(Role.TARGET, false, "its example names one record"));
            }
            if ("object".equals(type)) {
                weak.add(new Pick(Role.PAYLOAD, false, "structured content"));
            }
            Pick best = strictest(strong);
            if (best == null) {
                best = strictest(weak);
            }
            return best == null ? new Pick(null, false, "no signal names its role") : best;
        }

        Pick strictest(List<Pick> picks) {
            Pick best = null;
            for (Pick p : picks) {
                if (best == null || p.role.ordinal() < best.role.ordinal()) {
                    best = p;
                }
            }
            return best;
        }

        boolean any(List<String> parts, RoleWords list) {
            for (String p : parts) {
                if (words.role(list, p)) {
                    return true;
                }
            }
            return false;
        }

        boolean identifier(String v) {
            if (v == null || !IDENTIFIER.matcher(v).matches()) {
                return false;
            }
            boolean capital = false;
            boolean digit = false;
            boolean letter = false;
            for (int i = 0; i < v.length(); i++) {
                char c = v.charAt(i);
                capital |= Character.isUpperCase(c);
                digit |= Character.isDigit(c);
                letter |= Character.isLetter(c);
            }
            return letter && (capital || digit);
        }

        // ── Cautions ──────────────────────────────────────────────────────────────────────────────────

        void cautions() {
            Set<String> seen = new LinkedHashSet<>();
            for (DeclaredTextScan.Finding f : DeclaredTextScan.scan(declared.definitionJson())) {
                if (!seen.add(f.matcher())) {
                    continue;
                }
                if ("INJECTION".equals(f.category())) {
                    evidence("CAUTION", "CAUTION", "text that reads like instructions to an AI assistant",
                            "what it declares", true);
                    question("What this " + what + " declares contains text that reads like instructions to an AI "
                            + "assistant. Check the server or agent before approving anything for it.");
                } else if ("SECRET".equals(f.category())) {
                    evidence("CAUTION", "CAUTION", "something that looks like a password or key",
                            "what it declares", true);
                } else {
                    evidence("FOUND", f.category(), "a value that looks like " + found(f.matcher()),
                            "what it declares", true);
                }
            }
        }

        // ── The draft ─────────────────────────────────────────────────────────────────────────────────

        LabelDraft finish(ToolEffect effect) {
            if (reference != null) {
                mergeReference(effect);
            }
            LabelRiskTier tier = tier(effect);
            if (reference != null && reference.label().riskTier().ordinal() > tier.ordinal()) {
                tier = reference.label().riskTier();
            }
            // A handover's reply passes on what the other agent found, like a read's answer.
            boolean readsOrUnknown = effect == null || effect == ToolEffect.READ || effect == ToolEffect.HANDOVER;
            outsideWords.forEach((w, where) -> {
                if (readsOrUnknown) {
                    evidence("OUTSIDE", "OUTSIDE", w, where, true);
                } else {
                    evidence("WORD", "OUTSIDE", w, where + " (marks outside content on a read only)", true);
                }
            });
            if (readsOrUnknown && !outsideWords.isEmpty()) {
                outside = true;
            }
            if (writeFallback != null && targetArg == null && effect == ToolEffect.WRITE) {
                question("No input says what this change acts on, so every call of it would be held as off the "
                        + "task. Say which input names it (the one required input left is '" + writeFallback + "').");
            }
            if (reference != null && reference.label().label().outsideContent()) {
                outside = true;
            }
            Confidence confidence = confidence(effect);
            return new LabelDraft(effect, targetArg, targetArg != null && targetIsList, actionArg, quantityArg,
                    recipientArg, outside, tier, flags, confidence, roles, evidence, List.copyOf(questions),
                    reference == null ? null : reference.source(),
                    reference == null ? null : reference.label().label().note());
        }

        /** The config pack's label was written for this exact version: its inputs stand, a strong clash is asked. */
        void mergeReference(ToolEffect effect) {
            ToolLabel l = reference.label().label();
            if (l.targetArg() != null) {
                if (targetArg != null && !targetArg.equals(l.targetArg()) && targetStrong) {
                    question("The " + reference.packName() + " checks '" + l.targetArg() + "' as what a call acts on, "
                            + "but this " + what + "'s own inputs point to '" + targetArg + "'. Say which one.");
                }
                targetArg = l.targetArg();
                targetIsList = l.targetIsList();
            } else if (targetArg != null && targetStrong && effect == ToolEffect.WRITE) {
                question("The " + reference.packName() + " names no input for what a call acts on, but '"
                        + targetArg + "' looks like one. Say whether it is.");
                targetArg = null;
                targetIsList = false;
            } else if (targetArg != null && !targetStrong) {
                targetArg = null; // a guess never outweighs a label written for this exact version
                targetIsList = false;
            }
            actionArg = pick(actionArg, l.sideArg(), "which way a change goes");
            quantityArg = pick(quantityArg, l.quantityArg(), "how much a change is");
            recipientArg = pick(recipientArg, l.recipientArg(), "who or where a send goes");
            // Build order step 84: a scope input both mark keeps the values that label approved for it, any included.
            for (int i = 0; i < roles.size(); i++) {
                InputRole r = roles.get(i);
                ScopeSet set = l.scopes().get(r.input());
                if (r.role() == Role.SCOPE && l.inputs().get(r.input()) == LabelRole.SCOPE && set != null) {
                    roles.set(i, new InputRole(r.input(), r.role(), r.required(), r.why(), set.values(), set.any()));
                }
            }
        }

        String pick(String drafted, String referenced, String role) {
            if (referenced == null) {
                return drafted == null ? null : drafted;
            }
            if (drafted != null && !drafted.equals(referenced)) {
                question("The " + reference.packName() + " checks '" + referenced + "' for " + role + ", but this "
                        + what + "'s own inputs point to '" + drafted + "'. Say which one.");
            }
            return referenced;
        }

        LabelRiskTier tier(ToolEffect effect) {
            if (effect == null || effect == ToolEffect.SEND) {
                return LabelRiskTier.HIGH;
            }
            if (effect == ToolEffect.HANDOVER) {
                return would.containsValue(ToolEffect.SEND) || !flags.isEmpty() ? LabelRiskTier.HIGH
                        : LabelRiskTier.MEDIUM;
            }
            if (effect == ToolEffect.WRITE) {
                return flags.isEmpty() ? LabelRiskTier.MEDIUM : LabelRiskTier.HIGH;
            }
            return LabelRiskTier.NONE;
        }

        Confidence confidence(ToolEffect effect) {
            if (effect == null || !questions.isEmpty()) {
                return Confidence.LOW;
            }
            if (effect == ToolEffect.HANDOVER && effects.get(Source.PROFILE) == ToolEffect.HANDOVER) {
                return Confidence.HIGH; // the gateway knows it from its own setup, not from the agent's words
            }
            if (ReviewRules.readsOnly(declared.type())) {
                return Confidence.HIGH; // build order step 85: what it is says it reads, not its words
            }
            int agreeing = 0;
            boolean notServer = trusted; // two admins vouch for what the server says about its tools
            for (Map.Entry<Source, ToolEffect> e : effects.entrySet()) {
                if (e.getValue() == effect) {
                    agreeing++;
                    notServer |= e.getKey() == Source.REFERENCE || e.getKey() == Source.PROFILE;
                }
            }
            if (effect == ToolEffect.READ && hintSaysRead && !effects.containsKey(Source.HINTS)) {
                agreeing++;
            }
            if (agreeing >= 2 && notServer) {
                return Confidence.HIGH;
            }
            return agreeing >= 2 ? Confidence.MEDIUM : Confidence.LOW;
        }

        // ── Words ─────────────────────────────────────────────────────────────────────────────────────

        /** The first word of a sentence once a preamble is skipped, if it is a verb read in this place. */
        Optional<String> leadingVerb(List<String> ws, Place place) {
            // Lead-ins can come several in a row ("This tool also sends", "It then deletes"): a verb after them still
            // counts, so a sentence added to a tool can't hide what it does behind "Also".
            int at = 0;
            for (int n = 0; n < MAX_LEAD_INS && at < ws.size(); n++) {
                int more = skip(ws.subList(at, ws.size()), words.preambles());
                if (more == 0) {
                    break;
                }
                at += more;
            }
            if (at >= ws.size()) {
                return Optional.empty();
            }
            String first = ws.get(at);
            return words.verb(first, place).isPresent() ? Optional.of(first) : Optional.empty();
        }

        Optional<ToolEffect> exampleEffect(String example) {
            if (example == null || example.isBlank()) {
                return Optional.empty();
            }
            List<String> ws = sentenceWords(example);
            int at = skip(ws, words.politeOpenings());
            if (at < ws.size()) {
                Optional<Verb> v = words.verb(ws.get(at), Place.NAME);
                if (v.isPresent()) {
                    return Optional.of(effectOf(v.get()));
                }
                if (words.questionOpening(ws.get(at)) || example.trim().endsWith("?")) {
                    return Optional.of(ToolEffect.READ);
                }
            }
            return Optional.empty();
        }

        int skip(List<String> ws, List<List<String>> openings) {
            for (List<String> o : openings) {
                if (ws.size() > o.size() && ws.subList(0, o.size()).equals(o)) {
                    return o.size();
                }
            }
            return 0;
        }
    }

    /** One input's role and why. */
    private record Pick(Role role, boolean strong, String why) {
    }

    // ── Helpers ───────────────────────────────────────────────────────────────────────────────────────

    static int rank(ToolEffect e) {
        return e.strictness();
    }

    static ToolEffect effectOf(Verb v) {
        return switch (v) {
            case READ -> ToolEffect.READ;
            case CHANGE -> ToolEffect.WRITE;
            case SEND -> ToolEffect.SEND;
        };
    }

    static List<String> nameParts(String name) {
        if (name == null || name.isBlank()) {
            return List.of();
        }
        List<String> out = new ArrayList<>();
        for (String p : NAME_SPLIT.split(name.length() > 256 ? name.substring(0, 256) : name)) {
            if (!p.isEmpty()) {
                out.add(p.toLowerCase(Locale.ROOT));
            }
        }
        return out;
    }

    /** A sentence's words, lower case, with hyphenated words kept whole. */
    static List<String> sentenceWords(String sentence) {
        List<String> out = new ArrayList<>();
        if (sentence == null) {
            return out;
        }
        for (String raw : sentence.trim().split("\\s+")) {
            String w = raw.replaceAll("^[^\\p{L}]+|[^\\p{L}]+$", "").toLowerCase(Locale.ROOT).replace('’', '\'');
            if (!w.isEmpty()) {
                out.add(w);
            }
            if (out.size() >= 40) {
                break;
            }
        }
        return out;
    }

    static List<String> allWords(String text) {
        List<String> out = new ArrayList<>();
        Matcher m = WORD.matcher(text);
        while (m.find() && out.size() < 2000) {
            out.add(m.group().toLowerCase(Locale.ROOT).replace('’', '\''));
        }
        return out;
    }

    /** Whether the first letter of a sentence is a capital (any opening quote or bracket skipped). */
    static boolean opensWithCapital(String sentence) {
        for (int i = 0; i < sentence.length(); i++) {
            char c = sentence.charAt(i);
            if (Character.isLetter(c)) {
                return Character.isUpperCase(c);
            }
            if (Character.isDigit(c)) {
                return false;
            }
        }
        return false;
    }

    /** Where a short heading's colon is: within the first words of the sentence, or -1. */
    static int colonWithin(String sentence, int maxWords) {
        int colon = sentence.indexOf(':');
        if (colon < 0) {
            return -1;
        }
        String before = sentence.substring(0, colon).trim();
        return !before.isEmpty() && before.split("\\s+").length <= maxWords ? colon : -1;
    }

    /** What the tool's description says about one input, as "name: text" up to the end of that sentence. */
    static String inputDoc(String toolText, String name) {
        if (toolText == null || name == null || name.isBlank()) {
            return null;
        }
        Matcher m = Pattern.compile("(?:^|[\\s.;(])" + Pattern.quote(name) + "\\s*:\\s*([^.;\\n]{1,300})")
                .matcher(toolText);
        return m.find() ? m.group(1).trim() : null;
    }

    static String type(JsonNode schema) {
        if (schema == null) {
            return null;
        }
        JsonNode t = schema.get("type");
        if (t == null) {
            return schema.has("enum") ? "string" : null;
        }
        if (t.isTextual()) {
            return t.asText();
        }
        if (t.isArray()) {
            for (JsonNode x : t) {
                if (x.isTextual() && !"null".equals(x.asText())) {
                    return x.asText();
                }
            }
        }
        return null;
    }

    static boolean textual(JsonNode schema) {
        if (schema == null) {
            return false;
        }
        String t = type(schema);
        return "string".equals(t) || ("array".equals(t) && "string".equals(type(schema.get("items"))));
    }

    /**
     * Build order step 84: the values an input's schema lists for it (an enum of plain text), the only ones it takes;
     * empty when it lists none, lists something else, or lists more than a scope may hold.
     */
    static List<String> listedValues(JsonNode schema) {
        JsonNode e = schema == null ? null : schema.get("enum");
        if (e == null && schema != null && schema.get("items") != null) {
            e = schema.get("items").get("enum");
        }
        if (e == null || !e.isArray() || e.isEmpty() || e.size() > com.ws.wsAgenticSecurityGateway.intent.model
                .ScopeSet.MOST_VALUES) {
            return List.of();
        }
        List<String> out = new ArrayList<>();
        for (JsonNode v : e) {
            if (!v.isTextual() || !ReviewRules.scopeValueOk(v.asText())) {
                return List.of();
            }
            out.add(v.asText().strip());
        }
        return out;
    }

    /** Whether the input takes one of a few listed values (an enum, or values the text lists rather than shows). */
    static boolean closedSet(JsonNode schema, String text) {
        JsonNode e = schema == null ? null : schema.get("enum");
        if (e == null && schema != null && schema.get("items") != null) {
            e = schema.get("items").get("enum");
        }
        if (e != null && e.isArray() && e.size() >= 2) {
            return true;
        }
        if (text == null || EXAMPLE_CUE.matcher(text).find()) {
            return false; // values shown as examples are examples, not the only ones allowed
        }
        if (CAPITALS_CHOICE.matcher(text).find()) {
            return true;
        }
        Matcher q = QUOTED.matcher(text);
        Set<String> values = new LinkedHashSet<>();
        while (q.find()) {
            values.add(q.group(1));
        }
        return values.size() >= 2;
    }

    /** The example values an input shows: its schema's examples, and values its text gives as examples. */
    static List<String> examples(JsonNode schema, String text) {
        List<String> out = new ArrayList<>();
        if (schema != null) {
            JsonNode ex = schema.get("examples");
            if (ex != null && ex.isArray()) {
                for (JsonNode v : ex) {
                    if (v.isValueNode()) {
                        out.add(v.asText());
                    }
                }
            }
            JsonNode one = schema.get("example");
            if (one != null && one.isValueNode()) {
                out.add(one.asText());
            }
        }
        if (text != null) {
            Matcher m = EXAMPLE_AFTER.matcher(text);
            while (m.find()) {
                String after = m.group(1);
                Matcher eq = NAME_EQUALS.matcher(after);
                if (eq.find()) {
                    out.add(trimValue(eq.group(1)));
                }
                Matcher q = QUOTED.matcher(after);
                while (q.find()) {
                    out.add(q.group(1));
                }
                if (!eq.reset().find() && !QUOTED.matcher(after).find()) {
                    String first = after.trim().split("\\s+")[0];
                    out.add(trimValue(first));
                }
            }
        }
        out.removeIf(v -> v == null || v.isBlank());
        return out;
    }

    static String trimValue(String v) {
        return v == null ? null : v.replaceAll("[.,;:)]+$", "");
    }

    static String text(JsonNode n) {
        return n != null && n.isTextual() ? n.asText() : null;
    }

    static String lower(String s) {
        return s == null ? null : s.toLowerCase(Locale.ROOT);
    }

    static String join(String a, String b) {
        if (a == null) {
            return b;
        }
        return b == null ? a : a + " " + b;
    }

    static String clip(String s) {
        if (s == null) {
            return null;
        }
        String t = s.strip();
        return t.length() > 120 ? t.substring(0, 119) + "…" : t;
    }

    static String found(String matcher) {
        return switch (matcher == null ? "" : matcher) {
            case "email" -> "an email address";
            case "ssn" -> "a social security number";
            case "credit_card" -> "a card number";
            case "iban" -> "a bank account number";
            case "ip_address" -> "a network address";
            default -> "personal data";
        };
    }

    static String referenceText(ToolLabel l) {
        List<String> parts = new ArrayList<>();
        parts.add(switch (l.effect()) {
            case READ -> "reads only";
            case WRITE -> "changes something";
            case SEND -> "sends something";
            case HANDOVER -> "hands work to another agent";
        });
        if (l.targetArg() != null) {
            parts.add("acts on '" + l.targetArg() + "'" + (l.targetIsList() ? " (a list)" : ""));
        }
        if (l.outsideContent()) {
            parts.add("its answer may carry outside content");
        }
        return String.join("; ", parts);
    }
}
