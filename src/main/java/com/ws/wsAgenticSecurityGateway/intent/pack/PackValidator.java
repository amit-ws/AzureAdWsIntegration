package com.ws.wsAgenticSecurityGateway.intent.pack;

import com.fasterxml.jackson.databind.JsonNode;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.kind.ValueAliases;
import com.ws.wsAgenticSecurityGateway.intent.kind.ValueKind;
import com.ws.wsAgenticSecurityGateway.intent.wording.WordingLint;

import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The config pack validator (build order step 46): a pack that could misread requests is refused with a plain message
 * before it takes effect, and a money action with no amount always asks. It checks a pack alone (closed catalogues,
 * short safe shapes, kinds that can't be told apart, open forms that change or send, values above the gateway's own
 * limits, money actions without an amount) and, in a tenant, against the labels in force (an action relying on a tool
 * that does more than it says) and what the tools declare (a tool that moves money).
 *
 * <p>Each finding names the items it is about, and is either a refusal (the items can't be installed or approved, and
 * an approved one stops deciding) or a flag (shown, nothing refused). Each rule has its own code and message.
 */
public final class PackValidator {

    private PackValidator() {
    }

    /** A finding's weight. */
    public enum Level {
        /** The items can't be installed or approved; an approved one stops deciding. */
        REFUSE,
        /** Shown with the items; nothing is refused. */
        FLAG
    }

    /**
     * One finding.
     *
     * @param code     which rule, stable for tests and screens
     * @param level    a refusal or a flag
     * @param items    the items it is about, each "SECTION/key"
     * @param headline a few words for a pill
     * @param text     what is wrong and what to do, in plain words
     */
    public record Finding(String code, Level level, List<String> items, String headline, String text) {

        public Finding {
            items = List.copyOf(items);
        }

        public boolean refuses() {
            return level == Level.REFUSE;
        }

        public boolean about(PackSection section, String key) {
            return items.contains(ref(section, key));
        }
    }

    /**
     * What the gateway knows, in a tenant, about a tool or skill an item relies on.
     *
     * @param name    its public name
     * @param effects what each label deciding for it now says it does (READ, CHANGE, SEND or HANDOVER); empty when no
     *                label decides for it
     * @param money   whether what it declares says it moves money, at the version the item names and at each version
     *                a label decides for now (the strictest of them), or null when the gateway couldn't read one
     * @param amount  whether one of its inputs is an amount, at any of those versions
     * @param otherVersion whether labels decide for it now, but none at the version the item names
     */
    public record Tool(String name, Set<String> effects, Boolean money, boolean amount, boolean otherVersion) {

        public Tool {
            effects = effects == null ? Set.of() : Set.copyOf(effects);
        }
    }

    /** What the gateway knows about the tools of one tenant. */
    @FunctionalInterface
    public interface Tools {
        Tool of(PackFile.Need need);
    }

    /** The gateway's own limits a pack may only lower. */
    public record Ceilings(Map<String, Integer> limits, int waitMinutes, int slotMost) {

        public Ceilings {
            limits = Map.copyOf(limits);
        }

        public static Ceilings of(IntentProperties p) {
            Map<String, Integer> m = new LinkedHashMap<>();
            PackCatalog.LIMITS.forEach((k, l) -> m.put(k, l.ceiling().applyAsInt(p)));
            return new Ceilings(m, PackCatalog.waitCeiling(p), PackCatalog.slotCeiling(p));
        }
    }

    // ── Codes ───────────────────────────────────────────────────────────────────────────────────────────

    public static final String UNKNOWN_TEXT = "unknown-text";
    public static final String TEXT_FILL = "text-fill";
    public static final String TEXT_ONE = "text-one";
    public static final String TEXT_INTERNAL = "text-internal";
    public static final String UNKNOWN_LIMIT = "unknown-limit";
    public static final String LIMIT_UNIT = "limit-unit";
    public static final String OVER_LIMIT = "over-limit";
    public static final String UNKNOWN_ROLE = "unknown-role";
    public static final String ROLE_RULE = "role-rule";
    public static final String ROLE_KIND = "role-kind";
    public static final String ROLE_VALUES = "role-values";
    public static final String UNKNOWN_FIELD = "unknown-field";
    public static final String WORD_TWICE = "word-twice";
    public static final String SHAPE_UNSAFE = "shape-unsafe";
    public static final String KINDS_OVERLAP = "kinds-overlap";
    /** A code's separators are characters its own shape uses (build order step 61). */
    public static final String KIND_SEPARATORS = "kind-separators";
    /** Two forms read one part of a request as different kinds (build order step 61). */
    public static final String ROLE_KINDS_DIFFER = "role-kinds-differ";
    public static final String OPEN_CHANGE = "open-change";
    /** Build order step 86: a form that acts lists words that ask for data about no one value. */
    public static final String WIDE_CHANGE = "wide-change";
    public static final String REACH = "reach";
    public static final String NO_AMOUNT = "no-amount";
    public static final String NO_AMOUNT_ASK = "no-amount-ask";
    public static final String NOT_CHECKED = "not-checked";
    public static final String OTHER_VERSION = "other-version";
    /** An example request names a part, or asks for one, the pack's request forms don't read (build order step 77). */
    public static final String EXAMPLE_READING = "example-reading";
    /** Build order step 78: an alias for a kind whose names are never read as values. */
    public static final String ALIAS_UNUSED = "alias-unused";
    /** Build order step 78: an alias whose value isn't written as a value of its kind. */
    public static final String ALIAS_VALUE = "alias-value";
    /** Build order step 78: a name two aliases give different values. */
    public static final String ALIAS_CLASH = "alias-clash";

    private static final Pattern FILL = Pattern.compile("\\{([^{}]*)}");

    /** A few words for each rule, for a pill. */
    static final Map<String, String> HEADLINES = Map.ofEntries(
            Map.entry(UNKNOWN_TEXT, "Unknown text"),
            Map.entry(TEXT_FILL, "Unknown placeholder"),
            Map.entry(TEXT_ONE, "Wording for one not used"),
            Map.entry(TEXT_INTERNAL, "Shows the gateway's own details"),
            Map.entry(UNKNOWN_LIMIT, "Unknown limit"),
            Map.entry(LIMIT_UNIT, "Wrong unit"),
            Map.entry(OVER_LIMIT, "Above the gateway's limit"),
            Map.entry(UNKNOWN_ROLE, "Unknown part of a request"),
            Map.entry(ROLE_RULE, "Wrong rule for this part"),
            Map.entry(ROLE_KIND, "Kind of value"),
            Map.entry(ROLE_VALUES, "Values not listed"),
            Map.entry(UNKNOWN_FIELD, "Unknown field"),
            Map.entry(WORD_TWICE, "Same word, two meanings"),
            Map.entry(SHAPE_UNSAFE, "Shape not allowed"),
            Map.entry(KINDS_OVERLAP, "Kinds can't be told apart"),
            Map.entry(KIND_SEPARATORS, "Separator in its shape"),
            Map.entry(ROLE_KINDS_DIFFER, "One part, two kinds"),
            Map.entry(OPEN_CHANGE, "Open form that acts"),
            Map.entry(WIDE_CHANGE, "Wide words on a form that acts"),
            Map.entry(REACH, "Its tool does more"),
            Map.entry(NO_AMOUNT, "No amount: always asks"),
            Map.entry(NO_AMOUNT_ASK, "Must ask every time"),
            Map.entry(NOT_CHECKED, "Couldn't be checked"),
            Map.entry(OTHER_VERSION, "Written for another tool version"),
            Map.entry(EXAMPLE_READING, "Example can't be read so"),
            Map.entry(ALIAS_UNUSED, "Alias never used"),
            Map.entry(ALIAS_VALUE, "Alias gives no value"),
            Map.entry(ALIAS_CLASH, "Name means two values"));

    /**
     * Every name of the closed catalogues: the texts, limits, parts of a request form, action fields, parts, effects,
     * rules and formats. These are the only names a pack shares with the engine, so the only ones the engine may
     * name itself; the no-literal-dispatch ratchet holds the engine to that.
     */
    public static Set<String> catalogueNames() {
        Set<String> out = new TreeSet<>();
        out.addAll(PackCatalog.TEXTS.keySet());
        out.addAll(PackCatalog.LIMITS.keySet());
        out.addAll(PackCatalog.ROLES.keySet());
        out.addAll(PackCatalog.ACTION_WORDS);
        out.addAll(PackCatalog.ACTION_VALUES.keySet());
        out.add(PackCatalog.MONEY);
        out.add(PackCatalog.EFFECT);
        out.addAll(PackFile.PARTS);
        out.addAll(PackFile.EFFECTS);
        out.add("HANDOVER");
        out.addAll(PackFile.RULES);
        out.addAll(PackFile.FORMATS);
        for (PackSection s : PackSection.values()) {
            out.add(s.name());
        }
        return java.util.Collections.unmodifiableSet(out);
    }

    static String ref(PackSection section, String key) {
        return section.name() + "/" + key;
    }

    // ── Checking ────────────────────────────────────────────────────────────────────────────────────────

    /**
     * Checks a pack's items: alone when {@code tools} is null, else also against the tenant's labels and what its
     * tools declare. Findings come in a stable order: by rule, then by item.
     */
    public static List<Finding> check(List<PackFile.Item> items, Ceilings ceilings, Tools tools) {
        List<Finding> out = new ArrayList<>(alone(items, ceilings));
        out.addAll(inTenant(items, tools));
        return List.copyOf(out);
    }

    /** The checks of a pack alone, without money (which depends on the tenant's tools too). */
    static List<Finding> alone(List<PackFile.Item> items, Ceilings ceilings) {
        Pack p = new Pack(items);
        List<Finding> out = new ArrayList<>();
        texts(p, out);
        limits(p, ceilings, out);
        forms(p, ceilings, out);
        actions(p, out);
        kinds(p, out);
        aliases(p, out);
        examples(p, out);
        plans(p, out);
        return out;
    }

    /** The checks that depend on the tenant: reach (with tools) and money (with tools, or the pack's word alone). */
    static List<Finding> inTenant(List<PackFile.Item> items, Tools tools) {
        Pack p = new Pack(items);
        List<Finding> out = new ArrayList<>();
        if (tools != null) {
            reach(p, tools, out);
            versions(p, tools, out);
        }
        money(p, tools, out);
        return out;
    }

    /** The items of one pack, by section and key. */
    private static final class Pack {
        final List<PackFile.Item> all;
        final Map<String, PackFile.Item> actions = new LinkedHashMap<>();
        final List<PackFile.Item> forms = new ArrayList<>();
        final List<PackFile.Item> kinds = new ArrayList<>();
        final Map<String, PackFile.Item> kindsByKey = new LinkedHashMap<>();
        final Set<String> plurals = new LinkedHashSet<>();

        Pack(List<PackFile.Item> items) {
            this.all = items;
            for (PackFile.Item i : items) {
                switch (i.section()) {
                    case ACTION -> actions.put(i.key(), i);
                    case FORM -> forms.add(i);
                    case KIND -> {
                        kinds.add(i);
                        kindsByKey.put(i.key(), i);
                        String plural = text(i.body(), "plural");
                        if (plural != null) {
                            plurals.add(plural);
                        }
                    }
                    default -> {
                    }
                }
            }
        }

        String effect(String action) {
            PackFile.Item a = actions.get(action);
            return a == null ? null : text(a.body(), PackCatalog.EFFECT);
        }
    }

    private static void refuse(List<Finding> out, String code, String text, PackFile.Item... about) {
        List<String> refs = new ArrayList<>();
        for (PackFile.Item i : about) {
            refs.add(ref(i.section(), i.key()));
        }
        out.add(new Finding(code, Level.REFUSE, refs, HEADLINES.get(code), text));
    }

    // ── Texts people read ───────────────────────────────────────────────────────────────────────────────

    private static void texts(Pack p, List<Finding> out) {
        for (PackFile.Item i : p.all) {
            if (i.section() != PackSection.WORDING) {
                continue;
            }
            PackCatalog.Text t = PackCatalog.TEXTS.get(i.key());
            if (t == null) {
                refuse(out, UNKNOWN_TEXT, q(i) + " isn't a text the gateway shows, so nobody would ever read it.", i);
                continue;
            }
            if (i.body().has("textOne") && !t.one()) {
                refuse(out, TEXT_ONE, q(i) + " has a wording for one, but its text names no number.", i);
            }
            Set<String> unknown = new TreeSet<>();
            for (String field : new String[]{"text", "textOne"}) {
                String s = text(i.body(), field);
                if (s == null) {
                    continue;
                }
                Matcher m = FILL.matcher(s);
                while (m.find()) {
                    if (!t.fills().contains(m.group(1))) {
                        unknown.add(m.group(1));
                    }
                }
            }
            if (!unknown.isEmpty()) {
                refuse(out, TEXT_FILL, q(i) + " uses " + braces(unknown) + ", which the gateway doesn't fill in for "
                        + "this text" + (t.fills().isEmpty() ? "" : " (it fills in " + braces(t.fills()) + ")")
                        + ", so people would read it as written.", i);
            }
            // People never read the gateway's own details (build order step 52): ids, rule ids, fact or code names,
            // file paths.
            Set<String> internal = new java.util.LinkedHashSet<>();
            for (String field : new String[]{"text", "textOne"}) {
                internal.addAll(WordingLint.problems(text(i.body(), field), null));
            }
            if (!internal.isEmpty()) {
                refuse(out, TEXT_INTERNAL, q(i) + " would show people " + String.join(", ", internal)
                        + ", which is the gateway's own detail; word it in plain words.", i);
            }
        }
    }

    private static String braces(Set<String> names) {
        List<String> out = new ArrayList<>();
        new TreeSet<>(names).forEach(n -> out.add("{" + n + "}"));
        return String.join(", ", out);
    }

    // ── Limits ──────────────────────────────────────────────────────────────────────────────────────────

    private static void limits(Pack p, Ceilings c, List<Finding> out) {
        for (PackFile.Item i : p.all) {
            if (i.section() == PackSection.LIMIT) {
                PackCatalog.Limit l = PackCatalog.LIMITS.get(i.key());
                if (l == null) {
                    refuse(out, UNKNOWN_LIMIT, q(i) + " isn't a limit the gateway has, so it would limit nothing.", i);
                    continue;
                }
                String unit = text(i.body(), "unit");
                String want = switch (l.unit()) {
                    case MINUTES -> "minutes".equals(unit) ? null : "minutes";
                    case CALLS -> "calls".equals(unit) ? null : "calls";
                    case SECONDS -> "seconds".equals(unit) ? null : "seconds";
                    case TOKENS -> "tokens".equals(unit) ? null : "tokens";
                    case VALUES -> p.plurals.contains(unit) ? null
                            : (p.plurals.isEmpty() ? "values of one of the pack's kinds, and the pack has none"
                            : "one of the pack's kinds (" + String.join(", ", p.plurals) + ")");
                };
                if (want != null) {
                    refuse(out, LIMIT_UNIT, q(i) + " is counted in " + (unit == null ? "nothing" : "\"" + unit + "\"")
                            + "; it must be counted in " + want + ".", i);
                    continue;
                }
                int value = i.body().path("value").asInt();
                Integer ceiling = c.limits().get(i.key());
                if (ceiling != null && value > ceiling) {
                    refuse(out, OVER_LIMIT, q(i) + " is " + value + " " + unit + ", above the gateway's own limit of "
                            + ceiling + ". A pack may only lower the gateway's limits.", i);
                }
            } else if (i.section() == PackSection.APPROVAL && i.body().has("waitMinutes")) {
                int wait = i.body().path("waitMinutes").asInt();
                if (wait > c.waitMinutes()) {
                    refuse(out, OVER_LIMIT, q(i) + " waits " + wait + " minutes for the person, longer than the "
                            + "gateway's own " + c.waitMinutes() + " minutes. A pack may only shorten the wait.", i);
                }
            }
        }
    }

    // ── Request forms ───────────────────────────────────────────────────────────────────────────────────

    private static void forms(Pack p, Ceilings c, List<Finding> out) {
        // Which kind each part is read as, and the first form that reads it so (build order step 61).
        Map<String, Map<String, PackFile.Item>> kindsOfRole = new LinkedHashMap<>();
        for (PackFile.Item f : p.forms) {
            String action = text(f.body(), "action");
            String effect = p.effect(action);
            PackFile.Item act = p.actions.get(action);
            for (JsonNode s : f.body().path("slots")) {
                String role = text(s, "role");
                PackCatalog.Role r = PackCatalog.ROLES.get(role);
                if (r == null) {
                    refuse(out, UNKNOWN_ROLE, q(f) + " reads a part called \"" + role + "\", which isn't a part of a "
                            + "request the gateway reads (" + String.join(", ", PackCatalog.ROLES.keySet()) + ").", f);
                    continue;
                }
                String rule = text(s, "rule");
                if (!r.rules().contains(rule)) {
                    refuse(out, ROLE_RULE, q(f) + " reads " + r.plain() + " (" + role + ") as \"" + rule + "\"; it "
                            + "can only be read as " + quoted(r.rules()) + ".", f);
                }
                boolean hasKind = s.hasNonNull("kind");
                if (r.kinded() == PackCatalog.Kinded.REQUIRED && !hasKind) {
                    refuse(out, ROLE_KIND, q(f) + " reads " + r.plain() + " (" + role + ") without saying which "
                            + "kind of value it is.", f);
                } else if (r.kinded() == PackCatalog.Kinded.NONE && hasKind) {
                    refuse(out, ROLE_KIND, q(f) + " reads " + r.plain() + " (" + role + ") as a kind of value, but "
                            + "its values come from its action's own words.", f);
                }
                if (hasKind) {
                    String kindKey = text(s, "kind");
                    kindsOfRole.computeIfAbsent(role, k -> new LinkedHashMap<>()).putIfAbsent(kindKey, f);
                    PackFile.Item kind = p.kindsByKey.get(kindKey);
                    ValueKind.Format format = kind == null ? null : PackKinds.format(kind.body());
                    if (format != null && PackCatalog.SIZED_ROLES.contains(role)
                            && !PackCatalog.SIZED_FORMATS.contains(format)) {
                        refuse(out, ROLE_KIND, q(f) + " reads " + r.plain() + " (" + role + ") as " + q(kind) + ", but "
                                + r.plain() + " is compared by its size, so its kind must be a number, a whole number "
                                + "or an amount of money.", f, kind);
                    }
                }
                if (r.kinded() == PackCatalog.Kinded.NONE && act != null) {
                    String field = PackCatalog.ACTION_VALUES.entrySet().stream()
                            .filter(e -> e.getValue().equals(role)).map(Map.Entry::getKey).findFirst().orElse(null);
                    if (field == null || !act.body().path(field).isObject() || act.body().path(field).isEmpty()) {
                        refuse(out, ROLE_VALUES, q(f) + " reads " + r.plain() + " (" + role + "), but its action "
                                + q(act) + " doesn't list the words people use for each value"
                                + (field == null ? "." : " (\"" + field + "\")."), f);
                    }
                }
                if (s.has("most") && s.path("most").asInt() > c.slotMost()) {
                    refuse(out, OVER_LIMIT, q(f) + " lets one request name " + s.path("most").asInt() + " values as "
                            + r.plain() + ", above the gateway's own limit of " + c.slotMost() + ". A pack may only "
                            + "lower the gateway's limits.", f);
                }
            }
            boolean open = f.body().has("openWords") || f.body().has("openPhrases");
            if (open && effect != null && !"READ".equals(effect)) {
                refuse(out, OPEN_CHANGE, q(f) + " " + does(effect) + ", so it can't reach values a request doesn't "
                        + "name: remove its open words and phrases. Only a form that reads may be open.", f);
            }
            if (f.body().has("wideWords") && effect != null && !"READ".equals(effect)) {
                refuse(out, WIDE_CHANGE, q(f) + " " + does(effect) + ", so no words can ask it for data about no one "
                        + "value: remove its wide words. Only a form that reads may list them.", f);
            }
        }
        kindsOfRole.forEach((role, byKind) -> {
            if (byKind.size() < 2) {
                return;
            }
            List<String> keys = new ArrayList<>(byKind.keySet());
            PackFile.Item first = byKind.get(keys.get(0));
            PackFile.Item second = byKind.get(keys.get(1));
            PackCatalog.Role r = PackCatalog.ROLES.get(role);
            refuse(out, ROLE_KINDS_DIFFER, q(first) + " and " + q(second) + " read " + r.plain() + " (" + role
                    + ") as different kinds of value (" + kindName(p, keys.get(0)) + " and " + kindName(p, keys.get(1))
                    + "). A request keeps one list of values for each part, so every form must read a part as the "
                    + "same kind.", first, second);
        });
    }

    // ── Example requests (build order step 77) ──────────────────────────────────────────────────────────

    /**
     * An example request may name only parts the pack's request forms read, each as the kind of value its forms read it
     * as, and ask only for parts the pack has a form for: the request reader is shown every example in force with the
     * door's form, so an example the forms can't read would teach the reader what the gateway then can't keep. A way a
     * change goes must be one of its action's ways, quoted with one of that way's words; a part only a change or only a
     * send has needs an example that asks for one.
     */
    private static void examples(Pack p, List<Finding> out) {
        Map<String, Set<String>> partsOfRole = new LinkedHashMap<>();
        Map<String, String> kindOfRole = new LinkedHashMap<>();
        Map<String, PackFile.Item> actionOfRole = new LinkedHashMap<>();
        Set<String> parts = new LinkedHashSet<>();
        for (PackFile.Item f : p.forms) {
            String part = text(f.body(), "part");
            parts.add(part);
            for (JsonNode s : f.body().path("slots")) {
                String role = text(s, "role");
                partsOfRole.computeIfAbsent(role, r -> new LinkedHashSet<>()).add(part);
                if (s.hasNonNull("kind")) {
                    kindOfRole.putIfAbsent(role, text(s, "kind"));
                }
                PackFile.Item act = p.actions.get(text(f.body(), "action"));
                if (act != null) {
                    actionOfRole.putIfAbsent(role, act);
                }
            }
        }
        for (PackFile.Item e : p.all) {
            if (e.section() != PackSection.EXAMPLE) {
                continue;
            }
            JsonNode r = e.body().path("reading");
            String mode = text(r, "mode");
            boolean send = r.path("send").asBoolean(false);
            if ("change".equals(mode) && !parts.contains("change")) {
                refuse(out, EXAMPLE_READING, q(e) + " asks for a change, but the pack has no request form for a "
                        + "change.", e);
            }
            if (send && !parts.contains("send")) {
                refuse(out, EXAMPLE_READING, q(e) + " asks for something to be sent, but the pack has no request form "
                        + "for a send.", e);
            }
            for (JsonNode v : r.path("values")) {
                String problem = exampleValue(p, v, mode, send, partsOfRole, kindOfRole, actionOfRole);
                if (problem != null) {
                    refuse(out, EXAMPLE_READING, q(e) + " " + problem, e);
                }
            }
        }
    }

    /** What stops one value of an example's reading from being read so, or null. */
    private static String exampleValue(Pack p, JsonNode v, String mode, boolean send,
                                       Map<String, Set<String>> partsOfRole, Map<String, String> kindOfRole,
                                       Map<String, PackFile.Item> actionOfRole) {
        String role = text(v, "role");
        String quote = text(v, "quote");
        String value = text(v, "value");
        PackCatalog.Role r = PackCatalog.ROLES.get(role);
        Set<String> partsOf = partsOfRole.get(role);
        if (r == null || partsOf == null) {
            return "names \"" + quote + "\" as \"" + role + "\", a part none of the pack's request forms reads.";
        }
        if (!partsOf.contains("read") && !partsOf.contains("change") && !send) {
            return "names " + r.plain() + " (\"" + quote + "\"), which only a send has, but it doesn't ask for one.";
        }
        if (!partsOf.contains("read") && !partsOf.contains("send") && !"change".equals(mode)) {
            return "names " + r.plain() + " (\"" + quote + "\"), which only a change has, but it doesn't ask for one.";
        }
        if (r.kinded() == PackCatalog.Kinded.NONE) {
            PackFile.Item act = actionOfRole.get(role);
            String field = PackCatalog.ACTION_VALUES.entrySet().stream().filter(x -> x.getValue().equals(role))
                    .map(Map.Entry::getKey).findFirst().orElse(null);
            JsonNode ways = act == null || field == null ? null : act.body().path(field);
            if (value == null || ways == null || !ways.has(value)) {
                return "gives " + r.plain() + " as " + (value == null ? "nothing" : "\"" + value + "\"") + ", which "
                        + "isn't one of " + (act == null ? "its action's ways" : q(act) + "'s ways") + ".";
            }
            boolean said = false;
            for (JsonNode w : ways.path(value)) {
                said |= w.asText("").equalsIgnoreCase(quote);
            }
            return said ? null : "quotes \"" + quote + "\" for " + value + ", which isn't one of the words for it.";
        }
        PackFile.Item kindItem = p.kindsByKey.get(kindOfRole.get(role));
        if (kindItem == null) {
            return null; // the form's own check says its kind is missing
        }
        ValueKind kind;
        try {
            kind = PackKinds.kind(kindItem);
        } catch (RuntimeException ex) {
            return null; // the kind's own check says what is wrong with it
        }
        if (kind.format() == ValueKind.Format.CODE && kind.nameMayBeRead() && value == null) {
            return "names \"" + quote + "\" without the value the reader writes for it, as " + q(kindItem)
                    + " needs.";
        }
        String raw = value != null ? value : quote;
        if (kind.isSelf(raw) || kind.read(raw, java.time.ZoneOffset.UTC).isPresent()) {
            return nameWithoutAlias(p, kind, quote, value, kindItem);
        }
        return "gives \"" + raw + "\" for " + r.plain() + ", which isn't a value of " + q(kindItem) + ".";
    }

    /**
     * Build order step 78: an example that reads a name as a value of a kind whose names may be read as values needs an
     * alias of the pack that gives the name that value, as the reader's checks take a value from a name only through
     * one. Null when the quote is the value itself, as the kind writes it, or such an alias is in the pack.
     */
    private static String nameWithoutAlias(Pack p, ValueKind kind, String quote, String value, PackFile.Item kindItem) {
        if (!kind.nameMayBeRead() || value == null || quote == null) {
            return null;
        }
        java.util.Optional<ValueKind.Read> written = kind.readAsWritten(quote, java.time.ZoneOffset.UTC);
        java.util.Optional<ValueKind.Read> given = kind.readAsWritten(value, java.time.ZoneOffset.UTC);
        if (written.isPresent() && given.isPresent() && written.get().key().equals(given.get().key())) {
            return null;
        }
        List<JsonNode> bodies = new ArrayList<>();
        for (PackFile.Item i : p.all) {
            if (i.section() == PackSection.ALIAS) {
                bodies.add(i.body());
            }
        }
        java.util.Optional<String> alias = PackKinds.aliases(Map.of(kindItem.key(), kind), bodies)
                .valueOf(kindItem.key(), quote);
        if (alias.isPresent() && given.isPresent() && kind.readAsWritten(alias.get(), java.time.ZoneOffset.UTC)
                .map(ValueKind.Read::key).equals(java.util.Optional.of(given.get().key()))) {
            return null;
        }
        return "reads \"" + quote + "\" as " + value + ", but no alias of the pack gives that name that value, so a "
                + "request would take nothing from it.";
    }

    private static String kindName(Pack p, String key) {
        PackFile.Item k = p.kindsByKey.get(key);
        return k != null ? q(k) : "\"" + key + "\"";
    }

    // ── Plans (build order step 114) ───────────────────────────────────────

    /** Two plans can't be asked for with the same words: the gateway couldn't tell which one a request means. */
    private static void plans(Pack p, List<Finding> out) {
        Map<String, PackFile.Item> named = new LinkedHashMap<>();
        for (PackFile.Item i : p.all) {
            if (i.section() != PackSection.PLAN) {
                continue;
            }
            for (String w : words(i.body().get("words"))) {
                PackFile.Item had = named.putIfAbsent(DoorPlans.plain(w), i);
                if (had != null && had != i) {
                    refuse(out, WORD_TWICE, "The words \"" + w + "\" ask for both " + q(had) + " and " + q(i)
                            + ", so the gateway couldn't tell which plan a request asks for.", had, i);
                }
            }
        }
    }

    /**
     * The request forms a plan's steps use, in step order (build order step 114): a plan is offered only while every
     * one of them is in force. Empty for anything but a plan.
     */
    static List<PackFile.Item> formsNamed(List<PackFile.Item> items, PackFile.Item item) {
        if (item.section() != PackSection.PLAN) {
            return List.of();
        }
        List<PackFile.Item> out = new ArrayList<>();
        for (JsonNode s : item.body().path("steps")) {
            String form = text(s, "form");
            items.stream().filter(i -> i.section() == PackSection.FORM && i.key().equals(form)).findFirst()
                    .ifPresent(out::add);
        }
        return out;
    }

    // ── Actions: their fields and words ─────────────────────────────────────────────────────────────────

    private static void actions(Pack p, List<Finding> out) {
        Map<String, List<PackFile.Item>> askers = new LinkedHashMap<>();
        for (PackFile.Item a : p.actions.values()) {
            Set<String> words = new LinkedHashSet<>();
            Set<String> nots = new LinkedHashSet<>();
            for (Iterator<Map.Entry<String, JsonNode>> it = a.body().fields(); it.hasNext(); ) {
                Map.Entry<String, JsonNode> e = it.next();
                String field = e.getKey();
                if (field.equals(PackCatalog.EFFECT) || field.equals(PackCatalog.MONEY)) {
                    continue;
                }
                if (PackCatalog.ACTION_WORDS.contains(field) && e.getValue().isArray()) {
                    (field.equals(PackCatalog.NOT_WORDS) ? nots : words).addAll(words(e.getValue()));
                    continue;
                }
                if (PackCatalog.ACTION_VALUES.containsKey(field) && e.getValue().isObject()) {
                    Map<String, String> valueOf = new LinkedHashMap<>();
                    for (Iterator<Map.Entry<String, JsonNode>> vs = e.getValue().fields(); vs.hasNext(); ) {
                        Map.Entry<String, JsonNode> v = vs.next();
                        for (String w : words(v.getValue())) {
                            String before = valueOf.putIfAbsent(w, v.getKey());
                            if (before != null && !before.equals(v.getKey())) {
                                refuse(out, WORD_TWICE, q(a) + ": the word \"" + w + "\" names two of its values ("
                                        + before + " and " + v.getKey() + "), so the gateway couldn't tell which "
                                        + "one was asked for.", a);
                            }
                            words.add(w);
                        }
                    }
                    continue;
                }
                refuse(out, UNKNOWN_FIELD, q(a) + " has \"" + field + "\", which the gateway doesn't read for an "
                        + "action, so it would be ignored.", a);
            }
            for (String w : words) {
                if (nots.contains(w)) {
                    refuse(out, WORD_TWICE, q(a) + ": the word \"" + w + "\" is both a word that asks for it and one "
                            + "that doesn't.", a);
                }
                askers.computeIfAbsent(w, k -> new ArrayList<>()).add(a);
            }
        }
        askers.forEach((w, list) -> {
            if (list.size() > 1) {
                refuse(out, WORD_TWICE, "The word \"" + w + "\" asks for both " + q(list.get(0)) + " and "
                        + q(list.get(1)) + ", so the gateway couldn't tell which one a request asks for.",
                        list.toArray(PackFile.Item[]::new));
            }
        });
    }

    // ── Kinds: safe shapes, and kinds that can't be told apart ──────────────────────────────────────────

    /**
     * Build order step 78: each alias is for a kind whose names may be read as values, gives a value written as that
     * kind writes it, and no name (each value counting as one of its own names) means two values.
     */
    private static void aliases(Pack p, List<Finding> out) {
        Map<String, Map<String, PackFile.Item>> named = new LinkedHashMap<>();
        for (PackFile.Item i : p.all) {
            if (i.section() != PackSection.ALIAS) {
                continue;
            }
            java.util.Optional<ValueAliases.Alias> a = ValueAliases.Alias.of(i.body());
            PackFile.Item k = a.isEmpty() ? null : p.kindsByKey.get(a.get().kind());
            if (k == null) {
                continue; // the pack file refuses it
            }
            ValueKind kind;
            try {
                kind = PackKinds.kind(k);
            } catch (RuntimeException e) {
                continue; // the kind's own checks say why
            }
            if (!kind.nameMayBeRead()) {
                refuse(out, ALIAS_UNUSED, q(i) + " is for " + q(k) + ", whose names are never read as values, so it "
                        + "would never be used.", i, k);
                continue;
            }
            if (kind.readAsWritten(a.get().value(), java.time.ZoneOffset.UTC).isEmpty()) {
                refuse(out, ALIAS_VALUE, q(i) + ": \"" + a.get().value() + "\" isn't written as a value of " + q(k)
                        + ".", i);
                continue;
            }
            Map<String, PackFile.Item> names = named.computeIfAbsent(a.get().kind(), x -> new LinkedHashMap<>());
            List<String> all = new ArrayList<>(a.get().names());
            all.add(a.get().value());
            for (String n : all) {
                PackFile.Item had = names.putIfAbsent(ValueAliases.name(n), i);
                String hadValue = had == null ? null
                        : ValueAliases.Alias.of(had.body()).map(ValueAliases.Alias::value).orElse(null);
                if (had != null && had != i && hadValue != null && !hadValue.equals(a.get().value())) {
                    refuse(out, ALIAS_CLASH, "The name \"" + n + "\" means " + hadValue + " in " + q(had) + " and "
                            + a.get().value() + " in " + q(i) + ", so the gateway couldn't tell which one a person "
                            + "means.", had, i);
                }
            }
        }
    }

    private static void kinds(Pack p, List<Finding> out) {
        // What people write for each kind (build order step 61): a code's shape with its separators between its
        // characters, or the written form of one of the gateway's formats.
        Map<PackFile.Item, ShapeAutomaton> shapes = new LinkedHashMap<>();
        for (PackFile.Item k : p.kinds) {
            try {
                ShapeAutomaton written = PackKinds.written(k.body());
                if (written != null) {
                    shapes.put(k, written);
                }
                separators(k, out);
            } catch (ShapeAutomaton.Unsafe e) {
                refuse(out, SHAPE_UNSAFE, q(k) + ": its shape " + e.getMessage() + ".", k);
            }
        }
        List<PackFile.Item> list = new ArrayList<>(shapes.keySet());
        for (int i = 0; i < list.size(); i++) {
            for (int j = i + 1; j < list.size(); j++) {
                PackFile.Item a = list.get(i);
                PackFile.Item b = list.get(j);
                if (separated(a, b)) {
                    continue;
                }
                ShapeAutomaton.Overlap o = ShapeAutomaton.overlap(shapes.get(a), shapes.get(b));
                if (o.gaveUp()) {
                    refuse(out, KINDS_OVERLAP, q(a) + " and " + q(b) + " couldn't be checked against each other: "
                            + "their shapes are too large. Keep them shorter.", a, b);
                } else if (o.overlaps()) {
                    refuse(out, KINDS_OVERLAP, q(a) + " and " + q(b) + " can both be read from the same text (for "
                            + "example \"" + o.example() + "\"), so the gateway couldn't tell which one a request "
                            + "names. Give each its own words people put next to it, or shapes that can't match the "
                            + "same text.", a, b);
                }
            }
        }
    }

    /**
     * A code's separators are taken out before its shape is read (build order step 61), so a separator its shape
     * needs would make some of its own values unreadable: "T-0042" would be read as "T0042" and match nothing.
     */
    private static void separators(PackFile.Item k, List<Finding> out) {
        String shape = text(k.body(), "shape");
        String seps = text(k.body(), "separators");
        if (shape == null || seps == null || seps.isEmpty()) {
            return;
        }
        StringBuilder cls = new StringBuilder();
        for (char ch : seps.toCharArray()) {
            cls.append('\\').append(ch);
        }
        ShapeAutomaton.Overlap o = ShapeAutomaton.overlap(
                ShapeAutomaton.of(shape, k.body().path("capitals").asBoolean(false)),
                ShapeAutomaton.ofTrusted("^[ -~]*[" + cls + "][ -~]*$"));
        if (o.gaveUp()) {
            refuse(out, KIND_SEPARATORS, q(k) + ": its separators couldn't be checked against its shape, which is too "
                    + "large. Keep it shorter.", k);
        } else if (o.overlaps()) {
            refuse(out, KIND_SEPARATORS, q(k) + ": its separators are left out before its shape is read, but its "
                    + "shape uses one of them (for example in \"" + o.example() + "\"), so such values could never be "
                    + "read. Take that character out of its separators or out of its shape.", k);
        }
    }

    /** Two kinds are told apart by their words when each has some and none are shared. */
    private static boolean separated(PackFile.Item a, PackFile.Item b) {
        Set<String> wa = new LinkedHashSet<>(words(a.body().path("words")));
        Set<String> wb = new LinkedHashSet<>(words(b.body().path("words")));
        if (wa.isEmpty() || wb.isEmpty()) {
            return false;
        }
        wa.retainAll(wb);
        return wa.isEmpty();
    }

    // ── In a tenant: what an action's tools do ─────────────────────────────────────────────────────────

    private static void reach(Pack p, Tools tools, List<Finding> out) {
        for (PackFile.Item i : p.all) {
            String effect = switch (i.section()) {
                case ACTION -> text(i.body(), PackCatalog.EFFECT);
                case FORM -> p.effect(text(i.body(), "action"));
                default -> null;
            };
            if (effect == null) {
                continue;
            }
            for (PackFile.Need n : i.needs()) {
                Tool t = tools.of(n);
                if (t == null) {
                    continue;
                }
                String beyond = t.effects().stream().filter(e -> !allowed(effect, e))
                        .min(java.util.Comparator.comparing(PackValidator::rank)).orElse(null);
                if (beyond == null) {
                    continue;
                }
                refuse(out, REACH, q(i) + " " + does(effect) + ", but it relies on " + t.name() + ", whose label "
                        + "says it " + does(beyond) + "." + ("READ".equals(effect)
                        ? " A request the gateway reads as asking only to read would reach it."
                        : " An item must say everything the tools it relies on do."), i);
            }
        }
    }

    /** An item written for a version of its tool that no label decides for now is checked against both: flagged. */
    private static void versions(Pack p, Tools tools, List<Finding> out) {
        for (PackFile.Item i : p.all) {
            Set<String> named = new LinkedHashSet<>();
            for (PackFile.Need n : i.needs()) {
                Tool t = tools.of(n);
                if (t != null && t.otherVersion()) {
                    named.add(t.name());
                }
            }
            if (!named.isEmpty()) {
                out.add(new Finding(OTHER_VERSION, Level.FLAG, List.of(ref(i.section(), i.key())),
                        HEADLINES.get(OTHER_VERSION), q(i) + " was written for another version of "
                        + String.join(", ", named) + " than the one its label decides for now. The gateway checks it "
                        + "against what both versions declare."));
            }
        }
    }

    /** The order effects are named in, for a stable message. */
    private static int rank(String effect) {
        return switch (effect) {
            case "READ" -> 0;
            case "HANDOVER" -> 1;
            case "CHANGE" -> 2;
            case "SEND" -> 3;
            default -> 4;
        };
    }

    /** What an item that says it does this may rely on: reads, and tools that do the same as it. */
    private static boolean allowed(String effect, String tool) {
        return "READ".equals(tool) || (!"HANDOVER".equals(tool) && effect.equals(tool));
    }

    private static String does(String effect) {
        return switch (effect) {
            case "READ" -> "only reads";
            case "CHANGE" -> "changes things";
            case "SEND" -> "sends things";
            case "HANDOVER" -> "hands work to another agent";
            default -> "does something the gateway doesn't know";
        };
    }

    // ── Money: no amount means always ask ───────────────────────────────────────────────────────────────

    private static void money(Pack p, Tools tools, List<Finding> out) {
        for (PackFile.Item a : p.actions.values()) {
            String effect = text(a.body(), PackCatalog.EFFECT);
            if ("READ".equals(effect)) {
                continue;
            }
            boolean known = a.body().path(PackCatalog.MONEY).asBoolean(false);
            boolean maybe = false;
            if (tools != null) {
                for (PackFile.Need n : a.needs()) {
                    Tool t = tools.of(n);
                    if (t == null || t.money() == null) {
                        maybe = true; // what the tool declares couldn't be read: the strictest reading counts
                    } else if (t.money() || t.amount()) {
                        known = true;
                    }
                }
            }
            if (!known && !maybe) {
                continue;
            }
            List<PackFile.Item> itsForms = p.forms.stream()
                    .filter(f -> a.key().equals(text(f.body(), "action"))).toList();
            boolean amountSlot = itsForms.stream().anyMatch(f -> {
                for (JsonNode s : f.body().path("slots")) {
                    if (PackCatalog.AMOUNT.equals(text(s, "role"))) {
                        return true;
                    }
                }
                return false;
            });
            if (amountSlot && PackCatalog.AMOUNTS_CHECKED) {
                continue;
            }
            String moves = known ? "moves money" : "may move money (what its tool declares couldn't be read)";
            String why = amountSlot
                    ? "the gateway doesn't check the amount its request names yet"
                    : "its request names no amount";
            boolean asks = p.all.stream().anyMatch(i -> i.section() == PackSection.APPROVAL
                    && a.key().equals(text(i.body(), "action")) && "every time".equals(text(i.body(), "asks")));
            List<PackFile.Item> about = new ArrayList<>();
            about.add(a);
            about.addAll(itsForms);
            List<String> refs = new ArrayList<>();
            about.forEach(i -> refs.add(ref(i.section(), i.key())));
            out.add(new Finding(NO_AMOUNT, Level.FLAG, refs, HEADLINES.get(NO_AMOUNT),
                    q(a) + " " + moves + " and " + why + ", so it asks the person every time."));
            if (!asks) {
                refuse(out, NO_AMOUNT_ASK, q(a) + " " + moves + " and " + why + ", so it must ask the person every "
                        + "time: the pack needs an approval for it that asks every time.",
                        about.toArray(PackFile.Item[]::new));
            }
        }
    }

    /**
     * The approval item a money action with no amount needs in force before the action or its form can decide, or
     * null when the item needs none. Used by the store to keep the order of approvals right.
     */
    static PackFile.Item askingApproval(List<PackFile.Item> items, PackFile.Item item, List<Finding> findings) {
        String action = switch (item.section()) {
            case ACTION -> item.key();
            case FORM -> text(item.body(), "action");
            default -> null;
        };
        if (action == null) {
            return null;
        }
        boolean noAmount = findings.stream().anyMatch(f -> NO_AMOUNT.equals(f.code())
                && f.about(PackSection.ACTION, action));
        if (!noAmount) {
            return null;
        }
        return items.stream().filter(i -> i.section() == PackSection.APPROVAL
                        && action.equals(text(i.body(), "action")) && "every time".equals(text(i.body(), "asks")))
                .findFirst().orElse(null);
    }

    /**
     * The kinds a request form names, in the order its parts name them, each once (build order step 61): a form reads
     * its parts only while every kind it names is in force. Empty for anything but a form.
     */
    static List<PackFile.Item> kindsNamed(List<PackFile.Item> items, PackFile.Item item) {
        if (item.section() != PackSection.FORM) {
            return List.of();
        }
        Set<String> keys = new LinkedHashSet<>();
        for (JsonNode s : item.body().path("slots")) {
            String k = text(s, "kind");
            if (k != null) {
                keys.add(k);
            }
        }
        List<PackFile.Item> out = new ArrayList<>();
        for (String k : keys) {
            items.stream().filter(i -> i.section() == PackSection.KIND && k.equals(i.key())).findFirst()
                    .ifPresent(out::add);
        }
        return out;
    }

    // ── Helpers ─────────────────────────────────────────────────────────────────────────────────────────

    private static String q(PackFile.Item i) {
        return "\"" + i.title() + "\"";
    }

    private static String quoted(Set<String> rules) {
        List<String> out = new ArrayList<>();
        new TreeSet<>(rules).forEach(r -> out.add("\"" + r + "\""));
        return String.join(" or ", out);
    }

    static String text(JsonNode n, String field) {
        JsonNode v = n == null ? null : n.get(field);
        return v != null && v.isTextual() ? v.asText() : null;
    }

    /** A list of words, each stripped and in lower case. */
    private static List<String> words(JsonNode list) {
        List<String> out = new ArrayList<>();
        if (list != null && list.isArray()) {
            for (JsonNode w : list) {
                if (w.isTextual() && !w.asText().isBlank()) {
                    out.add(w.asText().strip().toLowerCase(Locale.ROOT));
                }
            }
        }
        return out;
    }
}
