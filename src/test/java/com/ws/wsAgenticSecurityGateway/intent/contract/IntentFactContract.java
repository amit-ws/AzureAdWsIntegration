package com.ws.wsAgenticSecurityGateway.intent.contract;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentFacts;
import com.ws.wsAgenticSecurityGateway.intent.wording.ReasonCode;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentRules;
import org.springframework.core.io.Resource;
import org.springframework.core.io.support.PathMatchingResourcePatternResolver;

import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The versioned contract over the intent fact names (engine plan M0). Policies, holds, the step list, the dashboard,
 * the cloud dashboard and the demo scripts all read these names, and the engine treats a name it can't find as "no
 * match", so a renamed fact makes a policy quietly stop matching. Every change to the set therefore goes in a new
 * contract version, the way a schema registry or {@code buf breaking} works: released versions are frozen by a pin,
 * each version explains how it differs from the one before, and a retired name never comes back.
 *
 * <p>Every property of a fact that the pin covers can be changed in a new version that declares it. A fact can be
 * ADDED, RENAMED (to a name that is new, changing nothing else), DEPRECATED (still written beside its replacement) or
 * REMOVED, and each of its properties can be changed: RETYPED (the type, with the values, format, length limit and
 * fixed words that go with it), VALUES_CHANGED, PRESENCE_CHANGED, FORMAT_CHANGED, MAX_LENGTH_CHANGED,
 * SENTINELS_CHANGED and RULE_CHANGED. Each declaration must name a property that really changed, and a fact's
 * declarations must cover every property of it that changed, so a version can't change a property it doesn't name.
 * A change gives only the fields its kind takes ({@link #fields}): ADDED, REMOVED and the property changes give the
 * fact's {@code name}, RENAMED gives {@code from} and {@code to}, DEPRECATED gives {@code name} and
 * {@code replacedBy}. {@code since} is the version a name first appeared in: a fact ADDED or RENAMED in version N
 * says N, and no other change touches it. The constant that holds a fact isn't part of the pin: when the code renames
 * it, the newest version's constant is updated in place, but only when the old constant is gone from the code and the
 * newest version lists the new one for no other fact, and provided the new constant writes what the old one wrote,
 * which this check can't see: the golden net checks the values. A constant that takes over another fact's name is a
 * change of meaning, which updating the contract's constants to match would only hide, since the pin doesn't cover
 * them; and two constants that hold one name are refused, since a name is one fact.
 *
 * <p>The checks return plain problem lines (empty means fine), so a test can show every problem at once and the
 * checks themselves can be tested.
 */
public final class IntentFactContract {

    /** Where the versions live, one file each: {@code intent-facts-v<N>.json}. */
    public static final String LOCATION = "classpath:intent/contract/intent-facts-v*.json";

    static final Set<String> TYPES = Set.of("BOOLEAN", "INTEGER", "STRING");
    static final Set<String> PRESENCE = Set.of("ALWAYS", "WITH_TASK_ID", "VALID_TASK");
    static final Set<String> CHANGE_KINDS = Set.of("ADDED", "RENAMED", "DEPRECATED", "REMOVED", "RETYPED",
            "VALUES_CHANGED", "PRESENCE_CHANGED", "FORMAT_CHANGED", "MAX_LENGTH_CHANGED", "SENTINELS_CHANGED",
            "RULE_CHANGED");
    /** The changes that each declare one property of a fact changed, with that property's contract key. */
    static final Map<String, String> PROPERTY_CHANGES = Map.of("RETYPED", "type", "VALUES_CHANGED", "values",
            "PRESENCE_CHANGED", "presence", "FORMAT_CHANGED", "format", "MAX_LENGTH_CHANGED", "maxLength",
            "SENTINELS_CHANGED", "sentinels", "RULE_CHANGED", "rule");
    /** The fields a change of that kind gives, beside its kind. It may give no others, since the pin covers them. */
    static Set<String> fields(String kind) {
        return switch (kind) {
            case "RENAMED" -> Set.of("from", "to");
            case "DEPRECATED" -> Set.of("name", "replacedBy");
            default -> Set.of("name");
        };
    }

    /** What a RETYPED may change along with the type: the keys that only make sense for some types. */
    static final Set<String> TYPE_BOUND = Set.of("type", "values", "format", "maxLength", "sentinels");
    /** A fact name: the prefix, then a capital letter, then letters and digits (the engine reads {@code \w+}). */
    static final Pattern NAME = Pattern.compile("^intent[A-Z][A-Za-z0-9]*$");
    private static final Pattern FILE = Pattern.compile("intent-facts-v(\\d+)\\.json");

    private static final ObjectMapper JSON = new ObjectMapper();

    private IntentFactContract() {
    }

    /** One version of the contract, as stored. */
    public record Contract(String contract, int version, Integer previous, String about, String source, String prefix,
                           List<Change> changes, List<String> retired, List<Fact> facts) {

        public Fact fact(String name) {
            for (Fact f : facts) {
                if (f.name().equals(name)) {
                    return f;
                }
            }
            return null;
        }

        public Set<String> names() {
            Set<String> out = new LinkedHashSet<>();
            facts.forEach(f -> out.add(f.name()));
            return out;
        }

        Contract withFacts(List<Fact> newFacts) {
            return new Contract(contract, version, previous, about, source, prefix, changes, retired, newFacts);
        }
    }

    /**
     * One fact: its name, the constant that holds it, what it carries and when it is written. The constant is the
     * code's side, like the readers: it is checked against the code but isn't part of the pin, so it can be corrected
     * in place while the name that policies read stays.
     */
    public record Fact(String name, String constant, String type, String presence, String format, Integer maxLength,
                       List<String> values, List<String> sentinels, String rule, int since, List<String> readers) {

        /** Everything that makes the fact what it is, by contract key; readers and the constant are left out. */
        Map<String, String> parts() {
            Map<String, String> p = new LinkedHashMap<>();
            p.put("name", name);
            p.put("type", type);
            p.put("presence", presence);
            p.put("format", nz(format));
            p.put("maxLength", maxLength == null ? "" : maxLength.toString());
            p.put("values", sorted(values));
            p.put("sentinels", sorted(sentinels));
            p.put("rule", nz(rule));
            p.put("since", Integer.toString(since));
            return p;
        }

        String canonical() {
            return String.join("|", parts().values());
        }

        Fact renamed(String newName) {
            return new Fact(newName, constant, type, presence, format, maxLength, values, sentinels, rule, since,
                    readers);
        }
    }

    /** One declared difference from the version before. */
    public record Change(String kind, String name, String from, String to, String replacedBy) {
    }

    // ── Loading ──────────────────────────────────────────────────────────────────────────────────────────

    /** Every version on the class path, oldest first. A file whose name and version disagree is refused. */
    public static List<Contract> loadAll() {
        try {
            Resource[] found = new PathMatchingResourcePatternResolver().getResources(LOCATION);
            List<Contract> out = new ArrayList<>();
            for (Resource r : found) {
                Matcher m = FILE.matcher(Objects.requireNonNull(r.getFilename()));
                if (!m.matches()) {
                    throw new IllegalStateException("Unexpected contract file name: " + r.getFilename());
                }
                Contract c;
                try (InputStream in = r.getInputStream()) {
                    c = JSON.readValue(in, Contract.class);
                }
                if (c.version() != Integer.parseInt(m.group(1))) {
                    throw new IllegalStateException(r.getFilename() + " says it is version " + c.version());
                }
                out.add(c);
            }
            out.sort((a, b) -> Integer.compare(a.version(), b.version()));
            return out;
        } catch (IOException e) {
            throw new IllegalStateException("Couldn't read the intent fact contract", e);
        }
    }

    public static Contract newest() {
        List<Contract> all = loadAll();
        if (all.isEmpty()) {
            throw new IllegalStateException("No intent fact contract found at " + LOCATION);
        }
        return all.get(all.size() - 1);
    }

    /**
     * The facts the code defines: every public static final String constant of {@link IntentFacts} except the
     * prefix, by constant name, in declaration order (the same rule the gateway's own rule check uses).
     */
    public static Map<String, String> codeFacts() {
        Map<String, String> out = new LinkedHashMap<>();
        for (Field f : IntentFacts.class.getDeclaredFields()) {
            int m = f.getModifiers();
            if (Modifier.isPublic(m) && Modifier.isStatic(m) && Modifier.isFinal(m) && f.getType() == String.class
                    && !"PREFIX".equals(f.getName())) {
                try {
                    out.put(f.getName(), (String) f.get(null));
                } catch (IllegalAccessException e) {
                    throw new IllegalStateException(e);
                }
            }
        }
        return out;
    }

    // ── The pin ──────────────────────────────────────────────────────────────────────────────────────────

    /** The version's meaning as text: spacing, key order, readers, constants and comments don't change it. */
    public static String canonicalText(Contract c) {
        StringBuilder sb = new StringBuilder();
        sb.append("contract=").append(nz(c.contract())).append('\n');
        sb.append("version=").append(c.version()).append('\n');
        sb.append("previous=").append(c.previous() == null ? "" : c.previous()).append('\n');
        sb.append("prefix=").append(nz(c.prefix())).append('\n');
        sb.append("retired=").append(sorted(c.retired())).append('\n');
        for (Change ch : list(c.changes())) {
            sb.append("change=").append(ch == null ? "null" : String.join("|", nz(ch.kind()), nz(ch.name()),
                    nz(ch.from()), nz(ch.to()), nz(ch.replacedBy()))).append('\n');
        }
        new TreeSet<>(list(c.facts()).stream().map(Fact::canonical).toList())
                .forEach(line -> sb.append("fact=").append(line).append('\n'));
        return sb.toString();
    }

    public static String pin(Contract c) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(canonicalText(c).getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    // ── The checks ───────────────────────────────────────────────────────────────────────────────────────

    /**
     * Everything wrong with the contract versions against the code: a fact renamed, added or removed without a new
     * version, a released version edited, a version that doesn't explain its differences, a retired name reused, a
     * fact that breaks the naming rules, a fact whose constant the code now names differently, or a name that another
     * constant took over.
     *
     * @param code     the code's facts, constant name → fact name ({@link #codeFacts()})
     * @param versions every version, oldest first
     * @param pins     released versions → their pin
     */
    public static List<String> problems(Map<String, String> code, List<Contract> versions, Map<Integer, String> pins) {
        List<String> out = new ArrayList<>();
        if (versions.isEmpty()) {
            out.add("There is no contract version at all; add intent-facts-v1.json");
            return out;
        }
        for (int i = 0; i < versions.size(); i++) {
            Contract c = versions.get(i);
            String file = file(c.version());
            if (c.version() != i + 1) {
                out.add("Contract versions must run 1, 2, 3...; found " + file + " in place " + (i + 1));
            }
            if (!"intent-facts".equals(c.contract())) {
                out.add(file + ": \"contract\" must be \"intent-facts\"");
            }
            Integer expectedPrevious = c.version() == 1 ? null : c.version() - 1;
            if (!Objects.equals(c.previous(), expectedPrevious)) {
                out.add(file + ": \"previous\" must be " + expectedPrevious);
            }
            out.addAll(shape(c));
            String pinned = pins.get(c.version());
            String actual = pin(c);
            if (pinned == null) {
                out.add(file + " isn't released yet: once it's final, pin it with " + c.version() + " → \""
                        + actual + "\"");
            } else if (!pinned.equals(actual)) {
                out.add(file + " was changed after it was released (pin " + pinned + ", now " + actual
                        + "). A released version is frozen: put the change in " + file(versions.size() + 1));
            }
            if (i > 0) {
                out.addAll(explained(versions.get(i - 1), c));
            }
        }
        Contract newest = versions.get(versions.size() - 1);
        out.addAll(againstCode(code, newest));
        return out;
    }

    /** Each fact on its own, and the version's naming rules. */
    static List<String> shape(Contract c) {
        List<String> out = new ArrayList<>();
        String file = file(c.version());
        if (!IntentFacts.PREFIX.equals(c.prefix()) || !"intent".equals(c.prefix())) {
            out.add(file + ": the prefix must stay \"intent\" (the gateway strips every incoming attribute that "
                    + "starts with it, and stored requests rely on that)");
        }
        Set<String> seenLower = new HashSet<>();
        Set<String> seenConstants = new HashSet<>();
        for (Fact f : list(c.facts())) {
            String where = file + " fact " + f.name();
            if (f.name() == null || !NAME.matcher(f.name()).matches()) {
                out.add(where + ": a name must be 'intent' followed by a capital letter, letters and digits");
            } else if (!seenLower.add(f.name().toLowerCase(Locale.ROOT))) {
                out.add(where + ": two facts may not differ only in case");
            }
            if (f.constant() == null || f.constant().isBlank() || !seenConstants.add(f.constant())) {
                out.add(where + ": every fact needs its own constant");
            }
            if (!TYPES.contains(f.type())) {
                out.add(where + ": type must be one of " + new TreeSet<>(TYPES));
            }
            if (!PRESENCE.contains(f.presence())) {
                out.add(where + ": presence must be one of " + new TreeSet<>(PRESENCE));
            }
            if (!"STRING".equals(f.type()) && (f.values() != null || f.maxLength() != null || f.format() != null
                    || f.sentinels() != null)) {
                out.add(where + ": only text facts have values, a format, a length or fixed words");
            }
            if (f.since() < 1 || f.since() > c.version()) {
                out.add(where + ": \"since\" must be a version from 1 to " + c.version());
            }
        }
        for (String r : list(c.retired())) {
            if (c.fact(r) != null) {
                out.add(file + ": '" + r + "' was retired and may never come back");
            }
        }
        return out;
    }

    /**
     * Whether {@code next} says how it differs from {@code prev}, and differs in nothing else. Each declared change
     * must be the change really made: a rename moves a fact to a name that is new, says since {@code next}'s version
     * and changes nothing else, and a property change names a property that changed (a retype may also change the
     * values, format, length limit and fixed words that go with the type). A fact's property changes together must
     * cover all of its differences. A difference no declared change covers is a problem, and so is a change with no
     * kind, an unknown kind, or a field its kind doesn't take.
     */
    static List<String> explained(Contract prev, Contract next) {
        List<String> out = new ArrayList<>();
        String file = file(next.version());
        Set<String> retired = new LinkedHashSet<>(list(next.retired()));
        if (!retired.containsAll(list(prev.retired()))) {
            out.add(file + ": names retired before must stay retired");
        }
        Set<String> accounted = new HashSet<>();
        Set<String> gone = new HashSet<>();
        Map<String, Set<String>> declared = new LinkedHashMap<>();
        for (Change ch : list(next.changes())) {
            String kind = ch == null ? null : ch.kind();
            if (kind == null || !CHANGE_KINDS.contains(kind)) {
                out.add(file + ": " + (ch == null ? "a change is empty" : kind == null ? "a change has no \"kind\""
                        : "unknown change '" + kind + "'") + "; the kinds are " + new TreeSet<>(CHANGE_KINDS));
                continue;
            }
            Map<String, String> given = new LinkedHashMap<>();
            given.put("name", ch.name());
            given.put("from", ch.from());
            given.put("to", ch.to());
            given.put("replacedBy", ch.replacedBy());
            given.forEach((field, value) -> {
                if (value != null && !fields(kind).contains(field)) {
                    out.add(file + ": the " + kind + " change gives \"" + field + "\" (" + value + "), which " + kind
                            + " doesn't take: it gives only " + new TreeSet<>(fields(kind)));
                }
            });
            switch (kind) {
                case "ADDED" -> {
                    if (prev.fact(ch.name()) != null || next.fact(ch.name()) == null) {
                        out.add(file + ": ADDED " + ch.name() + " must be new in this version");
                    } else if (next.fact(ch.name()).since() != next.version()) {
                        out.add(file + ": ADDED " + ch.name() + " must say since " + next.version());
                    }
                    accounted.add(ch.name());
                }
                case "RENAMED" -> {
                    if (prev.fact(ch.from()) == null || next.fact(ch.to()) == null || next.fact(ch.from()) != null) {
                        out.add(file + ": RENAMED " + ch.from() + " → " + ch.to() + " must replace the old name");
                    } else if (prev.fact(ch.to()) != null) {
                        out.add(file + ": RENAMED " + ch.from() + " → " + ch.to() + " must move to a new name, but "
                                + ch.to() + " is already a fact in " + file(prev.version()) + " and would quietly "
                                + "take on another meaning");
                    } else {
                        if (!differences(prev.fact(ch.from()).renamed(ch.to()), next.fact(ch.to())).stream()
                                .allMatch("since"::equals)) {
                            out.add(file + ": RENAMED " + ch.from() + " → " + ch.to() + " may change only the name");
                        }
                        if (next.fact(ch.to()).since() != next.version()) {
                            out.add(file + ": RENAMED " + ch.from() + " → " + ch.to() + " must say since "
                                    + next.version() + ", the version its new name first appears in");
                        }
                    }
                    if (!retired.contains(ch.from())) {
                        out.add(file + ": the old name " + ch.from() + " must be listed as retired");
                    }
                    accounted.add(ch.to());
                    gone.add(ch.from());
                }
                case "DEPRECATED" -> {
                    // A marker only: the old name is still written, unchanged, beside its replacement (which has
                    // its own ADDED), so readers can move over before the old name is REMOVED.
                    if (next.fact(ch.name()) == null || next.fact(ch.replacedBy()) == null) {
                        out.add(file + ": DEPRECATED " + ch.name() + " must still be written beside "
                                + ch.replacedBy());
                    }
                }
                case "REMOVED" -> {
                    if (prev.fact(ch.name()) == null || next.fact(ch.name()) != null) {
                        out.add(file + ": REMOVED " + ch.name() + " must be in the version before and not in this one");
                    }
                    if (!retired.contains(ch.name())) {
                        out.add(file + ": the removed name " + ch.name() + " must be listed as retired");
                    }
                    gone.add(ch.name());
                }
                default -> {
                    // A property change (PROPERTY_CHANGES): checked once all of the fact's declarations are known.
                    if (prev.fact(ch.name()) == null || next.fact(ch.name()) == null) {
                        out.add(file + ": " + kind + " " + ch.name() + " must be in both versions");
                    } else if (!declared.computeIfAbsent(ch.name(), n -> new LinkedHashSet<>()).add(kind)) {
                        out.add(file + ": " + kind + " " + ch.name() + " is declared twice");
                    }
                    accounted.add(ch.name());
                }
            }
        }
        declared.forEach((name, kinds) -> out.addAll(
                declaredDifference(file, name, kinds, differences(prev.fact(name), next.fact(name)))));
        for (Fact f : list(next.facts())) {
            if (accounted.contains(f.name())) {
                continue;
            }
            Fact before = prev.fact(f.name());
            if (before == null) {
                out.add(file + ": " + f.name() + " is new but no change says ADDED");
            } else if (!differences(before, f).isEmpty()) {
                out.add(undeclared(file, f.name(), differences(before, f)));
            }
        }
        for (Fact f : list(prev.facts())) {
            if (next.fact(f.name()) == null && !gone.contains(f.name())) {
                out.add(file + ": " + f.name() + " disappeared but no change says REMOVED or RENAMED");
            }
        }
        return out;
    }

    /**
     * Whether a fact's declared property changes are the differences really made, and all of them: each must name a
     * property that changed, and together they must cover every property that changed (a real retype covers what goes
     * with the type).
     */
    private static List<String> declaredDifference(String file, String name, Set<String> kinds, Set<String> diff) {
        List<String> out = new ArrayList<>();
        Set<String> covered = new HashSet<>();
        for (String kind : kinds) {
            String property = PROPERTY_CHANGES.get(kind);
            if (!diff.contains(property)) {
                out.add(file + ": " + kind + " " + name + " declares \"" + property + "\" changed, but it is the "
                        + "same in both versions");
                continue;
            }
            covered.add(property);
            if (kind.equals("RETYPED")) {
                covered.addAll(TYPE_BOUND);
            }
        }
        Set<String> rest = new LinkedHashSet<>(diff);
        rest.removeAll(covered);
        if (!rest.isEmpty()) {
            out.add(undeclared(file, name, rest));
        }
        return out;
    }

    /** The problem for a fact's properties that changed with no change declaring them, with what to declare. */
    private static String undeclared(String file, String name, Set<String> properties) {
        List<String> kinds = new ArrayList<>();
        for (String property : properties) {
            PROPERTY_CHANGES.forEach((kind, key) -> {
                if (key.equals(property)) {
                    kinds.add(kind);
                }
            });
        }
        List<String> fixes = new ArrayList<>();
        if (!kinds.isEmpty()) {
            fixes.add("declare " + String.join(" and ", kinds));
        }
        if (properties.contains("since")) {
            fixes.add("keep \"since\" as it was: it is the version the name first appeared in, which only a rename "
                    + "changes");
        }
        return file + ": " + name + " changed \"" + String.join("\", \"", properties) + "\" but no change says so: "
                + String.join("; ", fixes);
    }

    /** The contract keys two facts differ in (readers and the constant aren't compared, as in the pin). */
    static Set<String> differences(Fact a, Fact b) {
        Map<String, String> theirs = b.parts();
        Set<String> out = new LinkedHashSet<>();
        a.parts().forEach((key, value) -> {
            if (!Objects.equals(value, theirs.get(key))) {
                out.add(key);
            }
        });
        return out;
    }

    /**
     * The newest version must describe exactly the facts the code defines. Code and contract are matched by fact
     * name, the part policies read, and each name must be held by one constant. A listed name that another constant
     * now holds is a relabel only when the listed constant is gone from the code and the contract lists the new
     * constant for no other fact: then only the contract's constant needs updating, with no new version, provided the
     * new constant writes what the old one wrote, which the golden net checks. Otherwise the name would carry what
     * another constant writes: a change of meaning, which updating the contract's constants to match would only hide.
     */
    static List<String> againstCode(Map<String, String> code, Contract newest) {
        List<String> out = new ArrayList<>();
        String file = file(newest.version());
        String next = file(newest.version() + 1);
        Map<String, String> constantOf = new LinkedHashMap<>();
        Map<String, String> nameOf = new LinkedHashMap<>();
        for (Fact f : list(newest.facts())) {
            constantOf.put(f.name(), f.constant());
            nameOf.put(f.constant(), f.name());
        }
        Map<String, List<String>> holders = new LinkedHashMap<>();
        code.forEach((constant, name) -> holders.computeIfAbsent(name, n -> new ArrayList<>()).add(constant));
        Set<String> namesInCode = holders.keySet();
        holders.forEach((name, constants) -> {
            if (constants.size() > 1) {
                out.add(sharedName(name, constants, constantOf.get(name), code, file, next));
            }
        });
        for (Map.Entry<String, String> e : code.entrySet()) {
            String constant = e.getKey();
            String name = e.getValue();
            if (holders.get(name).size() > 1) {
                continue; // said above, once for all of them
            }
            String listedUnder = constantOf.get(name);
            String was = nameOf.get(constant);
            if (listedUnder != null) {
                if (listedUnder.equals(constant)) {
                    continue;
                }
                if (!code.containsKey(listedUnder) && was == null) {
                    out.add("IntentFacts." + constant + " holds '" + name + "', which " + file + " lists under the "
                            + "constant " + listedUnder + ", gone from the code: update that fact's \"constant\" to "
                            + constant + " in " + file + ", provided " + constant + " writes what " + listedUnder
                            + " wrote; the golden net checks the values. The name policies read is unchanged, so no "
                            + "new version is needed");
                } else {
                    String listed = code.containsKey(listedUnder)
                            ? "still in the code, now holding '" + code.get(listedUnder) + "'" : "gone from the code";
                    String reused = was == null ? "" : ", and " + file + " lists IntentFacts." + constant + " for '"
                            + was + "'";
                    out.add("IntentFacts." + constant + " now holds '" + name + "', which " + file + " lists under "
                            + "IntentFacts." + listedUnder + " (" + listed + ")" + reused + ". That isn't a relabel "
                            + "but a change of meaning: '" + name + "' would carry what IntentFacts." + constant
                            + " writes. A name never takes on another meaning, and updating the constants in " + file
                            + " to match would only hide it: put the names back, or give the fact IntentFacts."
                            + constant + " writes a name that is new, declared in " + next);
                }
            } else if (was != null && !namesInCode.contains(was)) {
                out.add("IntentFacts." + constant + " is now '" + name + "' but the contract says '" + was
                        + "'. Policies and screens written on '" + was + "' would quietly stop matching: declare "
                        + "RENAMED " + was + " → " + name + " in " + next);
            } else {
                out.add("IntentFacts." + constant + " ('" + name + "') isn't in the contract: add it in " + next
                        + " as ADDED");
            }
        }
        for (Fact f : list(newest.facts())) {
            String inCodeNow = code.get(f.constant());
            boolean renamed = inCodeNow != null && !constantOf.containsKey(inCodeNow);
            if (!namesInCode.contains(f.name()) && !renamed) {
                out.add("IntentFacts." + f.constant() + " ('" + f.name() + "') is gone from the code but the "
                        + "contract still lists it: declare REMOVED (or DEPRECATED) in " + next);
            }
        }
        return out;
    }

    /** The problem for a fact name that more than one constant holds, with what the contract lists it under. */
    private static String sharedName(String name, List<String> constants, String listedUnder, Map<String, String> code,
                                     String file, String next) {
        List<String> named = constants.stream().map(c -> "IntentFacts." + c).toList();
        String who = String.join(", ", named.subList(0, named.size() - 1)) + " and " + named.get(named.size() - 1);
        String listed;
        if (listedUnder == null) {
            listed = file + " doesn't list";
        } else if (constants.contains(listedUnder)) {
            listed = file + " lists under IntentFacts." + listedUnder;
        } else if (code.containsKey(listedUnder)) {
            listed = file + " lists under IntentFacts." + listedUnder + " (still in the code, now holding '"
                    + code.get(listedUnder) + "')";
        } else {
            listed = file + " lists under IntentFacts." + listedUnder + " (gone from the code)";
        }
        String count = constants.size() == 2 ? "two" : Integer.toString(constants.size());
        return who + " hold '" + name + "', which " + listed + ": " + count + " constants hold this name. A name is one "
                + "fact, written by one constant: keep one, and take each other one out or give what it writes a name "
                + "that is new, declared ADDED in " + next;
    }

    /** Every built-in rule reads a yes/no fact of the contract, and each fact names the rule that reads it. */
    public static List<String> ruleProblems(Contract c, List<IntentRules.Rule> rules) {
        List<String> out = new ArrayList<>();
        Map<String, String> ruleByFact = new LinkedHashMap<>();
        for (IntentRules.Rule r : rules) {
            Fact f = c.fact(r.fact());
            if (f == null) {
                out.add("Rule " + r.id() + " reads " + r.fact() + ", which isn't in the contract");
                continue;
            }
            if (!"BOOLEAN".equals(f.type())) {
                out.add("Rule " + r.id() + " reads " + r.fact() + ", which isn't a yes/no fact");
            }
            if (ruleByFact.put(r.fact(), r.id()) != null) {
                out.add("Two rules read " + r.fact());
            }
        }
        for (Fact f : list(c.facts())) {
            String reader = ruleByFact.get(f.name());
            if (!Objects.equals(reader, f.rule())) {
                out.add("The contract says " + f.name() + " is read by " + f.rule() + ", the code says " + reader);
            }
        }
        return out;
    }

    /** A text fact's values must be exactly what its writer can write. */
    public static List<String> valueProblems(Contract c, Map<String, Collection<String>> writable) {
        List<String> out = new ArrayList<>();
        for (Fact f : list(c.facts())) {
            Collection<String> can = writable.get(f.name());
            if (f.values() == null && can == null) {
                continue;
            }
            if (can == null) {
                out.add(f.name() + " lists values the test doesn't know the source of");
            } else if (f.values() == null || !new TreeSet<>(f.values()).equals(new TreeSet<>(can))) {
                out.add(f.name() + " lists " + (f.values() == null ? "no values" : new TreeSet<>(f.values()))
                        + " but its writer can write " + new TreeSet<>(can));
            }
        }
        return out;
    }

    /**
     * Whether one step's facts are what the contract promises: only contract names; every always-written fact; the
     * valid-task facts exactly when the task is valid; the task id whenever the task is valid (a step with no valid
     * task may or may not have one); each value of its type, in its set and within its length. The one other shape
     * the gateway writes is when it couldn't add the facts at all: {intentOn, intentTaskValid=false} alone, and from
     * version 6 with the reason it gives then (the task couldn't be checked) and that reason's code, so the decision
     * still has its code.
     */
    /** The shape written when the facts couldn't be added at all (see {@link #conformance}). */
    static boolean bare(Map<String, Object> facts, Contract c) {
        if (!Boolean.TRUE.equals(facts.get(IntentFacts.ON)) || !Boolean.FALSE.equals(facts.get(IntentFacts.TASK_VALID))) {
            return false;
        }
        if (c.version() < 6) {
            return facts.size() == 2;
        }
        return facts.size() == 4 && ReasonCode.TASK_CHECK_FAILED.name().equals(facts.get(IntentFacts.REASON_CODE))
                && ReasonCode.TASK_CHECK_FAILED.text().equals(facts.get(IntentFacts.REASON));
    }

    public static List<String> conformance(Map<String, Object> facts, Contract c) {
        List<String> out = new ArrayList<>();
        if (facts == null || facts.isEmpty()) {
            out.add("no facts at all");
            return out;
        }
        if (bare(facts, c)) {
            return out;
        }
        for (String key : facts.keySet()) {
            if (c.fact(key) == null) {
                out.add(key + " isn't in the contract");
            }
        }
        boolean valid = Boolean.TRUE.equals(facts.get(IntentFacts.TASK_VALID));
        for (Fact f : list(c.facts())) {
            boolean present = facts.containsKey(f.name());
            switch (f.presence()) {
                case "ALWAYS" -> {
                    if (!present) {
                        out.add(f.name() + " is always written but is missing");
                    }
                }
                case "VALID_TASK" -> {
                    if (present != valid) {
                        out.add(f.name() + (valid ? " is missing on a valid task" : " is written without a valid task"));
                    }
                }
                case "WITH_TASK_ID" -> {
                    if (valid && !present) {
                        out.add(f.name() + " is missing on a valid task");
                    }
                }
                default -> {
                }
            }
            if (!present) {
                continue;
            }
            Object v = facts.get(f.name());
            switch (f.type()) {
                case "BOOLEAN" -> {
                    if (!(v instanceof Boolean)) {
                        out.add(f.name() + " must be true or false, was " + describe(v));
                    }
                }
                case "INTEGER" -> {
                    if (!(v instanceof Long)) {
                        out.add(f.name() + " must be a whole number (Long), was " + describe(v));
                    }
                }
                default -> {
                    if (!(v instanceof String s)) {
                        out.add(f.name() + " must be text, was " + describe(v));
                        continue;
                    }
                    if (f.values() != null && !f.values().contains(s)) {
                        out.add(f.name() + " is '" + s + "', not one of " + f.values());
                    }
                    if (f.maxLength() != null && s.length() > f.maxLength()) {
                        out.add(f.name() + " is longer than " + f.maxLength());
                    }
                    if ("UUID".equals(f.format())) {
                        try {
                            UUID.fromString(s);
                        } catch (IllegalArgumentException e) {
                            out.add(f.name() + " isn't an id");
                        }
                    }
                }
            }
        }
        return out;
    }

    // ── Helpers ──────────────────────────────────────────────────────────────────────────────────────────

    static String file(int version) {
        return "intent-facts-v" + version + ".json";
    }

    private static String describe(Object v) {
        return v == null ? "missing" : v.getClass().getSimpleName() + " " + v;
    }

    private static String nz(String s) {
        return s == null ? "" : s;
    }

    private static String sorted(List<String> values) {
        return values == null ? "" : String.join(",", new TreeSet<>(values));
    }

    private static <T> List<T> list(List<T> l) {
        return l == null ? List.of() : l;
    }
}
