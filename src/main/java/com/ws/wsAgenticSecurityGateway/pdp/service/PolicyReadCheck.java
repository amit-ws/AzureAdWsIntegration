package com.ws.wsAgenticSecurityGateway.pdp.service;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * The save check for policies (engine plan M1, item 7): reads a policy the way the gateway will apply it and lists what
 * it can't read, before the policy is saved, switched on or compiled.
 *
 * <p>Two readings must agree. The first is a strict reading of the whole text, in which every character must belong to
 * the accepted forms below. The second is the engine's own ({@link CedarPolicyEngine#readForCheck}). The engine reads
 * only the parts its patterns find and skips the rest, so a part the strict reading can't account for, or one the
 * engine would read another way, means the policy wouldn't work as written, and it is refused.
 *
 * <pre>
 * policy     = annotation* effect "(" head ")" clause? clause? ";"?        nothing after it
 * annotation = @id("TEXT") | @outcome("approval") | @name("TEXT") | @reason("TEXT")   id, outcome, reason once each
 *              (a reason is what the person reads on the approval card: only on an ask policy, in plain words)
 * effect     = permit | forbid
 * head       = principal "," action "," resource
 * principal  = principal | principal == Agent::"TEXT" | principal is Agent
 * action     = action | action == Action::"ACT" | action in [ Action::"ACT", ... ]
 * resource   = resource | resource == KIND::"TEXT" | resource is KIND | resource in [ KIND::"TEXT", ... ]
 * clause     = when { cond &amp;&amp; cond ... } | unless { cond }         at most one of each, either way round
 * cond       = ( bare ) | bare
 * bare       = principal in AgentGroup::"TEXT" | resource in Server::"TEXT"
 *            | principal == Agent::"TEXT" | resource == KIND::"TEXT"
 *            | NAME (== | !=) ("TEXT" | NUMBER | true | false) | NAME (&gt; | &gt;= | &lt; | &lt;=) NUMBER
 *            | NAME like "TEXT" | NAME.contains("TEXT")
 *            | (context | principal | resource) has N                    whether the step has the value at all
 * NAME       = context.N | principal.N | resource.N                      N: a name a policy may read
 * TEXT       = one or more characters, none of " \ } and holding neither // nor &amp;&amp;
 * NUMBER     = a whole number without a leading zero that fits in 64 bits
 * </pre>
 *
 * <p>The messages quote only the admin's own text and the names written in it. Nothing here reads the intent setting,
 * so a save gets the same answer in Off, Watch only and On.
 */
public final class PolicyReadCheck {

    /** One thing the check can't accept: the part of the text it is about (empty when it is about the whole) and why. */
    public record Problem(String part, String message) {
    }

    /**
     * The names a policy may read beyond the engine's own: values worked out on each step (such as the intent values)
     * and the tenant's switched-on custom attributes. {@code switchedOff} holds the tenant's switched-off attributes,
     * which a policy can't name while they are off. {@code types} holds the kind of each of these values (engine plan
     * M6), so a comparison that can't work on it is refused; a name without one is read without that check.
     */
    public record Names(Set<String> context, Set<String> switchedOff, Map<String, PolicyValueType> types) {
        /** The engine's own names only. */
        public static final Names BUILT_IN = new Names(Set.of(), Set.of(), Map.of());

        public Names {
            context = context == null ? Set.of() : Set.copyOf(context);
            switchedOff = switchedOff == null ? Set.of() : Set.copyOf(switchedOff);
            types = types == null ? Map.of() : Map.copyOf(types);
        }

        /** Names without their kinds. */
        public Names(Set<String> context, Set<String> switchedOff) {
            this(context, switchedOff, Map.of());
        }
    }

    static final String EMPTY = "The policy text is empty.";
    static final String R1 = "This text holds more than one policy. Save each policy on its own.";
    static final String R2 = "The words \"permit\" and \"forbid\" can only start the policy itself, not appear in its id "
            + "or anything before it.";
    static final String R3 = "Only a blocking (forbid) policy can ask for approval.";
    /** Build order step 20: a reason for the person belongs to a policy that asks the person. */
    static final String R27 = "Only a policy that asks the person can carry a reason for them. Mark the forbid with "
            + "@outcome(\"approval\"), or remove the reason.";
    static final String R28 = "A policy can have one reason for the person.";
    static final String R29 = "Write the reason for the person in a few words.";
    /** The longest reason for the person, in characters (the card's reason line, like the gateway's own reasons). */
    public static final int REASON_MAX = 200;
    static final String R4 = "The only outcome a policy can ask for is \"approval\".";
    static final String R5 = "A policy can have one id and one approval mark.";
    static final String R6 = "The first part must name principal, then action, then resource.";
    static final String R7 = "A policy can only be about agents. Name one, like principal == Agent::\"agent-name\", or "
            + "leave principal open.";
    static final String R8 = "Agent groups and servers can't be named in the first part, where they would be ignored. "
            + "Put them in the \"when\" part, like when { resource in Server::\"name\" }.";
    static final String R11 = "A list needs square brackets, at least one item, and items of one kind (for example all "
            + "tools).";
    static final String R12 = "A policy can have one \"when\" part and one \"unless\" part. Join conditions with && inside "
            + "one part.";
    static final String R13 = "An \"unless\" part can hold only one condition. Split it into one policy for each "
            + "condition.";
    static final String R14 = "A \"when\" or \"unless\" part needs a condition.";
    static final String R15 = "\"||\" (or) can't be used. Write each alternative as its own policy.";
    static final String R16 = "\"!\" (not) can't be used. Write the opposite comparison instead, like != in place of ==.";
    static final String R18 = "Use whole numbers without leading zeros, like 9 or 120.";

    /** A number in quotes after > or <: the quotes are the problem, so the message says so with its own value. */
    static String quotedNumber(String value) {
        return value != null && value.matches("0|-?[1-9][0-9]{0,17}")
                ? "Write numbers without quotes: " + value + ", not \"" + value + "\"." : R18;
    }
    static final String R19 = "Empty quotes can't be compared. Put a value between them.";
    static final String AGENT_DETAIL_LIST = " Agent details are name, version, approvalStatus, sessionId, roles, "
            + "realmRoles, clientRoles and groups.";
    static final String RESOURCE_DETAIL_LIST = " Resource details are name, serverName, originalName and type.";
    static final String ADD_ATTRIBUTE = " To use a value of your own, add it as a custom attribute first.";

    /** The actions the gateway checks, matched in any case as the engine matches them. */
    static final Set<String> ACTIONS = Set.of("toolcall", "skillinvocation", "promptget", "resourceread");

    /** The resource kinds, matched exactly as the engine matches them. */
    static final Set<String> KINDS = Set.of("Tool", "Skill", "Prompt", "Resource");

    private static final int PART_MAX = 80;

    private PolicyReadCheck() {
    }

    /**
     * What can't be read in {@code text}, given the names a policy may read here. Empty when the policy reads as
     * written. A problem that stops the reading ends the list; problems with values and names are all listed.
     */
    public static List<Problem> check(String text, Names names) {
        if (text == null || text.isBlank()) {
            return List.of(new Problem("", EMPTY));
        }
        Names known = names == null ? Names.BUILT_IN : names;
        String clean = withoutComments(text);
        Problem banned = bannedOperator(clean);
        if (banned != null) {
            return List.of(banned);
        }
        Reader reader = new Reader(clean, known);
        try {
            reader.policy();
        } catch (Stop stop) {
            reader.problems.add(stop.problem);
            return List.copyOf(reader.problems);
        }
        if (!reader.problems.isEmpty()) {
            return List.copyOf(reader.problems);
        }
        Problem differs = compare(reader, CedarPolicyEngine.readForCheck(text), clean);
        return differs == null ? List.of() : List.of(differs);
    }

    /**
     * True when the text names one of {@code names} as a context value, read (context.N) or tested for (context has N):
     * for the note on test answers, policies that decide only with intent checks on, and attributes a policy uses.
     */
    public static boolean namesAnyOf(String text, Set<String> names) {
        if (text == null || names == null || names.isEmpty()) {
            return false;
        }
        java.util.regex.Matcher m = CONTEXT_NAME.matcher(withoutComments(text));
        while (m.find()) {
            if (names.contains(m.group(1))) {
                return true;
            }
        }
        return false;
    }

    /** A context value a text names: context.N or context has N. */
    private static final java.util.regex.Pattern CONTEXT_NAME =
            java.util.regex.Pattern.compile("(?<![A-Za-z0-9_])context(?:\\.|\\s+has\\s+)([A-Za-z0-9_]+)(?![A-Za-z0-9_])");

    /** The first message of a non-empty list, for answers that carry one error text. */
    public static String firstMessage(List<Problem> problems) {
        return problems == null || problems.isEmpty() ? null : problems.get(0).message();
    }

    /** The text without the // comments that sit outside quotes (inside quotes they are refused as values). */
    static String withoutComments(String text) {
        StringBuilder out = new StringBuilder(text.length());
        boolean quoted = false;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '"') {
                quoted = !quoted;
            }
            if (!quoted && c == '/' && i + 1 < text.length() && text.charAt(i + 1) == '/') {
                while (i < text.length() && text.charAt(i) != '\n') {
                    i++;
                }
                if (i < text.length()) {
                    out.append('\n');
                }
                continue;
            }
            out.append(c);
        }
        return out.toString().trim();
    }

    /** "||" and a lone "!" outside quotes, which the engine doesn't read as or and not. */
    private static Problem bannedOperator(String s) {
        boolean quoted = false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '"') {
                quoted = !quoted;
            } else if (!quoted && c == '|' && i + 1 < s.length() && s.charAt(i + 1) == '|') {
                return new Problem("||", R15);
            } else if (!quoted && c == '!' && (i + 1 >= s.length() || s.charAt(i + 1) != '=')) {
                return new Problem("!", R16);
            }
        }
        return null;
    }

    // ── Messages that carry a name or a part ────────────────────────────────────────────────────────────────────

    static String r9(String action) {
        return "\"" + action + "\" isn't an action the gateway checks. Use toolCall, skillInvocation, promptGet or "
                + "resourceRead.";
    }

    static String r10(String kind) {
        return "A resource can be a Tool, Skill, Prompt or Resource, not \"" + kind + "\".";
    }

    static String r17(String part) {
        return "This part can't be read: \"" + cut(part) + "\". The gateway would skip it, so the policy wouldn't work "
                + "as written.";
    }

    static String r20(String value) {
        return "A quoted value can't contain //, &&, } or \\: \"" + cut(value) + "\".";
    }

    static String r21(String word) {
        return "Write \"" + word + "\" in lower case.";
    }

    static String r22(String name, String suggestion) {
        return r22(name, suggestion, false);
    }

    static String r22(String name, String suggestion, boolean presence) {
        return "The gateway has no value called \"context." + name + "\", so no step has it and " + never(presence)
                + "." + (suggestion != null ? " Did you mean \"" + suggestion + "\"?" : ADD_ATTRIBUTE);
    }

    static String r23(String name, String suggestion) {
        return r23(name, suggestion, false);
    }

    static String r23(String name, String suggestion, boolean presence) {
        return "The gateway has no agent detail called \"principal." + name + "\", so no step has it and "
                + never(presence) + "." + AGENT_DETAIL_LIST
                + (suggestion != null ? " Did you mean \"" + suggestion + "\"?" : "");
    }

    static String r24(String name, String suggestion) {
        return r24(name, suggestion, false);
    }

    static String r24(String name, String suggestion, boolean presence) {
        return "The gateway has no resource detail called \"resource." + name + "\", so no step has it and "
                + never(presence) + "." + RESOURCE_DETAIL_LIST
                + (suggestion != null ? " Did you mean \"" + suggestion + "\"?" : "");
    }

    /** Why an unknown name is refused: a comparison on it could never be checked; a has test on it is always false. */
    private static String never(boolean presence) {
        return presence ? "this test would always be false" : "this condition could never be checked";
    }

    static String r25(String name) {
        return "\"principal." + name + "\" is a list, so \"like\" can't be used on it. Use principal." + name
                + ".contains(\"value\") to check for one item.";
    }

    static String r32(String written) {
        return "\"" + written + "\" is a yes/no value. Compare it with == or != and true or false, without quotes.";
    }

    static String r33(String written) {
        return "\"" + written + "\" is a number. Compare it with a number without quotes, using ==, !=, >, >=, < or <=.";
    }

    static String r34(String written, Long min, Long max) {
        String range = min != null && max != null ? "runs from " + min + " to " + max
                : min != null ? "is always " + min + " or more" : "is always " + max + " or less";
        return "\"" + written + "\" " + range + ", so this condition would always count as false.";
    }

    static String r35(String written, List<String> words) {
        return "\"" + written + "\" is one of these words: " + String.join(", ", words) + ". Compare it with == or != "
                + "and one of them in quotes, like " + written + " == \"" + words.get(0) + "\".";
    }

    static String r36(String written, String value, List<String> words, boolean notEqual, String suggestion) {
        return "\"" + written + "\" is never \"" + cut(value) + "\": it is one of " + String.join(", ", words)
                + ". So this condition would always count as " + (notEqual ? "true" : "false") + "."
                + (suggestion != null ? " Did you mean \"" + suggestion + "\"?" : "");
    }

    static String r37(String written) {
        return "\"" + written + "\" is text. Put the value in quotes and compare it with ==, !=, like or .contains.";
    }

    static String r38(String written, String name) {
        return "\"" + written + "\" is a list, so it can't be compared with == or !=. Use principal." + name
                + ".contains(\"value\") to check for one item.";
    }

    static String r39(String written, String value, List<String> words) {
        return "\"" + written + "\" is one of " + String.join(", ", words) + ", and \"" + cut(value) + "\" fits none "
                + "of them, so this condition would always count as false.";
    }

    static String r26(String name) {
        return r26(name, false);
    }

    static String r26(String name, boolean presence) {
        return "The custom attribute \"" + name + "\" is switched off, so no step gets its value and " + never(presence)
                + ". Switch it on first.";
    }

    static String r30(int length) {
        return "Keep the reason for the person to " + REASON_MAX + " characters; this one has " + length + ".";
    }

    static String r31(String token) {
        return "The reason for the person can't include \"" + cut(token) + "\": it reads like an internal id, a rule "
                + "name or policy text. Say it in plain words, like \"Changes need your OK this week.\"";
    }

    // ── The reason for the person (build order step 20) ──

    private static final java.util.regex.Pattern UUID_LIKE =
            java.util.regex.Pattern.compile("(?i)\\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\\b");
    private static final java.util.regex.Pattern HEX_RUN = java.util.regex.Pattern.compile("(?i)\\b[0-9a-f]{12,}\\b");
    private static final java.util.regex.Pattern DATE = java.util.regex.Pattern.compile("^\\d{4}-\\d{2}-\\d{2}$");
    private static final java.util.regex.Pattern INTENT_NAME = java.util.regex.Pattern.compile("^(?:intent[A-Z]|(?i:intent)[_\\-]).*");
    private static final java.util.regex.Pattern DIGIT_SLUG = java.util.regex.Pattern.compile("^(?=.*\\d)[A-Za-z0-9]+(?:-[A-Za-z0-9]+){2,}$");
    private static final java.util.regex.Pattern POLICY_NAME_PREFIX =
            java.util.regex.Pattern.compile("^(?i:context|principal|resource)\\..*");

    /**
     * What is wrong with a reason for the person, or null when it reads as plain words: what the person reads on the
     * approval card must not carry ids, rule names or policy text (and the engine finds a policy's effect by the first
     * "permit" or "forbid" in its text, which the caller checks apart). Only the admin's own text is quoted back.
     */
    static String reasonProblem(String reason, String ownId, String ownName) {
        String r = reason == null ? "" : reason.strip();
        if (r.isEmpty()) {
            return R29;
        }
        if (r.length() > REASON_MAX) {
            return r30(r.length());
        }
        java.util.regex.Matcher m = UUID_LIKE.matcher(r);
        if (m.find()) {
            return r31(m.group());
        }
        m = HEX_RUN.matcher(r);
        while (m.find()) {
            if (m.group().chars().anyMatch(Character::isDigit)) {
                return r31(m.group());
            }
        }
        for (String mark : List.of("{", "@", "::", "==")) {
            if (r.contains(mark)) {
                return r31(mark);
            }
        }
        for (String raw : r.split("[\\s,;:!?()\\[\\]\"'`]+")) {
            String token = raw.replaceAll("^[.]+|[.]+$", "");
            if (token.isEmpty()) {
                continue;
            }
            boolean ownMark = (ownId != null && ownId.length() >= 3 && token.equalsIgnoreCase(ownId))
                    || (ownName != null && ownName.length() >= 3 && !ownName.contains(" ") && token.equalsIgnoreCase(ownName));
            boolean camelName = (CedarPolicyEngine.CONTEXT_NAMES.contains(token)
                    || CedarPolicyEngine.AGENT_DETAILS.contains(token) || CedarPolicyEngine.RESOURCE_DETAILS.contains(token))
                    && !token.equals(token.toLowerCase(Locale.ROOT));
            if (token.contains("_") || INTENT_NAME.matcher(token).matches() || POLICY_NAME_PREFIX.matcher(token).matches()
                    || camelName || ownMark || (DIGIT_SLUG.matcher(token).matches() && !DATE.matcher(token).matches())) {
                return r31(token);
            }
        }
        return null;
    }

    static String cut(String part) {
        String p = part == null ? "" : part.strip();
        return p.length() <= PART_MAX ? p : p.substring(0, PART_MAX) + "...";
    }

    // ── The strict reading ──────────────────────────────────────────────────────────────────────────────────────

    /** Ends the reading with one problem: what follows can't be read reliably. */
    private static final class Stop extends RuntimeException {
        final transient Problem problem;

        Stop(Problem problem) {
            super(null, null, false, false);
            this.problem = problem;
        }
    }

    private static boolean isWordChar(char c) {
        return Character.isLetterOrDigit(c) || c == '_';
    }

    private record Entity(String kind, String text) {
    }

    private static final class Reader {
        final String s;
        final Names names;
        final List<Problem> problems = new ArrayList<>();
        int i;

        String effect;
        boolean approval;
        String id;
        String name;
        String reason;
        String reasonPart;
        String principalType;
        String principalId;
        String actionId;
        List<String> actionIds;
        String resourceType;
        String resourceId;
        List<String> resourceIds;
        final List<CedarPolicyEngine.ReadCondition> when = new ArrayList<>();
        final List<CedarPolicyEngine.ReadCondition> unless = new ArrayList<>();
        final List<String> whenParts = new ArrayList<>();
        final List<String> unlessParts = new ArrayList<>();
        int headStart;
        int headEnd;
        /** How the last compared value was written: "text" (quoted), "number" or "yes/no" (true or false). */
        String form;
        /** Set when the value just read was refused on its own (empty, a banned character, not a whole number). */
        boolean valueRefused;

        Reader(String s, Names names) {
            this.s = s;
            this.names = names;
        }

        // ── Scanning ──

        boolean atEnd() {
            return i >= s.length();
        }

        char peek() {
            return atEnd() ? '\0' : s.charAt(i);
        }

        boolean startsWith(String t) {
            return s.startsWith(t, i);
        }

        /** Skips spaces; true when at least one was skipped. */
        boolean ws() {
            int start = i;
            while (!atEnd() && Character.isWhitespace(s.charAt(i))) {
                i++;
            }
            return i > start;
        }

        String word() {
            int start = i;
            while (!atEnd() && isWordChar(s.charAt(i))) {
                i++;
            }
            return s.substring(start, i);
        }

        String peekWord() {
            int save = i;
            String w = word();
            i = save;
            return w;
        }

        /** The part from {@code start} to the end of its condition or line, for a message. */
        String partFrom(int start) {
            int end = s.length();
            for (String stop : new String[] {"\n", "&&", "}"}) {
                int at = s.indexOf(stop, Math.min(start, s.length()));
                if (at >= 0 && at < end) {
                    end = at;
                }
            }
            String part = s.substring(Math.min(start, s.length()), Math.max(end, Math.min(start, s.length())));
            return part.isBlank() ? s.substring(Math.min(start, s.length())) : part;
        }

        Stop unreadable(int start) {
            String part = partFrom(start);
            return new Stop(new Problem(cut(part), r17(part)));
        }

        Stop stop(String part, String message) {
            return new Stop(new Problem(cut(part), message));
        }

        void problem(String part, String message) {
            problems.add(new Problem(cut(part), message));
        }

        /** A keyword written in any case: the lower-case form is required (R21), and a mismatch is noted. */
        boolean keyword(String w, String expected) {
            if (!w.equalsIgnoreCase(expected)) {
                return false;
            }
            if (!w.equals(expected)) {
                problem(w, r21(w));
            }
            return true;
        }

        void requireSpace(int partStart) {
            if (!ws()) {
                throw unreadable(partStart);
            }
        }

        /** A quoted value: one or more characters, none of " \ } and neither // nor &&. */
        String quoted() {
            int start = i;
            if (peek() != '"') {
                throw unreadable(start);
            }
            int end = s.indexOf('"', i + 1);
            if (end < 0) {
                throw unreadable(start);
            }
            String v = s.substring(i + 1, end);
            i = end + 1;
            if (v.isEmpty()) {
                problem("\"\"", R19);
                valueRefused = true;
            } else if (v.contains("//") || v.contains("&&") || v.contains("}") || v.contains("\\")) {
                problems.add(new Problem(cut(v), r20(v)));
                valueRefused = true;
            }
            return v;
        }

        /** Kind::"text", with no spaces inside. */
        Entity entity() {
            int start = i;
            String kind = word();
            if (kind.isEmpty() || !startsWith("::\"")) {
                throw unreadable(start);
            }
            i += 2;
            return new Entity(kind, quoted());
        }

        String number() {
            int start = i;
            if (peek() == '-') {
                i++;
            }
            while (!atEnd() && Character.isDigit(s.charAt(i))) {
                i++;
            }
            String n = s.substring(start, i);
            boolean shaped = n.matches("0|-?[1-9][0-9]*");
            boolean fits = false;
            if (shaped) {
                try {
                    Long.parseLong(n);
                    fits = true;
                } catch (NumberFormatException e) {
                    fits = false;
                }
            }
            if (!shaped || !fits) {
                problem(n.isEmpty() ? partFrom(start) : n, R18);
                valueRefused = true;
            }
            return n;
        }

        // ── The policy ──

        void policy() {
            annotations();
            int effectStart = i;
            String w = word();
            if (w.equalsIgnoreCase("permit") || w.equalsIgnoreCase("forbid")) {
                keyword(w, w.toLowerCase(Locale.ROOT));
                effect = w.toLowerCase(Locale.ROOT);
            } else {
                throw unreadable(effectStart);
            }
            if (approval && "permit".equals(effect)) {
                problem("@outcome(\"approval\")", R3);
                approval = false;
            }
            if (reasonPart != null) {
                if (!approval) {
                    problem(reasonPart, R27);
                } else {
                    String why = reasonProblem(reason, id, name);
                    if (why != null) {
                        problem(reasonPart, why);
                    }
                }
            }
            ws();
            if (peek() != '(') {
                throw unreadable(i);
            }
            i++;
            headStart = i;
            ws();
            principal();
            headSeparator();
            action();
            headSeparator();
            resource();
            ws();
            if (peek() != ')') {
                throw stop(partFrom(headStart), R6);
            }
            headEnd = i;
            i++;
            clauses();
            ws();
            if (peek() == ';') {
                i++;
            }
            ws();
            if (!atEnd()) {
                int start = i;
                String next = peekWord();
                if (peek() == '@' || next.equalsIgnoreCase("permit") || next.equalsIgnoreCase("forbid")) {
                    throw stop(s.substring(start), R1);
                }
                throw unreadable(start);
            }
        }

        void annotations() {
            boolean sawId = false;
            boolean sawOutcome = false;
            boolean sawReason = false;
            while (true) {
                ws();
                if (peek() != '@') {
                    return;
                }
                int start = i;
                i++;
                String name = word();
                if (!startsWith("(\"")) {
                    throw unreadable(start);
                }
                i++;
                String value = quoted();
                if (peek() != ')') {
                    throw unreadable(start);
                }
                i++;
                String part = s.substring(start, i);
                switch (name) {
                    case "id" -> {
                        if (sawId) {
                            problem(part, R5);
                        }
                        sawId = true;
                        id = id == null ? value : id;
                        effectWordIn(part, value);
                    }
                    case "outcome" -> {
                        if (!"approval".equals(value)) {
                            problem(part, R4);
                        } else {
                            if (sawOutcome) {
                                problem(part, R5);
                            }
                            sawOutcome = true;
                            approval = true;
                        }
                    }
                    case "name" -> {
                        name = name == null ? value : name;
                        effectWordIn(part, value);
                    }
                    case "reason" -> {
                        if (sawReason) {
                            problem(part, R28);
                        }
                        sawReason = true;
                        if (reasonPart == null) {
                            reason = value;
                            reasonPart = part;
                        }
                        effectWordIn(part, value);
                    }
                    default -> throw unreadable(start);
                }
            }
        }

        void effectWordIn(String part, String value) {
            String lower = value.toLowerCase(Locale.ROOT);
            if (lower.contains("permit") || lower.contains("forbid")) {
                problem(part, R2);
            }
        }

        void headSeparator() {
            ws();
            if (peek() != ',') {
                throw stop(partFrom(headStart), R6);
            }
            i++;
            ws();
        }

        void principal() {
            int start = i;
            String w = word();
            if (!keyword(w, "principal")) {
                throw stop(partFrom(headStart), R6);
            }
            int afterWord = i;
            boolean spaced = ws();
            if (peek() == ',' || peek() == ')') {
                i = afterWord;
                return;
            }
            if (startsWith("==")) {
                i += 2;
                ws();
                Entity e = entity();
                String part = s.substring(start, i);
                if ("Agent".equals(e.kind())) {
                    principalType = "Agent";
                    principalId = e.text();
                } else if ("AgentGroup".equals(e.kind()) || "Server".equals(e.kind())) {
                    problem(part, R8);
                } else {
                    problem(part, R7);
                }
                return;
            }
            String next = peekWord();
            if (spaced && keyword(next, "is")) {
                i += next.length();
                requireSpace(start);
                String kind = word();
                String part = s.substring(start, i);
                if ("Agent".equals(kind)) {
                    principalType = "Agent";
                } else if ("AgentGroup".equals(kind) || "Server".equals(kind)) {
                    problem(part, R8);
                } else {
                    problem(part, R7);
                }
                int save = i;
                ws();
                if (peekWord().equalsIgnoreCase("in")) {
                    throw stop(partFrom(start), R8);
                }
                i = save;
                return;
            }
            if (spaced && next.equalsIgnoreCase("in")) {
                throw stop(partFrom(start), R8);
            }
            throw unreadable(start);
        }

        void action() {
            int start = i;
            String w = word();
            if (!keyword(w, "action")) {
                throw stop(partFrom(headStart), R6);
            }
            int afterWord = i;
            boolean spaced = ws();
            if (peek() == ',' || peek() == ')') {
                i = afterWord;
                return;
            }
            if (startsWith("==")) {
                i += 2;
                ws();
                Entity e = entity();
                if (!"Action".equals(e.kind())) {
                    problem(s.substring(start, i), r17(s.substring(start, i)));
                } else if (!ACTIONS.contains(e.text().toLowerCase(Locale.ROOT))) {
                    problem(e.text(), r9(e.text()));
                }
                actionId = e.text();
                return;
            }
            String next = peekWord();
            if (spaced && keyword(next, "in")) {
                i += next.length();
                requireSpace(start);
                List<String> items = new ArrayList<>();
                list(start, e -> {
                    if (!"Action".equals(e.kind())) {
                        problem(s.substring(start, i), R11);
                    } else if (!ACTIONS.contains(e.text().toLowerCase(Locale.ROOT))) {
                        problem(e.text(), r9(e.text()));
                    }
                    items.add(e.text());
                });
                actionIds = items;
                return;
            }
            throw unreadable(start);
        }

        void resource() {
            int start = i;
            String w = word();
            if (!keyword(w, "resource")) {
                throw stop(partFrom(headStart), R6);
            }
            int afterWord = i;
            boolean spaced = ws();
            if (peek() == ',' || peek() == ')') {
                i = afterWord;
                return;
            }
            if (startsWith("==")) {
                i += 2;
                ws();
                Entity e = entity();
                kindCheck(s.substring(start, i), e.kind());
                resourceType = e.kind();
                resourceId = e.text();
                return;
            }
            String next = peekWord();
            if (spaced && keyword(next, "is")) {
                i += next.length();
                requireSpace(start);
                String kind = word();
                if (kind.isEmpty()) {
                    throw unreadable(start);
                }
                kindCheck(s.substring(start, i), kind);
                resourceType = kind;
                return;
            }
            if (spaced && keyword(next, "in")) {
                i += next.length();
                requireSpace(start);
                if (peek() != '[') {
                    String kind = peekWord();
                    if ("Server".equals(kind) || "AgentGroup".equals(kind)) {
                        throw stop(partFrom(start), R8);
                    }
                    throw stop(partFrom(start), R11);
                }
                List<String> items = new ArrayList<>();
                String[] first = new String[1];
                list(start, e -> {
                    String part = s.substring(start, i);
                    if ("Server".equals(e.kind()) || "AgentGroup".equals(e.kind())) {
                        problem(part, R8);
                    } else if (!KINDS.contains(e.kind())) {
                        problem(e.kind(), r10(e.kind()));
                    } else if (first[0] != null && !first[0].equals(e.kind())) {
                        problem(part, R11);
                    }
                    if (first[0] == null) {
                        first[0] = e.kind();
                    }
                    items.add(e.text());
                });
                resourceType = first[0];
                resourceIds = items;
                return;
            }
            throw unreadable(start);
        }

        void kindCheck(String part, String kind) {
            if ("Server".equals(kind) || "AgentGroup".equals(kind)) {
                problem(part, R8);
            } else if (!KINDS.contains(kind)) {
                problem(kind, r10(kind));
            }
        }

        /** [ Kind::"a", Kind::"b" ]: at least one item, commas between, nothing else. */
        void list(int start, java.util.function.Consumer<Entity> each) {
            if (peek() != '[') {
                throw stop(partFrom(start), R11);
            }
            i++;
            ws();
            if (peek() == ']') {
                i++;
                problem(s.substring(start, i), R11);
                return;
            }
            while (true) {
                ws();
                int itemStart = i;
                if (!Character.isLetter(peek())) {
                    throw stop(partFrom(start), R11);
                }
                Entity e;
                try {
                    e = entity();
                } catch (Stop stop) {
                    throw stop(partFrom(itemStart), R11);
                }
                each.accept(e);
                ws();
                if (peek() == ',') {
                    i++;
                    continue;
                }
                if (peek() == ']') {
                    i++;
                    return;
                }
                throw stop(partFrom(start), R11);
            }
        }

        // ── when and unless ──

        void clauses() {
            boolean sawWhen = false;
            boolean sawUnless = false;
            while (true) {
                ws();
                if (atEnd() || peek() == ';') {
                    return;
                }
                int start = i;
                String w = peekWord();
                if (w.equalsIgnoreCase("when")) {
                    if (sawWhen) {
                        throw stop(partFrom(start), R12);
                    }
                    i += w.length();
                    keyword(w, "when");
                    sawWhen = true;
                    block(start, when, whenParts);
                } else if (w.equalsIgnoreCase("unless")) {
                    if (sawUnless) {
                        throw stop(partFrom(start), R12);
                    }
                    i += w.length();
                    keyword(w, "unless");
                    sawUnless = true;
                    block(start, unless, unlessParts);
                    if (unless.size() > 1) {
                        problem(s.substring(start, i), R13);
                    }
                } else if (peek() == '@' || w.equalsIgnoreCase("permit") || w.equalsIgnoreCase("forbid")) {
                    throw stop(s.substring(start), R1);
                } else {
                    throw unreadable(start);
                }
            }
        }

        void block(int start, List<CedarPolicyEngine.ReadCondition> into, List<String> parts) {
            ws();
            if (peek() != '{') {
                throw unreadable(start);
            }
            i++;
            ws();
            if (peek() == '}') {
                i++;
                problem(s.substring(start, i), R14);
                return;
            }
            while (true) {
                ws();
                int condStart = i;
                condition(into);
                parts.add(s.substring(condStart, i));
                ws();
                if (startsWith("&&")) {
                    i += 2;
                    ws();
                    if (peek() == '}' || atEnd()) {
                        throw stop("&&", r17("&&"));
                    }
                    continue;
                }
                if (peek() == '}') {
                    i++;
                    return;
                }
                throw unreadable(i);
            }
        }

        void condition(List<CedarPolicyEngine.ReadCondition> into) {
            if (peek() == '(') {
                int start = i;
                i++;
                ws();
                bare(into);
                ws();
                if (peek() != ')') {
                    throw unreadable(start);
                }
                i++;
                return;
            }
            bare(into);
        }

        void bare(List<CedarPolicyEngine.ReadCondition> into) {
            int start = i;
            String w = word();
            String source = w.toLowerCase(Locale.ROOT);
            if (!source.equals("context") && !source.equals("principal") && !source.equals("resource")) {
                throw unreadable(start);
            }
            keyword(w, source);
            if (peek() == '.') {
                named(into, start, source);
                return;
            }
            boolean spaced = ws();
            if (startsWith("==") && !source.equals("context")) {
                i += 2;
                ws();
                Entity e = entity();
                String part = s.substring(start, i);
                if (source.equals("principal")) {
                    if (!"Agent".equals(e.kind())) {
                        problem(part, R7);
                    }
                    into.add(new CedarPolicyEngine.ReadCondition("PRINCIPAL", "EQ_ENTITY", e.text(), null, null));
                } else {
                    if (!KINDS.contains(e.kind())) {
                        problem(e.kind(), r10(e.kind()));
                    }
                    into.add(new CedarPolicyEngine.ReadCondition("RESOURCE", "EQ_ENTITY", e.text(), null, e.kind()));
                }
                return;
            }
            String next = peekWord();
            if (spaced && keyword(next, "has")) {
                // The presence test (engine plan M6): always told, so a policy can skip a step without the value.
                i += next.length();
                requireSpace(start);
                String name = word();
                if (name.isEmpty()) {
                    throw unreadable(start);
                }
                nameCheck(source, name, source + " has " + name, true);
                into.add(new CedarPolicyEngine.ReadCondition(source.toUpperCase(Locale.ROOT), "HAS", name, null, null));
                return;
            }
            if (spaced && !source.equals("context") && keyword(next, "in")) {
                i += next.length();
                requireSpace(start);
                Entity e = entity();
                String expected = source.equals("principal") ? "AgentGroup" : "Server";
                if (!expected.equals(e.kind())) {
                    throw unreadable(start);
                }
                into.add(source.equals("principal")
                        ? new CedarPolicyEngine.ReadCondition("PRINCIPAL", "IN_GROUP", e.text(), null, null)
                        : new CedarPolicyEngine.ReadCondition("RESOURCE", "IN_SERVER", e.text(), null, null));
                return;
            }
            throw unreadable(start);
        }

        /** context.N, principal.N or resource.N, then its comparison. */
        void named(List<CedarPolicyEngine.ReadCondition> into, int start, String source) {
            i++;
            String name = word();
            if (name.isEmpty()) {
                throw unreadable(start);
            }
            String written = source + "." + name;
            String op;
            String value;
            valueRefused = false;
            if (peek() == '.') {
                int dot = i;
                i++;
                String call = word();
                if (!call.equalsIgnoreCase("contains") || !startsWith("(\"")) {
                    throw unreadable(dot);
                }
                keyword(call, "contains");
                i++;
                value = quoted();
                if (peek() != ')') {
                    throw unreadable(start);
                }
                i++;
                op = "CONTAINS";
                form = "text";
            } else {
                boolean spaced = ws();
                if (startsWith("==") || startsWith("!=")) {
                    op = startsWith("==") ? "EQ" : "NEQ";
                    i += 2;
                    ws();
                    value = comparedValue(start);
                } else if (startsWith(">=") || startsWith("<=")) {
                    op = startsWith(">=") ? "GTE" : "LTE";
                    i += 2;
                    ws();
                    value = numberOnly(start);
                } else if (peek() == '>' || peek() == '<') {
                    op = peek() == '>' ? "GT" : "LT";
                    i++;
                    ws();
                    value = numberOnly(start);
                } else {
                    String next = peekWord();
                    if (!spaced || !keyword(next, "like")) {
                        throw unreadable(start);
                    }
                    i += next.length();
                    requireSpace(start);
                    if (peek() != '"') {
                        throw unreadable(start);
                    }
                    value = quoted();
                    op = "LIKE";
                    form = "text";
                    if (source.equals("principal") && CedarPolicyEngine.LIST_DETAILS.contains(name)) {
                        problem(written, r25(name));
                    }
                }
            }
            if (nameCheck(source, name, written, false) && !valueRefused) {
                // A value refused on its own is reported once, not again for its kind.
                typeCheck(source, name, op, value, written, s.substring(start, i));
            }
            into.add(new CedarPolicyEngine.ReadCondition(source.toUpperCase(Locale.ROOT), op, name, value, null));
        }

        /**
         * The comparison against the value's kind (engine plan M6): only comparisons that can work on that kind of value,
         * and none that could never be true (a number outside the value's range, a word it never has). A list's
         * "like" is refused while reading it (R25).
         */
        void typeCheck(String source, String name, String op, String value, String written, String part) {
            PolicyValueType type = PolicySchema.builtIn(source, name);
            if (type == null && source.equals("context")) {
                type = names.types().get(name);
            }
            if (type == null) {
                return;
            }
            boolean numeric = op.equals("GT") || op.equals("GTE") || op.equals("LT") || op.equals("LTE");
            boolean equality = op.equals("EQ") || op.equals("NEQ");
            if (numeric && "text".equals(form)) {
                return; // a quoted value after > or < is refused already (R18)
            }
            switch (type.kind()) {
                case YES_NO -> {
                    if (!equality || !"yes/no".equals(form)) {
                        problem(part, r32(written));
                    }
                }
                case NUMBER -> {
                    if (!(equality || numeric) || !"number".equals(form)) {
                        problem(part, r33(written));
                    } else if (neverTrue(op, Long.parseLong(value), type.min(), type.max())) {
                        problem(part, r34(written, type.min(), type.max()));
                    }
                }
                case WORDS -> {
                    if (numeric || (equality && !"text".equals(form))) {
                        problem(part, r35(written, type.words()));
                    } else if (equality && !type.words().contains(value)) {
                        problem(part, r36(written, value, type.words(), op.equals("NEQ"), closest(value, type.words())));
                    } else if (op.equals("LIKE")
                            && type.words().stream().noneMatch(w -> CedarPolicyEngine.wildcard(w, value))) {
                        problem(part, r39(written, value, type.words()));
                    } else if (op.equals("CONTAINS") && type.words().stream().noneMatch(w -> w.contains(value))) {
                        problem(part, r39(written, value, type.words()));
                    }
                }
                case TEXT -> {
                    if (numeric || (equality && !"text".equals(form))) {
                        problem(part, r37(written));
                    }
                }
                case LIST -> {
                    if (equality || numeric) {
                        problem(part, r38(written, name));
                    }
                }
            }
        }

        /** True when a number compared this way could never be true for a value from {@code min} to {@code max}. */
        static boolean neverTrue(String op, long v, Long min, Long max) {
            return switch (op) {
                case "EQ" -> (min != null && v < min) || (max != null && v > max);
                case "GT" -> max != null && v >= max;
                case "GTE" -> max != null && v > max;
                case "LT" -> min != null && v <= min;
                case "LTE" -> min != null && v < min;
                default -> false;
            };
        }

        /** The word written the same ignoring case, else the closest within two edits, else null. */
        static String closest(String value, List<String> words) {
            for (String w : words) {
                if (w.equalsIgnoreCase(value)) {
                    return w;
                }
            }
            String best = null;
            int bestDistance = 3;
            for (String w : words) {
                int d = distance(value.toLowerCase(Locale.ROOT), w.toLowerCase(Locale.ROOT));
                if (d < bestDistance) {
                    bestDistance = d;
                    best = w;
                }
            }
            return best;
        }

        String comparedValue(int start) {
            char c = peek();
            if (c == '"') {
                form = "text";
                return quoted();
            }
            if (c == '-' || Character.isDigit(c)) {
                form = "number";
                return number();
            }
            String w = word();
            if (w.equalsIgnoreCase("true") || w.equalsIgnoreCase("false")) {
                keyword(w, w.toLowerCase(Locale.ROOT));
                form = "yes/no";
                return w.toLowerCase(Locale.ROOT);
            }
            throw unreadable(start);
        }

        String numberOnly(int start) {
            char c = peek();
            if (c == '-' || Character.isDigit(c)) {
                form = "number";
                return number();
            }
            if (c == '"') {
                int at = i;
                String v = quoted();
                problem(s.substring(at, i), quotedNumber(v));
                valueRefused = true;
                form = "text";
                return v;
            }
            throw stop(partFrom(start), R18);
        }

        /**
         * The name must be one a policy may read here; true when it is. {@code presence}: it is named in a has test, which
         * an unknown name would leave always false rather than never checked.
         */
        boolean nameCheck(String source, String name, String written, boolean presence) {
            switch (source) {
                case "context" -> {
                    if (CedarPolicyEngine.CONTEXT_NAMES.contains(name) || names.context().contains(name)) {
                        return true;
                    }
                    if (names.switchedOff().contains(name)) {
                        problem(written, r26(name, presence));
                        return false;
                    }
                    problem(written, r22(name, suggest(source, name, presence), presence));
                    return false;
                }
                case "principal" -> {
                    if (!CedarPolicyEngine.AGENT_DETAILS.contains(name)) {
                        problem(written, r23(name, suggest(source, name, presence), presence));
                        return false;
                    }
                    return true;
                }
                default -> {
                    if (!CedarPolicyEngine.RESOURCE_DETAILS.contains(name)) {
                        problem(written, r24(name, suggest(source, name, presence), presence));
                        return false;
                    }
                    return true;
                }
            }
        }

        /** The suggestion written the way the condition was: "context has region" in a has test. */
        String suggest(String source, String name, boolean presence) {
            String hint = suggestion(source, name);
            return hint != null && presence ? hint.replaceFirst("\\.", " has ") : hint;
        }

        /**
         * The known name with the same letters ignoring case, else the closest within two edits, else null. The same
         * prefix wins a tie, then context, principal and resource, then the alphabet.
         */
        String suggestion(String source, String name) {
            List<String> prefixes = new ArrayList<>(List.of(source));
            for (String p : List.of("context", "principal", "resource")) {
                if (!p.equals(source)) {
                    prefixes.add(p);
                }
            }
            String lower = name.toLowerCase(Locale.ROOT);
            for (String p : prefixes) {
                for (String known : sorted(namesUnder(p))) {
                    if (known.toLowerCase(Locale.ROOT).equals(lower) && !(p.equals(source) && known.equals(name))) {
                        return p + "." + known;
                    }
                }
            }
            String best = null;
            int bestDistance = 3;
            for (String p : prefixes) {
                for (String known : sorted(namesUnder(p))) {
                    int d = distance(lower, known.toLowerCase(Locale.ROOT));
                    if (d < bestDistance) {
                        bestDistance = d;
                        best = p + "." + known;
                    }
                }
            }
            return best;
        }

        Set<String> namesUnder(String prefix) {
            return switch (prefix) {
                case "context" -> {
                    Set<String> all = new LinkedHashSet<>(CedarPolicyEngine.CONTEXT_NAMES);
                    all.addAll(names.context());
                    yield all;
                }
                case "principal" -> CedarPolicyEngine.AGENT_DETAILS;
                default -> CedarPolicyEngine.RESOURCE_DETAILS;
            };
        }

        static List<String> sorted(Set<String> names) {
            List<String> list = new ArrayList<>(names);
            list.sort(null);
            return list;
        }

        /** Edit distance (insert, delete, replace), stopping early past two. */
        static int distance(String a, String b) {
            if (Math.abs(a.length() - b.length()) > 2) {
                return 3;
            }
            int[] prev = new int[b.length() + 1];
            int[] cur = new int[b.length() + 1];
            for (int j = 0; j <= b.length(); j++) {
                prev[j] = j;
            }
            for (int x = 1; x <= a.length(); x++) {
                cur[0] = x;
                for (int y = 1; y <= b.length(); y++) {
                    int cost = a.charAt(x - 1) == b.charAt(y - 1) ? 0 : 1;
                    cur[y] = Math.min(Math.min(cur[y - 1] + 1, prev[y] + 1), prev[y - 1] + cost);
                }
                int[] t = prev;
                prev = cur;
                cur = t;
            }
            return prev[b.length()];
        }

        CedarPolicyEngine.Reading reading() {
            return new CedarPolicyEngine.Reading(effect, approval, id, principalType, principalId, actionId,
                    actionIds == null ? null : List.copyOf(actionIds), resourceType, resourceId,
                    resourceIds == null ? null : List.copyOf(resourceIds), List.copyOf(when), List.copyOf(unless));
        }
    }

    /** The first place where the engine would read the text another way, as a problem; null when they agree. */
    private static Problem compare(Reader reader, CedarPolicyEngine.Reading engine, String clean) {
        CedarPolicyEngine.Reading strict = reader.reading();
        if (engine == null) {
            return new Problem(cut(clean), r17(clean));
        }
        if (!Objects.equals(strict.effect(), engine.effect()) || strict.approval() != engine.approval()
                || !Objects.equals(strict.id(), engine.id())) {
            String head = clean.substring(0, Math.min(clean.length(), reader.headStart));
            return new Problem(cut(head), r17(head));
        }
        if (!Objects.equals(strict.principalType(), engine.principalType())
                || !Objects.equals(strict.principalId(), engine.principalId())
                || !Objects.equals(strict.actionId(), engine.actionId())
                || !Objects.equals(strict.actionIds(), engine.actionIds())
                || !Objects.equals(strict.resourceType(), engine.resourceType())
                || !Objects.equals(strict.resourceId(), engine.resourceId())
                || !Objects.equals(strict.resourceIds(), engine.resourceIds())) {
            String head = clean.substring(reader.headStart, reader.headEnd);
            return new Problem(cut(head), r17(head));
        }
        Problem when = compareConditions(strict.when(), engine.when(), reader.whenParts);
        return when != null ? when : compareConditions(strict.unless(), engine.unless(), reader.unlessParts);
    }

    private static Problem compareConditions(List<CedarPolicyEngine.ReadCondition> strict,
                                             List<CedarPolicyEngine.ReadCondition> engine, List<String> parts) {
        int n = Math.max(strict.size(), engine.size());
        for (int k = 0; k < n; k++) {
            CedarPolicyEngine.ReadCondition a = k < strict.size() ? strict.get(k) : null;
            CedarPolicyEngine.ReadCondition b = k < engine.size() ? engine.get(k) : null;
            if (!Objects.equals(a, b)) {
                String part = k < parts.size() ? parts.get(k) : (parts.isEmpty() ? "" : parts.get(parts.size() - 1));
                return new Problem(cut(part), r17(part));
            }
        }
        return null;
    }
}
