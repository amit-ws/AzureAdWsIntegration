package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.intent.kind.DoorKinds;
import com.ws.wsAgenticSecurityGateway.intent.kind.TextForms;
import com.ws.wsAgenticSecurityGateway.intent.kind.ValueAliases;
import com.ws.wsAgenticSecurityGateway.intent.kind.ValueKind;
import com.ws.wsAgenticSecurityGateway.intent.model.EarlierValue;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskTarget;
import com.ws.wsAgenticSecurityGateway.sts.model.HandedClaim;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * Build order step 90: the request's values that work handed to another agent may carry, and which of them a message
 * names. Each hop is narrowed, as a token exchange narrows each hop's scope: a handover carries only the request values
 * its message names, so the other agent's changes and sends may use only those, and a handover naming none carries
 * reads only. The list is worked out the same way on both sides of a handover, from the request the token names, so a
 * value travels as its place in the list, never as itself.
 *
 * <p>Only work one agent hands another is narrowed: the agent the person's own app hands their request to acts on all
 * of it. A message names a value when it holds it as a whole word, case and spacing aside: as the request has it, as
 * the door's kind shows it, or as one of the door's approved names for it. The person's own email address is never in
 * the list: work for the person may always reach them. Plain code: no Spring, no state.
 */
final class HandedValues {

    /** The most characters of a step's inputs that are read; inputs holding more name nothing for sure. */
    static final int MOST_CHARS = 262_144;
    /** The deepest inputs are read; deeper ones name nothing for sure. */
    static final int MOST_DEPTH = 32;

    /**
     * One value of the request: its key, as the request's checks compare it ({@link #TARGET} or {@link #RECIPIENT}
     * then the key), and the forms a message may name it by.
     */
    record Value(String key, List<String> forms) {
        Value {
            forms = List.copyOf(forms);
        }

        @Override
        public String toString() {
            return "Value"; // never the value
        }
    }

    /** The start of the key of a value the request is about. */
    static final String TARGET = "t:";
    /** The start of the key of who the request sends to. */
    static final String RECIPIENT = "r:";

    private HandedValues() {
    }

    /** The key a value the request is about has in the list, from its key in the door's kind. */
    static String targetKey(String key) {
        return TARGET + key;
    }

    /** The key who a request sends to has in the list, from their address as the request reads it. */
    static String recipientKey(String recipient) {
        return RECIPIENT + recipient.strip().toLowerCase(Locale.ROOT);
    }

    /**
     * The request's values that work handed on may carry, in a fixed order, each once: what it is about, then the
     * values known only from earlier messages of the conversation, then who it sends to, unless that is the person
     * themself, then who their earlier sends went to (build order step 113). At most {@link HandedClaim#MOST}: values
     * past it are never handed on.
     *
     * @param recipient who the request sends to, as the request reads it ("me" read as the person's address), or null
     * @param ownEmail  the person's own address, or null
     */
    static List<Value> of(TaskSpec spec, DoorKinds kinds, String recipient, String ownEmail) {
        DoorKinds k = kinds == null ? DoorKinds.NONE : kinds;
        String kindKey = k.of(DoorKinds.TARGET).map(ValueKind::key).orElse(null);
        Map<String, LinkedHashSet<String>> out = new LinkedHashMap<>();
        if (spec != null && spec.targets() != null) {
            for (TaskTarget t : spec.targets()) {
                target(out, k, kindKey, t != null ? t.value() : null);
            }
        }
        if (spec != null) {
            for (EarlierValue e : spec.earlierTargets()) {
                target(out, k, kindKey, e.value());
            }
        }
        recipient(out, k, recipient, ownEmail);
        if (spec != null) {
            spec.earlierRecipients().forEach(e -> recipient(out, k, e.value(), ownEmail));
        }
        List<Value> list = new ArrayList<>(out.size());
        out.forEach((key, forms) -> list.add(new Value(key, new ArrayList<>(forms))));
        return List.copyOf(list);
    }

    /** Adds who a send goes to, once by their address, unless that is the person themself or the list is full. */
    private static void recipient(Map<String, LinkedHashSet<String>> out, DoorKinds k, String to, String ownEmail) {
        if (to != null && !to.isBlank() && (ownEmail == null || ownEmail.isBlank()
                || !k.same(DoorKinds.RECIPIENT, to, ownEmail)) && out.size() < HandedClaim.MOST) {
            out.computeIfAbsent(recipientKey(to), x -> new LinkedHashSet<>()).add(to.strip());
        }
    }

    /** Adds a value the request is about, once by its key; returns its forms, or null when it has no place. */
    private static LinkedHashSet<String> target(Map<String, LinkedHashSet<String>> out, DoorKinds k, String kindKey,
                                                String raw) {
        String key = raw == null || raw.isBlank() ? null : k.key(DoorKinds.TARGET, raw);
        if (key == null || !out.containsKey(targetKey(key)) && out.size() >= HandedClaim.MOST) {
            return null;
        }
        LinkedHashSet<String> forms = out.computeIfAbsent(targetKey(key), x -> new LinkedHashSet<>());
        forms.add(raw.strip());
        k.read(DoorKinds.TARGET, raw).map(ValueKind.Read::shown).ifPresent(forms::add);
        if (kindKey != null) {
            forms.addAll(k.aliases().namesOf(kindKey, raw.strip()));
            k.read(DoorKinds.TARGET, raw).map(ValueKind.Read::key)
                    .ifPresent(v -> forms.addAll(k.aliases().namesOf(kindKey, v)));
        }
        return forms;
    }

    /** The place in the list of the value with this key, or -1 when the list has none. */
    static int place(List<Value> values, String key) {
        for (int i = 0; i < values.size(); i++) {
            if (values.get(i).key().equals(key)) {
                return i;
            }
        }
        return -1;
    }

    /**
     * The places in the list of the values a step's inputs name (its text, read as the intent checks read text: NFKC,
     * without format characters), or null when the inputs hold too much to read for sure.
     */
    static Set<Integer> named(Map<String, Object> arguments, List<Value> values) {
        Set<Integer> out = new TreeSet<>();
        if (arguments == null || arguments.isEmpty() || values == null || values.isEmpty()) {
            return out;
        }
        List<String> texts = texts(arguments);
        if (texts == null) {
            return null;
        }
        List<List<String>> forms = new ArrayList<>(values.size());
        for (Value v : values) {
            List<String> compared = new ArrayList<>();
            for (String f : v.forms()) {
                String c = compared(f);
                if (!c.isEmpty()) {
                    compared.add(c);
                }
            }
            forms.add(compared);
        }
        for (String raw : texts) {
            String text = compared(raw);
            for (int i = 0; i < values.size(); i++) {
                if (out.contains(i)) {
                    continue;
                }
                for (String f : forms.get(i)) {
                    if (holds(text, f)) {
                        out.add(i);
                        break;
                    }
                }
            }
        }
        return out;
    }

    /** Every text a step's inputs hold, or null when they are too large or too deep to read. */
    private static List<String> texts(Map<String, Object> arguments) {
        List<String> out = new ArrayList<>();
        Deque<Object[]> stack = new ArrayDeque<>();
        stack.push(new Object[]{arguments, 0});
        long chars = 0;
        while (!stack.isEmpty()) {
            Object[] n = stack.pop();
            Object v = n[0];
            int depth = (Integer) n[1];
            if (depth > MOST_DEPTH) {
                return null;
            }
            if (v instanceof Map<?, ?> map) {
                for (Object e : map.values()) {
                    stack.push(new Object[]{e, depth + 1});
                }
            } else if (v instanceof Collection<?> list) {
                for (Object e : list) {
                    stack.push(new Object[]{e, depth + 1});
                }
            } else if (v instanceof Object[] array) {
                for (Object e : array) {
                    stack.push(new Object[]{e, depth + 1});
                }
            } else if (v != null && !(v instanceof Boolean)) {
                String s = v.toString();
                chars += s.length();
                if (chars > MOST_CHARS) {
                    return null;
                }
                out.add(s);
            }
        }
        return out;
    }

    /** A text as values are found in it: NFKC, no format characters, one space for each run, in lower case. */
    private static String compared(String s) {
        return s == null ? "" : ValueAliases.name(TextForms.normalise(s));
    }

    /** Whether a text holds a form as a whole word: no letter, digit or joined word right beside it. */
    static boolean holds(String text, String form) {
        int from = 0;
        while (true) {
            int i = text.indexOf(form, from);
            if (i < 0) {
                return false;
            }
            int end = i + form.length();
            if (edgeBefore(text, i) && edgeAfter(text, end)) {
                return true;
            }
            from = i + 1;
        }
    }

    private static boolean wordChar(int cp) {
        return Character.isLetterOrDigit(cp) || cp == '_' || cp == '@';
    }

    private static boolean edgeBefore(String t, int i) {
        if (i == 0) {
            return true;
        }
        int p = t.charAt(i - 1);
        if (wordChar(p)) {
            return false;
        }
        return !((p == '.' || p == '-') && i >= 2 && wordChar(t.charAt(i - 2)));
    }

    private static boolean edgeAfter(String t, int end) {
        if (end >= t.length()) {
            return true;
        }
        int c = t.charAt(end);
        if (wordChar(c)) {
            return false;
        }
        return !((c == '.' || c == '-') && end + 1 < t.length() && wordChar(t.charAt(end + 1)));
    }
}
