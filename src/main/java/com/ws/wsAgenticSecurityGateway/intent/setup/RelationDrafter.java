package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.fasterxml.jackson.databind.JsonNode;
import com.ws.wsAgenticSecurityGateway.intent.kind.ValueKind;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Build order step 96 (M17): drafts how record numbers link across tools, from the answer shapes tools declare. Each
 * field of a shape the gateway can check is read for the kind of value it carries, by its declared format (an email
 * address, a date) or by its name ("order_id" carries an order number), and the kinds come only from the config packs
 * in force; a field no kind fits, or more than one fits, carries none. The draft is worked out on every read from the
 * shapes the gateway keeps for each tool's current version, so a shape that changes drafts again; nothing here keeps
 * state or reads settings.
 *
 * <p>Every field counts as written by the customer, who can put anything in it, until two admins mark it written by the
 * system (see {@link FieldMarks}). A drafted relation only says where a kind of value comes from and which tools take
 * it; it never lets a step through by itself.
 */
public final class RelationDrafter {

    /** How deep fields are listed: objects and lists inside objects and lists, four levels at most. */
    static final int DEPTH_MOST = 4;
    /** How many fields of one tool's answer are listed. */
    static final int FIELDS_MOST = 50;
    /** The longest field name listed. */
    static final int NAME_MOST = 64;

    /** Words that only say a field is a reference, dropped from the end of its name ("order_id" is about an order). */
    private static final Set<String> REFERENCE_WORDS = Set.of("id", "ids", "number", "numbers", "num", "no", "code",
            "codes", "ref", "refs", "reference", "references", "key", "keys");

    /** A field matched by its declared format. */
    public static final String BY_FORMAT = "format";
    /** A field matched by its name. */
    public static final String BY_NAME = "name";

    private RelationDrafter() {
    }

    /**
     * One field of an answer shape.
     *
     * @param path   its place in the answer: names joined by dots, with [] for each list it is inside
     * @param name   its own name, the last one in the path
     * @param type   its declared type (string, integer, number, boolean)
     * @param format its declared format, or null
     */
    public record Field(String path, String name, String type, String format) {
    }

    /** The fields of a shape, in the order the shape keeps them, and how many more there were past the limit. */
    public record Fields(List<Field> fields, int more) {
    }

    /** The kind of value a field carries, and what it was matched by ({@link #BY_FORMAT} or {@link #BY_NAME}). */
    public record Match(ValueKind kind, String basis) {
    }

    /**
     * The fields of an answer shape the gateway can check: its plain values, in objects and lists down to
     * {@link #DEPTH_MOST} levels. A part behind a reference or a choice of shapes, a name that isn't plain, and an open
     * object with no named fields list nothing. Null for a shape the gateway can't check.
     */
    public static Fields fields(JsonNode schema) {
        if (schema == null || SchemaGuard.refusal(schema) != null) {
            return null;
        }
        List<Field> out = new ArrayList<>();
        int[] more = {0};
        walk(schema, "", null, 0, out, more);
        return new Fields(List.copyOf(out), more[0]);
    }

    private static void walk(JsonNode node, String path, String name, int depth, List<Field> out, int[] more) {
        if (node == null || !node.isObject() || node.has("$ref")) {
            return;
        }
        String type = typeOf(node);
        if ("object".equals(type) || (type == null && node.has("properties"))) {
            JsonNode props = node.get("properties");
            if (props == null || !props.isObject() || depth >= DEPTH_MOST) {
                return;
            }
            Iterator<Map.Entry<String, JsonNode>> it = props.fields();
            while (it.hasNext()) {
                Map.Entry<String, JsonNode> e = it.next();
                if (plainName(e.getKey())) {
                    walk(e.getValue(), path.isEmpty() ? e.getKey() : path + "." + e.getKey(), e.getKey(), depth + 1,
                            out, more);
                }
            }
            return;
        }
        if ("array".equals(type)) {
            if (depth >= DEPTH_MOST || path.isEmpty()) {
                return;
            }
            walk(node.get("items"), path + "[]", name, depth + 1, out, more);
            return;
        }
        if (name == null || !("string".equals(type) || "integer".equals(type) || "number".equals(type)
                || "boolean".equals(type))) {
            return;
        }
        if (out.size() >= FIELDS_MOST) {
            more[0]++;
            return;
        }
        JsonNode f = node.get("format");
        out.add(new Field(path, name, type, f != null && f.isTextual() ? f.asText().strip() : null));
    }

    /** The shape's declared type: the one named, or the one besides null in a list of two. */
    private static String typeOf(JsonNode node) {
        JsonNode t = node.get("type");
        if (t == null) {
            return null;
        }
        if (t.isTextual()) {
            return t.asText();
        }
        if (t.isArray()) {
            String only = null;
            for (JsonNode x : t) {
                if (!x.isTextual()) {
                    return null;
                }
                if (!"null".equals(x.asText())) {
                    if (only != null) {
                        return null;
                    }
                    only = x.asText();
                }
            }
            return only;
        }
        return null;
    }

    /** A name a path can carry plainly: no dots, brackets, spaces or control characters, and not too long. */
    static boolean plainName(String name) {
        return name != null && !name.isEmpty() && name.length() <= NAME_MOST
                && name.chars().allMatch(c -> Character.isLetterOrDigit(c) || c == '_' || c == '-');
    }

    /**
     * The kind of value a field carries, or null when none fits or more than one does. A declared format decides
     * first: an email address or a date matches the one kind of that format; then the name, whose words must end with
     * a kind's name or key, or one of the types it tells its values apart by ("customerOrderId" ends with "order"), for
     * a kind whose values the field's type can hold.
     */
    public static Match match(Field field, Collection<ValueKind> kinds) {
        if (field == null || kinds == null || kinds.isEmpty()) {
            return null;
        }
        ValueKind.Format format = formatOf(field.format());
        if (format != null) {
            List<ValueKind> same = kinds.stream().filter(k -> k.format() == format && fits(field.type(), k))
                    .toList();
            if (same.size() == 1) {
                return new Match(same.get(0), BY_FORMAT);
            }
            if (same.size() > 1) {
                List<ValueKind> named = same.stream().filter(k -> named(field.name(), k)).toList();
                return named.size() == 1 ? new Match(named.get(0), BY_FORMAT) : null;
            }
        }
        List<ValueKind> named = kinds.stream().filter(k -> fits(field.type(), k) && named(field.name(), k)).toList();
        return named.size() == 1 ? new Match(named.get(0), BY_NAME) : null;
    }

    /** The kind format a declared format stands for, or null. */
    private static ValueKind.Format formatOf(String format) {
        if (format == null) {
            return null;
        }
        return switch (format.toLowerCase(Locale.ROOT)) {
            case "email", "idn-email" -> ValueKind.Format.EMAIL;
            case "date" -> ValueKind.Format.DATE;
            case "date-time" -> ValueKind.Format.DATE_TIME;
            case "time" -> ValueKind.Format.TIME;
            default -> null;
        };
    }

    /** Whether a field of this type can hold the kind's values as the kind writes them. */
    static boolean fits(String type, ValueKind k) {
        if (type == null || k == null || k.format() == null) {
            return false;
        }
        return switch (k.format()) {
            case CODE -> "string".equals(type) || "integer".equals(type);
            case NUMBER -> "number".equals(type) || "integer".equals(type);
            case INTEGER -> "integer".equals(type);
            case MONEY -> "integer".equals(type) || "number".equals(type) || "string".equals(type);
            case EMAIL, CHOICE, DATE, TIME, DATE_TIME -> "string".equals(type);
        };
    }

    /**
     * Whether the field's name, less any words that only say it is a reference, ends with the kind's name or key, or
     * with one of its types (build order step 113: a support record is an order, a payment or a ticket).
     */
    static boolean named(String name, ValueKind k) {
        List<String> words = meaningful(words(name));
        if (words.isEmpty()) {
            return false;
        }
        // the kind's own name as its pack titles it (never the stand-in a kind with no title has), or its key
        return endsWith(words, meaningful(words(ValueKind.oneOfTitle(k.title()))))
                || endsWith(words, meaningful(words(k.key())))
                || k.types().keySet().stream().anyMatch(type -> endsWith(words, meaningful(words(type))));
    }

    private static boolean endsWith(List<String> words, List<String> tail) {
        if (tail.isEmpty() || tail.size() > words.size()) {
            return false;
        }
        return words.subList(words.size() - tail.size(), words.size()).equals(tail);
    }

    /** The words without those at the end that only say it is a reference. */
    private static List<String> meaningful(List<String> words) {
        int end = words.size();
        while (end > 0 && REFERENCE_WORDS.contains(words.get(end - 1))) {
            end--;
        }
        return words.subList(0, end);
    }

    /** A name's words, lower case: split at spaces, underscores, dashes, dots and where a capital starts a word. */
    static List<String> words(String name) {
        List<String> out = new ArrayList<>();
        if (name == null) {
            return out;
        }
        StringBuilder w = new StringBuilder();
        char prev = 0;
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            boolean split = !Character.isLetterOrDigit(c);
            boolean capitalStarts = Character.isUpperCase(c) && (Character.isLowerCase(prev)
                    || (Character.isUpperCase(prev) && i + 1 < name.length()
                    && Character.isLowerCase(name.charAt(i + 1))));
            if ((split || capitalStarts) && !w.isEmpty()) {
                out.add(w.toString().toLowerCase(Locale.ROOT));
                w.setLength(0);
            }
            if (!split) {
                w.append(c);
            }
            prev = c;
        }
        if (!w.isEmpty()) {
            out.add(w.toString().toLowerCase(Locale.ROOT));
        }
        return out;
    }
}
