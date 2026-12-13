package com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin;

import com.fasterxml.jackson.databind.JsonNode;

import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Map;

/**
 * The JSON Canonicalization Scheme of RFC 8785 (JCS): the one standard form every capability pin is computed from, so
 * the same declaration gives the same bytes on any machine, in any language that implements the RFC.
 *
 * <ul>
 *   <li><b>Objects:</b> members sorted by their names' UTF-16 code units ({@link String#compareTo}), no whitespace.</li>
 *   <li><b>Strings:</b> {@code "} and {@code \} escaped; U+0008, U+0009, U+000A, U+000C and U+000D as {@code \b \t \n
 *       \f \r}; the other controls below U+0020 as {@code \}{@code u00xx} in lowercase hex; everything else as raw UTF-8,
 *       '/', U+007F and U+2028/2029 included. A lone surrogate can't be written, so it throws.</li>
 *   <li><b>Numbers:</b> every number is read as an IEEE double (integers past 2^53 round, as I-JSON does) and written
 *       as ECMAScript's Number::toString writes it. NaN and the infinities can't be written, so they throw; both zeros
 *       are written "0".</li>
 * </ul>
 *
 * <p>Arrays keep their sequence. A throw names the problem, never the value, so a caller can skip one item and carry on.
 */
public final class Rfc8785 {

    /** The first runtime whose {@link Double#toString} gives the shortest digits that read back as the same double. */
    private static final int FIRST_SHORTEST_RUNTIME = 19;

    private Rfc8785() {
    }

    /** The standard form's bytes (UTF-8). */
    public static byte[] bytes(JsonNode node) {
        return text(node).getBytes(StandardCharsets.UTF_8);
    }

    /** The standard form as text. */
    public static String text(JsonNode node) {
        if (Runtime.version().feature() < FIRST_SHORTEST_RUNTIME) {
            throw new IllegalStateException("This runtime can't produce the standard form");
        }
        StringBuilder out = new StringBuilder();
        write(node, out);
        return out.toString();
    }

    private static void write(JsonNode node, StringBuilder out) {
        if (node == null || node.isNull() || node.isMissingNode()) {
            out.append("null");
        } else if (node.isBoolean()) {
            out.append(node.booleanValue() ? "true" : "false");
        } else if (node.isNumber()) {
            out.append(number(asDouble(node)));
        } else if (node.isTextual()) {
            string(node.textValue(), out);
        } else if (node.isArray()) {
            out.append('[');
            for (int i = 0; i < node.size(); i++) {
                if (i > 0) {
                    out.append(',');
                }
                write(node.get(i), out);
            }
            out.append(']');
        } else if (node.isObject()) {
            List<Map.Entry<String, JsonNode>> members = new ArrayList<>();
            for (Iterator<Map.Entry<String, JsonNode>> it = node.fields(); it.hasNext(); ) {
                members.add(it.next());
            }
            members.sort(Map.Entry.comparingByKey());
            out.append('{');
            boolean first = true;
            for (Map.Entry<String, JsonNode> member : members) {
                if (!first) {
                    out.append(',');
                }
                first = false;
                string(member.getKey(), out);
                out.append(':');
                write(member.getValue(), out);
            }
            out.append('}');
        } else {
            // Binary and embedded objects never come from parsed JSON; a projection that built one is a bug.
            throw new IllegalArgumentException("A value of this kind has no standard JSON form");
        }
    }

    private static double asDouble(JsonNode node) {
        if (node.isBigInteger()) {
            return node.bigIntegerValue().doubleValue();
        }
        if (node.isBigDecimal()) {
            return node.decimalValue().doubleValue();
        }
        return node.doubleValue();
    }

    /** ECMAScript Number::toString (ECMA-262 §6.1.6.1.20) for a finite double. */
    static String number(double value) {
        if (Double.isNaN(value) || Double.isInfinite(value)) {
            throw new IllegalArgumentException("A number that isn't finite has no standard JSON form");
        }
        if (value == 0) {
            return "0";
        }
        Shortest s = shortest(Math.abs(value));
        String digits = s.digits;
        int k = digits.length();
        int n = s.exponent;
        StringBuilder out = new StringBuilder();
        if (value < 0) {
            out.append('-');
        }
        if (k <= n && n <= 21) {
            out.append(digits).append("0".repeat(n - k));
        } else if (0 < n && n <= 21) {
            out.append(digits, 0, n).append('.').append(digits, n, k);
        } else if (-6 < n && n <= 0) {
            out.append("0.").append("0".repeat(-n)).append(digits);
        } else {
            out.append(digits.charAt(0));
            if (k > 1) {
                out.append('.').append(digits, 1, k);
            }
            int e = n - 1;
            out.append('e').append(e < 0 ? '-' : '+').append(Math.abs(e));
        }
        return out.toString();
    }

    /** The digits d1..dk and the exponent n, with value = 0.d1..dk × 10^n, k as small as possible. */
    private record Shortest(String digits, int exponent) {
    }

    private static Shortest shortest(double positive) {
        Shortest java = fromJava(Double.toString(positive));
        if (java.digits.length() != 2) {
            return java;
        }
        // Java may pick a two-digit form where a one-digit one also reads back (Double.MIN_VALUE prints 4.9E-324).
        // ECMAScript wants the fewest digits, so try the one-digit neighbours and keep the closest that reads back.
        int first = java.digits.charAt(0) - '0';
        Shortest best = null;
        BigDecimal exact = new BigDecimal(positive);
        BigDecimal bestGap = null;
        for (int d = first; d <= first + 1; d++) {
            Shortest candidate = d == 10 ? new Shortest("1", java.exponent + 1) : new Shortest(String.valueOf(d), java.exponent);
            BigDecimal decimal = new BigDecimal(candidate.digits).scaleByPowerOfTen(candidate.exponent - 1);
            if (decimal.doubleValue() != positive) {
                continue;
            }
            BigDecimal gap = decimal.subtract(exact).abs();
            if (bestGap == null || gap.compareTo(bestGap) < 0) {
                best = candidate;
                bestGap = gap;
            }
        }
        return best != null ? best : java;
    }

    /** Reads Java's form ("123.45", "0.00123", "1.2345E-7") as significant digits and a decimal exponent. */
    private static Shortest fromJava(String text) {
        int e = text.indexOf('E');
        String mantissa = e < 0 ? text : text.substring(0, e);
        int power = e < 0 ? 0 : Integer.parseInt(text.substring(e + 1));
        int point = mantissa.indexOf('.');
        String whole = point < 0 ? mantissa : mantissa.substring(0, point);
        String fraction = point < 0 ? "" : mantissa.substring(point + 1);
        String all = whole + fraction;
        int lead = 0;
        while (lead < all.length() - 1 && all.charAt(lead) == '0') {
            lead++;
        }
        int end = all.length();
        while (end > lead + 1 && all.charAt(end - 1) == '0') {
            end--;
        }
        String digits = all.substring(lead, end);
        // The decimal point sits after `whole`; every leading zero dropped moves it one place left.
        int exponent = whole.length() - lead + power;
        return new Shortest(digits, exponent);
    }

    private static void string(String text, StringBuilder out) {
        out.append('"');
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (Character.isHighSurrogate(c)) {
                if (i + 1 >= text.length() || !Character.isLowSurrogate(text.charAt(i + 1))) {
                    throw new IllegalArgumentException("Text with a lone surrogate has no standard JSON form");
                }
                out.append(c).append(text.charAt(++i));
                continue;
            }
            if (Character.isLowSurrogate(c)) {
                throw new IllegalArgumentException("Text with a lone surrogate has no standard JSON form");
            }
            switch (c) {
                case '"' -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                case '\b' -> out.append("\\b");
                case '\t' -> out.append("\\t");
                case '\n' -> out.append("\\n");
                case '\f' -> out.append("\\f");
                case '\r' -> out.append("\\r");
                default -> {
                    if (c < 0x20) {
                        out.append(String.format("\\u%04x", (int) c));
                    } else {
                        out.append(c);
                    }
                }
            }
        }
        out.append('"');
    }
}
