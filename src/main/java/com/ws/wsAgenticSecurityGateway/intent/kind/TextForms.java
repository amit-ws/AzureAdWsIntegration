package com.ws.wsAgenticSecurityGateway.intent.kind;

import java.text.Normalizer;
import java.util.Map;

/**
 * How the intent checks read text an agent or a tool wrote (M1; shared since build order step 63): NFKC, without format
 * characters, then with percent escapes and character references decoded leniently, so a value written as
 * {@code bob%40example.com}, {@code bob&#64;example.com} or with zero-width spaces inside it reads as itself. Used by the
 * scan of an unreviewed tool's inputs and by the scan of a handover's message. Plain code: no Spring, no state.
 */
public final class TextForms {

    private TextForms() {
    }

    // ── Normalising and decoding ─────────────────────────────────────────────────────────────────────────

    /** NFKC, then without format characters (zero-width spaces and joiners, soft hyphens, direction marks). */
    public static String normalise(String s) {
        String n = Normalizer.normalize(s, Normalizer.Form.NFKC);
        StringBuilder out = null;
        for (int i = 0; i < n.length(); ) {
            int cp = n.codePointAt(i);
            int len = Character.charCount(cp);
            if (Character.getType(cp) == Character.FORMAT) {
                if (out == null) {
                    out = new StringBuilder(n.length());
                    out.append(n, 0, i);
                }
            } else if (out != null) {
                out.appendCodePoint(cp);
            }
            i += len;
        }
        return out == null ? n : out.toString();
    }

    /**
     * One lenient pass: percent escapes (as UTF-8, a byte that isn't part of a valid character kept as its escape),
     * numeric character references ({@code &#64;}, {@code &#x40;}, the semicolon optional) and the named references
     * for the characters these shapes look for. Anything that isn't a valid escape is kept as it is.
     */
    public static String decode(String s) {
        if (s.indexOf('%') < 0 && s.indexOf('&') < 0) {
            return s;
        }
        StringBuilder out = new StringBuilder(s.length());
        int i = 0;
        while (i < s.length()) {
            char c = s.charAt(i);
            if (c == '%' && hexByte(s, i) >= 0) {
                i = percentRun(s, i, out);
            } else if (c == '&') {
                i = reference(s, i, out);
            } else {
                out.append(c);
                i++;
            }
        }
        return out.toString();
    }

    private static int hexByte(String s, int i) {
        if (i < 0 || i + 2 >= s.length() || s.charAt(i) != '%') {
            return -1;
        }
        int hi = Character.digit(s.charAt(i + 1), 16);
        int lo = Character.digit(s.charAt(i + 2), 16);
        return hi < 0 || lo < 0 ? -1 : hi * 16 + lo;
    }

    /** Decodes a run of %XX escapes as UTF-8 (overlong forms read too), keeping the escape of any invalid byte. */
    private static int percentRun(String s, int start, StringBuilder out) {
        int count = 0;
        for (int j = start; hexByte(s, j) >= 0; j += 3) {
            count++;
        }
        int[] bytes = new int[count];
        for (int k = 0; k < count; k++) {
            bytes[k] = hexByte(s, start + 3 * k);
        }
        int k = 0;
        while (k < count) {
            int b = bytes[k];
            int need;
            int cp;
            if (b < 0x80) {
                need = 0;
                cp = b;
            } else if (b >= 0xC0 && b < 0xE0) {
                need = 1;
                cp = b & 0x1F;
            } else if (b >= 0xE0 && b < 0xF0) {
                need = 2;
                cp = b & 0x0F;
            } else if (b >= 0xF0 && b < 0xF8) {
                need = 3;
                cp = b & 0x07;
            } else {
                need = -1;
                cp = -1;
            }
            boolean ok = need >= 0 && k + need < count;
            for (int m = 1; ok && m <= need; m++) {
                int cb = bytes[k + m];
                if ((cb & 0xC0) != 0x80) {
                    ok = false;
                } else {
                    cp = (cp << 6) | (cb & 0x3F);
                }
            }
            if (ok && Character.isValidCodePoint(cp) && !(cp >= 0xD800 && cp <= 0xDFFF)) {
                out.appendCodePoint(cp);
                k += need + 1;
            } else {
                out.append(s, start + 3 * k, start + 3 * k + 3); // not a valid character: kept as written
                k++;
            }
        }
        return start + 3 * count;
    }

    private static final Map<String, String> NAMED = Map.ofEntries(
            Map.entry("commat", "@"), Map.entry("period", "."), Map.entry("sol", "/"), Map.entry("colon", ":"),
            Map.entry("plus", "+"), Map.entry("dollar", "$"), Map.entry("amp", "&"), Map.entry("lpar", "("),
            Map.entry("rpar", ")"), Map.entry("num", "#"), Map.entry("percnt", "%"), Map.entry("hyphen", "-"),
            Map.entry("nbsp", " "));

    /** A character reference at {@code i} decoded into {@code out}; returns where to go on. */
    private static int reference(String s, int i, StringBuilder out) {
        int n = s.length();
        if (i + 2 < n && s.charAt(i + 1) == '#') {
            boolean hex = s.charAt(i + 2) == 'x' || s.charAt(i + 2) == 'X';
            int j = hex ? i + 3 : i + 2;
            int digitsStart = j;
            int max = hex ? 6 : 7;
            while (j < n && j - digitsStart < max && Character.digit(s.charAt(j), hex ? 16 : 10) >= 0) {
                j++;
            }
            if (j > digitsStart) {
                int cp = Integer.parseInt(s.substring(digitsStart, j), hex ? 16 : 10);
                if (cp > 0 && Character.isValidCodePoint(cp) && !(cp >= 0xD800 && cp <= 0xDFFF)) {
                    out.appendCodePoint(cp);
                    return j < n && s.charAt(j) == ';' ? j + 1 : j;
                }
            }
        } else {
            int semi = s.indexOf(';', i + 1);
            if (semi > i + 1 && semi - i <= 8) {
                String value = NAMED.get(s.substring(i + 1, semi));
                if (value != null) {
                    out.append(value);
                    return semi + 1;
                }
            }
        }
        out.append('&');
        return i + 1;
    }
}
