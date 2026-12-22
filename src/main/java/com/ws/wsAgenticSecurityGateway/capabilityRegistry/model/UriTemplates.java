package com.ws.wsAgenticSecurityGateway.capabilityRegistry.model;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Resource address templates (RFC 6570), as MCP servers publish them ("flights://{flight_number}/status"), read the
 * way the gateway checks them (build order step 85).
 *
 * <p><b>Which templates the gateway reads.</b> Literal text and simple expressions only ({name}, RFC 6570 level 1),
 * each variable once. A simple expression expands to unreserved characters and percent-encoded bytes, so a value read
 * out of an address is exactly that and is percent-decoded as UTF-8: "flights://AI%20202/status" gives "AI 202". A
 * template with any other form (an operator such as {+path} or {?q}, a list, a modifier, a variable named twice, an
 * unbalanced brace) can still be published, but the gateway can't tell its parts apart, so an address is never read
 * through it.
 *
 * <p>A URI never holds a raw brace (RFC 3986), so an address with one is a template, never a plain resource.
 */
public final class UriTemplates {

    /** One simple expression: a name of letters, digits and underscores, in parts joined by dots (RFC 6570 2.3). */
    private static final Pattern NAME = Pattern.compile("[A-Za-z0-9_]+(?:\\.[A-Za-z0-9_]+)*");
    /** What a simple expression expands to: unreserved characters and percent-encoded bytes, at least one. */
    private static final String VALUE = "((?:[A-Za-z0-9\\-._~]|%[0-9A-Fa-f]{2})+)";
    /** Why an address that fits more than one published template isn't read, as the agent is told. */
    public static final String FITS_SEVERAL = "This address fits more than one published address template, so the "
            + "gateway can't tell which one it is for, and it was not read.";
    /** Why an address that fits only templates whose parts the gateway can't read isn't read. */
    public static final String UNREADABLE = "The gateway can't read the parts of this address, so it was not read.";

    /** The longest template the gateway reads; a longer one can't be read through. */
    static final int MAX_LENGTH = 2048;

    private UriTemplates() {
    }

    /** Whether this is a template rather than a plain address. */
    public static boolean isTemplate(String address) {
        return address != null && (address.indexOf('{') >= 0 || address.indexOf('}') >= 0);
    }

    /**
     * The template as the gateway reads it; empty for a template of a form the gateway can't tell the parts of, and
     * for a plain address.
     */
    public static Optional<Template> parse(String template) {
        if (template == null || template.isEmpty() || template.length() > MAX_LENGTH || !isTemplate(template)) {
            return Optional.empty();
        }
        StringBuilder regex = new StringBuilder("^");
        List<String> names = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();
        int i = 0;
        while (i < template.length()) {
            int open = template.indexOf('{', i);
            int strayClose = template.indexOf('}', i);
            if (strayClose >= 0 && (open < 0 || strayClose < open)) {
                return Optional.empty(); // a closing brace with no opening one
            }
            if (open < 0) {
                regex.append(Pattern.quote(template.substring(i)));
                break;
            }
            if (open > i) {
                regex.append(Pattern.quote(template.substring(i, open)));
            }
            int close = template.indexOf('}', open + 1);
            if (close < 0) {
                return Optional.empty(); // an opening brace that never closes
            }
            String name = template.substring(open + 1, close);
            if (!NAME.matcher(name).matches() || !seen.add(name)) {
                return Optional.empty(); // an operator, a list, a modifier, or a name used twice
            }
            names.add(name);
            regex.append(VALUE);
            i = close + 1;
        }
        regex.append('$');
        return Optional.of(new Template(template, List.copyOf(names), Pattern.compile(regex.toString())));
    }

    /** The variables of a template the gateway reads, in their order; empty for any other address. */
    public static List<String> variables(String template) {
        return parse(template).map(Template::variables).orElse(List.of());
    }

    /**
     * Whether an address fits this template the loose way the MCP library matches a read to its template (each
     * expression standing for one or more characters other than a slash), whatever its form. The gateway uses it only
     * to tell an address that fits a template it can't read apart from one that fits none.
     */
    public static boolean looseFit(String template, String address) {
        if (template == null || address == null || template.length() > MAX_LENGTH) {
            return false;
        }
        StringBuilder regex = new StringBuilder("^");
        Matcher m = Pattern.compile("\\{[^}]*\\}").matcher(template);
        int last = 0;
        while (m.find()) {
            regex.append(Pattern.quote(template.substring(last, m.start()))).append("[^/]+");
            last = m.end();
        }
        regex.append(Pattern.quote(template.substring(last))).append('$');
        return Pattern.compile(regex.toString()).matcher(address).matches();
    }

    /**
     * A template the gateway reads.
     *
     * @param template  as the server published it
     * @param variables its variables, in their order
     */
    public record Template(String template, List<String> variables, Pattern pattern) {

        /**
         * The value each variable has in this address, percent-decoded, in the template's order; empty when the
         * address doesn't fit the template, or a value isn't UTF-8 once decoded or holds a control character (no
         * name, symbol or number has one, and the gateway's records can't keep some of them).
         */
        public Optional<Map<String, String>> match(String address) {
            if (address == null || address.length() > MAX_LENGTH * 4) {
                return Optional.empty();
            }
            Matcher m = pattern.matcher(address);
            if (!m.matches()) {
                return Optional.empty();
            }
            Map<String, String> values = new LinkedHashMap<>();
            for (int g = 0; g < variables.size(); g++) {
                Optional<String> value = decode(m.group(g + 1));
                if (value.isEmpty() || value.get().chars().anyMatch(Character::isISOControl)) {
                    return Optional.empty();
                }
                values.put(variables.get(g), value.get());
            }
            return Optional.of(Collections.unmodifiableMap(values));
        }
    }

    /** Percent-decoding as UTF-8, strictly: a byte sequence that isn't UTF-8 gives nothing. */
    static Optional<String> decode(String s) {
        if (s.indexOf('%') < 0) {
            return Optional.of(s);
        }
        ByteArrayOutputStream bytes = new ByteArrayOutputStream(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '%') {
                if (i + 2 >= s.length()) {
                    return Optional.empty();
                }
                int hi = Character.digit(s.charAt(i + 1), 16);
                int lo = Character.digit(s.charAt(i + 2), 16);
                if (hi < 0 || lo < 0) {
                    return Optional.empty();
                }
                bytes.write((hi << 4) | lo);
                i += 2;
            } else {
                bytes.write(c); // only unreserved ASCII reaches here
            }
        }
        try {
            return Optional.of(StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes.toByteArray())).toString());
        } catch (CharacterCodingException e) {
            return Optional.empty();
        }
    }
}
