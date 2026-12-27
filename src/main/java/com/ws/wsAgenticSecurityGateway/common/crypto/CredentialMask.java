package com.ws.wsAgenticSecurityGateway.common.crypto;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.databind.node.TextNode;

import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Predicate;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * A set of credential values and the one way to replace them, in text and in JSON, with "[credential removed]".
 *
 * <p>{@link #sentWith} makes the set for one server or agent: the credentials that go to it with a call. What it
 * answers is cleaned of exactly those where the answer arrives, so nothing behind that point (the calling agent, the
 * records, a kept answer, an error's text) can hold them, and no other server's settings can change its answers.
 * {@link KnownSecrets} holds the set of every server's, for records and log lines.
 *
 * <p>A value is found as it is, percent-encoded (an address inside an error) and escaped the way JSON writers do (an
 * error's JSON kept inside a text). Values of fewer than 8 characters are left alone, since they'd hit ordinary words.
 * Held in memory only, never printed, and unchanging, so any thread may use it.
 */
public final class CredentialMask {

    /** What replaces a value. */
    public static final String MARKER = "[credential removed]";

    /** Hides nothing. */
    public static final CredentialMask NONE = new CredentialMask(Set.of());

    private static final int SHORTEST = 8;
    /** A scheme word before the credential itself: "Bearer abc", "Basic abc", "ApiKey abc". */
    private static final Pattern AFTER_SCHEME = Pattern.compile("[A-Za-z][A-Za-z0-9_-]*\\s+(\\S+)");
    /** Characters every address and JSON writer leaves as they are (RFC 3986's unreserved ones). */
    private static final Pattern WRITTEN_ONE_WAY = Pattern.compile("[A-Za-z0-9._~-]+");
    /** Last words of a name that say something about a credential rather than being one: X-Auth-User, auth_type. */
    private static final Set<String> ABOUT_ONE = Set.of("type", "kind", "mode", "method", "scheme", "format", "level",
            "name", "alias", "user", "username", "email", "mail", "role", "roles", "group", "groups", "tenant",
            "account", "org", "organization", "region", "url", "uri", "endpoint", "host", "server", "domain", "issuer",
            "audience", "scope", "scopes", "realm", "policy", "provider", "header", "timeout", "ttl", "expiry",
            "expires", "version");
    /** Words that only look like they hold a secret word. */
    private static final Set<String> LOOKALIKES = Set.of("keyword", "keywords", "keyboard", "keyspace", "author",
            "authors", "authority", "authorities", "tokenizer");
    private static final JsonNodeFactory NODES = JsonNodeFactory.instance;

    /** One value: how it stands, and a pattern for its other spellings when it has any. */
    private record Known(String value, Pattern spelled) {
    }

    private final Set<String> values;
    /** Longest first, so a value inside a longer one doesn't leave the rest of it behind. */
    private final Known[] known;

    private CredentialMask(Collection<String> values) {
        Set<String> kept = new TreeSet<>(Comparator.comparingInt(String::length).reversed()
                .thenComparing(Comparator.naturalOrder()));
        for (String v : values) {
            // A value inside the marker itself would mangle every marker already written.
            if (v != null && v.length() >= SHORTEST && !MARKER.contains(v)) {
                kept.add(v);
            }
        }
        this.values = kept;
        this.known = kept.stream()
                .map(v -> new Known(v, WRITTEN_ONE_WAY.matcher(v).matches() ? null : spellingsOf(v)))
                .toArray(Known[]::new);
    }

    /** The set of these values. */
    static CredentialMask of(Collection<String> values) {
        return values.isEmpty() ? NONE : new CredentialMask(values);
    }

    /**
     * The credentials that go to a server or an agent with a call: those in its address (a query value under a
     * credential's name, a password before the host) and in the headers. Either may be null.
     */
    public static CredentialMask sentWith(String url, Map<String, String> headers) {
        return of(valuesIn(url, headers, CredentialMask::namesACredential));
    }

    /** This set and the other one together. */
    public CredentialMask and(CredentialMask other) {
        List<String> both = new ArrayList<>(values);
        both.addAll(other.values);
        return of(both);
    }

    /** Whether there's nothing to replace (a quick way out for callers with a lot to check). */
    public boolean isEmpty() {
        return known.length == 0;
    }

    /**
     * Whether what stands under this name is the credential itself. Narrower than {@link KnownSecrets#isSecretName},
     * which also takes a name that only mentions one (auth_type, X-Auth-User, keywords): encrypting or masking such a
     * value in a record costs nothing, but taking it out of an answer would change ordinary words an agent needs.
     */
    static boolean namesACredential(String name) {
        if (!KnownSecrets.isSecretName(name)) {
            return false;
        }
        List<String> words = new ArrayList<>(List.of(name.replaceAll("([a-z0-9])([A-Z])", "$1 $2")
                .toLowerCase(Locale.ROOT).split("[^a-z0-9]+")));
        words.removeIf(String::isEmpty);
        if (words.isEmpty() || ABOUT_ONE.contains(words.get(words.size() - 1))) {
            return false;
        }
        words.removeIf(LOOKALIKES::contains);
        return KnownSecrets.isSecretName(String.join("-", words));
    }

    /**
     * The values in an address and in headers that stand under a name {@code holdsOne} takes; a header's value also
     * without its scheme word. Never throws, whatever the input.
     */
    static List<String> valuesIn(String url, Map<String, String> headers, Predicate<String> holdsOne) {
        List<String> found = new ArrayList<>();
        if (url != null) {
            fromAddress(url.trim(), holdsOne, found);
        }
        if (headers != null) {
            headers.forEach((name, value) -> {
                if (value != null && holdsOne.test(name)) {
                    found.add(value);
                    Matcher scheme = AFTER_SCHEME.matcher(value.trim());
                    if (scheme.matches()) {
                        found.add(scheme.group(1));
                    }
                }
            });
        }
        return found;
    }

    /**
     * Takes the address apart by its own marks. {@link java.net.URI} refuses addresses that are used all the same (a
     * "|" in a key, say), and then the credential in one would go unnoticed.
     */
    private static void fromAddress(String address, Predicate<String> holdsOne, List<String> found) {
        String whole = address.split("#", 2)[0];
        String[] parts = whole.split("\\?", 2);
        int host = parts[0].indexOf("://");
        if (host >= 0) {
            String authority = parts[0].substring(host + 3).split("/", 2)[0];
            int at = authority.lastIndexOf('@');
            int colon = authority.indexOf(':');
            if (colon >= 0 && colon < at) {
                found.add(decode(authority.substring(colon + 1, at)));
            }
        }
        if (parts.length > 1) {
            for (String pair : parts[1].split("&")) {
                int eq = pair.indexOf('=');
                if (eq > 0 && holdsOne.test(decode(pair.substring(0, eq)))) {
                    found.add(decode(pair.substring(eq + 1)));
                }
            }
        }
    }

    private static String decode(String text) {
        try {
            return URLDecoder.decode(text, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return text;
        }
    }

    /** The value with every character that addresses or JSON may write another way matched in each of those ways. */
    private static Pattern spellingsOf(String value) {
        StringBuilder p = new StringBuilder();
        value.codePoints().forEach(point -> {
            String c = Character.toString(point);
            if (WRITTEN_ONE_WAY.matcher(c).matches()) {
                p.append(Pattern.quote(c));
                return;
            }
            StringBuilder unicode = new StringBuilder();
            c.chars().forEach(unit -> unicode.append(String.format("\\u%04x", unit)));
            p.append("(?:(?i:").append(Pattern.quote(URLEncoder.encode(c, StandardCharsets.UTF_8)))
                    .append(point == ' ' ? "|%20" : "")
                    .append('|').append(Pattern.quote(unicode.toString()))
                    .append(")|\\\\").append(Pattern.quote(c))
                    .append('|').append(Pattern.quote(c)).append(')');
        });
        return Pattern.compile(p.toString());
    }

    /** The text with every value replaced by the marker; the same instance when it holds none. */
    public String mask(String text) {
        if (text == null || known.length == 0 || text.length() < SHORTEST) {
            return text;
        }
        String out = text;
        for (Known k : known) {
            if (k.spelled() != null) {
                out = k.spelled().matcher(out).replaceAll(MARKER);
            } else if (out.contains(k.value())) {
                out = out.replace(k.value(), MARKER);
            }
        }
        return out.equals(text) ? text : out;
    }

    /**
     * The tree with every value replaced in string values and member names, and a number that is one (a key made of
     * digits); the same instance when it holds none.
     */
    public JsonNode maskTree(JsonNode node) {
        if (node == null || known.length == 0) {
            return node;
        }
        if (node.isTextual()) {
            String masked = mask(node.textValue());
            return masked == node.textValue() ? node : TextNode.valueOf(masked);
        }
        if (node.isNumber()) {
            return values.contains(node.asText()) ? TextNode.valueOf(MARKER) : node;
        }
        if (node.isArray()) {
            ArrayNode copy = null;
            for (int i = 0; i < node.size(); i++) {
                JsonNode child = node.get(i);
                JsonNode masked = maskTree(child);
                if (masked != child && copy == null) {
                    copy = NODES.arrayNode();
                    for (int j = 0; j < i; j++) {
                        copy.add(node.get(j));
                    }
                }
                if (copy != null) {
                    copy.add(masked);
                }
            }
            return copy != null ? copy : node;
        }
        if (node.isObject()) {
            boolean changed = false;
            ObjectNode copy = NODES.objectNode();
            for (Iterator<Map.Entry<String, JsonNode>> it = node.fields(); it.hasNext(); ) {
                Map.Entry<String, JsonNode> member = it.next();
                String name = mask(member.getKey());
                JsonNode value = maskTree(member.getValue());
                changed |= name != member.getKey() || value != member.getValue();
                copy.set(name, value);
            }
            return changed ? copy : node;
        }
        return node;
    }

    /** How many values it hides, never which. */
    @Override
    public String toString() {
        return "CredentialMask[" + known.length + " value(s)]";
    }
}
