package com.ws.wsAgenticSecurityGateway.common.crypto;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.databind.node.TextNode;

import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * The plaintext credential values of the tool servers the gateway talks to, held in memory only, so records and log
 * lines can show "[credential removed]" where one would have appeared (as CI systems do with known secrets in job logs).
 *
 * <ul>
 *   <li><b>Learned</b> at the start of every connect and Test Connection, from the runtime configuration: query values
 *       and header values under secret names (and the token after a Bearer, Basic or Token scheme word), a userinfo
 *       password, and top-level server_config strings under secret names. Only values of 8 characters or more, since
 *       shorter ones would hit ordinary words.</li>
 *   <li><b>Kept</b> until restart, a deleted server's too, since late records can still carry them.</li>
 *   <li><b>Applied</b> to records and log lines only, never to what agents and the console receive.</li>
 * </ul>
 *
 * <p>Static and process-wide: Logback builds its converters outside Spring, so the values must be reachable without it.
 */
public final class KnownSecrets {

    /** What replaces a known value. */
    public static final String MARKER = "[credential removed]";

    private static final int SHORTEST = 8;
    private static final Set<String> SECRET_NAME_WORDS = Set.of(
            "auth", "authorization", "token", "secret", "key", "password",
            "bearer", "credential", "api-key", "apikey", "cookie", "session");
    private static final List<String> SCHEME_WORDS = List.of("bearer ", "basic ", "token ");
    private static final JsonNodeFactory NODES = JsonNodeFactory.instance;

    private static final Set<String> VALUES = ConcurrentHashMap.newKeySet();
    /** Every learned value in its raw and URL-encoded forms, longest first, so a longer one is replaced first. */
    private static volatile String[] forms = new String[0];

    private KnownSecrets() {
    }

    /** The one rule for which names hold secrets: storage encryption, masking and this class all use it. */
    public static boolean isSecretName(String name) {
        if (name == null) {
            return false;
        }
        String lower = name.toLowerCase(Locale.ROOT);
        return SECRET_NAME_WORDS.stream().anyMatch(lower::contains);
    }

    /** Learns the credential values in a runtime configuration. Never throws, whatever the input. */
    public static void learn(String url, Map<String, String> headers, Map<String, Object> config) {
        List<String> found = new ArrayList<>();
        try {
            fromUrl(url, found);
        } catch (RuntimeException ignored) {
            // An address that can't be read holds nothing this class can learn; connecting reports the problem.
        }
        if (headers != null) {
            headers.forEach((name, value) -> {
                if (isSecretName(name) && value != null) {
                    found.add(value);
                    String lower = value.toLowerCase(Locale.ROOT);
                    for (String scheme : SCHEME_WORDS) {
                        if (lower.startsWith(scheme)) {
                            found.add(value.substring(scheme.length()).trim());
                        }
                    }
                }
            });
        }
        if (config != null) {
            config.forEach((name, value) -> {
                if (isSecretName(name) && value instanceof String s) {
                    found.add(s);
                }
            });
        }
        boolean added = false;
        for (String value : found) {
            if (value != null && value.length() >= SHORTEST && VALUES.add(value)) {
                added = true;
            }
        }
        if (added) {
            rebuild();
        }
    }

    private static void fromUrl(String url, List<String> found) {
        if (url == null || url.isBlank()) {
            return;
        }
        URI uri = URI.create(url.trim());
        String userInfo = uri.getRawUserInfo();
        if (userInfo != null && userInfo.contains(":")) {
            found.add(decode(userInfo.substring(userInfo.indexOf(':') + 1)));
        }
        String query = uri.getRawQuery();
        if (query == null) {
            return;
        }
        for (String pair : query.split("&")) {
            int eq = pair.indexOf('=');
            if (eq > 0 && isSecretName(decode(pair.substring(0, eq)))) {
                found.add(decode(pair.substring(eq + 1)));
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

    private static synchronized void rebuild() {
        Set<String> all = new java.util.HashSet<>();
        for (String value : VALUES) {
            all.add(value);
            all.add(URLEncoder.encode(value, StandardCharsets.UTF_8));
            all.add(URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20"));
        }
        all.removeIf(MARKER::contains); // a value inside the marker itself would mangle every marker already written
        forms = all.stream().sorted(Comparator.comparingInt(String::length).reversed().thenComparing(s -> s))
                .toArray(String[]::new);
    }

    /** Whether any value has been learned (a quick way out for callers with a lot to check). */
    public static boolean holdsAny() {
        return forms.length > 0;
    }

    /** The text with every known value replaced by the marker; the same instance when it holds none. */
    public static String mask(String text) {
        String[] current = forms;
        if (text == null || current.length == 0 || text.length() < SHORTEST) {
            return text;
        }
        String out = text;
        for (String form : current) {
            if (out.contains(form)) {
                out = out.replace(form, MARKER);
            }
        }
        return out.equals(text) ? text : out;
    }

    /** The tree with every known value replaced in string values and member names; the same instance when clean. */
    public static JsonNode maskTree(JsonNode node) {
        if (node == null || forms.length == 0) {
            return node;
        }
        if (node.isTextual()) {
            String masked = mask(node.textValue());
            return masked == node.textValue() ? node : TextNode.valueOf(masked);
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

    /** Values learned in one test stay for that JVM; tests that learn call this afterwards. */
    public static synchronized void forgetAllForTests() {
        VALUES.clear();
        forms = new String[0];
    }
}
