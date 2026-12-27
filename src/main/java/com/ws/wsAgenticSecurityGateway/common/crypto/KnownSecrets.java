package com.ws.wsAgenticSecurityGateway.common.crypto;

import com.fasterxml.jackson.databind.JsonNode;

import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * The plaintext credential values of the tool servers the gateway talks to, held in memory only, so records and log
 * lines can show "[credential removed]" where one would have appeared (as CI systems do with known secrets in job
 * logs).
 *
 * <ul>
 *   <li><b>Learned</b> at the start of every connect and Test Connection, from the runtime configuration: query values
 *       and header values under secret names (and the token after a scheme word such as Bearer), a userinfo password,
 *       and top-level server_config strings under secret names. Only values of 8 characters or more, since shorter
 *       ones would hit ordinary words.</li>
 *   <li><b>Kept</b> until restart, a deleted server's too, since late records can still carry them.</li>
 *   <li><b>Applied</b> to records and log lines. What a server answers is cleaned before that, where it arrives, of
 *       the credentials that server gets ({@link CredentialMask#sentWith}); this is the second look, over every
 *       server's values, since a record can also repeat what an agent or a person wrote.</li>
 * </ul>
 *
 * <p>Static and process-wide: Logback builds its converters outside Spring, so the values must be reachable without it.
 */
public final class KnownSecrets {

    /** What replaces a known value. */
    public static final String MARKER = CredentialMask.MARKER;

    private static final Set<String> SECRET_NAME_WORDS = Set.of(
            "auth", "authorization", "token", "secret", "key", "password",
            "bearer", "credential", "api-key", "apikey", "cookie", "session");

    private static final Set<String> VALUES = ConcurrentHashMap.newKeySet();
    private static volatile CredentialMask all = CredentialMask.NONE;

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
        List<String> found = CredentialMask.valuesIn(url, headers, KnownSecrets::isSecretName);
        if (config != null) {
            config.forEach((name, value) -> {
                if (isSecretName(name) && value instanceof String s) {
                    found.add(s);
                }
            });
        }
        if (VALUES.addAll(found)) {
            rebuild();
        }
    }

    private static synchronized void rebuild() {
        all = CredentialMask.of(VALUES);
    }

    /** Whether any value has been learned (a quick way out for callers with a lot to check). */
    public static boolean holdsAny() {
        return !all.isEmpty();
    }

    /** The text with every known value replaced by the marker; the same instance when it holds none. */
    public static String mask(String text) {
        return all.mask(text);
    }

    /** The tree with every known value replaced in string values and member names; the same instance when clean. */
    public static JsonNode maskTree(JsonNode node) {
        return all.maskTree(node);
    }

    /** Values learned in one test stay for that JVM; tests that learn call this afterwards. */
    public static synchronized void forgetAllForTests() {
        VALUES.clear();
        all = CredentialMask.NONE;
    }
}
