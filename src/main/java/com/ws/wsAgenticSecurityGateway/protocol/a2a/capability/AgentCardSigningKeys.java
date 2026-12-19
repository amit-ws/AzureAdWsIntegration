package com.ws.wsAgenticSecurityGateway.protocol.a2a.capability;

import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.text.ParseException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;

/**
 * The key policy for agent card signatures (engine plan section 19, Step 40): which keys the gateway trusts to sign
 * agent cards, and where it may fetch them.
 *
 * <ul>
 *   <li><b>Trusted keys.</b> A JWK Set file the gateway's operator keeps ({@code ws.gateway.a2a.card-signatures
 *       .trusted-keys}), read again whenever it changes. A key is found by the key id the signature names. Only the
 *       public parts of a key are used. Taking a key out of the file revokes it.</li>
 *   <li><b>Key addresses.</b> A signature may name the address of the signer's key set (its {@code jku}). The gateway
 *       fetches it only when the address is under one the operator allowed ({@code ws.gateway.a2a.card-signatures
 *       .key-urls}), only over HTTPS, without following redirects, within a time limit and a size limit, and keeps
 *       what it fetched for ten minutes (a failed fetch for one minute). A key the trusted file holds is used before
 *       any address is fetched. None is allowed by default, so by default no address is ever fetched.</li>
 * </ul>
 *
 * Keys a signature carries itself (its {@code jwk} or {@code x5c}) are never trusted.
 */
@Component
@Slf4j
public class AgentCardSigningKeys {

    static final String NO_KEYS_SET = "The gateway has no trusted keys for agent cards, so the signature can't be "
            + "checked.";
    static final String UNKNOWN_KEY = "The card is signed with a key the gateway doesn't know (key id '%s').";
    static final String KEY_URL_NOT_TRUSTED = "The signature names a key address the gateway isn't set to trust.";
    static final String KEY_URL_UNREADABLE = "The signer's key address couldn't be read just now.";
    static final String TRUSTED_KEYS_UNREADABLE = "The gateway's trusted keys for agent cards couldn't be read.";

    /** The most a key set may weigh, fetched or read from the trusted file. */
    static final int MOST_BYTES = 64 * 1024;
    static final Duration KEPT = Duration.ofMinutes(10);
    static final Duration FAILURE_KEPT = Duration.ofMinutes(1);

    /** Fetches a key set from an allowed address. */
    interface KeyUrlFetcher {
        byte[] get(URI url) throws IOException;
    }

    /** The keys a signature's key id leads to, or the plain reason there are none. */
    public record Found(List<JWK> keys, String problem) {
        public Found {
            keys = keys == null ? List.of() : List.copyOf(keys);
        }

        boolean any() {
            return !keys.isEmpty();
        }

        static Found none(String problem) {
            return new Found(List.of(), problem);
        }
    }

    private record Fetched(JWKSet set, String problem, Instant at) {
    }

    private record TrustedFile(FileTime modified, JWKSet set, String problem) {
    }

    private final Path trustedKeys;
    private final List<URI> keyUrls;
    private final KeyUrlFetcher fetcher;
    private final Clock clock;
    private final Map<String, Fetched> fetched = new ConcurrentHashMap<>();
    private volatile TrustedFile trusted;

    @Autowired
    public AgentCardSigningKeys(@Value("${ws.gateway.a2a.card-signatures.trusted-keys:}") String trustedKeys,
                                @Value("${ws.gateway.a2a.card-signatures.key-urls:}") String keyUrls,
                                @Value("${ws.gateway.a2a.card-signatures.key-url-timeout-ms:3000}") long timeoutMs) {
        this(trustedKeys, keyUrls, new HttpKeyUrlFetcher(Duration.ofMillis(Math.max(100, timeoutMs))),
                Clock.systemUTC());
    }

    AgentCardSigningKeys(String trustedKeys, String keyUrls, KeyUrlFetcher fetcher, Clock clock) {
        this.trustedKeys = trustedKeys == null || trustedKeys.isBlank() ? null : Path.of(trustedKeys.trim());
        this.keyUrls = prefixes(keyUrls);
        this.fetcher = fetcher;
        this.clock = clock;
        if (this.trustedKeys != null || !this.keyUrls.isEmpty()) {
            log.info("Agent card signatures are checked: {} trusted key file, {} allowed key address(es)",
                    this.trustedKeys == null ? "no" : "a", this.keyUrls.size());
        }
    }

    /** Whether the operator set any trusted keys or key addresses. */
    public boolean configured() {
        return trustedKeys != null || !keyUrls.isEmpty();
    }

    /**
     * The keys for a signature's key id: from the trusted file first, else from the signature's key address when it
     * is allowed. Never throws.
     */
    public Found find(String kid, URI jku) {
        if (kid == null || kid.isEmpty()) {
            return Found.none(String.format(UNKNOWN_KEY, ""));
        }
        String fileProblem = null;
        if (trustedKeys != null) {
            TrustedFile file = trustedFile();
            if (file.set() != null) {
                List<JWK> keys = byKid(file.set(), kid);
                if (!keys.isEmpty()) {
                    return new Found(keys, null);
                }
            } else {
                fileProblem = file.problem();
            }
        }
        if (jku != null) {
            if (!allowed(jku, keyUrls)) {
                return Found.none(KEY_URL_NOT_TRUSTED);
            }
            Fetched set = fetch(jku);
            if (set.set() == null) {
                return Found.none(set.problem());
            }
            List<JWK> keys = byKid(set.set(), kid);
            return keys.isEmpty() ? Found.none(String.format(UNKNOWN_KEY, cut(kid))) : new Found(keys, null);
        }
        if (fileProblem != null) {
            return Found.none(fileProblem);
        }
        return Found.none(configured() ? String.format(UNKNOWN_KEY, cut(kid)) : NO_KEYS_SET);
    }

    private static List<JWK> byKid(JWKSet set, String kid) {
        List<JWK> out = new ArrayList<>();
        for (JWK key : set.getKeys()) {
            if (kid.equals(key.getKeyID())) {
                out.add(key.toPublicJWK());
            }
        }
        return out;
    }

    private TrustedFile trustedFile() {
        FileTime modified;
        try {
            modified = Files.getLastModifiedTime(trustedKeys);
        } catch (IOException e) {
            return remember(new TrustedFile(null, null, TRUSTED_KEYS_UNREADABLE));
        }
        TrustedFile now = trusted;
        if (now != null && now.set() != null && modified.equals(now.modified())) {
            return now;
        }
        try {
            if (Files.size(trustedKeys) > 16L * MOST_BYTES) {
                return remember(new TrustedFile(modified, null, TRUSTED_KEYS_UNREADABLE));
            }
            JWKSet set = JWKSet.parse(Files.readString(trustedKeys, StandardCharsets.UTF_8));
            if (set.getKeys().stream().anyMatch(JWK::isPrivate)) {
                log.warn("The trusted key file for agent cards holds private key material; only the public parts are "
                        + "used. Keep private keys out of it.");
            }
            log.info("Trusted keys for agent cards read: {} key(s)", set.getKeys().size());
            return remember(new TrustedFile(modified, set, null));
        } catch (IOException | ParseException | RuntimeException e) {
            return remember(new TrustedFile(modified, null, TRUSTED_KEYS_UNREADABLE));
        }
    }

    private TrustedFile remember(TrustedFile file) {
        TrustedFile before = trusted;
        if (file.set() == null && (before == null || before.set() != null
                || !Objects.equals(before.modified(), file.modified()))) {
            log.warn("The trusted key file for agent cards couldn't be read; signed cards read as can't be verified "
                    + "until it can");
        }
        trusted = file;
        return file;
    }

    private Fetched fetch(URI jku) {
        String key = jku.toString();
        Instant now = clock.instant();
        Fetched kept = fetched.get(key);
        if (kept != null) {
            Duration age = Duration.between(kept.at(), now);
            if (age.compareTo(kept.set() == null ? FAILURE_KEPT : KEPT) < 0 && !age.isNegative()) {
                return kept;
            }
        }
        Fetched result;
        try {
            byte[] body = fetcher.get(jku);
            if (body == null || body.length > MOST_BYTES) {
                result = new Fetched(null, KEY_URL_UNREADABLE, now);
            } else {
                result = new Fetched(JWKSet.parse(new String(body, StandardCharsets.UTF_8)), null, now);
            }
        } catch (IOException | ParseException | RuntimeException e) {
            log.info("A signer's key address couldn't be read: {}", e.getClass().getSimpleName());
            result = new Fetched(null, KEY_URL_UNREADABLE, now);
        }
        fetched.put(key, result);
        if (fetched.size() > 256) {
            fetched.keySet().stream().filter(k -> !k.equals(key)).findFirst().ifPresent(fetched::remove);
        }
        return result;
    }

    /**
     * Whether a signature's key address is under an allowed one: HTTPS, the same host and port, and a path at or
     * below the allowed path (an allowed path that ends in '/' covers what is under it; otherwise only itself). An
     * address with credentials, a fragment, dot segments or an escaped dot is never allowed, and one with a query, or
     * under an allowed address that has one, only when the two are exactly equal.
     */
    static boolean allowed(URI jku, List<URI> prefixes) {
        if (jku == null || prefixes.isEmpty() || !"https".equalsIgnoreCase(jku.getScheme()) || jku.getHost() == null
                || jku.getRawUserInfo() != null || jku.getRawFragment() != null) {
            return false;
        }
        String path = orRoot(jku.getRawPath());
        if (path.toLowerCase(Locale.ROOT).contains("%2e") || !path.equals(orRoot(jku.normalize().getRawPath()))) {
            return false;
        }
        for (URI p : prefixes) {
            if (!p.getHost().equalsIgnoreCase(jku.getHost()) || port(p) != port(jku)) {
                continue;
            }
            if (jku.getRawQuery() != null || p.getRawQuery() != null) {
                if (jku.toString().equals(p.toString())) {
                    return true;
                }
                continue;
            }
            String allowedPath = orRoot(p.getRawPath());
            if (allowedPath.endsWith("/") ? path.startsWith(allowedPath) : path.equals(allowedPath)) {
                return true;
            }
        }
        return false;
    }

    private static String orRoot(String path) {
        return path == null || path.isEmpty() ? "/" : path;
    }

    private static int port(URI u) {
        return u.getPort() == -1 ? 443 : u.getPort();
    }

    /** The allowed key addresses, comma-separated: each must be an HTTPS address, or startup stops. */
    static List<URI> prefixes(String keyUrls) {
        List<URI> out = new ArrayList<>();
        if (keyUrls == null || keyUrls.isBlank()) {
            return out;
        }
        for (String part : keyUrls.split(",")) {
            String s = part.trim();
            if (s.isEmpty()) {
                continue;
            }
            URI u;
            try {
                u = new URI(s);
            } catch (URISyntaxException e) {
                throw new IllegalStateException("ws.gateway.a2a.card-signatures.key-urls: '" + s
                        + "' isn't an address");
            }
            if (!"https".equalsIgnoreCase(u.getScheme()) || u.getHost() == null || u.getRawUserInfo() != null
                    || u.getRawFragment() != null || !orRoot(u.getRawPath()).equals(orRoot(u.normalize().getRawPath()))
                    || orRoot(u.getRawPath()).toLowerCase(Locale.ROOT).contains("%2e")) {
                throw new IllegalStateException("ws.gateway.a2a.card-signatures.key-urls: '" + s
                        + "' must be an https address without credentials, a fragment or dot segments");
            }
            out.add(u);
        }
        return List.copyOf(out);
    }

    private static String cut(String s) {
        return s.length() > 64 ? s.substring(0, 64) + "..." : s;
    }

    /** The real fetch: HTTPS only (checked before), no redirects, a time limit and a size limit. */
    static final class HttpKeyUrlFetcher implements KeyUrlFetcher {
        private final HttpClient client;
        private final Duration timeout;

        HttpKeyUrlFetcher(Duration timeout) {
            this.timeout = timeout;
            this.client = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).connectTimeout(timeout)
                    .build();
        }

        @Override
        public byte[] get(URI url) throws IOException {
            if (!"https".equalsIgnoreCase(url.getScheme())) {
                throw new IOException("only https");
            }
            HttpRequest request = HttpRequest.newBuilder(url).timeout(timeout)
                    .header("Accept", "application/jwk-set+json, application/json").GET().build();
            HttpResponse<InputStream> response;
            try {
                response = client.send(request, HttpResponse.BodyHandlers.ofInputStream());
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IOException("interrupted");
            }
            try (InputStream in = response.body()) {
                if (response.statusCode() != 200) {
                    throw new IOException("status " + response.statusCode());
                }
                byte[] body = in.readNBytes(MOST_BYTES + 1);
                if (body.length > MOST_BYTES) {
                    throw new IOException("too large");
                }
                return body;
            }
        }
    }
}
