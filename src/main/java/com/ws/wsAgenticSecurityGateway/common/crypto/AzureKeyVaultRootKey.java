package com.ws.wsAgenticSecurityGateway.common.crypto;

import com.azure.core.credential.AccessToken;
import com.azure.core.credential.TokenCredential;
import com.azure.core.credential.TokenRequestContext;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.util.Base64;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * A root key kept in Azure Key Vault (or a Managed HSM): the vault wraps and unwraps the gateway's data keys itself, so
 * the root never enters the gateway. Calls Key Vault's REST interface (get key, wrapkey, unwrapkey) with the gateway's
 * own Azure identity, which needs the rights to get, wrap and unwrap with that key (the "Key Vault Crypto Service
 * Encryption User" role). New data keys are wrapped by the key's current version; a data key wrapped by an older
 * version is unwrapped by that version, and the gateway wraps it again with the current one at start.
 */
final class AzureKeyVaultRootKey implements RootKey {

    static final String PREFIX = "kv1:";
    static final String API_VERSION = "7.4";
    static final Set<String> ALGORITHMS = Set.of("RSA-OAEP-256", "RSA-OAEP");
    private static final Pattern KEY_PATH = Pattern.compile("^/keys/([A-Za-z0-9-]{1,127})(?:/([A-Za-z0-9]{32}))?/?$");
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final Duration TOKEN_EARLY = Duration.ofMinutes(5);

    private final String where;
    private final String scope;
    private final TokenCredential credential;
    private final HttpClient http;
    private final Duration timeout;
    private final String algorithm;
    private final String currentId;
    private final String keyBase;
    private volatile AccessToken token;

    /**
     * Reads the key's current version from the vault, so a key the gateway's identity can't use, or that doesn't
     * exist or is disabled, is found at start.
     */
    AzureKeyVaultRootKey(String url, TokenCredential credential, HttpClient http, String algorithm, Duration timeout) {
        URI uri = check(url);
        if (!ALGORITHMS.contains(algorithm)) {
            throw new IllegalArgumentException("Key Vault wraps with RSA-OAEP-256 or RSA-OAEP, not " + algorithm);
        }
        this.where = url;
        this.scope = scopeOf(uri.getHost());
        this.credential = credential;
        this.http = http;
        this.timeout = timeout;
        this.algorithm = algorithm;
        String origin = uri.getScheme() + "://" + uri.getRawAuthority();
        Matcher m = KEY_PATH.matcher(uri.getPath());
        m.matches();
        String requested = origin + "/keys/" + m.group(1) + (m.group(2) != null ? "/" + m.group(2) : "");
        JsonNode key = call("GET", requested, null);
        String kid = key.path("key").path("kid").asText("");
        if (!lower(kid).startsWith(lower(origin + "/keys/" + m.group(1) + "/"))) {
            throw new KeyVaultException("Key Vault answered with a different key than " + url);
        }
        JsonNode enabled = key.path("attributes").path("enabled");
        if (enabled.isBoolean() && !enabled.asBoolean()) {
            throw new KeyVaultException("The Key Vault key " + url + " is turned off");
        }
        this.currentId = kid;
        this.keyBase = kid.substring(0, kid.lastIndexOf('/'));
    }

    /** The address must be a Key Vault key: https (http only to this machine, for a local stand-in). */
    static URI check(String url) {
        URI uri;
        try {
            uri = URI.create(url == null ? "" : url.trim());
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("isn't a web address");
        }
        String host = uri.getHost();
        if (host == null || uri.getScheme() == null) {
            throw new IllegalArgumentException("isn't a web address");
        }
        boolean local = isLoopback(host);
        if (!"https".equalsIgnoreCase(uri.getScheme()) && !(local && "http".equalsIgnoreCase(uri.getScheme()))) {
            throw new IllegalArgumentException("must start with https://");
        }
        if (uri.getRawQuery() != null || uri.getRawFragment() != null || uri.getRawUserInfo() != null) {
            throw new IllegalArgumentException("must be a key's address with nothing after it");
        }
        if (!KEY_PATH.matcher(uri.getPath() == null ? "" : uri.getPath()).matches()) {
            throw new IllegalArgumentException("must name a key: https://<vault>.vault.azure.net/keys/<name>[/<version>]");
        }
        if (!local) {
            scopeOf(host);
        }
        return uri;
    }

    private static boolean isLoopback(String host) {
        return "127.0.0.1".equals(host) || "localhost".equalsIgnoreCase(host) || "[::1]".equals(host) || "::1".equals(host);
    }

    /** The sign-in scope of the vault's cloud, from its address. */
    static String scopeOf(String host) {
        String h = lower(host);
        if (isLoopback(h)) {
            return "https://vault.azure.net/.default";
        }
        for (String suffix : new String[]{"vault.azure.net", "managedhsm.azure.net", "vault.azure.cn",
                "managedhsm.azure.cn", "vault.usgovcloudapi.net", "managedhsm.usgovcloudapi.net"}) {
            if (h.endsWith("." + suffix)) {
                return "https://" + suffix + "/.default";
            }
        }
        throw new IllegalArgumentException("isn't a Key Vault or Managed HSM address");
    }

    @Override
    public Kind kind() {
        return Kind.AZURE_KEY_VAULT;
    }

    @Override
    public String where() {
        return where;
    }

    @Override
    public boolean development() {
        return false;
    }

    @Override
    public String id() {
        return currentId;
    }

    @Override
    public boolean opens(String rootKeyId) {
        return rootKeyId != null && lower(rootKeyId).startsWith(lower(keyBase) + "/")
                && rootKeyId.indexOf('/', keyBase.length() + 1) < 0;
    }

    @Override
    public Wrapped wrap(byte[] dataKey, byte[] context) {
        ObjectNode body = JSON.createObjectNode();
        body.put("alg", algorithm);
        body.put("value", b64url(dataKey));
        JsonNode answer = call("POST", currentId + "/wrapkey", body);
        String kid = answer.path("kid").asText("");
        String value = answer.path("value").asText("");
        if (!opens(kid) || value.isEmpty()) {
            throw new KeyVaultException("Key Vault's answer to wrapping a key wasn't one the gateway can keep");
        }
        return new Wrapped(PREFIX + algorithm + ":" + value, kid);
    }

    @Override
    public byte[] unwrap(String wrapped, String rootKeyId, byte[] context) {
        if (!opens(rootKeyId)) {
            throw new IllegalArgumentException("This data key was wrapped by another root key");
        }
        if (wrapped == null || !wrapped.startsWith(PREFIX) || wrapped.indexOf(':', PREFIX.length()) < 0) {
            throw new IllegalArgumentException("This data key isn't wrapped the way Key Vault wraps");
        }
        int at = wrapped.indexOf(':', PREFIX.length());
        String alg = wrapped.substring(PREFIX.length(), at);
        if (!ALGORITHMS.contains(alg)) {
            throw new IllegalArgumentException("This data key was wrapped with an algorithm the gateway doesn't use");
        }
        ObjectNode body = JSON.createObjectNode();
        body.put("alg", alg);
        body.put("value", wrapped.substring(at + 1));
        JsonNode answer = call("POST", rootKeyId + "/unwrapkey", body);
        try {
            return Base64.getUrlDecoder().decode(answer.path("value").asText(""));
        } catch (IllegalArgumentException e) {
            throw new KeyVaultException("Key Vault's answer to unwrapping a key wasn't readable");
        }
    }

    private JsonNode call(String method, String address, JsonNode body) {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(address + "?api-version=" + API_VERSION))
                .timeout(timeout)
                .header("Authorization", "Bearer " + token())
                .header("Accept", "application/json");
        if (body != null) {
            request.header("Content-Type", "application/json")
                    .method(method, HttpRequest.BodyPublishers.ofString(body.toString(), StandardCharsets.UTF_8));
        } else {
            request.method(method, HttpRequest.BodyPublishers.noBody());
        }
        HttpResponse<String> response;
        try {
            response = http.send(request.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        } catch (HttpTimeoutException e) {
            throw new KeyVaultException("Key Vault didn't answer within " + timeout.toSeconds() + " seconds");
        } catch (IOException e) {
            throw new KeyVaultException("Key Vault couldn't be reached (" + e.getClass().getSimpleName() + ")");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new KeyVaultException("Stopped while waiting for Key Vault");
        }
        int status = response.statusCode();
        if (status / 100 != 2) {
            throw new KeyVaultException(refusal(status, response.body()));
        }
        try {
            return JSON.readTree(response.body());
        } catch (IOException e) {
            throw new KeyVaultException("Key Vault's answer wasn't readable");
        }
    }

    private String refusal(int status, String body) {
        String code = "";
        try {
            code = JSON.readTree(body == null ? "" : body).path("error").path("code").asText("");
        } catch (IOException ignored) {
            // the status says enough
        }
        String why = switch (status) {
            case 401 -> "Key Vault didn't accept the gateway's sign-in";
            case 403 -> "Key Vault refused the gateway: give its identity the rights to get, wrap and unwrap with "
                    + "this key";
            case 404 -> "Key Vault has no such key (or version)";
            case 429 -> "Key Vault is limiting calls; try again shortly";
            default -> "Key Vault answered " + status;
        };
        return code.matches("[A-Za-z]{1,64}") ? why + " (" + code + ")" : why;
    }

    private String token() {
        AccessToken t = token;
        if (t == null || t.getExpiresAt() == null || t.getExpiresAt().isBefore(OffsetDateTime.now().plus(TOKEN_EARLY))) {
            try {
                t = credential.getTokenSync(new TokenRequestContext().addScopes(scope));
            } catch (RuntimeException e) {
                throw new KeyVaultException("The gateway couldn't sign in to Azure for Key Vault ("
                        + e.getClass().getSimpleName() + ")");
            }
            if (t == null || t.getToken() == null) {
                throw new KeyVaultException("The gateway couldn't sign in to Azure for Key Vault");
            }
            token = t;
        }
        return t.getToken();
    }

    private static String b64url(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static String lower(String s) {
        return s == null ? "" : s.toLowerCase(Locale.ROOT);
    }

    /** Key Vault couldn't be used; the message says why in plain words and never holds a key or a sign-in. */
    static final class KeyVaultException extends IllegalStateException {
        KeyVaultException(String message) {
            super(message);
        }
    }
}
