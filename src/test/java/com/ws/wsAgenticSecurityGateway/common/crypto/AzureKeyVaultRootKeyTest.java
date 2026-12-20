package com.ws.wsAgenticSecurityGateway.common.crypto;

import com.azure.core.credential.AccessToken;
import com.azure.core.credential.TokenCredential;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import reactor.core.publisher.Mono;

import javax.crypto.Cipher;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.MGF1ParameterSpec;
import java.time.Clock;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The Key Vault root key against a local stand-in that answers as Key Vault's REST interface does (get key, wrapkey,
 * unwrapkey; RSA-OAEP-256 with real RSA keys), so wrapping, versions and refusals are checked without a real vault
 * (build order step 55).
 */
class AzureKeyVaultRootKeyTest {

    private static final String V1 = "0a1b2c3d4e5f60718293a4b5c6d7e8f9";
    private static final String V2 = "f9e8d7c6b5a4938271605f4e3d2c1b0a";
    private static final ObjectMapper JSON = new ObjectMapper();

    private HttpServer server;
    private java.util.concurrent.ExecutorService pool;
    private String base;
    private final Map<String, KeyPair> versions = new ConcurrentHashMap<>();
    private volatile String current = V1;
    private volatile boolean enabled = true;
    private volatile int forced;
    private volatile long delayMs;
    private volatile String answeredKid;
    private final AtomicInteger signIns = new AtomicInteger();
    private final List<String> scopes = new ArrayList<>();
    private final TokenCredential credential = ctx -> {
        signIns.incrementAndGet();
        scopes.addAll(ctx.getScopes());
        return Mono.just(new AccessToken("test-token", OffsetDateTime.now().plusHours(1)));
    };

    @BeforeEach
    void start() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(2048);
        versions.put(V1, g.generateKeyPair());
        versions.put(V2, g.generateKeyPair());
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/keys/", this::answer);
        pool = java.util.concurrent.Executors.newCachedThreadPool();
        server.setExecutor(pool); // a slow answer mustn't hold up the next request
        server.start();
        base = "http://127.0.0.1:" + server.getAddress().getPort();
    }

    @AfterEach
    void stop() {
        server.stop(0);
        pool.shutdownNow();
    }

    private AzureKeyVaultRootKey vault(String url, Duration timeout) {
        return new AzureKeyVaultRootKey(url, credential, HttpClient.newHttpClient(), "RSA-OAEP-256", timeout);
    }

    private AzureKeyVaultRootKey vault() {
        return vault(base + "/keys/root", Duration.ofSeconds(5));
    }

    @Test
    @DisplayName("wraps and unwraps a data key with the key's current version, signing in once")
    void wrapsAndUnwraps() {
        AzureKeyVaultRootKey k = vault();
        assertThat(k.id()).isEqualTo(base + "/keys/root/" + V1);
        assertThat(k.kind()).isEqualTo(RootKey.Kind.AZURE_KEY_VAULT);
        byte[] data = new byte[32];
        new java.security.SecureRandom().nextBytes(data);
        RootKey.Wrapped w = k.wrap(data, "ctx".getBytes(StandardCharsets.UTF_8));
        assertThat(w.value()).startsWith("kv1:RSA-OAEP-256:");
        assertThat(w.rootKeyId()).isEqualTo(k.id());
        assertThat(k.unwrap(w.value(), w.rootKeyId(), null)).isEqualTo(data);
        assertThat(signIns.get()).isEqualTo(1);
        assertThat(scopes).containsOnly("https://vault.azure.net/.default");
    }

    @Test
    @DisplayName("a new key version in the vault: older data keys still open, and the gateway wraps them again with it")
    void newVersion() {
        MemoryDataKeyStore store = new MemoryDataKeyStore();
        KeyRing before = new KeyRing(store, vault(), null, null, Duration.ofSeconds(30), Clock.systemUTC());
        String a = before.activeKeyId("acme");
        byte[] material = before.material(a);
        assertThat(store.raw(a).getRootKeyId()).endsWith("/" + V1);

        current = V2;
        AzureKeyVaultRootKey rotated = vault();
        assertThat(rotated.id()).endsWith("/" + V2);
        assertThat(rotated.opens(base + "/keys/root/" + V1)).isTrue();
        assertThat(rotated.opens(base + "/keys/other/" + V1)).isFalse();
        assertThat(rotated.opens(base + "/keys/root/" + V1 + "/x")).isFalse();

        KeyRing after = new KeyRing(store, rotated, null, null, Duration.ofSeconds(30), Clock.systemUTC());
        assertThat(after.rewrappedAtStart()).isEqualTo(1);
        assertThat(store.raw(a).getRootKeyId()).endsWith("/" + V2);
        assertThat(after.material(a)).isEqualTo(material);
    }

    @Test
    @DisplayName("a version named in the address is the one used, whatever is current")
    void pinnedVersion() {
        current = V2;
        assertThat(vault(base + "/keys/root/" + V1, Duration.ofSeconds(5)).id()).endsWith("/" + V1);
    }

    @Test
    @DisplayName("Key Vault's refusals are said plainly: turned off, no rights, no key, bad sign-in, no answer")
    void refusals() {
        enabled = false;
        assertThatThrownBy(this::vault).hasMessageContaining("is turned off");
        enabled = true;

        forced = 403;
        assertThatThrownBy(this::vault).hasMessageContaining("rights to get, wrap and unwrap")
                .hasMessageContaining("(Forbidden)");
        forced = 429;
        assertThatThrownBy(this::vault).hasMessageContaining("limiting calls");
        forced = 0;

        assertThatThrownBy(() -> vault(base + "/keys/missing", Duration.ofSeconds(5)))
                .hasMessageContaining("no such key").hasMessageContaining("(KeyNotFound)");

        TokenCredential wrong = ctx -> Mono.just(new AccessToken("wrong", OffsetDateTime.now().plusHours(1)));
        assertThatThrownBy(() -> new AzureKeyVaultRootKey(base + "/keys/root", wrong, HttpClient.newHttpClient(),
                "RSA-OAEP-256", Duration.ofSeconds(5))).hasMessageContaining("didn't accept the gateway's sign-in");

        TokenCredential failing = ctx -> Mono.error(new IllegalStateException("no identity"));
        assertThatThrownBy(() -> new AzureKeyVaultRootKey(base + "/keys/root", failing, HttpClient.newHttpClient(),
                "RSA-OAEP-256", Duration.ofSeconds(5))).hasMessageContaining("couldn't sign in to Azure");

        delayMs = 2500;
        assertThatThrownBy(() -> vault(base + "/keys/root", Duration.ofSeconds(1)))
                .hasMessageContaining("didn't answer within 1 seconds");
        delayMs = 0;

        answeredKid = base + "/keys/other/" + V1;
        assertThatThrownBy(this::vault).hasMessageContaining("a different key");
        answeredKid = null;

        assertThatThrownBy(() -> new AzureKeyVaultRootKey(base + "/keys/root", credential, HttpClient.newHttpClient(),
                "RSA1_5", Duration.ofSeconds(5))).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    @DisplayName("a changed wrapped key isn't opened, and a key wrapped by another root key isn't sent to the vault")
    void changedWrappedKey() {
        AzureKeyVaultRootKey k = vault();
        RootKey.Wrapped w = k.wrap(new byte[32], null);
        String value = w.value();
        String changed = value.substring(0, value.length() - 2) + (value.endsWith("AA") ? "BB" : "AA");
        assertThatThrownBy(() -> k.unwrap(changed, w.rootKeyId(), null)).isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> k.unwrap(value, "local-abc", null)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> k.unwrap("lw1:abc", w.rootKeyId(), null)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> k.unwrap("kv1:RSA1_5:abc", w.rootKeyId(), null))
                .isInstanceOf(IllegalArgumentException.class);

        answeredKid = base + "/keys/other/" + V1;
        assertThatThrownBy(() -> k.wrap(new byte[32], null)).hasMessageContaining("wasn't one the gateway can keep");
        answeredKid = null;
    }

    @Test
    @DisplayName("through the setting: a Key Vault reference starts the gateway; a vault that refuses stops it plainly")
    void throughTheSetting() {
        RootKeys roots = new RootKeys(name -> null, () -> credential, HttpClient::newHttpClient);
        KeyProperties p = new KeyProperties();
        p.setRoot("azure-keyvault:" + base + "/keys/root");
        assertThat(roots.root(p).id()).isEqualTo(base + "/keys/root/" + V1);

        forced = 403;
        assertThatThrownBy(() -> roots.root(p)).isInstanceOf(KeySetupException.class)
                .hasMessageContaining("can't be used")
                .satisfies(e -> assertThat(((KeySetupException) e).action()).contains("get, wrap and unwrap"));
    }

    // ── The stand-in ───────────────────────────────────────────────────────────────────────────────────────

    private void answer(HttpExchange ex) throws IOException {
        try {
            if (delayMs > 0) {
                Thread.sleep(delayMs);
            }
            if (!"Bearer test-token".equals(ex.getRequestHeaders().getFirst("Authorization"))) {
                send(ex, 401, "{\"error\":{\"code\":\"Unauthorized\",\"message\":\"x\"}}");
                return;
            }
            if (!"api-version=7.4".equals(ex.getRequestURI().getQuery())) {
                send(ex, 400, "{\"error\":{\"code\":\"BadParameter\"}}");
                return;
            }
            if (forced != 0) {
                send(ex, forced, "{\"error\":{\"code\":\"" + (forced == 403 ? "Forbidden" : "Throttled") + "\"}}");
                return;
            }
            String[] p = ex.getRequestURI().getPath().split("/");
            if (p.length < 3 || !"root".equals(p[2])) {
                send(ex, 404, "{\"error\":{\"code\":\"KeyNotFound\"}}");
                return;
            }
            String version = p.length > 3 ? p[3] : current;
            KeyPair pair = versions.get(version);
            if (pair == null) {
                send(ex, 404, "{\"error\":{\"code\":\"KeyNotFound\"}}");
                return;
            }
            String kid = answeredKid != null ? answeredKid : base + "/keys/root/" + version;
            if ("GET".equals(ex.getRequestMethod()) && p.length <= 4) {
                send(ex, 200, "{\"key\":{\"kid\":\"" + kid + "\",\"kty\":\"RSA\"},\"attributes\":{\"enabled\":"
                        + enabled + "}}");
                return;
            }
            JsonNode body = JSON.readTree(ex.getRequestBody());
            String alg = body.path("alg").asText();
            byte[] in = Base64.getUrlDecoder().decode(body.path("value").asText());
            Cipher c = Cipher.getInstance("RSA/ECB/OAEPPadding");
            OAEPParameterSpec spec = "RSA-OAEP-256".equals(alg)
                    ? new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT)
                    : new OAEPParameterSpec("SHA-1", "MGF1", MGF1ParameterSpec.SHA1, PSource.PSpecified.DEFAULT);
            byte[] out;
            if (p.length == 5 && "wrapkey".equals(p[4])) {
                c.init(Cipher.ENCRYPT_MODE, pair.getPublic(), spec);
                out = c.doFinal(in);
            } else if (p.length == 5 && "unwrapkey".equals(p[4])) {
                c.init(Cipher.DECRYPT_MODE, pair.getPrivate(), spec);
                try {
                    out = c.doFinal(in);
                } catch (Exception e) {
                    send(ex, 400, "{\"error\":{\"code\":\"BadParameter\"}}");
                    return;
                }
            } else {
                send(ex, 404, "{\"error\":{\"code\":\"NotFound\"}}");
                return;
            }
            send(ex, 200, "{\"kid\":\"" + kid + "\",\"value\":\""
                    + Base64.getUrlEncoder().withoutPadding().encodeToString(out) + "\"}");
        } catch (Exception e) {
            send(ex, 500, "{\"error\":{\"code\":\"InternalError\"}}");
        }
    }

    private static void send(HttpExchange ex, int status, String body) throws IOException {
        byte[] b = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().add("Content-Type", "application/json");
        ex.sendResponseHeaders(status, b.length);
        ex.getResponseBody().write(b);
        ex.close();
    }
}
