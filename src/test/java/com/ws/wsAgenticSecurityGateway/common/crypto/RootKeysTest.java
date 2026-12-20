package com.ws.wsAgenticSecurityGateway.common.crypto;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.diagnostics.FailureAnalysis;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Where the root key comes from, and the plain refusals when it can't be used (build order step 55). */
class RootKeysTest {

    @TempDir
    Path dir;

    private static String randomKey() {
        byte[] b = new byte[32];
        new SecureRandom().nextBytes(b);
        return Base64.getEncoder().encodeToString(b);
    }

    private static RootKeys roots(Map<String, String> env) {
        return new RootKeys(env::get, () -> {
            throw new AssertionError("no Azure sign-in expected");
        }, () -> {
            throw new AssertionError("no web calls expected");
        });
    }

    private static KeyProperties props(String root) {
        KeyProperties p = new KeyProperties();
        p.setRoot(root);
        return p;
    }

    @Test
    @DisplayName("no root key and no development key: the gateway refuses to start, saying what to set")
    void noRootKey() {
        KeyProperties p = props("");
        assertThatThrownBy(() -> roots(Map.of()).root(p))
                .isInstanceOf(KeySetupException.class)
                .hasMessageContaining("no root key")
                .satisfies(e -> {
                    String action = ((KeySetupException) e).action();
                    assertThat(action).contains("ws.gateway.keys.root").contains("WS_GATEWAY_ROOT_KEY")
                            .contains("azure-keyvault:").contains("file:").contains("env:")
                            .contains("WS_GATEWAY_DEV_KEY=true");
                    FailureAnalysis analysis = new KeySetupFailureAnalyzer().analyze(e);
                    assertThat(analysis.getDescription()).isEqualTo(e.getMessage());
                    assertThat(analysis.getAction()).isEqualTo(action);
                });
        assertThat(roots(Map.of()).previous(p)).isNull();
    }

    @Test
    @DisplayName("development: a key is created once in an owner-only file, then read, and marked as development")
    void developmentKey() throws Exception {
        KeyProperties p = props(" ");
        p.setDevGenerate(true);
        Path file = dir.resolve("config/gateway-root.key");
        p.setDevFile(file.toString());

        RootKey first = roots(Map.of()).root(p);
        assertThat(Files.exists(file)).isTrue();
        assertThat(PosixFilePermissions.toString(Files.getPosixFilePermissions(file))).isEqualTo("rw-------");
        assertThat(Base64.getDecoder().decode(Files.readString(file).strip())).hasSize(32);
        assertThat(first.development()).isTrue();
        assertThat(first.kind()).isEqualTo(RootKey.Kind.FILE);

        RootKey again = roots(Map.of()).root(p);
        assertThat(again.id()).as("the same file, the same key").isEqualTo(first.id());
    }

    @Test
    @DisplayName("a mounted key file: read as the root key; missing, short or not random enough is refused")
    void fileKey() throws Exception {
        Path f = dir.resolve("root.key");
        Files.writeString(f, randomKey() + "\n", StandardCharsets.US_ASCII);
        RootKey k = roots(Map.of()).root(props("file:" + f));
        assertThat(k.kind()).isEqualTo(RootKey.Kind.FILE);
        assertThat(k.development()).isFalse();
        assertThat(k.where()).isEqualTo(f.toString());
        assertThat(roots(Map.of()).root(props("file://" + f)).id()).isEqualTo(k.id());

        assertThatThrownBy(() -> roots(Map.of()).root(props("file:" + dir.resolve("missing.key"))))
                .isInstanceOf(KeySetupException.class).hasMessageContaining("doesn't exist");

        Files.writeString(f, Base64.getEncoder().encodeToString(new byte[16]));
        assertThatThrownBy(() -> roots(Map.of()).root(props("file:" + f)))
                .isInstanceOf(KeySetupException.class).hasMessageContaining("32 random bytes");

        Files.writeString(f, "12345678901234567890123456789012");
        assertThatThrownBy(() -> roots(Map.of()).root(props("file:" + f))).as("a number string, not a key")
                .isInstanceOf(KeySetupException.class);

        Files.writeString(f, Base64.getEncoder().encodeToString(new byte[32]));
        assertThatThrownBy(() -> roots(Map.of()).root(props("file:" + f))).as("all zero bytes")
                .isInstanceOf(KeySetupException.class).hasMessageContaining("isn't random enough");

        Files.writeString(f, "not base64 at all!");
        assertThatThrownBy(() -> roots(Map.of()).root(props("file:" + f))).isInstanceOf(KeySetupException.class);
    }

    @Test
    @DisplayName("an environment variable: read by name; unset or a bad name is refused; never the key in the message")
    void envKey() {
        String key = randomKey();
        RootKey k = roots(Map.of("MY_ROOT", key)).root(props("env:MY_ROOT"));
        assertThat(k.kind()).isEqualTo(RootKey.Kind.ENVIRONMENT);
        assertThat(k.where()).isEqualTo("MY_ROOT");
        assertThat(k.id()).doesNotContain(key.substring(0, 8));

        assertThatThrownBy(() -> roots(Map.of()).root(props("env:MY_ROOT")))
                .isInstanceOf(KeySetupException.class).hasMessageContaining("isn't set");
        // a name that isn't a variable's name is refused for what it is, even when something answers to it
        assertThatThrownBy(() -> roots(Map.of("BAD-NAME", key)).root(props("env:BAD-NAME")))
                .isInstanceOf(KeySetupException.class).hasMessageContaining("isn't a valid name");
        assertThatThrownBy(() -> roots(Map.of("SHORT", "abc")).root(props("env:SHORT")))
                .isInstanceOf(KeySetupException.class).satisfies(e -> assertThat(e.getMessage()).doesNotContain("abc"));
    }

    @Test
    @DisplayName("a local root key opens only what it wrapped: another root's key is refused by its id, a claimed id "
            + "doesn't help, and the wrap is bound to its key id and tenant")
    void localRootOpensOnlyItsOwn() {
        RootKey a = roots(Map.of("ROOT_A", randomKey())).root(props("env:ROOT_A"));
        RootKey b = roots(Map.of("ROOT_B", randomKey())).root(props("env:ROOT_B"));
        assertThat(a.id()).isNotEqualTo(b.id());
        byte[] context = "ws-gateway-data-key/v1|dk-20261220-AAAAAAAA|acme".getBytes(StandardCharsets.UTF_8);
        byte[] dataKey = new byte[32];
        new SecureRandom().nextBytes(dataKey);

        RootKey.Wrapped w = a.wrap(dataKey, context);
        assertThat(w.rootKeyId()).isEqualTo(a.id());
        assertThat(a.opens(w.rootKeyId())).isTrue();
        assertThat(a.unwrap(w.value(), w.rootKeyId(), context)).isEqualTo(dataKey);

        assertThat(b.opens(w.rootKeyId())).isFalse();
        assertThatThrownBy(() -> b.unwrap(w.value(), w.rootKeyId(), context))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("wrapped by another root key");
        assertThatThrownBy(() -> b.unwrap(w.value(), b.id(), context))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("doesn't open");
        assertThatThrownBy(() -> a.unwrap(w.value(), a.id(),
                "ws-gateway-data-key/v1|dk-20261220-AAAAAAAA|other".getBytes(StandardCharsets.UTF_8)))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("doesn't open");
        assertThatThrownBy(() -> a.unwrap(w.value(), a.id(),
                "ws-gateway-data-key/v1|dk-20261220-BBBBBBBB|acme".getBytes(StandardCharsets.UTF_8)))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("doesn't open");
    }

    @Test
    @DisplayName("Key Vault addresses: only a key's https address (http only to this machine); others are refused")
    void keyVaultAddresses() {
        for (String bad : new String[]{"azure-keyvault:http://myvault.vault.azure.net/keys/k",
                "azure-keyvault:https://myvault.vault.azure.net/keys/k?x=1",
                "azure-keyvault:https://myvault.vault.azure.net/secrets/k",
                "azure-keyvault:https://evil.example.com/keys/k",
                "azure-keyvault:https://user@myvault.vault.azure.net/keys/k",
                "azure-keyvault:not a url"}) {
            assertThatThrownBy(() -> roots(Map.of()).root(props(bad))).as(bad).isInstanceOf(KeySetupException.class)
                    .satisfies(e -> assertThat(((KeySetupException) e).action()).contains("vault.azure.net/keys"));
        }
        assertThat(AzureKeyVaultRootKey.scopeOf("myvault.vault.azure.net")).isEqualTo("https://vault.azure.net/.default");
        assertThat(AzureKeyVaultRootKey.scopeOf("hsm.managedhsm.azure.net"))
                .isEqualTo("https://managedhsm.azure.net/.default");
        assertThat(AzureKeyVaultRootKey.scopeOf("v.vault.usgovcloudapi.net"))
                .isEqualTo("https://vault.usgovcloudapi.net/.default");
        assertThatThrownBy(() -> AzureKeyVaultRootKey.scopeOf("vault.azure.net.evil.com"))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    @DisplayName("an unknown kind of reference, or a previous root that can't be read, is refused by its setting's name")
    void unknownReference() {
        assertThatThrownBy(() -> roots(Map.of()).root(props("vault:secret/root"))).isInstanceOf(KeySetupException.class)
                .hasMessageContaining("ws.gateway.keys.root");
        KeyProperties p = props("env:A");
        p.setPreviousRoot("env:B");
        assertThatThrownBy(() -> roots(Map.of("A", randomKey())).previous(p)).isInstanceOf(KeySetupException.class)
                .hasMessageContaining("ws.gateway.keys.previous-root");
    }
}
