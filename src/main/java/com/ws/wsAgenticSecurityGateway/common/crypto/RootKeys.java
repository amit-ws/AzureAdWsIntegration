package com.ws.wsAgenticSecurityGateway.common.crypto;

import com.azure.core.credential.TokenCredential;
import com.azure.identity.DefaultAzureCredentialBuilder;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Base64;
import java.util.EnumSet;
import java.util.Set;
import java.util.function.Function;
import java.util.function.Supplier;

/**
 * Reads the root key references in {@link KeyProperties} (engine plan, build order step 55). There's no key in the
 * code to fall back to: with no root set the gateway refuses to start, unless local development asked for a generated
 * key, which is kept in the git-ignored config folder.
 */
@Slf4j
@Component
public class RootKeys {

    static final String ROOT_SETTING = "ws.gateway.keys.root";
    static final String PREVIOUS_SETTING = "ws.gateway.keys.previous-root";
    static final String HOW = "azure-keyvault:https://<vault>.vault.azure.net/keys/<name>, file:/path/to/key (a key "
            + "your vault mounts as a file), or env:NAME (a key in an environment variable)";

    private final Function<String, String> environment;
    private final Supplier<TokenCredential> azureCredential;
    private final Supplier<HttpClient> http;

    public RootKeys() {
        this(System::getenv, () -> new DefaultAzureCredentialBuilder().build(),
                () -> HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build());
    }

    RootKeys(Function<String, String> environment, Supplier<TokenCredential> azureCredential,
             Supplier<HttpClient> http) {
        this.environment = environment;
        this.azureCredential = azureCredential;
        this.http = http;
    }

    /** The root key that wraps new data keys. Refuses (to stop the start) when there is none or it can't be used. */
    public RootKey root(KeyProperties properties) {
        String reference = trim(properties.getRoot());
        if (reference.isEmpty()) {
            if (properties.isDevGenerate()) {
                return developmentKey(Path.of(properties.getDevFile()));
            }
            throw new KeySetupException("The gateway has no root key, so it can't protect the secrets, approvals and "
                    + "requests it keeps. It no longer runs on a key written into its code.",
                    "Set " + ROOT_SETTING + " (WS_GATEWAY_ROOT_KEY) to your key: " + HOW + ". For local development "
                            + "only, set ws.gateway.keys.dev-generate=true (WS_GATEWAY_DEV_KEY=true) to create one in "
                            + properties.getDevFile() + ".");
        }
        return parse(reference, properties, ROOT_SETTING);
    }

    /** The root key that came before, while the gateway moves its stored keys to the new one; null when none is set. */
    public RootKey previous(KeyProperties properties) {
        String reference = trim(properties.getPreviousRoot());
        return reference.isEmpty() ? null : parse(reference, properties, PREVIOUS_SETTING);
    }

    RootKey parse(String reference, KeyProperties properties, String setting) {
        int colon = reference.indexOf(':');
        String scheme = colon > 0 ? reference.substring(0, colon) : "";
        String rest = colon > 0 ? reference.substring(colon + 1).trim() : "";
        switch (scheme) {
            case "file" -> {
                Path path = Path.of(rest.startsWith("//") ? rest.substring(2) : rest);
                if (rest.isEmpty() || !Files.isRegularFile(path)) {
                    throw new KeySetupException("The root key file " + path + " named by " + setting + " doesn't "
                            + "exist.", "Point " + setting + " at the file your vault mounts, or create one with: "
                            + "openssl rand -base64 32 > <file>");
                }
                String text;
                try {
                    text = Files.readString(path, StandardCharsets.UTF_8);
                } catch (IOException e) {
                    throw new KeySetupException("The root key file " + path + " named by " + setting
                            + " can't be read.", "Let the gateway read it (only the gateway's own user should).");
                }
                warnIfOthersCanRead(path);
                return new LocalRootKey(RootKey.Kind.FILE, path.toString(), material(text, "The file " + path), false);
            }
            case "env" -> {
                if (!rest.matches("[A-Za-z_][A-Za-z0-9_]{0,127}")) {
                    throw new KeySetupException(setting + " names an environment variable that isn't a valid name.",
                            "Use env:NAME, for example env:WS_GATEWAY_ROOT_KEY_VALUE.");
                }
                String text = environment.apply(rest);
                if (text == null || text.isBlank()) {
                    throw new KeySetupException("The environment variable " + rest + " named by " + setting
                            + " isn't set.", "Set it to your key (32 random bytes in base64), or point " + setting
                            + " at your vault: " + HOW + ".");
                }
                return new LocalRootKey(RootKey.Kind.ENVIRONMENT, rest, material(text, "The variable " + rest), false);
            }
            case "azure-keyvault" -> {
                try {
                    AzureKeyVaultRootKey.check(rest);
                } catch (IllegalArgumentException e) {
                    throw new KeySetupException("The Key Vault address in " + setting + " " + e.getMessage() + ".",
                            "Use azure-keyvault:https://<vault>.vault.azure.net/keys/<name> (a version may follow).");
                }
                try {
                    return new AzureKeyVaultRootKey(rest, azureCredential.get(), http.get(),
                            properties.getAzureAlgorithm(), properties.getAzureTimeout());
                } catch (IllegalArgumentException | IllegalStateException e) {
                    throw new KeySetupException("The root key in Key Vault (" + rest + ") can't be used: "
                            + e.getMessage() + ".", "Check the key exists and is on, and that the gateway's Azure "
                            + "identity may get, wrap and unwrap with it.", e);
                }
            }
            default -> throw new KeySetupException(setting + " isn't a key reference the gateway reads.",
                    "Use " + HOW + ".");
        }
    }

    /** The development root key: created on first start, then read. Never for a real deployment. */
    RootKey developmentKey(Path path) {
        if (!Files.exists(path)) {
            byte[] fresh = new byte[LocalRootKey.KEY_BYTES];
            new SecureRandom().nextBytes(fresh);
            try {
                if (path.getParent() != null) {
                    Files.createDirectories(path.getParent());
                }
                Set<PosixFilePermission> ownerOnly = EnumSet.of(PosixFilePermission.OWNER_READ,
                        PosixFilePermission.OWNER_WRITE);
                try {
                    Files.createFile(path, PosixFilePermissions.asFileAttribute(ownerOnly));
                } catch (UnsupportedOperationException notPosix) {
                    Files.createFile(path);
                }
                Files.writeString(path, Base64.getEncoder().encodeToString(fresh) + "\n", StandardCharsets.UTF_8,
                        StandardOpenOption.TRUNCATE_EXISTING);
                log.warn("Created a development root key in {}. It is for local development only: a real deployment "
                        + "sets {} to the customer's key.", path, ROOT_SETTING);
            } catch (FileAlreadyExistsException raced) {
                // another start created it at the same moment: read that one
            } catch (IOException e) {
                throw new KeySetupException("The development root key " + path + " couldn't be created.",
                        "Let the gateway write to " + path + ", or set " + ROOT_SETTING + " to your key.");
            }
        }
        String text;
        try {
            text = Files.readString(path, StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new KeySetupException("The development root key " + path + " can't be read.",
                    "Let the gateway read it, or set " + ROOT_SETTING + " to your key.");
        }
        warnIfOthersCanRead(path);
        log.warn("The gateway is using the development root key in {}. It is for local development only: a real "
                + "deployment sets {} to the customer's key ({}).", path, ROOT_SETTING, HOW);
        return new LocalRootKey(RootKey.Kind.FILE, path.toString(), material(text, "The file " + path), true);
    }

    /**
     * 32 random bytes in base64 (standard or URL-safe). A passphrase, a short key, or one with too few different
     * bytes to be random (a number string, say) is refused.
     */
    static byte[] material(String text, String source) {
        String s = text == null ? "" : text.strip();
        byte[] key;
        try {
            key = s.contains("-") || s.contains("_") ? Base64.getUrlDecoder().decode(s) : Base64.getDecoder().decode(s);
        } catch (IllegalArgumentException e) {
            key = null;
        }
        if (key == null || key.length != LocalRootKey.KEY_BYTES) {
            throw new KeySetupException(source + " doesn't hold a root key: one is 32 random bytes in base64.",
                    "Create one with: openssl rand -base64 32");
        }
        long distinct = 0;
        boolean[] seen = new boolean[256];
        for (byte b : key) {
            if (!seen[b & 0xff]) {
                seen[b & 0xff] = true;
                distinct++;
            }
        }
        if (distinct < 16) {
            throw new KeySetupException(source + " holds a key that isn't random enough to be a root key.",
                    "Create one with: openssl rand -base64 32");
        }
        return key;
    }

    private static void warnIfOthersCanRead(Path path) {
        try {
            Set<PosixFilePermission> perms = Files.getPosixFilePermissions(path);
            if (perms.contains(PosixFilePermission.OTHERS_READ) || perms.contains(PosixFilePermission.GROUP_READ)) {
                log.warn("The root key file {} can be read by users other than its owner; make it readable by the "
                        + "gateway's own user only", path);
            }
        } catch (IOException | UnsupportedOperationException ignored) {
            // not a POSIX file system: nothing to check
        }
    }

    private static String trim(String s) {
        return s == null ? "" : s.trim();
    }
}
