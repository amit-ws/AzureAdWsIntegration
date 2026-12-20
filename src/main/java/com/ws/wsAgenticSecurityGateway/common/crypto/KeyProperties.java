package com.ws.wsAgenticSecurityGateway.common.crypto;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

import java.time.Duration;

/**
 * Where the gateway's keys come from (engine plan, build order step 55). The root key is the customer's: the gateway
 * never runs on a key written into its code. It wraps the per-tenant data keys the gateway makes and stores, which
 * encrypt the secrets and requests it keeps and seal held steps.
 */
@Component
@ConfigurationProperties(prefix = "ws.gateway.keys")
@Data
public class KeyProperties {

    /**
     * The root key, by reference: {@code azure-keyvault:https://<vault>.vault.azure.net/keys/<name>[/<version>]} (Key
     * Vault wraps and unwraps the data keys itself, so the root never enters the gateway), {@code file:/path} (a key
     * the customer's vault mounts as a file), or {@code env:NAME} (a key in an environment variable). A file or
     * variable holds 32 random bytes in base64. Empty: the gateway refuses to start, unless {@link #devGenerate}.
     */
    private String root = "";

    /**
     * The root key that came before {@link #root}, by reference, while the gateway moves its stored keys to the new
     * one: at start every data key the previous root wrapped is wrapped again by the current root. Remove it once the
     * gateway has started with both.
     */
    private String previousRoot = "";

    /**
     * Local development only: with no {@link #root} set, create a root key in {@link #devFile} (readable by its owner
     * only) on first start and use it after that. Never set it in a real deployment.
     */
    private boolean devGenerate = false;

    /** Where a development root key is kept, from the gateway's working folder (the git-ignored config folder). */
    private String devFile = "config/gateway-root.key";

    /** How long a rotation made by another gateway instance can go unseen here. */
    private Duration activeCacheTtl = Duration.ofSeconds(30);

    /** The algorithm Key Vault wraps data keys with (RSA keys: RSA-OAEP-256 or RSA-OAEP). */
    private String azureAlgorithm = "RSA-OAEP-256";

    /** The longest one call to Key Vault may take. */
    private Duration azureTimeout = Duration.ofSeconds(10);
}
