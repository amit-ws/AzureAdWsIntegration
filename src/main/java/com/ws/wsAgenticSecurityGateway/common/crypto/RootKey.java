package com.ws.wsAgenticSecurityGateway.common.crypto;

/**
 * The customer's root key (engine plan, build order step 55): it wraps the gateway's data keys and nothing else. The
 * gateway stores only wrapped data keys, so a copy of its database opens nothing without the root.
 */
public interface RootKey {

    /** Where a root key comes from. */
    enum Kind {
        /** A file: a key the customer's vault mounts, or the development key. */
        FILE,
        /** An environment variable. */
        ENVIRONMENT,
        /** A key in Azure Key Vault, which wraps and unwraps itself: the root never enters the gateway. */
        AZURE_KEY_VAULT
    }

    /** A data key as a root wrapped it, and the id of the root (for Key Vault, the key version) that wrapped it. */
    record Wrapped(String value, String rootKeyId) {
    }

    Kind kind();

    /** Where the root key is: a path, a variable name or a key address. Never the key itself. */
    String where();

    /** Whether it's the generated development key. */
    boolean development();

    /** The id of the root that wraps new data keys. */
    String id();

    /** Whether this root can unwrap a data key wrapped under {@code rootKeyId}. */
    boolean opens(String rootKeyId);

    /**
     * Wraps a data key. {@code context} names the key and its tenant; a root that can bind it to the wrapped bytes does
     * (the data key's own check binds them for every root).
     */
    Wrapped wrap(byte[] dataKey, byte[] context);

    /** Unwraps a data key this root wrapped under {@code rootKeyId}; throws if it can't. */
    byte[] unwrap(String wrapped, String rootKeyId, byte[] context);
}
