package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.common.crypto.SecretCryptoService;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import jakarta.annotation.PostConstruct;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.UUID;

/**
 * The keyed seal and fingerprints of holds (intent-authZ MVP, piece 8): HMAC-SHA256 with keys derived from the gateway's
 * encryption key, never stored in the database.
 *
 * <p>Two keys, never mixed. The <b>seal</b> key signs only a hold's own stored bytes, so someone who can write the
 * database but has no key can't change a hold and make it verify. The <b>fingerprint</b> key makes the call's identity
 * and the fingerprints that bind the encrypted copies; each input is tagged with what it is and bound to its task or
 * hold. So nothing an agent sends (arguments shaped like a hold, say) can ever produce a valid seal, the database can't
 * be used to guess arguments, and equal calls in different tasks don't look equal. Everything is deterministic, so the
 * same call in the same task always gets the same identity (the one-hold-per-call key relies on that).
 *
 * <p>Only as strong as the key: with no key configured the gateway uses its built-in key from the source code, which
 * protects nothing against someone who has the source. It warns about that at startup.
 */
@Slf4j
@Component
public class HoldKeys {

    static final String SEAL_PURPOSE = "ws-intent-hold-seal/v1";
    static final String FINGERPRINT_PURPOSE = "ws-intent-hold-fingerprint/v1";

    private final byte[] sealKey;
    private final byte[] fingerprintKey;
    private final boolean builtInKey;
    private final IntentProperties properties;

    public HoldKeys(SecretCryptoService crypto, IntentProperties properties) {
        this.sealKey = crypto.derivePurposeKey(SEAL_PURPOSE);
        this.fingerprintKey = crypto.derivePurposeKey(FINGERPRINT_PURPOSE);
        this.builtInKey = crypto.usesBuiltInKey();
        this.properties = properties;
    }

    @PostConstruct
    void warnOnBuiltInKey() {
        if (builtInKey) { // in every state: a step may run in On whatever state the gateway started in
            log.warn("Intent holds are sealed and their arguments encrypted with the gateway's built-in key, which is "
                    + "in the source code. Set ws.gateway.server-config-encryption.key "
                    + "(WS_GATEWAY_SERVER_CONFIG_ENCRYPTION_KEY) in any real deployment.");
        }
    }

    /** The seal of a hold's stored bytes (the seal key; nothing else is ever signed with it). */
    public String seal(String holdJson) {
        return hmac(sealKey, "hold", holdJson.getBytes(StandardCharsets.UTF_8));
    }

    /** A call's identity within its task: the canonical identity bytes, which name the task. */
    public String callId(byte[] identity) {
        return hmac(fingerprintKey, "call", identity);
    }

    /** The fingerprint binding a hold's encrypted arguments to that hold. */
    public String argsId(UUID holdId, String argsJson) {
        return hmac(fingerprintKey, "args", (holdId + "\u0000" + argsJson).getBytes(StandardCharsets.UTF_8));
    }

    /** The fingerprint binding a hold's encrypted policy request to that hold. */
    public String pdpId(UUID holdId, String pdpJson) {
        return hmac(fingerprintKey, "pdp", (holdId + "\u0000" + pdpJson).getBytes(StandardCharsets.UTF_8));
    }

    /** Whether two seals or fingerprints are equal, compared in constant time. */
    public static boolean same(String a, String b) {
        return a != null && b != null
                && MessageDigest.isEqual(a.getBytes(StandardCharsets.US_ASCII), b.getBytes(StandardCharsets.US_ASCII));
    }

    /** Unpadded base64url HMAC-SHA256 (43 characters) of "tag" NUL bytes. */
    private static String hmac(byte[] key, String tag, byte[] bytes) {
        try {
            Mac m = Mac.getInstance("HmacSHA256");
            m.init(new SecretKeySpec(key, "HmacSHA256"));
            m.update(tag.getBytes(StandardCharsets.US_ASCII));
            m.update((byte) 0);
            return Base64.getUrlEncoder().withoutPadding().encodeToString(m.doFinal(bytes));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HMAC-SHA256 is not available", e);
        }
    }
}
