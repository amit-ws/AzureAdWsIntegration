package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.common.crypto.SecretCryptoService;
import org.springframework.stereotype.Component;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.UUID;

/**
 * The keyed seal and fingerprints of holds (intent-authZ MVP, piece 8): HMAC-SHA256 with keys made from a tenant's data
 * key (engine plan, build order step 55), never stored in the database.
 *
 * <p>Two keys, never mixed. The <b>seal</b> key signs only a hold's own stored bytes, so someone who can write the
 * database but has no key can't change a hold and make it verify. The <b>fingerprint</b> key makes the call's identity
 * and the fingerprints that bind the encrypted copies; each input is tagged with what it is and bound to its task or
 * hold. So nothing an agent sends (arguments shaped like a hold, say) can ever produce a valid seal, the database can't
 * be used to guess arguments, and equal calls in different tasks don't look equal.
 *
 * <p>Every seal names its key: a hold records the key it was sealed with and is checked with that key, so it still
 * verifies after the tenant's key is rotated. A call's identity is made with the key its task was sealed with, for the
 * task's whole life, so the same call in the same task always gets the same identity (the one-hold-per-call key and
 * running an approved call rely on that), whatever was rotated in between. A hold or task from before keys had ids is
 * checked with the old key, if its setting is set; otherwise it doesn't verify.
 */
@Component
public class HoldKeys {

    static final String SEAL_PURPOSE = "ws-intent-hold-seal/v1";
    static final String FINGERPRINT_PURPOSE = "ws-intent-hold-fingerprint/v1";

    private final SecretCryptoService crypto;
    private final TaskKeyIds tasks;

    public HoldKeys(SecretCryptoService crypto, TaskKeyIds tasks) {
        this.crypto = crypto;
        this.tasks = tasks;
    }

    /** Which key each task was sealed with (the same answer every part of a task's checks uses). */
    TaskKeyIds tasks() {
        return tasks;
    }

    /** The key a new hold of the tenant is sealed with: the tenant's ACTIVE key. */
    public String keyIdFor(String tenant) {
        return crypto.activeKeyId(tenant);
    }

    /** The seal of a hold's stored bytes with the hold's key (the seal key; nothing else is ever signed with it). */
    public String seal(String keyId, String holdJson) {
        return hmac(crypto.purposeKey(keyId, SEAL_PURPOSE), "hold", holdJson.getBytes(StandardCharsets.UTF_8));
    }

    /** A call's identity within its task: the canonical identity bytes, which name the task, with the task's key. */
    public String callId(UUID taskId, byte[] identity) {
        return hmac(crypto.purposeKey(tasks.keyIdOf(taskId), FINGERPRINT_PURPOSE), "call", identity);
    }

    /**
     * A value's identity within its request (build order step 69), with the task's key for the task's whole life, so
     * the same value in the same request always gets the same identity (one value to add per value per request relies
     * on it). The value is the door's own key for it, as the request's checks compare values.
     */
    public String addId(UUID taskId, String valueKey) {
        return hmac(crypto.purposeKey(tasks.keyIdOf(taskId), FINGERPRINT_PURPOSE), "add",
                (taskId + "\u0000" + valueKey).getBytes(StandardCharsets.UTF_8));
    }

    /** The fingerprint binding a value to add's encrypted copy to its hold, with the hold's key (build order step 69). */
    public String addValueId(String keyId, UUID holdId, String valueJson) {
        return hmac(crypto.purposeKey(keyId, FINGERPRINT_PURPOSE), "addValue",
                (holdId + "\u0000" + valueJson).getBytes(StandardCharsets.UTF_8));
    }

    /**
     * The fingerprint of the person's answer adding a value to its request (build order step 69), with the hold's key:
     * only the gateway can make it, so an added value whose fingerprint doesn't match was never added by the person.
     */
    public String addGrantId(String keyId, UUID holdId) {
        return hmac(crypto.purposeKey(keyId, FINGERPRINT_PURPOSE), "addGrant",
                (holdId + "\u0000added").getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Build order step 114: the fingerprint of the person's yes to a request's plan, with the hold's key, over the hold
     * and exactly what they filled in: only the gateway can make it, so an answer written, swapped or changed outside
     * the gateway confirms nothing.
     */
    public String planGrantId(String keyId, UUID holdId, String answerJson) {
        return hmac(crypto.purposeKey(keyId, FINGERPRINT_PURPOSE), "planGrant",
                (holdId + "\u0000" + answerJson).getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Build order step 87: the fingerprint of a value the person types again on a held step's card, with the hold's
     * key, bound to the hold, the value's place on the card and its kind. Only the gateway can make it, and the value
     * is never kept: what the person types is checked by making its fingerprint again.
     */
    public String retypeId(String keyId, UUID holdId, int place, String kind, String key) {
        return hmac(crypto.purposeKey(keyId, FINGERPRINT_PURPOSE), "retype",
                (holdId + "\u0000" + place + "\u0000" + kind + "\u0000" + key).getBytes(StandardCharsets.UTF_8));
    }

    /** The fingerprint binding a hold's encrypted arguments to that hold, with the hold's key. */
    public String argsId(String keyId, UUID holdId, String argsJson) {
        return hmac(crypto.purposeKey(keyId, FINGERPRINT_PURPOSE), "args",
                (holdId + "\u0000" + argsJson).getBytes(StandardCharsets.UTF_8));
    }

    /** The fingerprint binding a hold's encrypted policy request to that hold, with the hold's key. */
    public String pdpId(String keyId, UUID holdId, String pdpJson) {
        return hmac(crypto.purposeKey(keyId, FINGERPRINT_PURPOSE), "pdp",
                (holdId + "\u0000" + pdpJson).getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Build order step 71: the fingerprint binding an approved call's kept result to its hold and request, with the
     * hold's key. It covers the encrypted result as stored, how the call ended and until when the result is kept, so a
     * result moved to another hold, given a longer life or swapped in the database doesn't verify.
     */
    public String resultId(String keyId, UUID holdId, UUID taskId, String outcome, long keepUntil, String resultEnc) {
        return hmac(crypto.purposeKey(keyId, FINGERPRINT_PURPOSE), "result",
                (holdId + "\u0000" + taskId + "\u0000" + outcome + "\u0000" + keepUntil + "\u0000" + resultEnc)
                        .getBytes(StandardCharsets.UTF_8));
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
