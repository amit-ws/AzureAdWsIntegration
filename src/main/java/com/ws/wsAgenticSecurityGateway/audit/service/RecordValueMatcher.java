package com.ws.wsAgenticSecurityGateway.audit.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.ws.wsAgenticSecurityGateway.common.crypto.SecretCryptoService;
import org.springframework.stereotype.Component;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Base64;

/**
 * Makes the match of a hidden input (build order step 58): HMAC-SHA256 of the value under the tenant's own key for
 * this purpose, made from the tenant's active data key (build order step 55), the first 16 bytes in unpadded
 * base64url, named by the data key's id. Only the gateway can make one, so a match can be compared but not guessed;
 * matches made with different keys (before and after a rotation, or two tenants') never match.
 */
@Component
public class RecordValueMatcher implements RecordInputs.Matcher {

    /** The purpose the tenant's key for matches is made for; nothing else uses this key. */
    static final String PURPOSE = "ws-gateway-record-values/v1";
    private static final int MATCH_BYTES = 16;

    private final SecretCryptoService crypto;

    public RecordValueMatcher(SecretCryptoService crypto) {
        this.crypto = crypto;
    }

    /** The value's match, or null when the tenant's key can't be read (the value is hidden all the same). */
    @Override
    public String match(String tenant, byte[] canonicalValue) {
        if (tenant == null || tenant.isBlank() || canonicalValue == null) {
            return null;
        }
        try {
            return make(crypto.activeKeyId(tenant), canonicalValue);
        } catch (GeneralSecurityException | RuntimeException e) {
            return null;
        }
    }

    /**
     * Whether a kept match is this value's: the match is made again under the key it names, so one made before a key
     * rotation is still recognised. No when it isn't a match, or its key can't be read.
     */
    public boolean sameValue(String match, JsonNode value) {
        int colon = match == null ? -1 : match.lastIndexOf(':');
        if (colon <= 0 || colon == match.length() - 1 || value == null) {
            return false;
        }
        try {
            String made = make(match.substring(0, colon), RecordInputs.canonical(value));
            return MessageDigest.isEqual(made.getBytes(StandardCharsets.UTF_8), match.getBytes(StandardCharsets.UTF_8));
        } catch (GeneralSecurityException | RuntimeException e) {
            return false;
        }
    }

    private String make(String keyId, byte[] canonicalValue) throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(crypto.purposeKey(keyId, PURPOSE), "HmacSHA256"));
        byte[] full = mac.doFinal(canonicalValue);
        return keyId + ":" + Base64.getUrlEncoder().withoutPadding().encodeToString(Arrays.copyOf(full, MATCH_BYTES));
    }
}
