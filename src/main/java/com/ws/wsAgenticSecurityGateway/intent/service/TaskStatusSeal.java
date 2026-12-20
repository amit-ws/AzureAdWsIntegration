package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.common.crypto.KeyUnavailableException;
import com.ws.wsAgenticSecurityGateway.common.crypto.SecretCryptoService;
import com.ws.wsAgenticSecurityGateway.intent.entity.IntentTaskEntity;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.UUID;

/**
 * A request's status, sealed (engine plan, build order step 57). A request's words and plan are fingerprinted when it
 * is made, but its status (open, stopped, revoked), why and when it changed are kept beside them and change later. The
 * seal is a keyed check over the request's id, its fingerprint and those three, made with a key for this purpose from
 * the tenant's data key (build order step 55) and written in the same update as the status. A status changed outside
 * the gateway (a stopped request set open again by hand, say) then no longer matches its seal, and the request is
 * refused at its next use.
 */
public final class TaskStatusSeal {

    /** What the seal's keys are made for, from each tenant's data keys. */
    public static final String PURPOSE = "task-status";
    static final String FORM = "task-status-v1";
    static final DateTimeFormatter MICROS = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSSSSS", Locale.ROOT);

    private TaskStatusSeal() {
    }

    /** The seal of a request's status, made with data key {@code keyId}. */
    public static String seal(SecretCryptoService crypto, String keyId, UUID id, String taskS256, String status,
                              String reason, LocalDateTime changedAt) {
        byte[] key = crypto.purposeKey(keyId, PURPOSE);
        byte[] sealed = CanonicalJson.bytes(List.of(FORM, String.valueOf(id), orEmpty(taskS256), orEmpty(status),
                orEmpty(reason), changedAt == null ? "" : MICROS.format(changedAt)));
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(mac.doFinal(sealed));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HMAC-SHA256 is not available", e);
        }
    }

    /** Whether a stored request's status still matches its seal. No seal, or a key the gateway doesn't have: no. */
    public static boolean matches(SecretCryptoService crypto, IntentTaskEntity row) {
        return row != null && matches(crypto, row.getStatusKeyId(), row.getStatusSeal(), row.getId(),
                row.getTaskS256(), row.getStatus(), row.getStatusReason(), row.getStatusChangedAt());
    }

    /** Whether a status still matches the seal stored with it. */
    public static boolean matches(SecretCryptoService crypto, String keyId, String storedSeal, UUID id,
                                  String taskS256, String status, String reason, LocalDateTime changedAt) {
        if (keyId == null || keyId.isBlank() || storedSeal == null || storedSeal.isBlank() || id == null) {
            return false;
        }
        String expected;
        try {
            expected = seal(crypto, keyId, id, taskS256, status, reason, changedAt);
        } catch (KeyUnavailableException | IllegalArgumentException e) {
            return false;
        }
        return MessageDigest.isEqual(expected.getBytes(StandardCharsets.UTF_8),
                storedSeal.getBytes(StandardCharsets.UTF_8));
    }

    private static String orEmpty(String s) {
        return s == null ? "" : s;
    }
}
