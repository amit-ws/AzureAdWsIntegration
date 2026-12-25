package com.ws.wsAgenticSecurityGateway.intent.binding;

import com.ws.wsAgenticSecurityGateway.intent.service.CanonicalJson;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.UUID;

/**
 * A request's keyed binding chain (build order step 97; basis: protecting authorisation records from unauthorised
 * change, NIST SP 800-53 AU-9). Each value a read brought back is a link: a keyed check over the request, the link's
 * place, everything the row says and the link before it. The key is made for this purpose from the request's own data
 * key, never stored, so nobody without it can add a binding, change one, move it to another request or value, or
 * reorder the chain and still have it check out.
 *
 * <p>The chain's end isn't kept anywhere else: a link taken away, or the chain cut short, only takes bindings away, so
 * a step that needed them is refused, never let through. A link that doesn't check out ends the chain there: neither it
 * nor any link after it counts.
 */
public final class BindingChain {

    /** What the chain's key is made for, from each request's data key. */
    public static final String PURPOSE = "task-bindings";
    static final String LINK_FORM = "task-binding-v1";
    static final String MATCH_FORM = "task-binding-value-v1";
    static final DateTimeFormatter MICROS = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSSSSS", Locale.ROOT);

    private BindingChain() {
    }

    /** A value's keyed match within its request: the same role and key always match, nothing else does. */
    static String match(byte[] key, UUID taskId, String role, String valueKey) {
        return hmac(key, List.of(MATCH_FORM, String.valueOf(taskId), orEmpty(role), orEmpty(valueKey)));
    }

    /** The link of a row at its place, after the link before it (null for the first). */
    static String link(byte[] key, IntentBindingEntity r, String prev) {
        List<Object> fields = new ArrayList<>();
        fields.add(LINK_FORM);
        fields.add(String.valueOf(r.getTaskId()));
        fields.add(r.getSeq());
        fields.add(orEmpty(r.getStatus()));
        fields.add(orEmpty(r.getWhy()));
        fields.add(orEmpty(r.getRole()));
        fields.add(orEmpty(r.getValueMatch()));
        fields.add(orEmpty(r.getValueText()));
        fields.add(orEmpty(r.getSourceCorrelation()));
        fields.add(orEmpty(r.getSourceOwner()));
        fields.add(orEmpty(r.getSourceTool()));
        fields.add(orEmpty(r.getSourcePath()));
        fields.add(r.getRecordIndex());
        fields.add(orEmpty(r.getRecordText()));
        fields.add(r.getCreatedAt() == null ? "" : MICROS.format(r.getCreatedAt()));
        fields.add(orEmpty(prev));
        if (r.getRootMatches() != null) {
            fields.add(r.getRootMatches()); // build order step 113: only a row that says so, so older rows check out
        }
        return hmac(key, fields);
    }

    /**
     * The rows of one request that check out, in order: from the first, each at the place after the one before and
     * with its link right; the first that doesn't ends the chain.
     */
    static List<IntentBindingEntity> intact(byte[] key, UUID taskId, List<IntentBindingEntity> rows) {
        List<IntentBindingEntity> out = new ArrayList<>();
        String prev = null;
        int seq = 0;
        for (IntentBindingEntity r : rows) {
            if (r == null || !taskId.equals(r.getTaskId()) || r.getSeq() != seq + 1
                    || !same(r.getLink(), link(key, r, prev))) {
                break;
            }
            out.add(r);
            prev = r.getLink();
            seq = r.getSeq();
        }
        return out;
    }

    private static boolean same(String a, String b) {
        return a != null && b != null
                && MessageDigest.isEqual(a.getBytes(StandardCharsets.US_ASCII), b.getBytes(StandardCharsets.US_ASCII));
    }

    private static String hmac(byte[] key, List<Object> fields) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(mac.doFinal(CanonicalJson.bytes(fields)));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HMAC-SHA256 is not available", e);
        }
    }

    private static String orEmpty(String s) {
        return s == null ? "" : s;
    }
}
