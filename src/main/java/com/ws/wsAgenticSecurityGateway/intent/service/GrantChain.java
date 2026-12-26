package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.common.crypto.KeyUnavailableException;
import com.ws.wsAgenticSecurityGateway.common.crypto.SecretCryptoService;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldStatus;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;

/**
 * A request's chain of the person's answers about values to add (engine plan, build order step 70; basis: protecting
 * authorisation records from unauthorised change, NIST SP 800-53 AU-9). Each answer, added or not added, is a link: a
 * keyed check over the request, the answer's place in the chain, the hold, the value's identity, the answer, when it
 * was given and the link before it. The request keeps the chain's end (how many answers and the last link) under a
 * keyed check of its own, made when the request is made and moved with every answer under the request's row lock. The
 * keys are made for this purpose from the request's own data key (build order step 55), never stored.
 *
 * <p>So without the key nobody can add, remove, change, reorder or move an answer to another value or request and still
 * have the chain check out. A chain that doesn't check out counts no value as added, and no value the request doesn't
 * name is offered to the person again: the request keeps only what it named.
 *
 * <p>Since build order step 114 the person's answer to a request's plan is a link too: added means they confirmed it,
 * and a plan whose answer isn't in an intact chain confirms nothing.
 *
 * <p>What the chain can't see on its own: the whole chain and its end put back as they were at an earlier moment, by
 * someone who kept a copy of the rows and can write the database. Each answer's own record is kept in the tenant's
 * record chain (build order step 57), and the run reports and the records check compare the two.
 */
public final class GrantChain {

    /** What the chain's keys are made for, from each request's data key. */
    public static final String PURPOSE = "task-grants";
    static final String LINK_FORM = "task-grant-v1";
    static final String END_FORM = "task-grants-end-v1";
    static final DateTimeFormatter MICROS = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSSSSS", Locale.ROOT);

    private GrantChain() {
    }

    /** The person's answer about one value. */
    public enum Answer {
        ADDED, NOT_ADDED;

        /** The answer a stored word names, or null for anything else. */
        static Answer of(String word) {
            if (word == null) {
                return null;
            }
            for (Answer a : values()) {
                if (a.name().equals(word)) {
                    return a;
                }
            }
            return null;
        }
    }

    /** How a chain checked. */
    public enum State {
        /** Every answer is in the chain, unchanged, and the chain ends where the request says it does. */
        INTACT,
        /** Something was changed outside the gateway: see {@link Problem}. */
        CHANGED,
        /** The request's key isn't available to this gateway, so the chain can't be checked. */
        KEY_UNAVAILABLE
    }

    /** What didn't check out (for the logs and the admin's records check; never shown to the person as is). */
    public enum Problem {
        /** The request keeps no end for its chain: it was taken away. */
        NO_END,
        /** The chain's end doesn't match its keyed check, or the last link isn't the end the request keeps. */
        END_CHANGED,
        /** A link doesn't match what it says, or is incomplete. */
        LINK_CHANGED,
        /** Links are missing, repeated or out of place. */
        MISSING,
        /** The person's answer is on a hold that isn't in the chain. */
        UNCHAINED_ANSWER,
        /** A hold's status no longer agrees with the answer its link keeps. */
        ANSWER_CHANGED
    }

    /** One value-to-add hold as stored: its identity, value, status and chain fields (null when not chained). */
    public record Row(UUID holdId, String addKey, String status, Integer seq, String answer, LocalDateTime at,
                      String link) {

        boolean chained() {
            return seq != null || answer != null || at != null || link != null;
        }
    }

    /** The chain's end as the request keeps it. */
    public record End(Integer count, String last, String seal) {
    }

    /**
     * A chain, checked: its state, what didn't check out, and, when intact, each chained hold's answer and when it was
     * given (UTC, build order step 115).
     */
    public record Check(State state, Problem problem, Map<UUID, Answer> answers, int count, String last,
                        Map<UUID, LocalDateTime> at) {

        public Check {
            at = at == null ? Map.of() : at;
        }

        /** A check that doesn't say when the answers were given. */
        public Check(State state, Problem problem, Map<UUID, Answer> answers, int count, String last) {
            this(state, problem, answers, count, last, Map.of());
        }

        public boolean intact() {
            return state == State.INTACT;
        }

        /** How many answers the chain holds, as the given answer. */
        public int count(Answer answer) {
            return (int) answers.values().stream().filter(a -> a == answer).count();
        }

        static Check changed(Problem problem) {
            return new Check(State.CHANGED, problem, Map.of(), 0, null);
        }
    }

    /** The keyed check of a chain's end, made with the request's data key {@code keyId}. */
    public static String end(SecretCryptoService crypto, String keyId, UUID taskId, int count, String last) {
        return end(crypto.purposeKey(keyId, PURPOSE), taskId, count, last);
    }

    /** The link of the answer at {@code seq} (from 1), made with the request's data key {@code keyId}. */
    public static String link(SecretCryptoService crypto, String keyId, UUID taskId, int seq, UUID holdId,
                              String addKey, Answer answer, LocalDateTime at, String prev) {
        return link(crypto.purposeKey(keyId, PURPOSE), taskId, seq, holdId, addKey, answer, at, prev);
    }

    static String end(byte[] key, UUID taskId, int count, String last) {
        return hmac(key, List.of(END_FORM, String.valueOf(taskId), count, orEmpty(last)));
    }

    static String link(byte[] key, UUID taskId, int seq, UUID holdId, String addKey, Answer answer, LocalDateTime at,
                       String prev) {
        return hmac(key, List.of(LINK_FORM, String.valueOf(taskId), seq, String.valueOf(holdId), orEmpty(addKey),
                answer.name(), at == null ? "" : MICROS.format(at), orEmpty(prev)));
    }

    /**
     * Checks a request's chain from its stored end and every one of its value-to-add holds. Intact only when the end
     * matches its keyed check, the chained holds are exactly links 1 to the end's count, each link matches its hold and
     * the link before it, the last link is the end's, every answered hold is in the chain, and each chained hold's
     * status agrees with its answer. Never throws.
     */
    public static Check check(SecretCryptoService crypto, String keyId, UUID taskId, End end, List<Row> rows) {
        if (taskId == null) {
            return Check.changed(Problem.NO_END);
        }
        byte[] key;
        try {
            key = crypto.purposeKey(keyId, PURPOSE);
        } catch (KeyUnavailableException | IllegalArgumentException e) {
            return new Check(State.KEY_UNAVAILABLE, null, Map.of(), 0, null);
        }
        if (end == null || end.count() == null || end.count() < 0 || end.seal() == null) {
            return Check.changed(Problem.NO_END);
        }
        if (!same(end(key, taskId, end.count(), end.last()), end.seal())) {
            return Check.changed(Problem.END_CHANGED);
        }
        List<Row> linked = new ArrayList<>();
        for (Row r : rows == null ? List.<Row>of() : rows) {
            if (r == null) {
                continue;
            }
            if (r.chained()) {
                linked.add(r);
            } else if (answered(r.status())) {
                return Check.changed(Problem.UNCHAINED_ANSWER);
            }
        }
        if (linked.size() != end.count()) {
            return Check.changed(Problem.MISSING);
        }
        if (linked.stream().anyMatch(r -> r.seq() == null)) {
            return Check.changed(Problem.LINK_CHANGED);
        }
        linked.sort(Comparator.comparing(Row::seq));
        Map<UUID, Answer> answers = new LinkedHashMap<>();
        Map<UUID, LocalDateTime> at = new LinkedHashMap<>();
        String prev = null;
        for (int i = 0; i < linked.size(); i++) {
            Row r = linked.get(i);
            if (r.seq() != i + 1) {
                return Check.changed(Problem.MISSING);
            }
            Answer a = Answer.of(r.answer());
            if (a == null || r.at() == null || r.link() == null || r.holdId() == null) {
                return Check.changed(Problem.LINK_CHANGED);
            }
            if (!same(link(key, taskId, i + 1, r.holdId(), r.addKey(), a, r.at(), prev), r.link())) {
                return Check.changed(Problem.LINK_CHANGED);
            }
            if (!agrees(a, r.status())) {
                return Check.changed(Problem.ANSWER_CHANGED);
            }
            answers.put(r.holdId(), a);
            at.put(r.holdId(), r.at());
            prev = r.link();
        }
        if (!Objects.equals(prev, end.last())) {
            return Check.changed(Problem.END_CHANGED);
        }
        return new Check(State.INTACT, null, Collections.unmodifiableMap(answers), linked.size(), prev,
                Collections.unmodifiableMap(at));
    }

    /** Whether a hold's status says the person answered it (added, then perhaps run; or not added). */
    static boolean answered(String status) {
        HoldStatus s = statusOf(status);
        return s != null && (s.isAdded() || s == HoldStatus.REJECTED);
    }

    private static boolean agrees(Answer a, String status) {
        HoldStatus s = statusOf(status);
        return s != null && (a == Answer.ADDED ? s.isAdded() : s == HoldStatus.REJECTED);
    }

    private static HoldStatus statusOf(String status) {
        if (status == null) {
            return null;
        }
        try {
            return HoldStatus.valueOf(status);
        } catch (IllegalArgumentException e) {
            return null;
        }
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
