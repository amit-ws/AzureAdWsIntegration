package com.ws.wsAgenticSecurityGateway.intent.result;

import com.fasterxml.jackson.databind.JsonNode;
import com.ws.wsAgenticSecurityGateway.common.crypto.SecretCryptoService;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.service.HoldKeys;
import io.modelcontextprotocol.spec.McpSchema;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

/**
 * The results of approved calls, kept so the person can finish the answer with them (build order step 71; engine plan
 * M10, "Cards wait 10 minutes, outcomes 2 more"). Modelled on asynchronous approval with stored results: the caller is
 * answered at once, the person approves later, and a repeat of the same request gets the stored result instead of a
 * second run (OpenID CIBA; idempotent replays).
 *
 * <p>When an approved call ends with an answer (it ran, or the tool reported its own failure), its whole answer is
 * kept: encrypted with the tenant's key and bound by a keyed fingerprint to its hold, its request, how the call ended
 * and until when it is kept, which is the card's own expiry plus {@link IntentProperties#getResultKeep()}. Until then
 * the request may be finished: a new turn of the same request, whose steps may use the request past its own lifetime.
 * A kept result is handed only to the agent that asked for the call, once; every other use refuses it, and a result that
 * doesn't verify is never used. Results are deleted once their time is up.
 *
 * <p>Never logs results.
 */
@Slf4j
@Component
public class RequestResultStore {

    /** The wrapper inside the encrypted value, so a value encrypted for something else can't pass for a result. */
    static final String RESULT_WRAPPER = "result:";

    /** How the approved call ended, as kept: it ran, or the tool reported its own failure. */
    public static final String DONE = "DONE";
    public static final String FAILED = "FAILED";
    /**
     * Build order step 98: the answer of a read that ran, waiting for the person to release it. Never counted or used
     * until released, when it becomes {@link #DONE}.
     */
    public static final String HELD = "HELD";

    private final IntentRequestResultRepository repository;
    private final SecretCryptoService crypto;
    private final HoldKeys keys;
    private final IntentProperties properties;

    public RequestResultStore(IntentRequestResultRepository repository, SecretCryptoService crypto, HoldKeys keys,
                              IntentProperties properties) {
        this.repository = repository;
        this.crypto = crypto;
        this.keys = keys;
        this.properties = properties;
    }

    /**
     * What a finished request's kept results allow (for the person's box): until when it may be finished.
     *
     * @param unused the ones that weren't handed over yet: when each was kept, by its hold
     */
    public record Window(Instant until, int kept, int served, Map<UUID, Instant> unused) {
        public Window {
            unused = unused == null ? Map.of() : Map.copyOf(unused);
        }
    }

    /** A kept result handed over: its hold, how the call ended and the tool's answer. */
    public record Served(UUID holdId, String outcome, KeptAnswer answer) {
    }

    // ── Keeping ──────────────────────────────────────────────────────────────────────────────────────────

    /** {@link #keep(UUID, UUID, String, String, Instant, String, Object, boolean, Map, Instant)} for a tool call. */
    @Transactional(timeout = 2)
    public boolean keep(UUID holdId, UUID taskId, String tenant, String outcome, Instant cardExpiry, Object content,
                        boolean toolError, Map<String, Object> structured, Instant now) {
        return keep(holdId, taskId, tenant, outcome, cardExpiry, KeptAnswer.TOOL, content, toolError, structured, now);
    }

    /**
     * Keeps the answer of an approved step that just ended (DONE, or FAILED when the tool reported its own failure):
     * a tool call's, since build order step 88 a prompt's or a resource read's, and since build order step 89 the other
     * agent's reply to work handed to it. Nothing is kept for an answer that
     * isn't the answer of a step of that kind, is too large, or whose card's time is already up. Returns whether it was
     * kept. Never throws: a result that couldn't be kept only means finishing the answer goes on without it (the step
     * never runs again either way).
     *
     * @param holdId     the approved step's hold
     * @param taskId     its request
     * @param tenant     its tenant
     * @param outcome    {@link #DONE} or {@link #FAILED}
     * @param cardExpiry the card's own expiry, from its sealed record
     * @param kind       the step's kind: {@link KeptAnswer#TOOL}, {@link KeptAnswer#PROMPT},
     *                   {@link KeptAnswer#RESOURCE} or {@link KeptAnswer#SKILL}, as its hold names it
     * @param content    the answer: a tool's content blocks, a prompt's answer, a resource read's contents or the
     *                   other agent's reply
     * @param toolError  whether the tool marked the answer as its own failure
     * @param structured the tool's structured part, or null
     * @param now        the time it ended
     */
    @Transactional(timeout = 2)
    public boolean keep(UUID holdId, UUID taskId, String tenant, String outcome, Instant cardExpiry, String kind,
                        Object content, boolean toolError, Map<String, Object> structured, Instant now) {
        if (holdId == null || taskId == null || tenant == null || cardExpiry == null
                || !(DONE.equals(outcome) || FAILED.equals(outcome) || HELD.equals(outcome))) {
            return false;
        }
        Instant keepUntil = cardExpiry.plus(properties.getResultKeep());
        if (!now.isBefore(keepUntil)) {
            return false;
        }
        KeptAnswer answer = answerOf(kind, content, toolError, structured);
        if (answer == null) {
            log.info("Kept results: the answer of hold {} isn't the answer of its kind of step; not kept", holdId);
            return false;
        }
        try {
            String json = answer.toJson();
            int size = json.getBytes(StandardCharsets.UTF_8).length;
            if (size > properties.getMaxKeptResultBytes()) {
                log.info("Kept results: the answer of hold {} is {} bytes, over the {} kept; it shows on the card only",
                        holdId, size, properties.getMaxKeptResultBytes());
                return false;
            }
            String keyId = keys.keyIdFor(tenant);
            String enc = crypto.encryptWith(keyId, tenant, RESULT_WRAPPER + json);
            long until = keepUntil.getEpochSecond();
            String mac = keys.resultId(keyId, holdId, taskId, outcome, until, enc);
            boolean kept = repository.insertIfAbsent(holdId, tenant, taskId, outcome, enc, mac, keyId, utc(now),
                    utc(Instant.ofEpochSecond(until))) == 1;
            if (kept) {
                log.info("Kept results: the answer of hold {} is kept until {} for finishing its request", holdId,
                        Instant.ofEpochSecond(until));
            }
            return kept;
        } catch (RuntimeException e) {
            log.warn("Kept results: the answer of hold {} couldn't be kept ({})", holdId, e.getClass().getSimpleName());
            return false;
        }
    }

    /**
     * Build order step 98: a held answer the person released becomes the finished step's answer, used once to finish
     * its request like any approved step's. Returns whether it was released: false for an answer that isn't held, is
     * someone else's, was changed outside the gateway, or whose time is up. Never throws.
     */
    @Transactional(timeout = 2)
    public boolean release(UUID holdId, UUID taskId, String tenant, Instant now) {
        if (holdId == null || taskId == null || tenant == null) {
            return false;
        }
        try {
            Optional<IntentRequestResultEntity> found = repository.findById(holdId);
            if (found.isEmpty()) {
                return false;
            }
            IntentRequestResultEntity row = found.get();
            if (!tenant.equals(row.getWsTenantName()) || !taskId.equals(row.getTaskId())
                    || !HELD.equals(row.getOutcome()) || !verifies(row)) {
                return false;
            }
            String mac = keys.resultId(row.getKeyId(), holdId, taskId, DONE,
                    instant(row.getKeepUntil()).getEpochSecond(), row.getResultEnc());
            return repository.release(holdId, tenant, mac, utc(now)) == 1;
        } catch (RuntimeException e) {
            log.warn("Kept results: hold {}'s held answer couldn't be released ({})", holdId,
                    e.getClass().getSimpleName());
            return false;
        }
    }

    // ── Reading ──────────────────────────────────────────────────────────────────────────────────────────

    /**
     * Until when the request may be finished: the latest keep time among its kept results that verify and are still
     * kept at {@code now}, with how many it has, how many were handed over and when each of the others was kept.
     * Empty when there is none.
     */
    @Transactional(readOnly = true, timeout = 2)
    public Optional<Window> window(UUID taskId, String tenant, Instant now) {
        if (taskId == null || tenant == null) {
            return Optional.empty();
        }
        Instant until = null;
        int kept = 0;
        int served = 0;
        Map<UUID, Instant> unused = new HashMap<>();
        for (IntentRequestResultEntity row : repository.findByTaskIdAndWsTenantName(taskId, tenant)) {
            if (HELD.equals(row.getOutcome()) || !verifies(row)) {
                continue; // build order step 98: a held answer isn't the request's to finish with yet
            }
            Instant keepUntil = instant(row.getKeepUntil());
            if (!now.isBefore(keepUntil)) {
                continue;
            }
            kept++;
            if (row.getServedAt() != null) {
                served++;
            } else {
                unused.put(row.getId(), instant(row.getStoredAt()));
            }
            if (until == null || keepUntil.isAfter(until)) {
                until = keepUntil;
            }
        }
        return until == null ? Optional.empty() : Optional.of(new Window(until, kept, served, unused));
    }

    /**
     * Hands over a hold's kept result, once: only while it is kept, only if it verifies and reads back, and only to the
     * first caller. Empty for every other case (none kept, its time up, changed, already handed over).
     *
     * @param runId the run of the turn that finishes the answer
     */
    @Transactional(timeout = 2)
    public Optional<Served> serveOnce(UUID holdId, UUID taskId, String tenant, UUID runId, Instant now) {
        if (holdId == null || taskId == null || tenant == null) {
            return Optional.empty();
        }
        Optional<IntentRequestResultEntity> found = repository.findById(holdId);
        if (found.isEmpty()) {
            return Optional.empty();
        }
        IntentRequestResultEntity row = found.get();
        if (!tenant.equals(row.getWsTenantName()) || !taskId.equals(row.getTaskId())) {
            log.error("Kept results: hold {}'s kept result belongs to another request or tenant; not used", holdId);
            return Optional.empty();
        }
        if (row.getServedAt() != null || !now.isBefore(instant(row.getKeepUntil())) || HELD.equals(row.getOutcome())) {
            return Optional.empty();
        }
        if (!verifies(row)) {
            return Optional.empty();
        }
        KeptAnswer answer;
        try {
            String plain = crypto.decryptIfEncrypted(tenant, row.getResultEnc());
            if (plain == null || !plain.startsWith(RESULT_WRAPPER)) {
                log.error("Kept results: hold {}'s kept result is in an unexpected form; not used", holdId);
                return Optional.empty();
            }
            answer = KeptAnswer.fromJson(plain.substring(RESULT_WRAPPER.length()));
        } catch (RuntimeException e) {
            log.error("Kept results: hold {}'s kept result can't be read ({}); not used", holdId,
                    e.getClass().getSimpleName());
            return Optional.empty();
        }
        if (repository.markServed(holdId, tenant, runId, utc(now)) != 1) {
            return Optional.empty(); // another caller had it first, or its time ran out meanwhile
        }
        return Optional.of(new Served(holdId, row.getOutcome(), answer));
    }

    /** Whether a row is intact: its fingerprint, made with the key it names, covers what is stored. */
    private boolean verifies(IntentRequestResultEntity row) {
        try {
            String enc = row.getResultEnc();
            if (enc == null || !crypto.isEncryptedValue(enc)
                    || !Objects.equals(SecretCryptoService.keyIdOf(enc), row.getKeyId())) {
                log.error("Kept results: hold {}'s kept result isn't sealed with the key it names; not used",
                        row.getId());
                return false;
            }
            String expected = keys.resultId(row.getKeyId(), row.getId(), row.getTaskId(), row.getOutcome(),
                    instant(row.getKeepUntil()).getEpochSecond(), enc);
            if (!HoldKeys.same(expected, row.getResultMac())) {
                log.error("Kept results: hold {}'s kept result was changed outside the gateway; not used", row.getId());
                return false;
            }
            return true;
        } catch (RuntimeException e) {
            log.error("Kept results: hold {}'s kept result couldn't be checked ({}); not used", row.getId(),
                    e.getClass().getSimpleName());
            return false;
        }
    }

    // ── Clean-up ─────────────────────────────────────────────────────────────────────────────────────────

    /** Deletes every result whose time is up. Returns how many. */
    @Transactional(timeout = 5)
    public int deleteEnded(Instant now) {
        return repository.deleteKeptUntil(utc(now));
    }

    /** Regular clean-up, on a gateway that runs the intent background jobs. */
    @Scheduled(fixedDelayString = "${ws.gateway.intent.result-sweep-interval-ms:60000}")
    public void sweep() {
        if (!properties.isBackgroundJobs()) {
            return;
        }
        try {
            int deleted = deleteEnded(Instant.now());
            if (deleted > 0) {
                log.info("Kept results: deleted {} whose time was up", deleted);
            }
        } catch (RuntimeException e) {
            log.warn("Kept results: clean-up failed ({})", e.getClass().getSimpleName());
        }
    }

    // ── Helpers ──────────────────────────────────────────────────────────────────────────────────────────

    /**
     * The answer as it is kept, for a step of this kind: a tool's blocks, a prompt's answer, or a resource read's
     * contents (build order step 88), or the other agent's reply as an object (build order step 89); null when the
     * answer isn't one of its kind.
     */
    static KeptAnswer answerOf(String kind, Object content, boolean toolError, Map<String, Object> structured) {
        if (KeptAnswer.PROMPT.equals(kind)) {
            return content instanceof McpSchema.GetPromptResult prompt && prompt.messages() != null
                    ? KeptAnswer.ofPrompt(prompt) : null;
        }
        if (KeptAnswer.RESOURCE.equals(kind)) {
            List<McpSchema.ResourceContents> read = readContents(content);
            return read != null ? KeptAnswer.ofResource(read) : null;
        }
        if (KeptAnswer.SKILL.equals(kind)) {
            return content instanceof JsonNode reply && reply.isObject() ? KeptAnswer.ofSkill(reply) : null;
        }
        if (!KeptAnswer.TOOL.equals(kind)) {
            return null;
        }
        List<McpSchema.Content> blocks = blocks(content);
        return blocks != null ? new KeptAnswer(blocks, toolError, structured) : null;
    }

    private static List<McpSchema.ResourceContents> readContents(Object content) {
        if (!(content instanceof List<?> list)) {
            return null;
        }
        List<McpSchema.ResourceContents> out = new ArrayList<>(list.size());
        for (Object o : list) {
            if (!(o instanceof McpSchema.ResourceContents c)) {
                return null;
            }
            out.add(c);
        }
        return out;
    }

    /** An MCP tool's content blocks, or null for anything else. */
    private static List<McpSchema.Content> blocks(Object content) {
        if (!(content instanceof List<?> list)) {
            return null;
        }
        List<McpSchema.Content> out = new ArrayList<>(list.size());
        for (Object o : list) {
            if (!(o instanceof McpSchema.Content c)) {
                return null;
            }
            out.add(c);
        }
        return out;
    }

    private static LocalDateTime utc(Instant t) {
        return LocalDateTime.ofEpochSecond(t.getEpochSecond(), 0, ZoneOffset.UTC);
    }

    private static Instant instant(LocalDateTime t) {
        return t.toInstant(ZoneOffset.UTC);
    }
}
