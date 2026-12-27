package com.ws.wsAgenticSecurityGateway.intent.service;

import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.ws.wsAgenticSecurityGateway.common.crypto.KeyRing;
import com.ws.wsAgenticSecurityGateway.common.crypto.SecretCryptoService;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.capture.PlanReader;
import com.ws.wsAgenticSecurityGateway.intent.entity.IntentTaskEntity;
import com.ws.wsAgenticSecurityGateway.intent.limit.RequestLimits;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureInfo;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureMethod;
import com.ws.wsAgenticSecurityGateway.intent.model.Clause;
import com.ws.wsAgenticSecurityGateway.intent.model.EarlierValue;
import com.ws.wsAgenticSecurityGateway.intent.model.ExcludedValue;
import com.ws.wsAgenticSecurityGateway.intent.model.Money;
import com.ws.wsAgenticSecurityGateway.intent.model.NewTask;
import com.ws.wsAgenticSecurityGateway.intent.model.OfferCause;
import com.ws.wsAgenticSecurityGateway.intent.model.PlanState;
import com.ws.wsAgenticSecurityGateway.intent.model.RequestPlan;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredTask;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskCheck;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskEnvelope;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskMode;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskRef;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSlot;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskState;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskTarget;
import com.ws.wsAgenticSecurityGateway.intent.model.TurnWords;
import com.ws.wsAgenticSecurityGateway.intent.repository.IntentTaskRepository;
import jakarta.annotation.PostConstruct;
import lombok.extern.slf4j.Slf4j;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Keeps each person's task (intent-authZ MVP, piece 3): one task per console turn, stored as exact fingerprinted
 * bytes with the person's words encrypted next to it, and a check every later step uses to decide whether it may use
 * the task.
 *
 * <p><b>Integrity.</b> The check reads the row fresh every time (no cache, so a database edit can't hide), re-hashes
 * the stored bytes, compares them with the stored fingerprint and with the fingerprint sealed into the caller's
 * token, and then reads owner, tenant and expiry from the verified bytes, never from the plain columns.
 *
 * <p><b>One task per turn.</b> A turn is (tenant, person, front door, turn id). The same words in the same turn get
 * the same task; different words in the same turn are refused. An expired or stopped task is returned as it is, so
 * a turn can't be refreshed with a new task.
 *
 * <p><b>Timing.</b> Creating a task commits on its own (no surrounding transaction), so the row exists before the
 * first step that uses it is sent. Methods take {@code now} so tests control time.
 *
 * <p><b>Format.</b> Since build order step 65 a task is kept in format 3: each part of the request with its values
 * ({@link Clause}, step 64), sealed with where it came from ({@link TaskEnvelope.Seal}): who made it (a person; automated
 * jobs are reserved and refused), the door and conversation, the form it was read with and the key that sealed it. The
 * seal is inside the bytes the fingerprint covers, and its key must be the one kept beside the task. A task an earlier
 * version stored in another format is never read as this one: a step that names it has no usable request (the person
 * asks again), screens skip it, and it stays in the table as it was, for the records. At startup the gateway says how
 * many there are, and refuses to start without the table's one-request-per-turn key.
 */
@Slf4j
@Service
public class TaskStore implements TaskKeyIds {

    static final int FORMAT_VERSION = 3;
    /**
     * The canonical bytes of a task in this format always have this text: the envelope's keys are sorted and "v" is the
     * one before "wordsS256", and a quote inside a value is always escaped, so no value can contain it.
     */
    static final String FORMAT_MARK = "\"v\":" + FORMAT_VERSION + ",\"wordsS256\":\"";
    /** The most parts one request may have, and the most values one part may name for each of its parts. */
    static final int MOST_PARTS = 20;
    static final int MOST_VALUES = 50;
    /** The most amounts and excluded values one request may keep. */
    static final int MOST_AMOUNTS = 20;
    /** A conversation id as a door sends one (build order step 65): short, and only visible ASCII. */
    static final int MAX_CONVERSATION_LENGTH = 128;
    /** A fingerprint as {@link CanonicalJson#s256} writes one: 43 characters of URL-safe base64. */
    private static final Pattern S256 = Pattern.compile("[A-Za-z0-9_-]{43}");
    /** A config pack's action, as its forms name one ("look-up", "rebook"). */
    private static final Pattern ACTION = Pattern.compile("[a-z0-9][a-z0-9-]{0,63}");
    /** A part of a request, as a config pack names parts ("target", "new-value"). */
    private static final Pattern ROLE = Pattern.compile("[a-z][a-z-]{0,31}");
    static final int MAX_WORDS_BYTES = TurnWords.MAX_WORDS_BYTES;
    static final int MAX_TURN_ID_LENGTH = TurnWords.MAX_TURN_ID_LENGTH;
    static final String ACTIVE = "ACTIVE";
    static final String REVOKED = "REVOKED";
    static final String STOPPED = "STOPPED";
    /**
     * Build order step 72: the same person's newer message in the same conversation at the same door ended the request.
     * Its later steps are refused; an action the person approves on one of its exact-action cards still runs once.
     */
    static final String SUPERSEDED = "SUPERSEDED";
    /** An id no request has (build order step 73): leaves no request out of a conversation query. */
    static final UUID NO_TASK = new UUID(0L, 0L);
    /** Why a request was ended by a newer message: kept in its status reason, sealed with its status (step 72). */
    public static final String END_NEWER_MESSAGE = "ended by a newer message";
    /** The most values the person typed in their earlier messages that a request keeps (build order step 75). */
    static final int MOST_EARLIER = 10;
    /** The most values the answers to those messages brought back that a request keeps (build order step 113). */
    static final int MOST_EARLIER_BACK = 10;
    /** The most people the sends of those messages went to that a request keeps (build order step 113). */
    static final int MOST_EARLIER_RECIPIENTS = 5;
    /** The longest name a request keeps as one it couldn't match, in characters (build order step 78). */
    static final int MAX_UNMATCHED_NAME = 60;
    /** The longest value from an earlier message a request keeps, in characters (build order step 75). */
    static final int MAX_EARLIER_VALUE = 256;

    /** The longest name, line or label of a request's plan, in characters (build order step 114). */
    static final int MAX_PLAN_TEXT = 255;

    /** The most earlier requests one newer message ends, or looks at for cards to replace, at once (step 72). */
    static final int MOST_IN_CONVERSATION = 20;

    /** Why a task was stopped (kept in the task's status reason). A step repeated too often. */
    public static final String STOP_LOOP = "loop";
    /** One of the request's steps ran while task checks were off, so the request can't go on once they are on (M0b). */
    public static final String STOP_INTENT_OFF = "intent-off";
    /** The person pressed Stop. */
    public static final String STOP_PERSON = "stopped by the person";
    /** Too many of the request's steps were refused, whatever they were (M1): the refusal limit. */
    public static final String STOP_REFUSALS = "too many steps were refused";
    /** A gateway admin ended the request (build order step 13). */
    public static final String STOP_ADMIN = "ended by an administrator";

    /**
     * Fixed wrapper put around the words before encrypting. The crypto helper skips text that already looks
     * encrypted; a person can type anything, so the wrapper makes sure their words are always encrypted.
     */
    static final String WORDS_WRAPPER = "words:";

    /** Reads only the format number of stored bytes, whatever else they hold. */
    private static final ObjectMapper LENIENT = new ObjectMapper();

    private static final ObjectMapper READER = JsonMapper.builder()
            .enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
            .enable(DeserializationFeature.FAIL_ON_NULL_FOR_PRIMITIVES)
            .enable(DeserializationFeature.FAIL_ON_MISSING_CREATOR_PROPERTIES)
            .enable(DeserializationFeature.FAIL_ON_NUMBERS_FOR_ENUMS)
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .build();

    private final IntentTaskRepository repository;
    private final SecretCryptoService crypto;
    private final IntentProperties properties;
    private volatile RequestLimits limits;
    private volatile PlanStates plans;
    private final TaskStateRegistry states;
    /** Recently read tasks' key ids ("" for a task from before keys had ids), the oldest dropped past 10,000. */
    private final Map<UUID, String> keyIds = Collections.synchronizedMap(new LinkedHashMap<>(256, 0.75f, true) {
        @Override
        protected boolean removeEldestEntry(Map.Entry<UUID, String> eldest) {
            return size() > 10_000;
        }
    });

    /**
     * A task for a turn, and whether this call stored it (piece 13): false when the turn already had a task for the same
     * words, including one a parallel call stored a moment ago.
     */
    public record Created(TaskRef ref, boolean stored, TaskEnvelope envelope) {
        public Created(TaskRef ref, boolean stored) {
            this(ref, stored, null);
        }
    }

    /** The same turn already has a task with different words. */
    public static class TaskConflictException extends RuntimeException {
        public TaskConflictException(String message) {
            super(message);
        }
    }

    public TaskStore(IntentTaskRepository repository, SecretCryptoService crypto,
                     IntentProperties properties, TaskStateRegistry states) {
        this.repository = repository;
        this.crypto = crypto;
        this.properties = properties;
        this.states = states;
    }

    /**
     * Where a door's request lifetimes come from (build order step 62): the config pack of the door the words came
     * through, never longer than the gateway's own. Without it every request lasts the gateway's own lifetime.
     */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setLimits(RequestLimits limits) {
        this.limits = limits;
    }

    /**
     * Where a request's plan stands is read from its card (build order step 114). Set later than the rest, since the
     * cards' own keys come from the requests here. Without it a request with a plan runs nothing.
     */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setPlans(@org.springframework.context.annotation.Lazy PlanStates plans) {
        this.plans = plans;
    }

    /**
     * Build order step 114: a request with a plan, as it stands now. Once the person confirmed the plan, it is the
     * request as they confirmed it, until their answer says; while the card waits it lasts at least as long as the
     * card; otherwise it stays as it was asked. The stored bytes, their fingerprint and the tokens that name it never
     * change. An answer that doesn't have the plan's shape confirms nothing.
     */
    private StoredTask withPlan(StoredTask t, Instant now) {
        RequestPlan plan = t.envelope().task().plan();
        if (plan == null) {
            return t;
        }
        PlanStates from = plans;
        PlanState s = from == null ? PlanState.NOT_ASKED : from.planState(t.id(), plan, now);
        TaskEnvelope e = t.envelope();
        if (s.confirmed()) {
            if (PlanReader.fits(plan, s.answer())) {
                return t.with(s, PlanReader.confirmed(e, s.answer()));
            }
            log.warn("Task {}: the answer to its plan doesn't have the plan's shape; it confirms nothing", t.id());
            return t.with(new PlanState(PlanState.At.CHANGED, s.cardId(), s.expiresAt(), null, false), e);
        }
        if (s.at() == PlanState.At.WAITING && s.expiresAt() != null && s.expiresAt().getEpochSecond() > e.exp()) {
            return t.with(s, new TaskEnvelope(e.v(), e.id(), e.tenant(), e.owner(), e.turnId(), e.wordsS256(), e.task(),
                    e.iat(), s.expiresAt().getEpochSecond(), e.seal()));
        }
        return t.with(s, e);
    }

    /**
     * Build order step 64: the table must have its one-request-per-turn key, or two parallel calls in one turn could each
     * store a request; the gateway doesn't start without it. Requests stored in an earlier format are counted, not
     * changed: they can't be used, and stay for the records.
     */
    @PostConstruct
    void checkStoredFormat() {
        long key = repository.countTurnKey();
        if (key != 1) {
            throw new IllegalStateException("The intent_task table is missing its unique key uk_intent_task_turn; "
                    + "requests can't be stored safely. Recreate the intent_task table.");
        }
        long older = repository.countNotMarked("%" + FORMAT_MARK + "%");
        if (older > 0) {
            log.warn("{} stored request(s) are in an earlier format: they can't be used (a step naming one has no "
                    + "request, so the person asks again) and are kept as they are for the records", older);
        }
    }

    // ── Finding and creating ─────────────────────────────────────────────────────────────────────────

    /**
     * The task already captured for this turn, if any, so the words aren't captured twice.
     *
     * @throws TaskConflictException if the turn already has a task for different words
     */
    public Optional<TaskRef> findForTurn(String tenant, String ownerSub, String frontDoorAzp, String turnId,
                                         String words) {
        if (isBlank(tenant) || isBlank(ownerSub) || isBlank(frontDoorAzp) || isBlank(turnId) || words == null) {
            return Optional.empty();
        }
        String wordsS256 = CanonicalJson.s256(words);
        return repository.findByWsTenantNameAndOwnerSubAndFrontDoorAzpAndTurnId(tenant, ownerSub, frontDoorAzp, turnId)
                .map(row -> sameWordsOrConflict(row, wordsS256));
    }

    /**
     * Stores a new task and returns the reference to seal into tokens. If the turn already has a task for the same
     * words (including one created a moment ago by a parallel call), that task is returned instead.
     *
     * @throws IllegalArgumentException if anything required is missing or malformed (nothing is stored)
     * @throws TaskConflictException    if the turn already has a task for different words
     */
    public TaskRef create(NewTask t, Instant now) {
        return createTask(t, now).ref();
    }

    /**
     * As {@link #create}, and says whether this call stored the task (piece 13: only a stored task is recorded as
     * captured).
     */
    public Created createTask(NewTask t, Instant now) {
        validate(t);
        String wordsS256 = CanonicalJson.s256(t.words());

        Optional<IntentTaskEntity> existing = findTurnRow(t);
        if (existing.isPresent()) {
            return new Created(sameWordsOrConflict(existing.get(), wordsS256), false);
        }

        UUID id = UUID.randomUUID();
        TaskSpec spec = t.task();
        // A request lasts as long as its door's config pack says, fixed now and never extended (build order step 62).
        RequestLimits l = limits;
        Duration ttl = (l != null ? l : RequestLimits.gateway(properties)).forApp(t.tenant(), t.frontDoorAzp())
                .lifetime(spec.mode() == TaskMode.WRITE || spec.sendAsked());
        long iat = now.getEpochSecond();
        long exp = iat + ttl.getSeconds();

        // The task names its key (build order step 55): its words, and every call's identity in it for its whole life.
        // Since step 65 the key is also inside what the task's fingerprint covers, so it can't be swapped beside it.
        String keyId = crypto.activeKeyId(t.tenant());
        TaskEnvelope envelope = new TaskEnvelope(FORMAT_VERSION, id.toString(), t.tenant(),
                new TaskEnvelope.Owner(t.ownerSub(), t.ownerIdp(), t.frontDoorAzp(), t.ownerEmail()),
                t.turnId(), wordsS256, spec, iat, exp,
                new TaskEnvelope.Seal(t.source(), t.doorId(), t.conversation(), t.conversation() != null
                        ? t.sentAt() : null, t.formDigest(), keyId));
        String taskJson = new String(CanonicalJson.bytes(envelope), StandardCharsets.UTF_8);
        String taskS256 = CanonicalJson.s256(taskJson);
        IntentTaskEntity row = IntentTaskEntity.builder()
                .id(id)
                .wsTenantName(t.tenant())
                .ownerSub(t.ownerSub())
                .ownerIdp(t.ownerIdp())
                .frontDoorAzp(t.frontDoorAzp())
                .ownerEmail(t.ownerEmail())
                .ownerUsername(t.ownerUsername())
                .turnId(t.turnId())
                .wordsEnc(crypto.encryptWith(keyId, t.tenant(), WORDS_WRAPPER + t.words()))
                .keyId(keyId)
                .wordsS256(wordsS256)
                .taskJson(taskJson)
                .taskS256(taskS256)
                .createdAt(utc(iat))
                .expiresAt(utc(exp))
                .status(ACTIVE)
                // Its status sealed from the start (build order step 57), with the same key as its words.
                .statusSeal(TaskStatusSeal.seal(crypto, keyId, id, taskS256, ACTIVE, null, null))
                .statusKeyId(keyId)
                // Build order step 70: the end of its chain of the person's answers about values to add, none yet.
                .grantsCount(0)
                .grantsSeal(GrantChain.end(crypto, keyId, id, 0, null))
                .traceIdHint(t.traceIdHint())
                // Build order step 72: a lookup copy of the conversation sealed inside it, to find its conversation's
                // other requests (each is checked against its own sealed bytes before anything is done to it).
                .conversationId(t.conversation())
                .watchOnly(t.watchOnly())
                .captureMs(t.captureMs())
                .captureMode(t.captureMode())
                .build();
        try {
            repository.save(row);
        } catch (DataIntegrityViolationException race) {
            // A parallel call in the same turn stored its task first: use that one.
            return new Created(findTurnRow(t).map(winner -> sameWordsOrConflict(winner, wordsS256))
                    .orElseThrow(() -> race), false);
        }
        TaskState created = states.register(id, Instant.ofEpochSecond(exp));
        if (!t.watchOnly()) {
            created.firstEnforcedUse(); // nothing to clear for a task captured outside Watch only (M0b)
        }
        log.info("Task {} created: {} task, {} part(s), {} target(s), offer={}, send={}, {} amount(s), by {}, "
                        + "valid for {}s{}", id, spec.mode(), spec.clauses().size(), spec.targets().size(),
                spec.offer(), spec.sendAsked(), spec.ceilings().size(), spec.capture().method(), ttl.getSeconds(),
                t.watchOnly() ? ", in Watch only" : "");
        return new Created(new TaskRef(id, taskS256), true, envelope);
    }

    // ── Checking ─────────────────────────────────────────────────────────────────────────────────────

    /**
     * What a step uses its request for (build order step 72): an ordinary step, the run of a card the person approved
     * (its request's own lifetime isn't checked: the card's sealed expiry bounds the run), or the run of an exact-action
     * card the person approved, the one use a request ended by the person's newer message still allows.
     */
    public enum Use {
        STEP,
        APPROVED_RUN,
        APPROVED_EXACT_ACTION,
        /**
         * Build order step 89: a step an approved run caused (the other agent's own steps, after the person
         * approved work handed to it). It may use the request until that run ends, the {@code usableUntil} it is
         * checked with, whether or not the request's own lifetime has passed, and never after; a request the
         * person's newer message ended still allows it, as it allows the approved run itself.
         */
        REPLAYED_STEP;

        /** Whether the person approved this use on a card: its own expiry is then checked by the card. */
        public boolean approved() {
            return this == APPROVED_RUN || this == APPROVED_EXACT_ACTION;
        }
    }

    /**
     * Can this step use this task? Reads the row fresh, verifies its bytes, then checks status, owner, tenant and
     * expiry, in that order.
     *
     * @param taskId            the task id from the step's token
     * @param tokenS256         the task fingerprint from the step's token
     * @param ownerSub          the person at the root of this step's chain (only pass a verified root)
     * @param ownerIdp          the sign-in provider of that person
     * @param tenant            this step's tenant, from its signed token
     * @param now               the time of the check
     * @param executingApproval true only when running an action a person approved: the task's own expiry is then
     *                          not checked (the approval's expiry is checked by the approval instead)
     */
    public TaskCheck check(UUID taskId, String tokenS256, String ownerSub, String ownerIdp, String tenant,
                           Instant now, boolean executingApproval) {
        return check(taskId, tokenS256, ownerSub, ownerIdp, tenant, now, executingApproval, null);
    }

    /**
     * As {@link #check(UUID, String, String, String, String, Instant, boolean)}, for a step of a turn that finishes the
     * task's answer (build order step 71): the task stays usable past its own lifetime until {@code usableUntil}, the
     * end of the time its approved results are kept. Everything else is checked as always.
     *
     * @param usableUntil until when the task may be used past its own expiry, or null for its own expiry only
     */
    public TaskCheck check(UUID taskId, String tokenS256, String ownerSub, String ownerIdp, String tenant,
                           Instant now, boolean executingApproval, Instant usableUntil) {
        return check(taskId, tokenS256, ownerSub, ownerIdp, tenant, now,
                executingApproval ? Use.APPROVED_RUN : Use.STEP, usableUntil);
    }

    /**
     * As {@link #check(UUID, String, String, String, String, Instant, boolean, Instant)}, for a given use (build order
     * step 72): a request ended by the person's newer message is {@link TaskCheck.Result#SUPERSEDED} for every use but
     * the run of an exact action the person approved on one of its cards, which it still allows.
     */
    public TaskCheck check(UUID taskId, String tokenS256, String ownerSub, String ownerIdp, String tenant,
                           Instant now, Use use, Instant usableUntil) {
        Use u = use != null ? use : Use.STEP;
        if (taskId == null) {
            return TaskCheck.of(TaskCheck.Result.NONE);
        }
        Optional<IntentTaskEntity> found = repository.findById(taskId);
        if (found.isEmpty()) {
            return TaskCheck.of(TaskCheck.Result.NONE);
        }
        IntentTaskEntity row = found.get();

        String json = row.getTaskJson();
        if (json == null || row.getTaskS256() == null || !CanonicalJson.s256(json).equals(row.getTaskS256())) {
            log.warn("Task {} was changed after it was created (its stored bytes no longer match)", taskId);
            return TaskCheck.of(TaskCheck.Result.EDITED);
        }
        if (!TaskStatusSeal.matches(crypto, row)) {
            // Build order step 57: its status, why or when it changed was set outside the gateway (a stopped task
            // set open again, say), or its seal was taken away. Refused like a task whose bytes were changed.
            log.error("Task {}'s status was changed outside the gateway (it no longer matches its seal): refused",
                    taskId);
            return TaskCheck.of(TaskCheck.Result.EDITED);
        }
        if (tokenS256 == null || !tokenS256.equals(row.getTaskS256())) {
            log.warn("Task {} doesn't match the version sealed into the caller's token", taskId);
            return TaskCheck.of(TaskCheck.Result.TOKEN_MISMATCH);
        }
        Integer format = formatOf(json);
        if (format != null && format != FORMAT_VERSION) {
            // Stored by an earlier version of the gateway (build order step 64): intact, but not readable as a task of
            // this format, so the step has no usable request. Not an edit.
            log.info("Task {} was stored in format {}, not {}: it can't be used, so the step has no request",
                    taskId, format, FORMAT_VERSION);
            return TaskCheck.of(TaskCheck.Result.NONE);
        }
        TaskEnvelope env;
        try {
            env = readEnvelope(json);
        } catch (Exception e) {
            log.warn("Task {} has stored bytes that aren't a task", taskId);
            return TaskCheck.of(TaskCheck.Result.EDITED);
        }
        if (env.v() != FORMAT_VERSION || !taskId.toString().equals(env.id())
                || env.owner() == null || env.task() == null) {
            log.warn("Task {} has stored bytes that belong to something else", taskId);
            return TaskCheck.of(TaskCheck.Result.EDITED);
        }
        if (!sealedWithItsKey(env, row)) {
            // Build order step 65: the key kept beside the task isn't the one sealed inside it (or the seal is gone).
            log.error("Task {}'s key doesn't match the key sealed inside it: refused", taskId);
            return TaskCheck.of(TaskCheck.Result.EDITED);
        }
        if (env.seal().source() != TaskEnvelope.Source.PERSON) {
            // Made with no person behind it (automated jobs are reserved): never used, and never shown as anyone's.
            log.warn("Task {} wasn't made by a person; work with no person behind it can't run yet", taskId);
            return TaskCheck.of(TaskCheck.Result.NO_PERSON);
        }

        StoredTask task = new StoredTask(taskId, env, row.getStatus(), row.getTraceIdHint(), row.getStatusReason());
        // Owner and tenant first (piece 13): every later answer (stopped, revoked, ended) is then about the caller's
        // own task, so the person's step list may show it. Either way the step has no valid task.
        if (ownerSub == null || ownerIdp == null
                || !ownerSub.equals(env.owner().sub()) || !ownerIdp.equals(env.owner().idp())) {
            return new TaskCheck(TaskCheck.Result.WRONG_OWNER, task);
        }
        if (tenant == null || !tenant.equals(env.tenant())) {
            return new TaskCheck(TaskCheck.Result.WRONG_TENANT, task);
        }
        // Build order step 114: from here on the request is the one the person confirmed, when it had a plan.
        task = withPlan(task, now);
        env = task.envelope();
        boolean superseded = SUPERSEDED.equals(row.getStatus());
        if (superseded) {
            // Build order step 72: a newer message ended it. Only an exact action the person approves on one of its
            // cards still runs (bounded by that card's own sealed expiry, as for any approved run), and since build
            // order step 89 the steps that run causes, within its window (below).
            if (u == Use.APPROVED_EXACT_ACTION) {
                return new TaskCheck(TaskCheck.Result.VALID, task);
            }
            if (u != Use.REPLAYED_STEP) {
                return new TaskCheck(TaskCheck.Result.SUPERSEDED, task);
            }
        } else if (!ACTIVE.equals(row.getStatus())) {
            return new TaskCheck(REVOKED.equals(row.getStatus())
                    ? TaskCheck.Result.REVOKED : TaskCheck.Result.STOPPED, task);
        }
        if (u == Use.REPLAYED_STEP) {
            // Build order step 89: checked against the approved run's window, not the request's own lifetime. With no
            // window there is nothing it may use.
            if (usableUntil == null || now.getEpochSecond() >= usableUntil.getEpochSecond()) {
                return new TaskCheck(TaskCheck.Result.EXPIRED, task);
            }
            return new TaskCheck(TaskCheck.Result.VALID, task);
        }
        long until = usableUntil != null ? Math.max(env.exp(), usableUntil.getEpochSecond()) : env.exp();
        if (!u.approved() && now.getEpochSecond() >= until) {
            return new TaskCheck(TaskCheck.Result.EXPIRED, task);
        }
        return new TaskCheck(TaskCheck.Result.VALID, task);
    }

    /**
     * An On step used this task (M0b): if a Watch only step captured it, the person's screens show it from now on.
     * Returns whether it was marked. Never throws.
     */
    public boolean markEnforced(UUID taskId) {
        if (taskId == null) {
            return false;
        }
        try {
            boolean marked = repository.markEnforced(taskId) > 0;
            if (marked) {
                log.info("Task {} captured in Watch only is now used with task checks on", taskId);
            }
            return marked;
        } catch (RuntimeException e) {
            log.warn("Task {}: couldn't note that task checks are on for it ({}); its screens may stay hidden",
                    taskId, e.getClass().getSimpleName());
            return false;
        }
    }

    /**
     * Stops an active task (for example after a loop), keeping why, and seals its new status with the tenant's active
     * key in the same update (build order step 57). Returns false if it wasn't active.
     */
    public boolean stop(UUID taskId, String reason, Instant now) {
        if (taskId == null) {
            return false;
        }
        String r = reason == null ? null : (reason.length() > 256 ? reason.substring(0, 256) : reason);
        LocalDateTime at = utc(now.getEpochSecond());
        Optional<IntentTaskRepository.StopFacts> facts = repository.findStopFacts(taskId);
        if (facts.isEmpty() || !ACTIVE.equals(facts.get().getStatus())) {
            return false;
        }
        String keyId = crypto.activeKeyId(facts.get().getWsTenantName());
        String seal = TaskStatusSeal.seal(crypto, keyId, taskId, facts.get().getTaskS256(), STOPPED, r, at);
        boolean stopped = repository.markStopped(taskId, r, at, seal, keyId) > 0;
        if (stopped) {
            log.info("Task {} stopped: {}", taskId, r);
        }
        return stopped;
    }

    /**
     * Ends an active request because the same person sent a newer message in the same conversation at the same door
     * (build order step 72), keeping why, and seals its new status with the tenant's active key in the same update, as
     * a stop does. Unlike a stop it leaves the request's exact-action cards answerable. Returns false if it wasn't
     * active.
     */
    public boolean supersede(UUID taskId, Instant now) {
        if (taskId == null) {
            return false;
        }
        LocalDateTime at = utc(now.getEpochSecond());
        Optional<IntentTaskRepository.StopFacts> facts = repository.findStopFacts(taskId);
        if (facts.isEmpty() || !ACTIVE.equals(facts.get().getStatus())) {
            return false;
        }
        String keyId = crypto.activeKeyId(facts.get().getWsTenantName());
        String seal = TaskStatusSeal.seal(crypto, keyId, taskId, facts.get().getTaskS256(), SUPERSEDED,
                END_NEWER_MESSAGE, at);
        boolean ended = repository.markSuperseded(taskId, END_NEWER_MESSAGE, at, seal, keyId) > 0;
        if (ended) {
            log.info("Task {} ended by a newer message in its conversation", taskId);
        }
        return ended;
    }

    /**
     * Build order step 72: the same person's other requests in the same conversation at the same door, made no longer
     * ago than {@code since}, newest first, at most {@link #MOST_IN_CONVERSATION}. Each is verified as
     * {@link #findInTenant} verifies a request, its status must still match its seal, and its sealed owner, door and
     * conversation must be this one's: a row whose plain copies don't match its sealed bytes is left out (and logged),
     * so a changed row can't make a message end someone else's request. Which of them came first is for
     * {@link #earlier} to say.
     */
    public List<StoredTask> othersInConversation(UUID id, TaskEnvelope n, Instant since) {
        if (id == null || n == null || n.owner() == null || n.seal() == null || n.seal().conversation() == null
                || isBlank(n.tenant()) || since == null) {
            return List.of();
        }
        return inConversation(n.tenant(), n.owner().sub(), n.owner().idp(), n.owner().azp(), n.seal().conversation(),
                since, id);
    }

    /**
     * Build order step 73: a person's live requests in a conversation at a door, before a new message there makes its
     * own: active and not past their time, each verified and checked against its seal as
     * {@link #othersInConversation} checks them, made less long ago than {@code since}. Empty when any part is missing.
     */
    public List<StoredTask> liveInConversation(String tenant, String sub, String idp, String azp, String conversation,
                                               Instant since, Instant now) {
        if (isBlank(tenant) || sub == null || idp == null || azp == null || conversation == null || since == null
                || now == null) {
            return List.of();
        }
        List<StoredTask> out = new ArrayList<>();
        for (StoredTask t : inConversation(tenant, sub, idp, azp, conversation, since, null)) {
            if (ACTIVE.equals(t.status()) && now.getEpochSecond() < t.envelope().exp()) {
                out.add(t);
            }
        }
        return out;
    }

    /**
     * Build order step 75: the person's requests from their earlier messages in a conversation at a door, for the
     * context a new request of theirs there takes from them: each verified and checked against its seal as
     * {@link #othersInConversation} checks them, made less long ago than {@code since}, newest first, from a message
     * before the new one ({@link #earlier}: sent before {@code sentAt} when both say, else made before {@code now}), and
     * never the new message's own turn. Empty when any part is missing.
     */
    public List<StoredTask> earlierInConversation(String tenant, String sub, String idp, String azp,
                                                  String conversation, Long sentAt, String turnId, Instant since,
                                                  Instant now) {
        if (isBlank(tenant) || sub == null || idp == null || azp == null || conversation == null || since == null
                || now == null) {
            return List.of();
        }
        List<StoredTask> out = new ArrayList<>();
        for (StoredTask t : inConversation(tenant, sub, idp, azp, conversation, since, null)) {
            TaskEnvelope e = t.envelope();
            if (turnId != null && turnId.equals(e.turnId())) {
                continue;
            }
            Long at = e.seal() != null ? e.seal().sentAt() : null;
            if (at != null && sentAt != null ? at < sentAt : e.iat() < now.getEpochSecond()) {
                out.add(t);
            }
        }
        return out;
    }

    /** The person's requests in a conversation at a door, other than {@code except}, as their seals put them there. */
    private List<StoredTask> inConversation(String tenant, String sub, String idp, String azp, String conversation,
                                            Instant since, UUID except) {
        // A request id no request has stands for "none left out" in the query.
        UUID left = except != null ? except : NO_TASK;
        List<IntentTaskEntity> rows = repository.findInConversation(tenant, sub, azp, conversation,
                utc(since.getEpochSecond()), left, PageRequest.of(0, MOST_IN_CONVERSATION));
        List<StoredTask> out = new ArrayList<>();
        for (IntentTaskEntity row : rows) {
            Optional<StoredTask> t = verifiedInTenant(row, tenant);
            TaskEnvelope e = t.map(StoredTask::envelope).orElse(null);
            boolean same = e != null && e.owner() != null && sub != null && sub.equals(e.owner().sub())
                    && idp != null && idp.equals(e.owner().idp()) && azp != null && azp.equals(e.owner().azp())
                    && e.seal() != null && conversation.equals(e.seal().conversation())
                    && TaskStatusSeal.matches(crypto, row);
            if (!same) {
                log.warn("Task {} is listed in a conversation its sealed record doesn't put it in, or was changed "
                        + "outside the gateway; a newer message leaves it alone", row.getId());
                continue;
            }
            out.add(t.get());
        }
        return out;
    }

    /**
     * Build order step 72: whether request {@code a} came from an earlier message of its conversation than request
     * {@code b}. By when the door received each message when both say (a request read later than a newer one's is still
     * the older); otherwise by when each was made. Never for the same moment: then neither is earlier.
     */
    public static boolean earlier(TaskEnvelope a, TaskEnvelope b) {
        if (a == null || b == null) {
            return false;
        }
        Long x = a.seal() != null ? a.seal().sentAt() : null;
        Long y = b.seal() != null ? b.seal().sentAt() : null;
        if (x != null && y != null) {
            return x < y;
        }
        return a.iat() < b.iat();
    }

    /**
     * The key a task was sealed with (build order step 55), or null for a task from before keys had ids. Kept for the
     * tasks read recently: a task's key never changes.
     */
    @Override
    public String keyIdOf(UUID taskId) {
        if (taskId == null) {
            return null;
        }
        String known = keyIds.get(taskId);
        if (known != null) {
            return known.isEmpty() ? null : known;
        }
        Optional<IntentTaskEntity> row = repository.findById(taskId);
        if (row.isEmpty()) {
            return null; // not kept: a task that isn't there has no key to remember
        }
        String keyId = row.get().getKeyId();
        keyIds.put(taskId, keyId == null ? "" : keyId);
        return keyId;
    }

    /**
     * The person's exact words for a task, decrypted. For capture and screens only; never put them in a token.
     * Empty if there is no such task, or its stored words can't be read back (tampered or not written by this store).
     */
    public Optional<String> findWords(UUID taskId) {
        if (taskId == null) {
            return Optional.empty();
        }
        return repository.findById(taskId).flatMap(row -> {
            String enc = row.getWordsEnc();
            if (enc == null || !crypto.isEncryptedValue(enc)) {
                log.warn("Task {} has stored words that aren't encrypted; not reading them", taskId);
                return Optional.empty();
            }
            if (!java.util.Objects.equals(SecretCryptoService.keyIdOf(enc),
                    row.getKeyId() == null ? KeyRing.OLD_KEY : row.getKeyId())) {
                // A task's words are encrypted with the one key it names (build order step 55).
                log.warn("Task {} has stored words sealed with another key; not reading them", taskId);
                return Optional.empty();
            }
            try {
                String plain = crypto.decryptIfEncrypted(row.getWsTenantName(), enc);
                if (plain == null || !plain.startsWith(WORDS_WRAPPER)) {
                    log.warn("Task {} has stored words in an unexpected form; not reading them", taskId);
                    return Optional.empty();
                }
                return Optional.of(plain.substring(WORDS_WRAPPER.length()));
            } catch (RuntimeException e) {
                log.warn("Task {} has stored words that can't be decrypted", taskId);
                return Optional.empty();
            }
        });
    }

    /**
     * The person's own task for one console turn, for their own screens (piece 13) and their own Stop (M1). It never
     * allows anything, because no token fingerprint is compared here; a Stop only takes authority away. The row is
     * found by a key that includes the person, then its bytes are re-hashed and read strictly, and the tenant, owner,
     * front door and turn are compared from the verified bytes. Empty for anything else: no such turn, someone else's,
     * changed bytes, or a malformed turn id.
     */
    public Optional<StoredTask> findOwnTurn(String tenant, String ownerSub, String ownerIdp, String frontDoorAzp,
                                            String turnId) {
        if (isBlank(tenant) || isBlank(ownerSub) || isBlank(ownerIdp) || isBlank(frontDoorAzp) || !plainTurnId(turnId)) {
            return Optional.empty();
        }
        return repository.findByWsTenantNameAndOwnerSubAndFrontDoorAzpAndTurnId(tenant, ownerSub, frontDoorAzp, turnId)
                .flatMap(row -> verifiedOwn(row, tenant, ownerSub, ownerIdp, frontDoorAzp, turnId));
    }

    /**
     * Build order step 24: the person's own tasks for several console turns at once, by turn id, each checked exactly as
     * {@link #findOwnTurn} checks one. A turn whose row is missing, someone else's or changed is simply left out.
     */
    public Map<String, StoredTask> findOwnTurns(String tenant, String ownerSub, String ownerIdp, String frontDoorAzp,
                                                Collection<String> turnIds) {
        if (isBlank(tenant) || isBlank(ownerSub) || isBlank(ownerIdp) || isBlank(frontDoorAzp) || turnIds == null) {
            return Map.of();
        }
        List<String> plain = turnIds.stream().filter(TaskStore::plainTurnId).distinct().toList();
        if (plain.isEmpty()) {
            return Map.of();
        }
        Map<String, StoredTask> out = new HashMap<>();
        for (IntentTaskEntity row : repository.findByWsTenantNameAndOwnerSubAndFrontDoorAzpAndTurnIdIn(tenant, ownerSub,
                frontDoorAzp, plain)) {
            String turnId = row.getTurnId();
            if (turnId != null && plain.contains(turnId)) {
                verifiedOwn(row, tenant, ownerSub, ownerIdp, frontDoorAzp, turnId).ifPresent(t -> out.put(turnId, t));
            }
        }
        return out;
    }

    /**
     * A task in an admin's tenant, for the admin's End (build order step 13). Like {@link #findOwnTurn} it never allows
     * anything, because ending only takes authority away. The row's bytes are re-hashed and read strictly, and the
     * tenant is compared on the row and in the verified bytes. Empty for anything else: no such task, another tenant's,
     * or changed bytes.
     */
    public Optional<StoredTask> findInTenant(String tenant, UUID taskId) {
        if (isBlank(tenant) || taskId == null) {
            return Optional.empty();
        }
        return repository.findById(taskId).flatMap(row -> verifiedInTenant(row, tenant));
    }

    private Optional<StoredTask> verifiedInTenant(IntentTaskEntity row, String tenant) {
        String json = row.getTaskJson();
        if (!tenant.equals(row.getWsTenantName()) || json == null || row.getTaskS256() == null
                || !CanonicalJson.s256(json).equals(row.getTaskS256())) {
            return Optional.empty();
        }
        TaskEnvelope env;
        try {
            env = readEnvelope(json);
        } catch (Exception e) {
            return Optional.empty();
        }
        if (env.v() != FORMAT_VERSION || row.getId() == null || !row.getId().toString().equals(env.id())
                || env.owner() == null || env.task() == null || !tenant.equals(env.tenant())
                || !sealedWithItsKey(env, row) || env.seal().source() != TaskEnvelope.Source.PERSON) {
            return Optional.empty();
        }
        return Optional.of(withPlan(new StoredTask(row.getId(), env, row.getStatus(), row.getTraceIdHint(),
                row.getStatusReason(), row.isWatchOnly()), Instant.now()));
    }

    /**
     * A stored task's envelope, read strictly: nothing unknown, nothing doubled, nothing missing. A part stored before
     * build order step 68 has no conditions in its bytes and is read as having none, as it was made; its bytes stay as
     * they were, so their fingerprint, the status seal and the token still hold them.
     */
    static TaskEnvelope readEnvelope(String json) throws IOException {
        JsonNode root = READER.readTree(json);
        // Build order step 72: a seal stored before then has no message time in its bytes and is read as having none.
        if (root != null && root.path("seal") instanceof ObjectNode seal && !seal.has("sentAt")) {
            seal.putNull("sentAt");
        }
        // Build order step 74: a request read before then kept nothing about what of its message was typed.
        if (root != null && root.path("task").path("capture") instanceof ObjectNode capture && !capture.has("typed")) {
            capture.putNull("typed");
        }
        // Build order step 75: a request with no earlier values, and a message neither cut nor a suggestion, leave them
        // out of the stored bytes, so the bytes of every other request stay as they were.
        if (root != null && root.path("task") instanceof ObjectNode task && !task.has("earlier")) {
            task.putNull("earlier");
        }
        // Build order step 113: an earlier value says what it is to a request, and what it came back through, only when
        // it isn't one the person typed that a request was about (every earlier value before then).
        if (root != null && root.path("task").path("earlier") instanceof ArrayNode values) {
            for (JsonNode v : values) {
                if (v instanceof ObjectNode one) {
                    if (!one.has("role")) {
                        one.putNull("role");
                    }
                    if (!one.has("through")) {
                        one.putNull("through");
                    }
                }
            }
        }
        // Build order step 78: a request whose names all matched (and every request before then) leaves out the names
        // it couldn't match, so its bytes stay as they were.
        if (root != null && root.path("task") instanceof ObjectNode task && !task.has("unmatched")) {
            task.putNull("unmatched");
        }
        // Build order step 98: a request with no recipient found in a directory (and every request before then) leaves
        // the found recipients out, so its bytes stay as they were.
        if (root != null && root.path("task") instanceof ObjectNode task && !task.has("found")) {
            task.putNull("found");
        }
        // Build order step 114: a request that needs no plan (and every request before then) leaves it out, so its
        // bytes stay as they were.
        if (root != null && root.path("task") instanceof ObjectNode task && !task.has("plan")) {
            task.putNull("plan");
        }
        if (root != null && root.path("task").path("capture").path("typed") instanceof ObjectNode typed) {
            if (!typed.has("cutFrom")) {
                typed.put("cutFrom", 0);
            }
            if (!typed.has("suggestion")) {
                typed.putNull("suggestion");
            }
        }
        JsonNode clauses = root == null ? null : root.path("task").path("clauses");
        if (clauses != null && clauses.isArray()) {
            for (JsonNode c : clauses) {
                if (c instanceof ObjectNode part) {
                    if (!part.has("conditions")) {
                        part.putArray("conditions");
                    }
                    // Build order step 115: a part that sets no limit on how many (and every part before then) leaves
                    // it out, so its bytes stay as they were.
                    if (!part.has("quantityMost")) {
                        part.putNull("quantityMost");
                    }
                }
            }
        }
        return READER.treeToValue(root, TaskEnvelope.class);
    }

    /** The row's task when its bytes are intact and it is this person's, through this door, for this turn. */
    private Optional<StoredTask> verifiedOwn(IntentTaskEntity row, String tenant, String ownerSub, String ownerIdp,
                                             String frontDoorAzp, String turnId) {
        String json = row.getTaskJson();
        if (json == null || row.getTaskS256() == null || !CanonicalJson.s256(json).equals(row.getTaskS256())) {
            return Optional.empty();
        }
        TaskEnvelope env;
        try {
            env = readEnvelope(json);
        } catch (Exception e) {
            return Optional.empty();
        }
        if (env.v() != FORMAT_VERSION || row.getId() == null || !row.getId().toString().equals(env.id())
                || env.owner() == null || env.task() == null
                || !sealedWithItsKey(env, row) || env.seal().source() != TaskEnvelope.Source.PERSON
                || !tenant.equals(env.tenant()) || !turnId.equals(env.turnId())
                || !ownerSub.equals(env.owner().sub()) || !ownerIdp.equals(env.owner().idp())
                || !frontDoorAzp.equals(env.owner().azp())) {
            return Optional.empty();
        }
        return Optional.of(withPlan(new StoredTask(row.getId(), env, row.getStatus(), row.getTraceIdHint(),
                row.getStatusReason(), row.isWatchOnly()), Instant.now()));
    }

    /**
     * Whether a task of this format carries its seal (build order step 65), naming who made it and the key kept beside
     * it in the table: the key its words are encrypted with, and its first status sealed with.
     */
    static boolean sealedWithItsKey(TaskEnvelope env, IntentTaskEntity row) {
        TaskEnvelope.Seal seal = env.seal();
        return seal != null && seal.source() != null && seal.key() != null && seal.key().equals(row.getKeyId());
    }

    // ── Helpers ──────────────────────────────────────────────────────────────────────────────────────

    /** A turn id as the console sends one: short, and only visible ASCII. */
    private static boolean plainTurnId(String turnId) {
        return turnId != null && !turnId.isEmpty() && turnId.length() <= MAX_TURN_ID_LENGTH
                && turnId.chars().allMatch(c -> c > 0x20 && c < 0x7f);
    }

    private Optional<IntentTaskEntity> findTurnRow(NewTask t) {
        return repository.findByWsTenantNameAndOwnerSubAndFrontDoorAzpAndTurnId(
                t.tenant(), t.ownerSub(), t.frontDoorAzp(), t.turnId());
    }

    private static TaskRef sameWordsOrConflict(IntentTaskEntity row, String wordsS256) {
        if (!wordsS256.equals(row.getWordsS256())) {
            throw new TaskConflictException("This turn already has a task for different words");
        }
        return new TaskRef(row.getId(), row.getTaskS256());
    }

    private static LocalDateTime utc(long epochSeconds) {
        return LocalDateTime.ofInstant(Instant.ofEpochSecond(epochSeconds), ZoneOffset.UTC);
    }

    private static void validate(NewTask t) {
        if (t == null) {
            throw new IllegalArgumentException("No task given");
        }
        requireText(t.tenant(), "tenant", 255);
        requireText(t.ownerSub(), "owner", 256);
        requireText(t.ownerIdp(), "sign-in provider", 512);
        requireText(t.frontDoorAzp(), "front door", 128);
        optionalLength(t.ownerEmail(), "email", 320);
        optionalLength(t.ownerUsername(), "user name", 256);
        optionalLength(t.traceIdHint(), "trace id", 128);
        // Build order step 65: a request is made by a person. Automated jobs are reserved: none is stored.
        if (t.source() != TaskEnvelope.Source.PERSON) {
            throw new IllegalArgumentException("Only a person's request can be stored; work with no person behind it "
                    + "can't run yet");
        }
        if (t.doorId() != null && !plainUuid(t.doorId())) {
            throw new IllegalArgumentException("The door id isn't an id");
        }
        String conversation = t.conversation();
        if (conversation != null && (conversation.isEmpty() || conversation.length() > MAX_CONVERSATION_LENGTH
                || !plainVisible(conversation))) {
            throw new IllegalArgumentException("A conversation id must be 1 to " + MAX_CONVERSATION_LENGTH
                    + " plain characters with no spaces");
        }
        if (t.sentAt() != null && t.sentAt() <= 0) {
            throw new IllegalArgumentException("A message time must be after 1970"); // build order step 72
        }
        if (t.formDigest() != null && !S256.matcher(t.formDigest()).matches()) {
            throw new IllegalArgumentException("The form's fingerprint isn't a fingerprint");
        }

        String turn = t.turnId();
        if (turn == null || turn.isEmpty() || turn.length() > MAX_TURN_ID_LENGTH || !plainVisible(turn)) {
            throw new IllegalArgumentException("Turn id must be 1 to " + MAX_TURN_ID_LENGTH
                    + " plain characters with no spaces");
        }

        String words = t.words();
        if (words == null || words.isBlank()) {
            throw new IllegalArgumentException("The person's words are missing");
        }
        if (words.getBytes(StandardCharsets.UTF_8).length > MAX_WORDS_BYTES) {
            throw new IllegalArgumentException("The person's words are longer than " + MAX_WORDS_BYTES + " bytes");
        }

        TaskSpec spec = t.task();
        if (spec == null) {
            throw new IllegalArgumentException("The typed task is missing");
        }
        validateParts(spec, words);
        CaptureInfo capture = spec.capture();
        if (capture == null || capture.method() == null) {
            throw new IllegalArgumentException("How the task was captured is missing");
        }
        if (capture.method() == CaptureMethod.FALLBACK && isBlank(capture.fallbackCause())) {
            throw new IllegalArgumentException("A fallback task must say why the fallback applied");
        }
        if (capture.method() == CaptureMethod.MODEL && isBlank(capture.modelId())) {
            throw new IllegalArgumentException("A task written by the model must say which model");
        }
        if (capture.method() == CaptureMethod.PLAN) {
            throw new IllegalArgumentException("A request is stored as it was asked, never as its plan was confirmed");
        }
        // A request that couldn't be read has no parts and says so; one that was read has at least one part.
        boolean notRead = spec.offer().contains(OfferCause.NOT_READ);
        if (capture.method() == CaptureMethod.FALLBACK && (!spec.clauses().isEmpty() || !notRead)) {
            throw new IllegalArgumentException("A request that couldn't be read has no parts and says it wasn't read");
        }
        if (capture.method() != CaptureMethod.FALLBACK && (spec.clauses().isEmpty() || notRead)) {
            throw new IllegalArgumentException("A request that was read has at least one part");
        }
    }

    /** Whether a text is a request id (build order step 75). */
    private static boolean isId(String s) {
        if (s == null || s.length() != 36) {
            return false;
        }
        try {
            return UUID.fromString(s).toString().equals(s);
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    /** Build order step 64: every part of the request, the values it names, and what it excludes and is capped at. */
    private static void validateParts(TaskSpec spec, String words) {
        if (spec.clauses() == null || spec.excluded() == null || spec.ceilings() == null || spec.offer() == null) {
            throw new IllegalArgumentException("The task's parts, excluded values, amounts and offer reasons are "
                    + "missing (use empty lists for none)");
        }
        if (spec.clauses().size() > MOST_PARTS) {
            throw new IllegalArgumentException("A request has at most " + MOST_PARTS + " parts");
        }
        for (Clause c : spec.clauses()) {
            validatePart(c, words);
        }
        if (spec.excluded().size() > MOST_VALUES) {
            throw new IllegalArgumentException("A request excludes at most " + MOST_VALUES + " values");
        }
        for (ExcludedValue x : spec.excluded()) {
            if (x == null || isBlank(x.value()) || x.role() == null || !ROLE.matcher(x.role()).matches()) {
                throw new IllegalArgumentException("Every excluded value needs a value and the part it is for");
            }
            requireSpan(x.start(), x.end(), words, "excluded value");
        }
        if (spec.ceilings().size() > MOST_AMOUNTS) {
            throw new IllegalArgumentException("A request keeps at most " + MOST_AMOUNTS + " amounts");
        }
        for (Money m : spec.ceilings()) {
            requireMoney(m, words);
        }
        Set<OfferCause> seen = EnumSet.noneOf(OfferCause.class);
        for (OfferCause cause : spec.offer()) {
            if (cause == null || !seen.add(cause)) {
                throw new IllegalArgumentException("Every reason the request may offer to add values is named once");
            }
        }
        validateEarlier(spec);
        // Build order step 78: the names no approved alias matched, each where the person typed it.
        if (spec.unmatchedNames().size() > MOST_VALUES) {
            throw new IllegalArgumentException("A request keeps at most " + MOST_VALUES + " names it couldn't match");
        }
        for (TaskSlot n : spec.unmatchedNames()) {
            if (n == null || isBlank(n.value()) || n.value().length() > MAX_UNMATCHED_NAME) {
                throw new IllegalArgumentException("Every name the request couldn't match is 1 to "
                        + MAX_UNMATCHED_NAME + " characters");
            }
            requireSpan(n.start(), n.end(), words, "name it couldn't match");
        }
        validatePlan(spec.plan());
    }

    /**
     * Build order step 114: the steps the person is to confirm, as a config pack writes them: at most one for each part
     * of a request, each with its line and its action, and each value it asks for with what the card calls it. A step
     * that starts with values starts with no more than it takes.
     */
    private static void validatePlan(RequestPlan plan) {
        if (plan == null) {
            return;
        }
        if ((plan.key() == null) != (plan.title() == null) || tooLong(plan.key(), MAX_PLAN_TEXT)
                || tooLong(plan.title(), MAX_PLAN_TEXT)) {
            throw new IllegalArgumentException("A plan from a config pack has its key and its title");
        }
        if (plan.steps().isEmpty() || plan.steps().size() > RequestPlan.MOST_STEPS) {
            throw new IllegalArgumentException("A plan has 1 to " + RequestPlan.MOST_STEPS + " steps");
        }
        Set<Clause.Effect> parts = EnumSet.noneOf(Clause.Effect.class);
        for (RequestPlan.Step s : plan.steps()) {
            if (s == null || s.effect() == null || !parts.add(s.effect()) || isBlank(s.text())
                    || tooLong(s.text(), MAX_PLAN_TEXT) || s.action() == null
                    || !ACTION.matcher(s.action()).matches()) {
                throw new IllegalArgumentException("Every step of a plan is one part of a request, once, with its "
                        + "line and its action");
            }
            Set<String> roles = new HashSet<>();
            for (RequestPlan.Field f : s.fields()) {
                if (f == null || f.role() == null || !ROLE.matcher(f.role()).matches() || !roles.add(f.role())
                        || isBlank(f.label()) || tooLong(f.label(), MAX_PLAN_TEXT) || tooLong(f.kind(), MAX_PLAN_TEXT)
                        || tooLong(f.type(), MAX_PLAN_TEXT) || (f.kind() == null) == f.ways().isEmpty()) {
                    throw new IllegalArgumentException("Every value a step asks for is one part of a request, once, "
                            + "with what the card calls it and its kind or the ways to choose from");
                }
                if (f.most() < 1 || f.most() > MOST_VALUES || f.values().size() > f.most()
                        || f.ways().size() > MOST_VALUES || f.ways().stream().anyMatch(w -> badText(w))
                        || f.values().stream().anyMatch(v -> badText(v))) {
                    throw new IllegalArgumentException("A step takes 1 to " + MOST_VALUES + " values for each part of "
                            + "it, and starts with no more than it takes");
                }
            }
        }
    }

    private static boolean badText(String s) {
        return isBlank(s) || s.length() > MAX_EARLIER_VALUE;
    }

    private static boolean tooLong(String s, int most) {
        return s != null && s.length() > most;
    }

    /**
     * Build order step 75: the values from the person's earlier messages, each from an earlier request. Since build
     * order step 113 also who their sends went to, and the values their answers brought back: each of those with the
     * typed value it came back through, which the request names or keeps too, so every one traces to typed words.
     */
    private static void validateEarlier(TaskSpec spec) {
        Set<String> typed = new HashSet<>();
        spec.targets().forEach(t -> typed.add(t.value()));
        Set<String> once = new HashSet<>();
        int own = 0;
        int back = 0;
        int to = 0;
        for (EarlierValue e : spec.earlierValues()) {
            if (e == null || e.value().length() > MAX_EARLIER_VALUE || !isId(e.request())
                    || !once.add(e.recipient() + "|" + e.value())) {
                throw new IllegalArgumentException("Every value from an earlier message is named once, with the "
                        + "request it came from");
            }
            if (e.recipient()) {
                to++;
            } else if (e.typed()) {
                own++;
                typed.add(e.value());
            } else {
                back++;
            }
        }
        if (own > MOST_EARLIER || back > MOST_EARLIER_BACK || to > MOST_EARLIER_RECIPIENTS) {
            throw new IllegalArgumentException("A request keeps at most " + MOST_EARLIER + " values from earlier "
                    + "messages, " + MOST_EARLIER_BACK + " their answers brought back and " + MOST_EARLIER_RECIPIENTS
                    + " people their sends went to");
        }
        for (EarlierValue e : spec.earlierValues()) {
            if (!e.typed() && !typed.contains(e.through())) {
                throw new IllegalArgumentException("Every value an earlier answer brought back came through one the "
                        + "person typed");
            }
        }
    }

    private static void validatePart(Clause c, String words) {
        if (c == null || c.effect() == null || c.polarity() == null || c.mood() == null) {
            throw new IllegalArgumentException("Every part of a request says what it does, whether it is asked to be "
                    + "done, and how it was asked");
        }
        if (c.action() != null && !ACTION.matcher(c.action()).matches()) {
            throw new IllegalArgumentException("A part's action must be a config pack action name");
        }
        if (c.targets() == null || c.newValues() == null || c.recipients() == null) {
            throw new IllegalArgumentException("A part's values are missing (use empty lists for none)");
        }
        if (c.targets().size() > MOST_VALUES || c.newValues().size() > MOST_VALUES
                || c.recipients().size() > MOST_VALUES) {
            throw new IllegalArgumentException("A part names at most " + MOST_VALUES + " values of each kind");
        }
        Set<String> targetValues = new java.util.HashSet<>();
        for (TaskTarget target : c.targets()) {
            if (target == null || isBlank(target.value()) || target.prov() == null) {
                throw new IllegalArgumentException("Every target needs a value and where it came from");
            }
            requireSpan(target.start(), target.end(), words, "target");
            targetValues.add(target.value());
        }
        boolean change = c.effect() == Clause.Effect.CHANGE;
        boolean send = c.effect() == Clause.Effect.SEND;
        if (c.direction() != null && !change) {
            throw new IllegalArgumentException("Only a change goes one way or another");
        }
        requireSlot(c.direction(), words, "direction");
        requireSlot(c.quantity(), words, "quantity");
        // The most a change may be for ("up to 10"): never beside an exact number, which would already say it.
        if (c.quantityMost() != null && (!change || c.quantity() != null)) {
            throw new IllegalArgumentException("Only a change with no exact quantity has the most it may be for");
        }
        requireSlot(c.quantityMost(), words, "limit on how many");
        requireSlot(c.date(), words, "date");
        if (c.amount() != null) {
            requireMoney(c.amount(), words);
        }
        if (!c.newValues().isEmpty() && !change) {
            throw new IllegalArgumentException("Only a change asks for new values");
        }
        for (Clause.NewValue v : c.newValues()) {
            if (v == null || isBlank(v.value()) || v.target() == null || !targetValues.contains(v.target())) {
                throw new IllegalArgumentException("Every new value needs a value and one of its part's targets");
            }
            requireSpan(v.start(), v.end(), words, "new value");
        }
        if ((!c.recipients().isEmpty() || c.audience() != null) && !send) {
            throw new IllegalArgumentException("Only a send goes to someone");
        }
        for (TaskSlot r : c.recipients()) {
            if (r == null) {
                throw new IllegalArgumentException("Every recipient needs a value");
            }
            requireSlot(r, words, "recipient");
        }
        requireSlot(c.audience(), words, "audience");
        if (c.scope() != null && c.effect() != Clause.Effect.READ) {
            throw new IllegalArgumentException("Only a read covers what it names no target for");
        }
        requireSlot(c.scope(), words, "scope");
        // The conditions the person put on a part (build order step 68): only on a part asked on a condition, each the
        // person's own words, where they wrote them.
        if (!c.conditions().isEmpty() && (c.mood() != Clause.Mood.CONDITION || c.polarity() != Clause.Polarity.DO)) {
            throw new IllegalArgumentException("Only a part asked on a condition has conditions");
        }
        if (c.conditions().size() > Clause.MOST_CONDITIONS) {
            throw new IllegalArgumentException("A part keeps at most " + Clause.MOST_CONDITIONS + " conditions");
        }
        for (TaskSlot condition : c.conditions()) {
            if (condition == null || isBlank(condition.value())
                    || condition.value().length() > Clause.MOST_CONDITION_CHARS) {
                throw new IllegalArgumentException("Every condition needs its words, at most "
                        + Clause.MOST_CONDITION_CHARS + " characters");
            }
            requireSlot(condition, words, "condition");
        }
    }

    private static void requireMoney(Money m, String words) {
        if (m == null) {
            throw new IllegalArgumentException("Every amount needs a value");
        }
        String problem = m.problem();
        if (problem != null) {
            throw new IllegalArgumentException(problem);
        }
        requireSpan(m.start(), m.end(), words, "amount");
    }

    /** The format number of stored bytes, or null when they aren't an object with one. Never throws. */
    static Integer formatOf(String json) {
        try {
            com.fasterxml.jackson.databind.JsonNode v = LENIENT.readTree(json).get("v");
            return v != null && v.isInt() ? v.intValue() : null;
        } catch (Exception e) {
            return null;
        }
    }

    private static void requireSlot(TaskSlot slot, String words, String what) {
        if (slot == null) {
            return;
        }
        if (isBlank(slot.value())) {
            throw new IllegalArgumentException("The " + what + " has no value");
        }
        requireSpan(slot.start(), slot.end(), words, what);
    }

    private static void requireSpan(int start, int end, String words, String what) {
        if (start < 0 || end <= start || end > words.length()) {
            throw new IllegalArgumentException("The " + what + " must point at characters of the person's words");
        }
    }

    private static void requireText(String value, String what, int maxLength) {
        if (isBlank(value)) {
            throw new IllegalArgumentException("The " + what + " is missing");
        }
        optionalLength(value, what, maxLength);
    }

    private static void optionalLength(String value, String what, int maxLength) {
        if (value != null && value.length() > maxLength) {
            throw new IllegalArgumentException("The " + what + " is longer than " + maxLength + " characters");
        }
    }

    private static boolean isBlank(String s) {
        return s == null || s.isBlank();
    }

    private static boolean plainVisible(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < '!' || c > '~') {
                return false;
            }
        }
        return true;
    }

    /** An id written the one way an id is written: 36 characters, lower case, as {@link UUID#toString()} gives it. */
    private static boolean plainUuid(String s) {
        try {
            return UUID.fromString(s).toString().equals(s);
        } catch (IllegalArgumentException e) {
            return false;
        }
    }
}
