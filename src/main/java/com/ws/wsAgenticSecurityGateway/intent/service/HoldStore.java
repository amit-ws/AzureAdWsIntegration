package com.ws.wsAgenticSecurityGateway.intent.service;

import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.ws.wsAgenticSecurityGateway.common.crypto.KeyRing;
import com.ws.wsAgenticSecurityGateway.common.crypto.SecretCryptoService;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.entity.IntentHoldEntity;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldCard;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldCheck;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldEnvelope;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldKind;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldStatus;
import com.ws.wsAgenticSecurityGateway.intent.model.NewHold;
import com.ws.wsAgenticSecurityGateway.intent.model.PlanAnswer;
import com.ws.wsAgenticSecurityGateway.intent.model.PlanState;
import com.ws.wsAgenticSecurityGateway.intent.model.RequestPlan;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredHold;
import com.ws.wsAgenticSecurityGateway.intent.repository.IntentHoldRepository;
import jakarta.annotation.PostConstruct;
import jakarta.persistence.EntityManager;
import jakarta.persistence.EntityManagerFactory;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.orm.jpa.EntityManagerFactoryUtils;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Stores holds (intent-authZ MVP, piece 8): the exact, sealed record of a step waiting for the person's approval, with
 * the held call's arguments and its evaluated policy request encrypted beside it.
 *
 * <p>It never trusts its own plain columns for a decision. {@link #verify(UUID)} re-reads the row, checks the keyed MAC
 * of its bytes, parses them strictly, and checks every plain copy against them; the encrypted copies are released only
 * when they match the keyed fingerprints inside those bytes. Every status change is a guarded update only one caller
 * can win, and the changes that act on the person's answer take the verified hold, so they're bound to its sealed
 * expiry. It never stores or logs the person's words or argument values in plain.
 *
 * <p>It doesn't check the intent switch (callers do), and runs outside any transaction.
 */
@Slf4j
@Service
public class HoldStore implements PlanStates {

    /**
     * The sealed format written now: 7 since build order step 113 (a hold records the values from the person's earlier
     * messages its step uses, and the one its card asks them to pick).
     */
    static final int FORMAT_VERSION = 7;
    /**
     * The format of build order step 88 (a held step may also be a prompt or a resource read, and a handover the other
     * agent stopped partway has its own card): read with no value from an earlier message recorded.
     */
    static final int SIXTH_FORMAT = 6;
    /**
     * The format of build order step 87 (a held step may be a handover; a hold records the asking agent's own verified
     * identity and the values the person types again): read as it is, a held step a tool call or a handover only.
     */
    static final int FIFTH_FORMAT = 5;
    /**
     * The format of build order step 74 (a hold's flags say whether the value to type on its card wasn't one the person
     * typed): read with no verified identity of the asking agent and no value to type again.
     */
    static final int FOURTH_FORMAT = 4;
    /** The longest kind, or plain words, of a value to type again (build order step 87). */
    static final int MAX_RETYPE_TEXT = 64;
    /** The format of build order step 69 (a hold may be a value to add): read as flagging no pasted value. */
    static final int THIRD_FORMAT = 3;
    /** The format of build order step 35 (it records the label a step was checked with): read with no value to add. */
    static final int SECOND_FORMAT = 2;
    /** The first format: read the same way, with no label and no value to add. */
    static final int FIRST_FORMAT = 1;
    static final String ARGS_WRAPPER = "args:";
    static final String PDP_WRAPPER = "pdp:";
    static final String ADD_WRAPPER = "add:";
    static final String PLAN_WRAPPER = "plan:";
    /** Stands where a value's key does in the identity of a request's one plan (build order step 114): no value has it. */
    static final String PLAN_VALUE = "\u0000plan";
    /** The longest answer to a plan a hold keeps, as canonical JSON (build order step 114). */
    static final int MAX_PLAN_ANSWER = 65_536;
    /** The longest value to add a hold keeps, as canonical JSON (build order step 69). */
    static final int MAX_ADD_VALUE = 1024;
    static final int MAX_REASON = 256;
    static final int MAX_POLICIES = 512;
    static final int MAX_ASKED_BY = 32;
    static final int MAX_POLICY_ID = 256;
    /** How much longer than the approval time a sealed lifetime may be (a setting lowered after the hold was made). */
    static final long MAX_TTL_SKEW_SECONDS = 60;
    /** Build order step 24: the most cards My requests reads for one request (as the turn view reads). */
    static final int CARDS_A_TASK = 50;

    private static final Pattern FINGERPRINT = Pattern.compile("[A-Za-z0-9_-]{43}");

    private static final ObjectMapper READER = JsonMapper.builder()
            .enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
            .enable(DeserializationFeature.FAIL_ON_NULL_FOR_PRIMITIVES)
            .enable(DeserializationFeature.FAIL_ON_MISSING_CREATOR_PROPERTIES)
            .enable(DeserializationFeature.FAIL_ON_NUMBERS_FOR_ENUMS)
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .build();

    private final IntentHoldRepository repository;
    private final SecretCryptoService crypto;
    private final HoldKeys keys;
    private final IntentProperties properties;
    private final GrantChainStore chains;
    private EntityManagerFactory entityManagers;

    /** A stored hold, and whether this call created it (false: an existing one won). */
    public record Created(StoredHold hold, boolean created) {
    }

    public HoldStore(IntentHoldRepository repository, SecretCryptoService crypto, HoldKeys keys,
                     IntentProperties properties, GrantChainStore chains) {
        this.repository = repository;
        this.crypto = crypto;
        this.keys = keys;
        this.properties = properties;
        this.chains = chains;
    }

    /**
     * Where a transaction (or a request set to keep its database session) keeps the rows it has read until it ends, so
     * a status change can drop its copy of the row it changed. Always there in the gateway, whose hold records are kept
     * through it; not set in unit tests or in a context started without a database (the wiring tests), where no copies
     * are kept.
     */
    @Autowired(required = false)
    public void setEntityManagers(EntityManagerFactory entityManagers) {
        this.entityManagers = entityManagers;
    }

    /**
     * The three unique keys that make holds race-free must exist, or the gateway doesn't start (Hibernate only logs a
     * warning when it can't create them). Checked in every state: a step may run in On whatever state the gateway
     * started in.
     */
    @PostConstruct
    void checkConstraints() {
        long found = repository.countHoldConstraints();
        if (found != 3) {
            throw new IllegalStateException("The intent_hold table is missing its unique keys (found " + found
                    + " of 3: uk_intent_hold_call, uk_intent_hold_budget, uk_intent_hold_add); holds can't be stored "
                    + "safely");
        }
    }

    // ── Creating ─────────────────────────────────────────────────────────────────────────────────────────

    /**
     * Stores a new hold, or returns the one that already exists for the same call (the task's waiting "continue?", or
     * the same value to add) when a parallel step stored it first.
     */
    public Created create(NewHold h, Instant now) {
        validate(h);
        UUID id = UUID.randomUUID();
        long iat = now.getEpochSecond();
        long exp = iat + properties.getApprovalTtl().getSeconds();

        // Sealed, fingerprinted and encrypted with one key, the tenant's active one, which the hold names (step 55).
        String keyId = keys.keyIdFor(h.tenant());
        boolean copies = h.hasCall() || h.hasAddCall();
        HoldEnvelope.Call call = copies
                ? new HoldEnvelope.Call(h.callMac(), keys.argsId(keyId, id, h.argsJson()),
                        keys.pdpId(keyId, id, h.pdpRequestJson()))
                : null;
        // A value to add (build order step 69): its identity in the request, and its encrypted copy bound to this hold.
        HoldEnvelope.Add add = h.hasAdd()
                ? new HoldEnvelope.Add(h.addKey(), keys.addValueId(keyId, id, h.addValueJson()),
                        h.addNeeds() == null ? List.of() : List.copyOf(h.addNeeds()))
                : null;
        List<String> askedBy = h.askedBy().stream().sorted().toList();
        String reason = cut(h.reason(), MAX_REASON);
        String correlationId = cut(h.correlationId(), 64);
        String traceId = h.traceIdHint() != null && h.traceIdHint().length() <= 128 ? h.traceIdHint() : null;
        // Build order step 87: each value to type again by its fingerprint alone, bound to this hold and its place.
        List<HoldEnvelope.Retype> retypes = new java.util.ArrayList<>();
        for (int i = 0; i < h.retypes().size(); i++) {
            com.ws.wsAgenticSecurityGateway.intent.kind.MessageScanner.Retype t = h.retypes().get(i);
            retypes.add(new HoldEnvelope.Retype(t.kind(), t.words(), keys.retypeId(keyId, id, i, t.kind(), t.key())));
        }
        String workload = h.workload() != null && !h.workload().isBlank() && h.workload().length() <= 256
                ? h.workload() : null;
        HoldEnvelope envelope = new HoldEnvelope(FORMAT_VERSION, id.toString(), h.tenant(),
                new HoldEnvelope.Task(h.taskId().toString(), h.taskS256()),
                new HoldEnvelope.Owner(h.ownerSub(), h.ownerIdp()),
                h.kind().name(), h.card().name(), List.copyOf(h.asks()), askedBy, reason,
                new HoldEnvelope.Capability(h.capabilityType(), h.publicName(), h.serverName(), h.originalName(),
                        h.protocol()),
                new HoldEnvelope.Actor(h.actorKey(), h.agentId(), h.sessionId(), h.ownCredentials(), workload),
                call, h.flags(), h.label(), h.retypeArg(), correlationId, traceId, add, iat, exp, retypes,
                h.earlier());
        String holdJson = new String(CanonicalJson.bytes(envelope), StandardCharsets.UTF_8);

        IntentHoldEntity row = IntentHoldEntity.builder()
                .id(id)
                .wsTenantName(h.tenant())
                .taskId(h.taskId())
                .taskS256(h.taskS256())
                .ownerSub(h.ownerSub())
                .ownerIdp(h.ownerIdp())
                .kind(h.kind().name())
                .card(h.card().name())
                .capabilityType(h.capabilityType())
                .publicName(h.publicName())
                .serverName(h.serverName())
                .originalName(h.originalName())
                .protocol(h.protocol())
                .actorKey(h.actorKey())
                .callMac(h.callMac())
                .budgetSlot(h.kind() == HoldKind.BUDGET ? 1 : null)
                .addKey(h.hasAdd() ? h.addKey() : null)
                .addValueEnc(h.hasAdd() ? crypto.encryptWith(keyId, h.tenant(), ADD_WRAPPER + h.addValueJson()) : null)
                .argsEnc(copies ? crypto.encryptWith(keyId, h.tenant(), ARGS_WRAPPER + h.argsJson()) : null)
                .pdpRequestEnc(copies
                        ? crypto.encryptWith(keyId, h.tenant(), PDP_WRAPPER + h.pdpRequestJson()) : null)
                .holdJson(holdJson)
                .holdMac(keys.seal(keyId, holdJson))
                .keyId(keyId)
                .askPolicies(askPolicies(askedBy))
                .reason(reason)
                .createdAt(utc(iat))
                .expiresAt(utc(exp))
                .status(HoldStatus.PENDING.name())
                .correlationId(correlationId)
                .traceIdHint(traceId)
                .build();
        try {
            repository.save(row);
        } catch (RuntimeException e) {
            // A parallel step stored the same call (or the task's waiting question) first: use that one.
            Optional<IntentHoldEntity> winner = h.hasCall()
                    ? repository.findByTaskIdAndCallMac(h.taskId(), h.callMac()) : Optional.empty();
            if (winner.isEmpty() && h.kind() == HoldKind.BUDGET) {
                winner = repository.findByTaskIdAndBudgetSlot(h.taskId(), 1);
            }
            if (winner.isEmpty() && h.hasAdd()) {
                winner = repository.findByTaskIdAndAddKey(h.taskId(), h.addKey());
            }
            if (winner.isPresent()) {
                return new Created(view(winner.get()), false);
            }
            throw e;
        }
        return new Created(new StoredHold(id, h.kind(), h.card(), HoldStatus.PENDING, h.taskId(), h.callMac(),
                h.publicName(), h.tenant(), Instant.ofEpochSecond(exp), envelope), true);
    }

    // ── Finding (plain lookup copies; a decision to run uses verify) ─────────────────────────────────────

    /** The hold for this call in this task, whatever its status. */
    public Optional<StoredHold> findForCall(UUID taskId, String callMac) {
        if (taskId == null || callMac == null) {
            return Optional.empty();
        }
        return repository.findByTaskIdAndCallMac(taskId, callMac).map(HoldStore::view);
    }

    /**
     * Where one value to add stands (build order step 69), as a decision may use it: the hold, verified, and whether the
     * person really added it (its status says so, its answer's keyed fingerprint matches, and, from build order step
     * 70, its request's chain of answers checks out and keeps it as added). A status that says added without all of
     * that was edited in the database: the value counts as not added, and never as waiting.
     */
    public record AddAnswer(StoredHold hold, boolean added) {

        /** Whether the value still waits for the person's answer now. */
        public boolean waitingAt(Instant now) {
            return !added && hold.pendingAt(now);
        }

        /** Build order step 115: whether the person said not to add it. */
        public boolean declined() {
            return !added && hold.status() == HoldStatus.REJECTED;
        }
    }

    /**
     * A task's values to add, each checked as a decision checks it (build order step 69), by its identity in the
     * request, oldest first, and how many it has asked for in all ({@code asked}, every row, so a row that doesn't verify still
     * counts against the most a request may ask for). A row that doesn't verify is left out of {@code answers}: its
     * value never counts as added. {@code intact} (build order step 70): whether the request's chain of the person's
     * answers checks out; when it doesn't, no value counts as added and none may be offered to the person again.
     * {@code lastAdded} (build order step 115): when the person last added one, by that chain (UTC); null when they
     * added none.
     */
    public record AddLedger(Map<String, AddAnswer> answers, int asked, boolean intact, LocalDateTime lastAdded) {

        public static final AddLedger EMPTY = new AddLedger(Map.of(), 0, true);

        /** A ledger that doesn't say when a value was added. */
        public AddLedger(Map<String, AddAnswer> answers, int asked, boolean intact) {
            this(answers, asked, intact, null);
        }

        /** How many values the person added. */
        public int added() {
            return (int) answers.values().stream().filter(AddAnswer::added).count();
        }
    }

    /**
     * A task's values to add, read fresh and checked (build order step 69), with the request's chain of the person's
     * answers (build order step 70).
     */
    public AddLedger addLedger(UUID taskId) {
        if (taskId == null) {
            return AddLedger.EMPTY;
        }
        List<IntentHoldEntity> rows = repository.findByTaskIdAndKindOrderByCreatedAtAsc(taskId, HoldKind.ADD.name());
        GrantChain.Check chain = chains.check(taskId);
        Map<String, AddAnswer> out = new LinkedHashMap<>(); // oldest first
        LocalDateTime lastAdded = null;
        for (IntentHoldEntity row : rows) {
            HoldCheck c = check(row, false);
            if (!c.isValid() || c.hold().envelope().add() == null || !taskId.equals(c.hold().taskId())) {
                continue;
            }
            StoredHold h = c.hold();
            boolean granted = false;
            if (h.status().isAdded()) {
                granted = row.getAddGrantMac() != null
                        && HoldKeys.same(keys.addGrantId(row.getKeyId(), h.id()), row.getAddGrantMac());
                if (!granted) {
                    log.warn("Hold {} says its value was added, but the answer doesn't match its seal; it counts as "
                            + "not added", h.id());
                }
                // Build order step 70: and only while the request's chain checks out and keeps this answer as added.
                granted = granted && chain.intact() && chain.answers().get(h.id()) == GrantChain.Answer.ADDED;
            }
            LocalDateTime at = granted ? chain.at().get(h.id()) : null;
            if (at != null && (lastAdded == null || at.isAfter(lastAdded))) {
                lastAdded = at;
            }
            out.put(h.envelope().add().key(), new AddAnswer(h, granted));
        }
        return new AddLedger(Collections.unmodifiableMap(out), rows.size(), chain.intact(), lastAdded);
    }


    /** The identity of a request's one plan among its holds (build order step 114): one plan card per request, for good. */
    public String planKey(UUID taskId) {
        return keys.addId(taskId, PLAN_VALUE);
    }

    /** Which plan a hold asks for: the fingerprint of the plan sealed in its request (build order step 114). */
    static String planMark(RequestPlan plan) {
        return CanonicalJson.s256(CanonicalJson.bytes(plan));
    }

    /**
     * Where a request's plan stands (build order step 114), read fresh and checked: its hold must verify and be for this
     * very plan. A plan the hold says was confirmed is only when its answer opens, matches the keyed fingerprint made
     * with the person's yes, and the request's chain of answers checks out and keeps it: anything else was changed in
     * the database, and confirms nothing.
     */
    @Override
    public PlanState planState(UUID taskId, RequestPlan plan, Instant now) {
        if (taskId == null || plan == null) {
            return PlanState.NONE;
        }
        Optional<IntentHoldEntity> found = repository.findByTaskIdAndAddKey(taskId, planKey(taskId));
        if (found.isEmpty()) {
            return PlanState.NOT_ASKED;
        }
        IntentHoldEntity row = found.get();
        HoldCheck c = check(row, false);
        if (!c.isValid() || c.hold().kind() != HoldKind.PLAN || !taskId.equals(c.hold().taskId())
                || !HoldKeys.same(keys.addValueId(row.getKeyId(), row.getId(), planMark(plan)),
                c.hold().envelope().add().valueMac())) {
            log.warn("Request {}: the card for its plan doesn't check out; the plan confirms nothing", taskId);
            return new PlanState(PlanState.At.CHANGED, row.getId(), null, null, false);
        }
        StoredHold h = c.hold();
        return switch (h.status()) {
            case PENDING -> new PlanState(h.pendingAt(now) ? PlanState.At.WAITING : PlanState.At.ENDED, h.id(),
                    h.expiresAt(), null, false);
            case REJECTED -> new PlanState(PlanState.At.DECLINED, h.id(), h.expiresAt(), null, false);
            case EXPIRED, CANCELLED -> new PlanState(PlanState.At.ENDED, h.id(), h.expiresAt(), null, false);
            default -> planAnswer(h, row).map(a -> new PlanState(PlanState.At.CONFIRMED, h.id(), h.expiresAt(), a,
                            h.status() == HoldStatus.DONE))
                    .orElseGet(() -> new PlanState(PlanState.At.CHANGED, h.id(), h.expiresAt(), null, false));
        };
    }

    /** What the person confirmed on a verified plan's hold, only when their yes to exactly it is really theirs. */
    private Optional<PlanAnswer> planAnswer(StoredHold h, IntentHoldEntity row) {
        String enc = row.getPlanAnswerEnc();
        try {
            if (enc != null && row.getAddGrantMac() != null && crypto.isEncryptedValue(enc)
                    && Objects.equals(SecretCryptoService.keyIdOf(enc),
                    row.getKeyId() == null ? KeyRing.OLD_KEY : row.getKeyId())) {
                String plain = crypto.decryptIfEncrypted(row.getWsTenantName(), enc);
                String json = plain != null && plain.startsWith(PLAN_WRAPPER) ? plain.substring(PLAN_WRAPPER.length())
                        : null;
                if (json != null && HoldKeys.same(keys.planGrantId(row.getKeyId(), h.id(), json), row.getAddGrantMac())) {
                    GrantChain.Check chain = chains.check(h.taskId());
                    if (chain.intact() && chain.answers().get(h.id()) == GrantChain.Answer.ADDED) {
                        return Optional.of(READER.readValue(json, PlanAnswer.class));
                    }
                }
            }
        } catch (java.io.IOException | RuntimeException e) {
            if (e instanceof org.springframework.dao.DataAccessException lost) {
                throw lost; // not an answer about the plan: the database couldn't be read
            }
        }
        log.warn("Hold {} says its plan was confirmed, but the answer doesn't match its seal; it confirms nothing",
                h.id());
        return Optional.empty();
    }

    /** The task's waiting "continue?" question, if any, even if it's already past its expiry. */
    public Optional<StoredHold> pendingQuestion(UUID taskId) {
        if (taskId == null) {
            return Optional.empty();
        }
        return repository.findByTaskIdAndBudgetSlot(taskId, 1).map(HoldStore::view);
    }

    /** How many held calls of this task are waiting and not yet past their expiry. */
    public long pendingCallCount(UUID taskId, Instant now) {
        return repository.countByTaskIdAndKindAndStatusAndExpiresAtAfter(taskId, HoldKind.CALL.name(),
                HoldStatus.PENDING.name(), utc(now.getEpochSecond()));
    }

    /**
     * How many calls this task has had held in all, whatever their status. The "continue?" question doesn't count,
     * so the budget never ends a request on its own.
     */
    public long callHoldCount(UUID taskId) {
        return repository.countByTaskIdAndKind(taskId, HoldKind.CALL.name());
    }

    /** A person's waiting holds that are not yet past their expiry, oldest first (for the approvals panel). */
    public List<StoredHold> pendingForOwner(String tenant, String ownerSub, Instant now) {
        List<StoredHold> out = new ArrayList<>();
        for (IntentHoldEntity row : repository.findByWsTenantNameAndOwnerSubAndStatusAndExpiresAtAfterOrderByCreatedAtAsc(
                tenant, ownerSub, HoldStatus.PENDING.name(), utc(now.getEpochSecond()))) {
            try {
                out.add(view(row));
            } catch (RuntimeException e) {
                log.warn("Hold {} has a stored value the gateway doesn't know; not showing it", row.getId());
            }
        }
        return out;
    }

    /** A task's holds, newest first, at most 50, as lookup views (piece 13; verify each before showing it). */
    public List<StoredHold> forTask(UUID taskId) {
        List<StoredHold> out = new ArrayList<>();
        if (taskId == null) {
            return out;
        }
        for (IntentHoldEntity row : repository.findTop50ByTaskIdOrderByCreatedAtDesc(taskId)) {
            try {
                out.add(view(row));
            } catch (RuntimeException e) {
                log.warn("Hold {} has a stored value the gateway doesn't know; not showing it", row.getId());
            }
        }
        return out;
    }

    /**
     * Build order step 24: the cards of several of one person's tasks at once (My requests), each checked as a list
     * checks it ({@link #check(IntentHoldEntity)}; verify each check's owner before showing it), by task, newest first,
     * at most {@value #CARDS_A_TASK} a task and 1,000 in all. The tenant and the person are named, so nobody else's card
     * is read.
     */
    public Map<UUID, List<HoldCheck>> checksForTasks(String tenant, String ownerSub, Collection<UUID> taskIds) {
        Map<UUID, List<HoldCheck>> out = new HashMap<>();
        if (tenant == null || ownerSub == null || taskIds == null || taskIds.isEmpty()) {
            return out;
        }
        for (IntentHoldEntity row : repository.findTop1000ByWsTenantNameAndOwnerSubAndTaskIdInOrderByCreatedAtDesc(
                tenant, ownerSub, taskIds)) {
            if (row.getTaskId() == null || !taskIds.contains(row.getTaskId())) {
                continue;
            }
            List<HoldCheck> cards = out.computeIfAbsent(row.getTaskId(), k -> new ArrayList<>());
            if (cards.size() < CARDS_A_TASK) {
                cards.add(check(row));
            }
        }
        return out;
    }

    /**
     * A person's holds whose status changed after {@code since}, newest change first, at most 20, as lookup views
     * (piece 13: "Recent" on the approvals page; verify each before showing it).
     */
    public List<StoredHold> recentForOwner(String tenant, String ownerSub, Instant since) {
        List<StoredHold> out = new ArrayList<>();
        if (tenant == null || ownerSub == null || since == null) {
            return out;
        }
        for (IntentHoldEntity row : repository
                .findTop20ByWsTenantNameAndOwnerSubAndStatusChangedAtAfterOrderByStatusChangedAtDesc(
                        tenant, ownerSub, utc(since.getEpochSecond()))) {
            try {
                out.add(view(row));
            } catch (RuntimeException e) {
                log.warn("Hold {} has a stored value the gateway doesn't know; not showing it", row.getId());
            }
        }
        return out;
    }

    /**
     * Waiting holds past their expiry, oldest first, at most 200. A row the gateway can't read is expired right here
     * (without reading it), so one bad row can never stop the sweep for everyone.
     */
    public List<StoredHold> expiredPending(Instant now) {
        LocalDateTime at = utc(now.getEpochSecond());
        List<StoredHold> out = new ArrayList<>();
        for (IntentHoldEntity row : repository.findTop200ByStatusAndExpiresAtLessThanEqualOrderByExpiresAtAsc(
                HoldStatus.PENDING.name(), at)) {
            try {
                out.add(view(row));
            } catch (RuntimeException e) {
                log.warn("Hold {} has a stored value the gateway doesn't know; expiring it without reading it",
                        row.getId());
                try {
                    repository.markExpired(row.getId(), "expired unread: unknown stored value", at);
                } catch (RuntimeException ignored) {
                    // the next sweep tries again
                }
            }
        }
        return out;
    }

    // ── Verifying (piece 9 decides only on what verifies) ────────────────────────────────────────────────

    /**
     * Reads the hold fresh and checks it: the keyed MAC of its bytes, a strict parse, every part present, and every
     * plain column equal to its sealed value. VALID, NONE, or EDITED. A VALID hold's fields come from the sealed bytes
     * (only its status is read from the row).
     */
    public HoldCheck verify(UUID id) {
        if (id == null) {
            return HoldCheck.of(HoldCheck.Result.NONE);
        }
        Optional<IntentHoldEntity> found = repository.findById(id);
        if (found.isEmpty()) {
            return HoldCheck.of(HoldCheck.Result.NONE);
        }
        return check(found.get(), false);
    }

    /**
     * The same checks as {@link #verify(UUID)} on a hold already read, for lists that read many at once (plan step 12).
     * What it finds is logged at debug level only: a list read every few seconds would repeat it, and the list shows
     * the card as changed. Decisions always verify a fresh read, and log what they find as a warning.
     */
    HoldCheck check(IntentHoldEntity row) {
        return check(row, true);
    }

    private HoldCheck check(IntentHoldEntity row, boolean quiet) {
        if (row == null || row.getId() == null) {
            return HoldCheck.of(HoldCheck.Result.NONE);
        }
        UUID id = row.getId();
        String json = row.getHoldJson();
        String seal;
        try {
            seal = json == null ? null : keys.seal(row.getKeyId(), json);
        } catch (RuntimeException e) {
            // The key it names isn't one this gateway has (or the old key's setting isn't set): it can't be checked,
            // so it counts as changed and is never used (build order step 55).
            problem(quiet, "Hold {} can't be checked: {}", id, e.getMessage());
            return HoldCheck.of(HoldCheck.Result.EDITED);
        }
        if (seal == null || !HoldKeys.same(seal, row.getHoldMac())) {
            problem(quiet, "Hold {} was changed after it was created (its seal no longer matches)", id);
            return HoldCheck.of(HoldCheck.Result.EDITED);
        }
        HoldEnvelope env;
        try {
            env = read(json);
        } catch (Exception e) {
            problem(quiet, "Hold {} has sealed bytes that aren't a hold", id);
            return HoldCheck.of(HoldCheck.Result.EDITED);
        }
        StoredHold sealed;
        try {
            sealed = sealedView(id, env, HoldStatus.valueOf(row.getStatus()), row.getStatusReason(),
                    properties.getApprovalTtl().getSeconds());
        } catch (RuntimeException e) {
            problem(quiet, "Hold {} has sealed bytes that are incomplete or unknown", id);
            return HoldCheck.of(HoldCheck.Result.EDITED);
        }
        if (!matchesRow(row, env)) {
            problem(quiet, "Hold {} has a stored column that doesn't match its sealed bytes", id);
            return HoldCheck.of(HoldCheck.Result.EDITED);
        }
        return new HoldCheck(HoldCheck.Result.VALID, sealed);
    }

    /**
     * Build order step 87: whether a value the person typed again, read as it is compared ({@code key}), is the one the
     * verified hold sealed at that place on its card. Its fingerprint is made again with the hold's own key; the value
     * itself was never kept. False for anything that doesn't verify or fit. Never throws.
     */
    public boolean retypeMatches(HoldCheck check, int place, String key) {
        if (check == null || !check.isValid() || check.hold() == null || check.hold().envelope() == null
                || key == null || key.isEmpty()) {
            return false;
        }
        List<HoldEnvelope.Retype> retypes = check.hold().envelope().retypes();
        if (place < 0 || place >= retypes.size()) {
            return false;
        }
        HoldEnvelope.Retype want = retypes.get(place);
        try {
            Optional<IntentHoldEntity> row = repository.findById(check.hold().id());
            return row.isPresent() && HoldKeys.same(keys.retypeId(row.get().getKeyId(), check.hold().id(), place,
                    want.kind(), key), want.mac());
        } catch (RuntimeException e) {
            log.warn("Intent hold: a value typed again couldn't be checked ({})", e.getClass().getSimpleName());
            return false;
        }
    }

    /**
     * Build order step 89: the one change or send work the person approved on a card may cause, made by a step its run
     * caused. True for the one step that may make it; false once it was made, for a card whose run wasn't claimed, or
     * when it can't be recorded (then no step may make it). Never throws.
     */
    public boolean useCardValues(UUID holdId, Instant now) {
        if (holdId == null || now == null) {
            return false;
        }
        try {
            return repository.markCardValuesUsed(holdId, utc(now.getEpochSecond())) == 1;
        } catch (RuntimeException e) {
            log.warn("Intent hold: the change approved on hold {} couldn't be recorded as made ({}); not made", holdId,
                    e.getClass().getSimpleName());
            return false;
        }
    }

    /** The held call's exact arguments (canonical JSON), only for a verified hold and only if intact. */
    public Optional<String> argsJson(HoldCheck check) {
        return decrypted(check, true);
    }

    /** The policy request the held step was decided with (canonical JSON), only if intact. */
    public Optional<String> policyRequestJson(HoldCheck check) {
        return decrypted(check, false);
    }

    private Optional<String> decrypted(HoldCheck check, boolean args) {
        if (check == null || !check.isValid() || check.hold().envelope() == null
                || check.hold().envelope().call() == null) {
            return Optional.empty();
        }
        return repository.findById(check.hold().id()).flatMap(row -> decryptedFrom(check, row, args, false));
    }

    /**
     * The value a verified ADD hold asks to add (build order step 69), as canonical JSON, only if its encrypted copy is
     * intact and bound to this hold.
     */
    public Optional<String> addValueJson(HoldCheck check) {
        if (check == null || !check.isValid() || check.hold().envelope() == null
                || check.hold().envelope().add() == null || check.hold().kind() != HoldKind.ADD) {
            return Optional.empty(); // a plan keeps its fingerprint there, which is no value to show (step 114)
        }
        return repository.findById(check.hold().id()).flatMap(row -> addValueFrom(check, row, false));
    }

    /** The value a verified ADD hold asks to add, as the door's kind shows it; empty when it can't be read. */
    public Optional<String> addValueShown(HoldCheck check) {
        return addValueJson(check).flatMap(json -> {
            try {
                return Optional.ofNullable(READER.readTree(json).get("shown")).filter(n -> n.isTextual())
                        .map(n -> n.asText());
            } catch (Exception e) {
                return Optional.empty();
            }
        });
    }

    /**
     * Build order step 86: the key, within its request, of the value a verified ADD hold asks to add (the one row for
     * data about no one value has {@link AddAnswers#WIDE}); empty when it can't be read.
     */
    public Optional<String> addValueKey(HoldCheck check) {
        return addValueJson(check).flatMap(json -> {
            try {
                return Optional.ofNullable(READER.readTree(json).get("key")).filter(n -> n.isTextual())
                        .map(n -> n.asText());
            } catch (Exception e) {
                return Optional.empty();
            }
        });
    }

    /**
     * A request's chain of the person's answers about values to add, read fresh and checked (build order step 70), for
     * the screens. Throws only when the rows can't be read.
     */
    public GrantChain.Check answersChain(UUID taskId) {
        return chains.check(taskId);
    }

    /** As {@link #addValueJson(HoldCheck)}, from a hold already read and checked (lists). */
    Optional<String> addValueJsonFrom(HoldCheck check, IntentHoldEntity row) {
        if (check == null || !check.isValid() || check.hold().envelope() == null
                || check.hold().envelope().add() == null || check.hold().kind() != HoldKind.ADD || row == null
                || !Objects.equals(row.getId(), check.hold().id())) {
            return Optional.empty();
        }
        return addValueFrom(check, row, true);
    }

    private Optional<String> addValueFrom(HoldCheck check, IntentHoldEntity row, boolean quiet) {
        UUID id = check.hold().id();
        String enc = row.getAddValueEnc();
        if (enc == null || !crypto.isEncryptedValue(enc)) {
            problem(quiet, "Hold {} has a value to add that isn't encrypted; not using it", id);
            return Optional.empty();
        }
        if (!Objects.equals(SecretCryptoService.keyIdOf(enc), row.getKeyId() == null ? KeyRing.OLD_KEY : row.getKeyId())) {
            problem(quiet, "Hold {} has a value to add sealed with another key; not using it", id);
            return Optional.empty();
        }
        try {
            String plain = crypto.decryptIfEncrypted(row.getWsTenantName(), enc);
            if (plain == null || !plain.startsWith(ADD_WRAPPER)) {
                problem(quiet, "Hold {} has a value to add in an unexpected form; not using it", id);
                return Optional.empty();
            }
            String value = plain.substring(ADD_WRAPPER.length());
            if (!HoldKeys.same(keys.addValueId(row.getKeyId(), id, value), check.hold().envelope().add().valueMac())) {
                problem(quiet, "Hold {} has a value to add that doesn't match its seal; not using it", id);
                return Optional.empty();
            }
            return Optional.of(value);
        } catch (RuntimeException e) {
            problem(quiet, "Hold {} has a value to add that can't be decrypted", id);
            return Optional.empty();
        }
    }

    /** The held call's exact arguments from a hold already read and checked (lists, plan step 12); only if intact. */
    Optional<String> argsJsonFrom(HoldCheck check, IntentHoldEntity row) {
        if (check == null || !check.isValid() || check.hold().envelope() == null
                || check.hold().envelope().call() == null || row == null
                || !Objects.equals(row.getId(), check.hold().id())) {
            return Optional.empty();
        }
        return decryptedFrom(check, row, true, true);
    }

    private Optional<String> decryptedFrom(HoldCheck check, IntentHoldEntity row, boolean args, boolean quiet) {
        UUID id = check.hold().id();
        HoldEnvelope.Call call = check.hold().envelope().call();
        String enc = args ? row.getArgsEnc() : row.getPdpRequestEnc();
        String wrapper = args ? ARGS_WRAPPER : PDP_WRAPPER;
        String expected = args ? call.argsMac() : call.pdpMac();
        if (enc == null || !crypto.isEncryptedValue(enc)) {
            problem(quiet, "Hold {} has a stored copy that isn't encrypted; not using it", id);
            return Optional.empty();
        }
        if (!Objects.equals(SecretCryptoService.keyIdOf(enc), row.getKeyId() == null ? KeyRing.OLD_KEY : row.getKeyId())) {
            // Everything in a hold is made with the one key it names (build order step 55).
            problem(quiet, "Hold {} has a stored copy sealed with another key; not using it", id);
            return Optional.empty();
        }
        try {
            String plain = crypto.decryptIfEncrypted(row.getWsTenantName(), enc);
            if (plain == null || !plain.startsWith(wrapper)) {
                problem(quiet, "Hold {} has a stored copy in an unexpected form; not using it", id);
                return Optional.empty();
            }
            String value = plain.substring(wrapper.length());
            if (!HoldKeys.same(args ? keys.argsId(row.getKeyId(), id, value) : keys.pdpId(row.getKeyId(), id, value),
                    expected)) {
                problem(quiet, "Hold {} has a stored copy that doesn't match its seal; not using it", id);
                return Optional.empty();
            }
            return Optional.of(value);
        } catch (RuntimeException e) {
            problem(quiet, "Hold {} has a stored copy that can't be decrypted", id);
            return Optional.empty();
        }
    }

    // ── Status changes (each won by one caller only) ─────────────────────────────────────────────────────

    /** PENDING to EXECUTING for a verified hold, only before its sealed expiry. True for the one caller that may run it. */
    public boolean startExecuting(HoldCheck check, String reason, Instant now) {
        StoredHold h = verified(check);
        try {
            return repository.markExecuting(h.id(), cut(reason, MAX_REASON), utc(now.getEpochSecond()),
                    utc(h.envelope().exp())) == 1;
        } finally {
            forget(h.id());
        }
    }

    /**
     * A verified value to add, added by the person: PENDING to APPROVED, only before its sealed expiry (build order step
     * 69), and kept as the next link of its request's chain of answers (build order step 70), in one transaction (the
     * caller's, which also records the answer). True for the one caller that added it. Throws
     * {@link GrantChainStore.Changed}, changing nothing, when the request's chain doesn't check out.
     */
    @Transactional
    public boolean markAdded(HoldCheck check, String reason, Instant now) {
        StoredHold h = verified(check);
        if (h.kind() != HoldKind.ADD) {
            throw new IllegalArgumentException("Only a value to add is added");
        }
        // The answer's fingerprint uses the hold's own key, as its seal does.
        IntentHoldEntity row = repository.findById(h.id())
                .orElseThrow(() -> new IllegalArgumentException("No such hold"));
        GrantChainStore.Next next = chains.lockNext(h.taskId());
        if (next == null) {
            throw new GrantChainStore.Changed(h.taskId());
        }
        LocalDateTime at = utc(now.getEpochSecond());
        try {
            boolean added = repository.markAdded(h.id(), cut(reason, MAX_REASON), at, utc(h.envelope().exp()),
                    keys.addGrantId(row.getKeyId(), h.id())) == 1;
            if (added) {
                chains.append(next, h.id(), row.getAddKey(), GrantChain.Answer.ADDED, at);
            }
            return added;
        } finally {
            forget(h.id());
        }
    }

    /**
     * A verified plan, confirmed by the person with what they filled in (build order step 114): PENDING to APPROVED,
     * only before its sealed expiry, with their answer encrypted beside it and its keyed fingerprint, and kept as the
     * next link of its request's chain of answers, in one transaction (the caller's, which also records the answer).
     * True for the one caller that confirmed it. Throws {@link GrantChainStore.Changed}, changing nothing, when the
     * request's chain doesn't check out.
     */
    @Transactional
    public boolean confirmPlan(HoldCheck check, PlanAnswer answer, String reason, Instant now) {
        StoredHold h = verified(check);
        String json = answer == null ? null : new String(CanonicalJson.bytes(answer), StandardCharsets.UTF_8);
        if (h.kind() != HoldKind.PLAN || json == null || json.length() > MAX_PLAN_ANSWER) {
            throw new IllegalArgumentException("Only a plan is confirmed, with an answer of ordinary size");
        }
        IntentHoldEntity row = repository.findById(h.id())
                .orElseThrow(() -> new IllegalArgumentException("No such hold"));
        GrantChainStore.Next next = chains.lockNext(h.taskId());
        if (next == null) {
            throw new GrantChainStore.Changed(h.taskId());
        }
        LocalDateTime at = utc(now.getEpochSecond());
        try {
            boolean confirmed = repository.markPlanConfirmed(h.id(), cut(reason, MAX_REASON), at,
                    utc(h.envelope().exp()), keys.planGrantId(row.getKeyId(), h.id(), json),
                    crypto.encryptWith(row.getKeyId(), h.tenant(), PLAN_WRAPPER + json)) == 1;
            if (confirmed) {
                chains.append(next, h.id(), row.getAddKey(), GrantChain.Answer.ADDED, at);
            }
            return confirmed;
        } finally {
            forget(h.id());
        }
    }

    /**
     * The request goes on with the plan the person confirmed (build order step 114): APPROVED to DONE. True for the one
     * step that went on first.
     */
    public boolean goOnWithPlan(UUID id, String reason, Instant now) {
        try {
            return id != null && repository.markPlanGoing(id, cut(reason, MAX_REASON), utc(now.getEpochSecond())) == 1;
        } finally {
            forget(id);
        }
    }

    /**
     * A verified value to add, not added by the person: PENDING to REJECTED, only before its sealed expiry, kept as the
     * next link of its request's chain of answers (build order step 70) in one transaction. The answer counts whatever
     * the chain says: when the chain doesn't check out (no value counts as added in it then), the value is closed
     * without joining it. True for the one caller that closed it. A plan the person doesn't go ahead with is closed the
     * same way (build order step 114).
     */
    @Transactional
    public boolean markNotAdded(HoldCheck check, String reason, Instant now) {
        StoredHold h = verified(check);
        if (h.kind() != HoldKind.ADD && h.kind() != HoldKind.PLAN) {
            throw new IllegalArgumentException("Only a value to add or a plan is left out");
        }
        IntentHoldEntity row = repository.findById(h.id())
                .orElseThrow(() -> new IllegalArgumentException("No such hold"));
        GrantChainStore.Next next = chains.lockNext(h.taskId());
        LocalDateTime at = utc(now.getEpochSecond());
        try {
            boolean closed = repository.markClosed(h.id(), HoldStatus.REJECTED.name(), cut(reason, MAX_REASON), at,
                    utc(h.envelope().exp())) == 1;
            if (closed && next != null) {
                try {
                    chains.append(next, h.id(), row.getAddKey(), GrantChain.Answer.NOT_ADDED, at);
                } catch (GrantChainStore.Changed e) {
                    // Rows changed outside the gateway: the value is still left out; the chain no longer checks out.
                    log.warn("Hold {}: the person's no counts, but its request's record of answers was changed, so it "
                            + "isn't kept in it", h.id());
                }
            } else if (closed) {
                log.warn("Hold {}: the person's no counts, but its request's record of answers doesn't check out, so it "
                        + "isn't kept in it", h.id());
            }
            return closed;
        } finally {
            forget(h.id());
        }
    }

    /**
     * The waiting call of a verified, added value: APPROVED to EXECUTING, only before its sealed expiry (build order
     * step 69). True for the one caller that may run it.
     */
    public boolean startAddedRun(HoldCheck check, String reason, Instant now) {
        StoredHold h = verified(check);
        if (h.kind() != HoldKind.ADD || h.envelope().call() == null) {
            throw new IllegalArgumentException("Only an added value that carries a call runs it");
        }
        try {
            return repository.markAddedRunning(h.id(), cut(reason, MAX_REASON), utc(now.getEpochSecond()),
                    utc(h.envelope().exp())) == 1;
        } finally {
            forget(h.id());
        }
    }

    /** EXECUTING to DONE, FAILED or OUTCOME_UNKNOWN. */
    public boolean finish(UUID id, HoldStatus status, String reason, Instant now) {
        if (status == null || !status.isRunResult()) {
            throw new IllegalArgumentException("A run finishes as DONE, FAILED or OUTCOME_UNKNOWN");
        }
        try {
            return repository.markFinished(id, status.name(), cut(reason, MAX_REASON), utc(now.getEpochSecond())) == 1;
        } finally {
            forget(id);
        }
    }

    /** PENDING to REJECTED or CANCELLED for a verified hold, only before its sealed expiry. */
    public boolean close(HoldCheck check, HoldStatus status, String reason, Instant now) {
        if (status != HoldStatus.REJECTED && status != HoldStatus.CANCELLED) {
            throw new IllegalArgumentException("A waiting hold is closed as REJECTED or CANCELLED");
        }
        StoredHold h = verified(check);
        try {
            return repository.markClosed(h.id(), status.name(), cut(reason, MAX_REASON), utc(now.getEpochSecond()),
                    utc(h.envelope().exp())) == 1;
        } finally {
            forget(h.id());
        }
    }

    /**
     * Continue on a verified "continue?" question that carries no call: PENDING to DONE, only before its sealed
     * expiry. A question that carries a call is answered by running it (startExecuting, then finish).
     */
    public boolean continueWithoutCall(HoldCheck check, String reason, Instant now) {
        StoredHold h = verified(check);
        if (h.kind() != HoldKind.BUDGET || h.envelope().call() != null) {
            throw new IllegalArgumentException("Only a \"continue?\" question with no call is answered without running");
        }
        try {
            return repository.markContinued(h.id(), cut(reason, MAX_REASON), utc(now.getEpochSecond()),
                    utc(h.envelope().exp())) == 1;
        } finally {
            forget(h.id());
        }
    }

    /** PENDING to EXPIRED, only once actually past its expiry. True for the one caller that expired it. */
    public boolean expire(UUID id, String reason, Instant now) {
        try {
            return repository.markExpired(id, cut(reason, MAX_REASON), utc(now.getEpochSecond())) == 1;
        } finally {
            forget(id);
        }
    }

    /**
     * One waiting hold to CANCELLED because it was withdrawn (M0b), only while it is still waiting and not yet expired.
     * True for the one caller that withdrew it.
     */
    public boolean withdraw(UUID id, String code, Instant now) {
        try {
            return repository.markWithdrawn(id, cut(code, MAX_REASON), utc(now.getEpochSecond())) == 1;
        } finally {
            forget(id);
        }
    }

    /** Every waiting hold of a task to CANCELLED. Returns how many. */
    public int cancelPendingForTask(UUID taskId, String reason, Instant now) {
        try {
            return repository.markCancelledForTask(taskId, cut(reason, MAX_REASON), utc(now.getEpochSecond()));
        } finally {
            forgetTask(taskId);
        }
    }

    /**
     * Build order step 72: every waiting open-ended hold of a task (a question, a value to add) to CANCELLED, its
     * exact-action holds left waiting. Returns how many.
     */
    public int cancelOpenEndedForTask(UUID taskId, String reason, Instant now) {
        try {
            return repository.markOpenEndedCancelledForTask(taskId, cut(reason, MAX_REASON),
                    utc(now.getEpochSecond()));
        } finally {
            forgetTask(taskId);
        }
    }

    /**
     * Holds whose run started before this boot and never finished become OUTCOME_UNKNOWN (whether they ran is
     * unknown). Returns how many. For startup, before the gateway takes calls (so no request has a copy to drop).
     */
    public int markUnknownAfterRestart(String reason, Instant now, Instant bootedAt) {
        return repository.markUnknownAfterRestart(cut(reason, MAX_REASON), utc(now.getEpochSecond()),
                utc(bootedAt.getEpochSecond()));
    }

    // ── Helpers ──────────────────────────────────────────────────────────────────────────────────────────

    /**
     * Each status change above is written straight to the table, but a transaction (and a request set to keep its
     * database session) keeps every row it has read until it ends, so its next read would get the old copy: a value
     * just added would still read as waiting, and the step waiting on it would never run. So after each change, the kept
     * copy of the changed row is dropped and the next read gets the row as it now is. Only that row: nothing else that
     * was read is touched. With nothing kept, there's no copy to drop. Never fails the change.
     */
    private void forget(UUID id) {
        EntityManager kept = keptRows();
        if (kept == null || id == null) {
            return;
        }
        try {
            kept.detach(kept.getReference(IntentHoldEntity.class, id));
        } catch (RuntimeException e) {
            log.warn("Hold {}: couldn't drop this request's copy after a change ({}); a later read in the same request "
                    + "may show it as it was", id, e.getClass().getSimpleName());
        }
    }

    /** As {@link #forget(UUID)}, for every hold of a task (a change made to all of them at once). */
    private void forgetTask(UUID taskId) {
        if (taskId == null || keptRows() == null) {
            return;
        }
        try {
            repository.findIdsByTaskId(taskId).forEach(this::forget);
        } catch (RuntimeException e) {
            log.warn("Task {}: couldn't drop this request's copies of its holds after a change ({}); a later read in "
                    + "the same request may show them as they were", taskId, e.getClass().getSimpleName());
        }
    }

    /** Where this thread's request or transaction keeps the rows it has read, or null when nothing keeps them. */
    private EntityManager keptRows() {
        if (entityManagers == null) {
            return null;
        }
        try {
            return EntityManagerFactoryUtils.getTransactionalEntityManager(entityManagers);
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static StoredHold verified(HoldCheck check) {
        if (check == null || !check.isValid() || check.hold() == null || check.hold().envelope() == null) {
            throw new IllegalArgumentException("Only a verified hold can be answered");
        }
        return check.hold();
    }

    /** A lookup view from the plain columns. Throws on a value the gateway doesn't know. */
    private static StoredHold view(IntentHoldEntity row) {
        return new StoredHold(row.getId(), HoldKind.valueOf(row.getKind()), HoldCard.valueOf(row.getCard()),
                HoldStatus.valueOf(row.getStatus()), row.getTaskId(), row.getCallMac(), row.getPublicName(),
                row.getWsTenantName(), row.getExpiresAt() != null ? row.getExpiresAt().toInstant(ZoneOffset.UTC) : null,
                null, row.getStatusReason());
    }

    /**
     * The sealed record, read strictly. A format 1 hold (made before build order step 35) has no label field, a format
     * 1 or 2 hold (made before build order step 69) no value to add, a hold of format 1 to 3 (made before build order
     * step 74) no flag for a pasted value, and one of format 1 to 6 (made before build order step 113) no values from
     * earlier messages: each is read as one with none recorded, and every other field is read as strictly as ever.
     */
    static HoldEnvelope read(String json) throws java.io.IOException {
        com.fasterxml.jackson.databind.JsonNode tree = READER.readTree(json);
        boolean before113 = tree instanceof com.fasterxml.jackson.databind.node.ObjectNode && tree.path("v").isInt()
                && tree.get("v").intValue() <= SIXTH_FORMAT;
        if (before113) {
            com.fasterxml.jackson.databind.node.ObjectNode o = (com.fasterxml.jackson.databind.node.ObjectNode) tree;
            if (o.has("earlier")) {
                throw new java.io.IOException("a hold of format 1 to 6 never records values from earlier messages");
            }
            o.putNull("earlier");
        }
        if (tree instanceof com.fasterxml.jackson.databind.node.ObjectNode o && o.path("v").isInt()
                && o.get("v").intValue() >= FIRST_FORMAT && o.get("v").intValue() <= FOURTH_FORMAT) {
            // Build order step 87: a hold of format 1 to 4 records no verified identity of the asking agent and no
            // value to type again.
            if (o.has("retypes") || o.path("actor").has("workload")) {
                throw new java.io.IOException("a hold of format 1 to 4 never records a value to type again");
            }
            o.putArray("retypes");
            if (o.get("actor") instanceof com.fasterxml.jackson.databind.node.ObjectNode actor) {
                actor.putNull("workload");
            }
            if (o.get("v").intValue() == FOURTH_FORMAT) {
                return READER.treeToValue(o, HoldEnvelope.class);
            }
        }
        if (tree instanceof com.fasterxml.jackson.databind.node.ObjectNode o && o.path("v").isInt()
                && (o.get("v").intValue() == FIRST_FORMAT || o.get("v").intValue() == SECOND_FORMAT
                || o.get("v").intValue() == THIRD_FORMAT)) {
            int v = o.get("v").intValue();
            if (v == FIRST_FORMAT) {
                if (o.has("label")) {
                    throw new java.io.IOException("a format 1 hold never records a label");
                }
                o.putNull("label");
            }
            if (v != THIRD_FORMAT) {
                if (o.has("add")) {
                    throw new java.io.IOException("a format 1 or 2 hold never records a value to add");
                }
                o.putNull("add");
            }
            if (o.get("flags") instanceof com.fasterxml.jackson.databind.node.ObjectNode flags) {
                if (flags.has("pastedValue")) {
                    throw new java.io.IOException("a hold of format 1 to 3 never flags a pasted value");
                }
                flags.put("pastedValue", false);
            }
            return READER.treeToValue(o, HoldEnvelope.class);
        }
        return before113 ? READER.treeToValue(tree, HoldEnvelope.class) : READER.readValue(json, HoldEnvelope.class);
    }

    /**
     * Whether a hold of this format may hold a call of this kind: a tool call always; a handover from format 5; a
     * prompt or a resource read from format 6 (build order step 88).
     */
    static boolean heldCallType(int v, String type) {
        return "TOOL".equals(type) || v >= FIFTH_FORMAT && "SKILL".equals(type)
                || v >= SIXTH_FORMAT && ("PROMPT".equals(type) || "RESOURCE".equals(type));
    }

    /**
     * The verified view: every field from the sealed bytes, which must be complete and consistent (a lifetime no
     * longer than the approval time allows, a "continue?" card only on a question, a value to add only on its own
     * card, a plan only on its own card and with no call, a held call only on a tool); throws otherwise.
     */
    private static StoredHold sealedView(UUID id, HoldEnvelope env, HoldStatus status, String statusReason,
                                         long approvalTtlSeconds) {
        if ((env.v() != FORMAT_VERSION && env.v() != SIXTH_FORMAT && env.v() != FIFTH_FORMAT
                && env.v() != FOURTH_FORMAT
                && env.v() != THIRD_FORMAT && env.v() != SECOND_FORMAT && env.v() != FIRST_FORMAT)
                || !id.toString().equals(env.id())) {
            throw new IllegalArgumentException("not this hold");
        }
        if (env.label() != null && (env.v() == FIRST_FORMAT || !isUuid(env.label().id())
                || env.label().version() < 1)) {
            throw new IllegalArgumentException("a label that can't be the one checked");
        }
        if (blank(env.tenant()) || env.task() == null || blank(env.task().id()) || !isFingerprint(env.task().s256())
                || env.owner() == null || blank(env.owner().sub()) || blank(env.owner().idp())
                || env.asks() == null || env.askedBy() == null || env.capability() == null
                || blank(env.capability().type()) || blank(env.capability().publicName())
                || env.actor() == null || blank(env.actor().key()) || env.flags() == null
                || env.exp() <= env.iat() || env.exp() - env.iat() > approvalTtlSeconds + MAX_TTL_SKEW_SECONDS) {
            throw new IllegalArgumentException("incomplete");
        }
        HoldKind kind = HoldKind.valueOf(env.kind());
        HoldCard card = HoldCard.valueOf(env.card());
        if ((kind == HoldKind.BUDGET) != (card == HoldCard.BUDGET)) {
            throw new IllegalArgumentException("a card that doesn't fit the hold");
        }
        // A value to add (build order step 69) has its own card, and only it; its call has no identity.
        boolean adds = kind == HoldKind.ADD;
        // A request's plan (build order step 114) is kept the way a value to add is, on its own card, with no call.
        boolean plan = kind == HoldKind.PLAN;
        if (adds != (card == HoldCard.ADD && env.add() != null) || (!adds && !plan && env.add() != null)) {
            throw new IllegalArgumentException("a value to add that doesn't fit the hold");
        }
        HoldEnvelope.Call call = env.call();
        if (plan != (card == HoldCard.PLAN) || plan && (env.add() == null || call != null
                || env.v() < FORMAT_VERSION)) {
            throw new IllegalArgumentException("a plan that doesn't fit the hold");
        }
        // Build order step 87: a held call is a tool call, or, from format 5, work handed to another agent; since
        // build order step 88 (format 6) a prompt or a resource read too.
        if (call != null && !heldCallType(env.v(), env.capability().type())) {
            throw new IllegalArgumentException("a held call that isn't a step of a kind that waits");
        }
        // Build order step 88: only a handover held as a call, from format 6, waits on the stopped-partway card.
        if (card == HoldCard.PEER_INTERRUPTED && (env.v() < SIXTH_FORMAT || kind != HoldKind.CALL
                || !"SKILL".equals(env.capability().type()))) {
            throw new IllegalArgumentException("a card that doesn't fit the hold");
        }
        // Build order step 98: only a tool call held as a call, from format 6, waits on the card for an answer to
        // release.
        if (card == HoldCard.ANSWER_HELD && (env.v() < SIXTH_FORMAT || kind != HoldKind.CALL
                || !"TOOL".equals(env.capability().type()))) {
            throw new IllegalArgumentException("a card that doesn't fit the hold");
        }
        if (!retypesFit(env.retypes(), kind, call)) {
            throw new IllegalArgumentException("values to type again that don't fit the hold");
        }
        // Build order step 113: values from earlier messages only on a held tool call, from format 7.
        if (env.earlier() != null && (env.v() < FORMAT_VERSION || kind != HoldKind.CALL || call == null
                || !"TOOL".equals(env.capability().type()))) {
            throw new IllegalArgumentException("values from earlier messages that don't fit the hold");
        }
        if (call != null && !((adds ? call.mac() == null : isFingerprint(call.mac())) && isFingerprint(call.argsMac())
                && isFingerprint(call.pdpMac()))) {
            throw new IllegalArgumentException("incomplete call");
        }
        if (adds || plan) {
            HoldEnvelope.Add add = env.add();
            List<String> needs = add.needs();
            if (!isFingerprint(add.key()) || !isFingerprint(add.valueMac()) || needs == null
                    || needs.stream().anyMatch(n -> !isFingerprint(n))
                    || (call != null) != !needs.isEmpty() || (call != null && !needs.contains(add.key()))
                    || !needs.equals(needs.stream().distinct().sorted().toList())) {
                throw new IllegalArgumentException("incomplete value to add");
            }
        }
        if (kind == HoldKind.CALL && call == null) {
            throw new IllegalArgumentException("a held call without its call");
        }
        return new StoredHold(id, kind, card, status, UUID.fromString(env.task().id()),
                call != null ? call.mac() : null, env.capability().publicName(), env.tenant(),
                Instant.ofEpochSecond(env.exp()), env, statusReason);
    }

    /**
     * Build order step 87: values to type again only on a held call, at most a card's worth, each with its kind, its
     * plain words and a fingerprint.
     */
    private static boolean retypesFit(List<HoldEnvelope.Retype> retypes, HoldKind kind, HoldEnvelope.Call call) {
        if (retypes.isEmpty()) {
            return true;
        }
        if (kind != HoldKind.CALL || call == null
                || retypes.size() > com.ws.wsAgenticSecurityGateway.intent.kind.MessageScanner.MAX_RETYPES) {
            return false;
        }
        for (HoldEnvelope.Retype t : retypes) {
            if (t == null || blank(t.kind()) || t.kind().length() > MAX_RETYPE_TEXT || blank(t.words())
                    || t.words().length() > MAX_RETYPE_TEXT || !isFingerprint(t.mac())) {
                return false;
            }
        }
        return true;
    }

    /** Whether every plain copy in the row equals its sealed value. */
    private static boolean matchesRow(IntentHoldEntity row, HoldEnvelope env) {
        HoldEnvelope.Capability c = env.capability();
        return Objects.equals(row.getWsTenantName(), env.tenant())
                && row.getTaskId() != null && row.getTaskId().toString().equals(env.task().id())
                && Objects.equals(row.getTaskS256(), env.task().s256())
                && Objects.equals(row.getOwnerSub(), env.owner().sub())
                && Objects.equals(row.getOwnerIdp(), env.owner().idp())
                && Objects.equals(row.getKind(), env.kind())
                && Objects.equals(row.getCard(), env.card())
                && Objects.equals(row.getCapabilityType(), c.type())
                && Objects.equals(row.getPublicName(), c.publicName())
                && Objects.equals(row.getServerName(), c.server())
                && Objects.equals(row.getOriginalName(), c.original())
                && Objects.equals(row.getProtocol(), c.protocol())
                && Objects.equals(row.getActorKey(), env.actor().key())
                && Objects.equals(row.getCallMac(), env.call() != null ? env.call().mac() : null)
                && Objects.equals(row.getAddKey(), env.add() != null ? env.add().key() : null)
                && (env.add() == null) == (row.getAddValueEnc() == null)
                && (env.call() == null) == (row.getArgsEnc() == null)
                && Objects.equals(row.getAskPolicies(), askPolicies(env.askedBy()))
                && Objects.equals(row.getReason(), env.reason())
                && Objects.equals(row.getCorrelationId(), env.correlationId())
                && Objects.equals(row.getTraceIdHint(), env.traceId())
                && Objects.equals(row.getCreatedAt(), utc(env.iat()))
                && Objects.equals(row.getExpiresAt(), utc(env.exp()))
                && Objects.equals(row.getBudgetSlot(),
                "BUDGET".equals(env.kind()) && HoldStatus.PENDING.name().equals(row.getStatus()) ? 1 : null);
    }

    /** The lookup copy of the asking rule ids (the sealed bytes hold the full list). */
    private static String askPolicies(List<String> askedBy) {
        return cut(String.join(",", askedBy), MAX_POLICIES);
    }

    /** A problem with a stored hold: a warning, or debug only when a list repeats it every few seconds. */
    private static void problem(boolean quiet, String message, Object... args) {
        if (quiet) {
            log.debug(message, args);
        } else {
            log.warn(message, args);
        }
    }

    static LocalDateTime utc(long epochSeconds) {
        return LocalDateTime.ofInstant(Instant.ofEpochSecond(epochSeconds), ZoneOffset.UTC);
    }

    private static String cut(String s, int max) {
        return s == null ? null : (s.length() <= max ? s : s.substring(0, max));
    }

    private static boolean isUuid(String s) {
        if (s == null) {
            return false;
        }
        try {
            return UUID.fromString(s).toString().equals(s);
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private static boolean blank(String s) {
        return s == null || s.isBlank();
    }

    private static boolean isFingerprint(String s) {
        return s != null && FINGERPRINT.matcher(s).matches();
    }

    /** What every new hold must have; shared with the tests' in-memory store. */
    static void validate(NewHold h) {
        if (h == null) {
            throw new IllegalArgumentException("No hold given");
        }
        requireText(h.tenant(), "tenant", 255);
        if (h.taskId() == null) {
            throw new IllegalArgumentException("A hold needs its task");
        }
        requireFingerprint(h.taskS256(), "task fingerprint");
        requireText(h.ownerSub(), "owner", 256);
        requireText(h.ownerIdp(), "owner's sign-in provider", 512);
        if (h.kind() == null || h.card() == null) {
            throw new IllegalArgumentException("A hold needs its kind and card");
        }
        if (h.asks() == null) {
            throw new IllegalArgumentException("A hold needs its reasons to ask");
        }
        if (h.askedBy() == null || h.askedBy().size() > MAX_ASKED_BY
                || h.askedBy().stream().anyMatch(id -> id == null || id.isBlank() || id.length() > MAX_POLICY_ID)) {
            throw new IllegalArgumentException("A hold needs the rules that asked (at most " + MAX_ASKED_BY + ")");
        }
        requireText(h.capabilityType(), "capability type", 16);
        requireText(h.publicName(), "capability", 512);
        requireText(h.actorKey(), "actor", 512);
        optionalText(h.serverName(), "server", 512);
        optionalText(h.originalName(), "original name", 512);
        optionalText(h.protocol(), "protocol", 16);
        if (h.kind() == HoldKind.ADD) {
            validateAdd(h);
            return;
        }
        if (h.kind() == HoldKind.PLAN) {
            validatePlan(h);
            return;
        }
        if (h.card() == HoldCard.ADD || h.card() == HoldCard.PLAN || h.addKey() != null || h.addValueJson() != null
                || (h.addNeeds() != null && !h.addNeeds().isEmpty())) {
            throw new IllegalArgumentException("Only a value to add has a value to add");
        }
        boolean anyCall = h.callMac() != null || h.argsJson() != null || h.pdpRequestJson() != null;
        boolean allCall = h.callMac() != null && h.argsJson() != null && h.pdpRequestJson() != null;
        if (anyCall && !allCall) {
            throw new IllegalArgumentException("A held call needs its fingerprint, arguments and policy request");
        }
        if (h.callMac() != null) {
            requireFingerprint(h.callMac(), "call fingerprint");
        }
        if (h.kind() == HoldKind.CALL && !allCall) {
            throw new IllegalArgumentException("A CALL hold needs the call");
        }
        // Build order step 87: values to type again only on a held call, at most a card's worth.
        if (!h.retypes().isEmpty() && (h.kind() != HoldKind.CALL
                || h.retypes().size() > com.ws.wsAgenticSecurityGateway.intent.kind.MessageScanner.MAX_RETYPES
                || h.retypes().stream().anyMatch(t -> t == null || t.key() == null || t.key().isBlank()
                || t.kind() == null || t.kind().isBlank() || t.kind().length() > MAX_RETYPE_TEXT
                || t.words() == null || t.words().isBlank() || t.words().length() > MAX_RETYPE_TEXT))) {
            throw new IllegalArgumentException("Values to type again only on a held call, at most "
                    + com.ws.wsAgenticSecurityGateway.intent.kind.MessageScanner.MAX_RETYPES);
        }
        if (h.callMac() != null && !heldCallType(FORMAT_VERSION, h.capabilityType())) {
            throw new IllegalArgumentException("A held call is a tool call, a handover, a prompt or a resource read");
        }
        // Build order step 113: values from earlier messages only on a held tool call.
        if (h.earlier() != null && (h.kind() != HoldKind.CALL || !"TOOL".equals(h.capabilityType())
                || h.card() == HoldCard.ANSWER_HELD)) {
            throw new IllegalArgumentException("Values from earlier messages only on a held tool call");
        }
        if (h.card() == HoldCard.PEER_INTERRUPTED && (h.kind() != HoldKind.CALL
                || !"SKILL".equals(h.capabilityType()) || !h.retypes().isEmpty())) {
            throw new IllegalArgumentException("Only a held handover waits as one the other agent stopped partway");
        }
        if (h.card() == HoldCard.ANSWER_HELD && (h.kind() != HoldKind.CALL || !"TOOL".equals(h.capabilityType())
                || !h.retypes().isEmpty())) {
            throw new IllegalArgumentException("Only a held tool call waits as an answer to release");
        }
        if (h.flags() == null) {
            throw new IllegalArgumentException("A hold needs its flags");
        }
    }

    /**
     * What a request's plan must have (build order step 114): its own card, the plan's identity in the request and its
     * fingerprint, and no call: it runs nothing itself.
     */
    private static void validatePlan(NewHold h) {
        requireFingerprint(h.addKey(), "plan identity");
        requireFingerprint(h.addValueJson(), "plan fingerprint");
        if (h.card() != HoldCard.PLAN || h.callMac() != null || h.argsJson() != null || h.pdpRequestJson() != null
                || h.addNeeds() != null && !h.addNeeds().isEmpty() || !h.retypes().isEmpty() || h.earlier() != null
                || h.flags() == null) {
            throw new IllegalArgumentException("A plan has its own card and its flags, and holds no call");
        }
    }

    /**
     * What a value to add must have (build order step 69): its own card, its identity and value, no call identity, and
     * a waiting call only with both copies, on a tool (since build order step 88 a prompt or a resource read too), and
     * with the identities of every value it needs (its own among them, sorted, each once).
     */
    private static void validateAdd(NewHold h) {
        if (h.card() != HoldCard.ADD) {
            throw new IllegalArgumentException("A value to add has its own card");
        }
        requireFingerprint(h.addKey(), "value identity");
        if (h.addValueJson() == null || h.addValueJson().isBlank() || h.addValueJson().length() > MAX_ADD_VALUE) {
            throw new IllegalArgumentException("A value to add needs its value (at most " + MAX_ADD_VALUE + ")");
        }
        if (h.callMac() != null) {
            throw new IllegalArgumentException("A value to add carries no call identity");
        }
        boolean anyCopy = h.argsJson() != null || h.pdpRequestJson() != null;
        boolean bothCopies = h.argsJson() != null && h.pdpRequestJson() != null;
        if (anyCopy && !bothCopies) {
            throw new IllegalArgumentException("A waiting call needs its arguments and policy request");
        }
        // Build order step 88: a prompt or a resource read waits on its values too, as a tool call does.
        if (bothCopies && !("TOOL".equals(h.capabilityType()) || "PROMPT".equals(h.capabilityType())
                || "RESOURCE".equals(h.capabilityType()))) {
            throw new IllegalArgumentException("Only a tool call, a prompt or a resource read waits on a value to add");
        }
        List<String> needs = h.addNeeds() == null ? List.of() : h.addNeeds();
        if (bothCopies != !needs.isEmpty() || (bothCopies && !needs.contains(h.addKey()))
                || needs.stream().anyMatch(n -> !isFingerprint(n))
                || !needs.equals(needs.stream().distinct().sorted().toList())) {
            throw new IllegalArgumentException("A waiting call needs the values it waits on, its own among them");
        }
        if (h.flags() == null) {
            throw new IllegalArgumentException("A hold needs its flags");
        }
    }

    private static void requireText(String value, String what, int max) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException("A hold needs its " + what);
        }
        if (value.length() > max) {
            throw new IllegalArgumentException("The hold's " + what + " is too long");
        }
    }

    private static void optionalText(String value, String what, int max) {
        if (value != null && value.length() > max) {
            throw new IllegalArgumentException("The hold's " + what + " is too long");
        }
    }

    private static void requireFingerprint(String value, String what) {
        if (!isFingerprint(value)) {
            throw new IllegalArgumentException("The hold's " + what + " isn't a fingerprint");
        }
    }
}
