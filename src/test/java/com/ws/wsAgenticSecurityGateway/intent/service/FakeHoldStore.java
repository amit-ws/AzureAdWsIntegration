package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldCheck;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldEnvelope;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldKind;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldStatus;
import com.ws.wsAgenticSecurityGateway.intent.model.NewHold;
import com.ws.wsAgenticSecurityGateway.intent.model.PlanAnswer;
import com.ws.wsAgenticSecurityGateway.intent.model.PlanState;
import com.ws.wsAgenticSecurityGateway.intent.model.RequestPlan;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredHold;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * An in-memory hold store with the real table's two rules (one hold per call per task; at most one waiting
 * "continue?" per task) and the real store's checks on every new hold ({@link HoldStore#validate}). For the hold
 * service and orchestrator tests; the real store has its own unit and database tests, and {@code HoldFlowTest} runs
 * the hold service against it.
 */
public class FakeHoldStore extends HoldStore {

    public final Map<UUID, StoredHold> rows = new ConcurrentHashMap<>();
    public final List<NewHold> created = Collections.synchronizedList(new ArrayList<>());
    /** The ids of the holds made here, in the order they were made: a task's holds list newest first, as the real store lists them. */
    private final List<UUID> made = Collections.synchronizedList(new ArrayList<>());
    public volatile RuntimeException failCreate;
    public volatile RuntimeException failFind;
    public volatile RuntimeException failChange;
    public volatile int restartMarks;
    /** Cards whose stored bytes a test changed: {@link #verify} reads them as edited (step 13). */
    public final Set<UUID> edited = ConcurrentHashMap.newKeySet();
    public volatile RuntimeException failVerify;
    private final IntentProperties properties;

    public FakeHoldStore(IntentProperties properties) {
        super(null, null, null, properties, null);
        this.properties = properties;
    }

    @Override
    public synchronized Created create(NewHold h, Instant now) {
        if (failCreate != null) {
            throw failCreate;
        }
        HoldStore.validate(h);
        if (h.hasAdd()) {
            // Like the real table's rule (build order step 69): one row per value to add per task.
            Optional<StoredHold> same = rows.values().stream().filter(r -> r.taskId().equals(h.taskId())
                    && r.envelope() != null && r.envelope().add() != null
                    && h.addKey().equals(r.envelope().add().key())).findFirst();
            if (same.isPresent()) {
                return new Created(same.get(), false);
            }
        }
        if (h.hasCall()) {
            Optional<StoredHold> same = rows.values().stream()
                    .filter(r -> r.taskId().equals(h.taskId()) && h.callMac().equals(r.callMac())).findFirst();
            if (same.isPresent()) {
                return new Created(same.get(), false);
            }
        }
        if (h.kind() == HoldKind.BUDGET) {
            Optional<StoredHold> waiting = pendingQuestion(h.taskId());
            if (waiting.isPresent()) {
                return new Created(waiting.get(), false);
            }
        }
        created.add(h);
        UUID id = UUID.randomUUID();
        Instant exp = now.plus(properties.getApprovalTtl());
        // Like the real store, every hold is sealed with who asked and for what (the call's identity included).
        HoldEnvelope env = h.hasAdd() ? addEnvelope(id, h, now, exp) : envelope(id, h, now, exp);
        StoredHold s = new StoredHold(id, h.kind(), h.card(), HoldStatus.PENDING, h.taskId(),
                h.callMac(), h.publicName(), h.tenant(), exp, env);
        rows.put(s.id(), s);
        made.add(s.id());
        if (h.hasAdd()) {
            addValues.put(id, h.addValueJson());
            if (h.hasAddCall()) {
                addArgs.put(id, h.argsJson());
            }
        } else if (h.hasCall() && h.argsJson() != null) {
            callArgs.put(id, h.argsJson()); // the exact call, as the real store keeps it encrypted (step 72 reads it)
        }
        // The values to type again, as the real store keeps only a keyed fingerprint of each (build order step 87).
        typedKeys.put(id, h.retypes().stream().map(t -> t.key()).toList());
        return new Created(s, true);
    }

    /** Each hold's values to type again, in their places: the real store keeps a keyed fingerprint of each. */
    private final Map<UUID, List<String>> typedKeys = new ConcurrentHashMap<>();
    /** Build order step 89: the cards whose one change or send was made, as the real store records the time. */
    public final Set<UUID> changesMade = ConcurrentHashMap.newKeySet();
    /** Build order step 89: when set, recording that a card's change was made fails, as a lost database would. */
    public volatile RuntimeException failChangeMade;

    @Override
    public boolean retypeMatches(HoldCheck check, int place, String key) {
        if (check == null || !check.isValid() || check.hold() == null || key == null || key.isEmpty()) {
            return false;
        }
        List<String> kept = typedKeys.getOrDefault(check.hold().id(), List.of());
        return place >= 0 && place < kept.size() && kept.get(place).equals(key);
    }

    @Override
    public synchronized boolean useCardValues(UUID holdId, Instant now) {
        if (failChangeMade != null) {
            return false; // the real store logs it and answers false: nothing may make the change
        }
        StoredHold r = holdId == null ? null : rows.get(holdId);
        if (r == null || r.status() == null
                || r.status() != HoldStatus.EXECUTING && !r.status().isRunResult()) {
            return false;
        }
        return changesMade.add(holdId);
    }

    // ── Values to add (build order step 69): the real store's rules, without the sealing ────────────────

    /** Each value-to-add row's value, as the real store keeps it encrypted. */
    private final Map<UUID, String> addValues = new ConcurrentHashMap<>();
    /** The waiting tool call a value-to-add row keeps, as the real store keeps it encrypted. */
    private final Map<UUID, String> addArgs = new ConcurrentHashMap<>();
    /** The exact call an action card keeps (build order step 72: a newer card compares its values). */
    private final Map<UUID, String> callArgs = new ConcurrentHashMap<>();
    /** Added rows whose answer a test marked as not matching its seal: they count as not added. */
    public final Set<UUID> forgedAdds = ConcurrentHashMap.newKeySet();
    /**
     * Requests whose record of answers a test marked as changed (build order step 70): no value counts as added, an
     * add is refused and a value left out isn't kept in it.
     */
    public final Set<UUID> changedChains = ConcurrentHashMap.newKeySet();

    private static HoldEnvelope envelope(UUID id, NewHold h, Instant now, Instant exp) {
        return new HoldEnvelope(HoldStore.FORMAT_VERSION, id.toString(), h.tenant(),
                new HoldEnvelope.Task(h.taskId().toString(), h.taskS256()),
                new HoldEnvelope.Owner(h.ownerSub(), h.ownerIdp()), h.kind().name(), h.card().name(),
                List.copyOf(h.asks()), h.askedBy().stream().sorted().toList(), h.reason(),
                new HoldEnvelope.Capability(h.capabilityType(), h.publicName(), h.serverName(), h.originalName(),
                        h.protocol()),
                new HoldEnvelope.Actor(h.actorKey(), h.agentId(), h.sessionId(), h.ownCredentials(), h.workload()),
                h.hasCall() ? new HoldEnvelope.Call(h.callMac(), "args-mac", "pdp-mac") : null, h.flags(), h.label(),
                h.retypeArg(), h.correlationId(), h.traceIdHint(), null, now.getEpochSecond(), exp.getEpochSecond(),
                h.retypes().stream().map(t -> new HoldEnvelope.Retype(t.kind(), t.words(), "retype-mac")).toList());
    }

    private static HoldEnvelope addEnvelope(UUID id, NewHold h, Instant now, Instant exp) {
        return new HoldEnvelope(HoldStore.FORMAT_VERSION, id.toString(), h.tenant(),
                new HoldEnvelope.Task(h.taskId().toString(), h.taskS256()),
                new HoldEnvelope.Owner(h.ownerSub(), h.ownerIdp()), h.kind().name(), h.card().name(),
                List.copyOf(h.asks()), h.askedBy().stream().sorted().toList(), h.reason(),
                new HoldEnvelope.Capability(h.capabilityType(), h.publicName(), h.serverName(), h.originalName(),
                        h.protocol()),
                new HoldEnvelope.Actor(h.actorKey(), h.agentId(), h.sessionId(), h.ownCredentials()),
                h.hasAddCall() ? new HoldEnvelope.Call(null, "args-mac", "pdp-mac") : null, h.flags(), h.label(),
                h.retypeArg(), h.correlationId(), h.traceIdHint(),
                new HoldEnvelope.Add(h.addKey(), "value-mac", h.addNeeds() == null ? List.of()
                        : List.copyOf(h.addNeeds())), now.getEpochSecond(), exp.getEpochSecond());
    }

    @Override
    public AddLedger addLedger(UUID taskId) {
        if (failFind != null) {
            throw failFind;
        }
        Map<String, AddAnswer> answers = new LinkedHashMap<>();
        List<StoredHold> mine = rows.values().stream().filter(r -> r.taskId().equals(taskId)
                && r.kind() == HoldKind.ADD).sorted(java.util.Comparator.comparing(r -> r.envelope().iat())).toList();
        boolean intact = !changedChains.contains(taskId);
        for (StoredHold r : mine) {
            boolean added = intact && r.status().isAdded() && !forgedAdds.contains(r.id());
            answers.put(r.envelope().add().key(), new AddAnswer(r, added));
        }
        return new AddLedger(Collections.unmodifiableMap(answers), mine.size(), intact);
    }

    /** Each request's answers in the order given (build order step 70), unless a test marked its record changed. */
    @Override
    public GrantChain.Check answersChain(UUID taskId) {
        if (changedChains.contains(taskId)) {
            return new GrantChain.Check(GrantChain.State.CHANGED, GrantChain.Problem.LINK_CHANGED, Map.of(), 0, null);
        }
        Map<UUID, GrantChain.Answer> answers = new LinkedHashMap<>();
        answerOrder.stream().filter(id -> rows.containsKey(id) && rows.get(id).taskId().equals(taskId))
                .forEach(id -> answers.put(id, rows.get(id).status() == HoldStatus.REJECTED
                        ? GrantChain.Answer.NOT_ADDED : GrantChain.Answer.ADDED));
        return new GrantChain.Check(GrantChain.State.INTACT, null, Collections.unmodifiableMap(answers),
                answers.size(), null);
    }

    /** The values the person answered, in the order they did. */
    private final List<UUID> answerOrder = Collections.synchronizedList(new ArrayList<>());

    @Override
    public Optional<String> addValueJson(HoldCheck check) {
        return check == null || check.hold() == null || check.hold().kind() != HoldKind.ADD ? Optional.empty()
                : Optional.ofNullable(addValues.get(check.hold().id()));
    }

    @Override
    public Optional<String> argsJson(HoldCheck check) {
        if (check != null && check.hold() != null && addArgs.containsKey(check.hold().id())) {
            return Optional.of(addArgs.get(check.hold().id()));
        }
        if (check != null && check.isValid() && check.hold() != null && callArgs.containsKey(check.hold().id())) {
            return Optional.of(callArgs.get(check.hold().id()));
        }
        return super.argsJson(check);
    }

    /** Like the real update: only a waiting value to add before its expiry, to APPROVED. */
    @Override
    public synchronized boolean markAdded(HoldCheck check, String reason, Instant now) {
        StoredHold r = check != null && check.hold() != null ? rows.get(check.hold().id()) : null;
        if (r != null && r.kind() != HoldKind.ADD) {
            return false;
        }
        if (r != null && changedChains.contains(r.taskId())) {
            throw new GrantChainStore.Changed(r.taskId());
        }
        boolean moved = move(check, HoldStatus.APPROVED, now);
        if (moved) {
            answerOrder.add(r.id());
        }
        return moved;
    }

    /** Like the real update: only a waiting value to add before its expiry, to REJECTED, whatever its record says. */
    @Override
    public synchronized boolean markNotAdded(HoldCheck check, String reason, Instant now) {
        StoredHold r = check != null && check.hold() != null ? rows.get(check.hold().id()) : null;
        if (r != null && r.kind() != HoldKind.ADD && r.kind() != HoldKind.PLAN) {
            throw new IllegalArgumentException("Only a value to add or a plan is left out");
        }
        boolean moved = move(check, HoldStatus.REJECTED, now);
        if (moved && !changedChains.contains(r.taskId())) {
            answerOrder.add(r.id());
        }
        return moved;
    }

    // ── A request's plan (build order step 114): the real store's rules, without the sealing ─────────────

    /** What the person confirmed on each plan card, as the real store keeps it encrypted. */
    public final Map<UUID, PlanAnswer> planAnswers = new ConcurrentHashMap<>();

    @Override
    public String planKey(UUID taskId) {
        return CanonicalJson.s256("the plan of " + taskId);
    }

    @Override
    public PlanState planState(UUID taskId, RequestPlan plan, Instant now) {
        if (failFind != null) {
            throw failFind;
        }
        if (taskId == null || plan == null) {
            return PlanState.NONE;
        }
        StoredHold h = rows.values().stream().filter(r -> r.kind() == HoldKind.PLAN && r.taskId().equals(taskId))
                .findFirst().orElse(null);
        if (h == null) {
            return PlanState.NOT_ASKED;
        }
        if (edited.contains(h.id())) {
            return new PlanState(PlanState.At.CHANGED, h.id(), null, null, false);
        }
        return switch (h.status()) {
            case PENDING -> new PlanState(h.pendingAt(now) ? PlanState.At.WAITING : PlanState.At.ENDED, h.id(),
                    h.expiresAt(), null, false);
            case REJECTED -> new PlanState(PlanState.At.DECLINED, h.id(), h.expiresAt(), null, false);
            case EXPIRED, CANCELLED -> new PlanState(PlanState.At.ENDED, h.id(), h.expiresAt(), null, false);
            default -> planAnswers.get(h.id()) == null || changedChains.contains(taskId)
                    ? new PlanState(PlanState.At.CHANGED, h.id(), h.expiresAt(), null, false)
                    : new PlanState(PlanState.At.CONFIRMED, h.id(), h.expiresAt(), planAnswers.get(h.id()),
                    h.status() == HoldStatus.DONE);
        };
    }

    /** Like the real update: only a waiting plan before its expiry, to APPROVED, with the person's answer. */
    @Override
    public synchronized boolean confirmPlan(HoldCheck check, PlanAnswer answer, String reason, Instant now) {
        StoredHold r = check != null && check.hold() != null ? rows.get(check.hold().id()) : null;
        if (r == null || r.kind() != HoldKind.PLAN || answer == null) {
            throw new IllegalArgumentException("Only a plan is confirmed, with an answer of ordinary size");
        }
        if (changedChains.contains(r.taskId())) {
            throw new GrantChainStore.Changed(r.taskId());
        }
        boolean moved = move(check, HoldStatus.APPROVED, now);
        if (moved) {
            planAnswers.put(r.id(), answer);
            answerOrder.add(r.id());
        }
        return moved;
    }

    /** Like the real update: only a confirmed plan, to DONE. */
    @Override
    public synchronized boolean goOnWithPlan(UUID id, String reason, Instant now) {
        if (failChange != null) {
            throw failChange;
        }
        StoredHold r = id == null ? null : rows.get(id);
        if (r == null || r.kind() != HoldKind.PLAN || r.status() != HoldStatus.APPROVED) {
            return false;
        }
        rows.put(id, with(r, HoldStatus.DONE, r.expiresAt()));
        return true;
    }

    /** Like the real update: only an added value that keeps a waiting call, before its expiry, to EXECUTING. */
    @Override
    public synchronized boolean startAddedRun(HoldCheck check, String reason, Instant now) {
        if (failChange != null) {
            throw failChange;
        }
        StoredHold r = check != null && check.hold() != null ? rows.get(check.hold().id()) : null;
        if (r == null || r.kind() != HoldKind.ADD || r.status() != HoldStatus.APPROVED || !addArgs.containsKey(r.id())
                || !now.isBefore(r.expiresAt())) {
            return false;
        }
        rows.put(r.id(), with(r, HoldStatus.EXECUTING, r.expiresAt()));
        return true;
    }

    @Override
    public Optional<StoredHold> findForCall(UUID taskId, String callMac) {
        if (failFind != null) {
            throw failFind;
        }
        return rows.values().stream().filter(r -> r.taskId().equals(taskId) && callMac.equals(r.callMac()))
                .findFirst();
    }

    /** Like the real slot: the task's PENDING question, even past its expiry. */
    @Override
    public Optional<StoredHold> pendingQuestion(UUID taskId) {
        return rows.values().stream().filter(r -> r.taskId().equals(taskId) && r.kind() == HoldKind.BUDGET
                && r.status() == HoldStatus.PENDING).findFirst();
    }

    @Override
    public long pendingCallCount(UUID taskId, Instant now) {
        return rows.values().stream().filter(r -> r.taskId().equals(taskId) && r.kind() == HoldKind.CALL
                && r.pendingAt(now)).count();
    }

    @Override
    public long callHoldCount(UUID taskId) {
        return rows.values().stream().filter(r -> r.taskId().equals(taskId) && r.kind() == HoldKind.CALL).count();
    }

    @Override
    public List<StoredHold> expiredPending(Instant now) {
        return rows.values().stream().filter(r -> r.status() == HoldStatus.PENDING && !now.isBefore(r.expiresAt()))
                .toList();
    }

    @Override
    public synchronized boolean expire(UUID id, String reason, Instant now) {
        StoredHold r = rows.get(id);
        if (r == null || r.status() != HoldStatus.PENDING || now.isBefore(r.expiresAt())) {
            return false;
        }
        rows.put(id, with(r, HoldStatus.EXPIRED, r.expiresAt()));
        return true;
    }

    @Override
    public synchronized int cancelPendingForTask(UUID taskId, String reason, Instant now) {
        int n = 0;
        for (StoredHold r : List.copyOf(rows.values())) {
            if (r.taskId().equals(taskId) && r.status() == HoldStatus.PENDING) {
                rows.put(r.id(), withReason(r, HoldStatus.CANCELLED, reason));
                n++;
            }
        }
        return n;
    }

    /** A task's holds, newest first in the real store (any order here). */
    @Override
    public List<StoredHold> forTask(UUID taskId) {
        if (failFind != null) {
            throw failFind;
        }
        List<UUID> order;
        synchronized (made) {
            order = new ArrayList<>(made);
        }
        Collections.reverse(order); // newest first, as the real store lists them
        List<StoredHold> out = new ArrayList<>();
        for (UUID id : order) {
            StoredHold r = rows.get(id);
            if (r != null && taskId != null && taskId.equals(r.taskId())) {
                out.add(r);
            }
        }
        for (StoredHold r : rows.values()) { // a row a test put in itself
            if (!order.contains(r.id()) && taskId != null && taskId.equals(r.taskId())) {
                out.add(r);
            }
        }
        return out;
    }

    /** Like the real update: only a waiting hold before its expiry, to CANCELLED with the code (M0b). */
    @Override
    public synchronized boolean withdraw(UUID id, String code, Instant now) {
        if (failChange != null) {
            throw failChange;
        }
        StoredHold r = rows.get(id);
        if (r == null || r.status() != HoldStatus.PENDING || !now.isBefore(r.expiresAt())) {
            return false;
        }
        rows.put(id, withReason(r, HoldStatus.CANCELLED, code));
        return true;
    }

    // ── Answers (piece 9): the same guards as the real updates ─────────────────────────────────────────

    @Override
    public synchronized boolean startExecuting(HoldCheck check, String reason, Instant now) {
        StoredHold r = check != null && check.hold() != null ? rows.get(check.hold().id()) : null;
        if (r != null && (r.kind() == HoldKind.ADD || r.kind() == HoldKind.PLAN)) {
            return false; // a value to add runs its waiting call only once added (step 69); a plan keeps none (step 114)
        }
        return move(check, HoldStatus.EXECUTING, now);
    }

    @Override
    public synchronized boolean close(HoldCheck check, HoldStatus status, String reason, Instant now) {
        if (status != HoldStatus.REJECTED && status != HoldStatus.CANCELLED) {
            throw new IllegalArgumentException("A waiting hold is closed as REJECTED or CANCELLED");
        }
        return move(check, status, now);
    }

    @Override
    public synchronized boolean continueWithoutCall(HoldCheck check, String reason, Instant now) {
        StoredHold r = check != null && check.hold() != null ? rows.get(check.hold().id()) : null;
        if (r == null || r.kind() != HoldKind.BUDGET || r.callMac() != null) {
            throw new IllegalArgumentException("Only a \"continue?\" question with no call is answered without running");
        }
        return move(check, HoldStatus.DONE, now);
    }

    @Override
    public synchronized boolean finish(UUID id, HoldStatus status, String reason, Instant now) {
        if (status == null || !status.isRunResult()) {
            throw new IllegalArgumentException("A run finishes as DONE, FAILED or OUTCOME_UNKNOWN");
        }
        StoredHold r = rows.get(id);
        if (r == null || r.status() != HoldStatus.EXECUTING) {
            return false;
        }
        rows.put(id, with(r, status, r.expiresAt()));
        return true;
    }

    /** Every running hold (this store keeps no start times): marked OUTCOME_UNKNOWN, counted in restartMarks. */
    @Override
    public synchronized int markUnknownAfterRestart(String reason, Instant now, Instant bootedAt) {
        restartMarks++;
        if (failChange != null) {
            throw failChange;
        }
        int n = 0;
        for (StoredHold r : List.copyOf(rows.values())) {
            if (r.status() == HoldStatus.EXECUTING) {
                rows.put(r.id(), with(r, HoldStatus.OUTCOME_UNKNOWN, r.expiresAt()));
                n++;
            }
        }
        return n;
    }

    /** PENDING to another status, only before the expiry: one caller wins. */
    private boolean move(HoldCheck check, HoldStatus to, Instant now) {
        if (failChange != null) {
            throw failChange;
        }
        StoredHold r = check != null && check.hold() != null ? rows.get(check.hold().id()) : null;
        if (r == null || r.status() != HoldStatus.PENDING || !now.isBefore(r.expiresAt())) {
            return false;
        }
        rows.put(r.id(), with(r, to, r.expiresAt()));
        return true;
    }

    /**
     * Test switch: a changed card's check carries its row too, so a test shows that a caller refuses it for being
     * changed and not only for having no row (the real store returns none; nothing may rely on that alone).
     */
    public volatile boolean editedCarriesRow;

    /** Like the real check of one card's stored bytes: none, edited (as a test marked it), or the intact card. */
    @Override
    public HoldCheck verify(UUID id) {
        if (failVerify != null) {
            throw failVerify;
        }
        StoredHold r = id == null ? null : rows.get(id);
        if (r == null) {
            return HoldCheck.of(HoldCheck.Result.NONE);
        }
        if (edited.contains(id)) {
            return editedCarriesRow ? new HoldCheck(HoldCheck.Result.EDITED, r) : HoldCheck.of(HoldCheck.Result.EDITED);
        }
        return new HoldCheck(HoldCheck.Result.VALID, r);
    }

    /** Test helper: change a hold's status (and optionally its expiry). */
    public void set(UUID id, HoldStatus status, Instant expiresAt) {
        StoredHold r = rows.get(id);
        rows.put(id, with(r, status, expiresAt != null ? expiresAt : r.expiresAt()));
    }

    /** Closes a hold with this reason, whatever its state. */
    public void close(UUID id, HoldStatus status, String reason) {
        rows.put(id, withReason(rows.get(id), status, reason));
    }

    private static StoredHold withReason(StoredHold r, HoldStatus status, String reason) {
        return new StoredHold(r.id(), r.kind(), r.card(), status, r.taskId(), r.callMac(), r.publicName(), r.tenant(),
                r.expiresAt(), r.envelope(), reason);
    }

    private static StoredHold with(StoredHold r, HoldStatus status, Instant expiresAt) {
        return new StoredHold(r.id(), r.kind(), r.card(), status, r.taskId(), r.callMac(), r.publicName(), r.tenant(),
                expiresAt, r.envelope());
    }
}
