package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.common.crypto.SecretCryptoService;
import com.ws.wsAgenticSecurityGateway.intent.entity.IntentHoldEntity;

import java.time.LocalDateTime;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * The request chains of build order step 70 over an in-memory hold table, for tests. A request's chain end is made
 * when the request is first read, as the gateway makes it with the request (no answers yet), unless a test set it or
 * took it away ({@link #takeEnd}).
 */
public final class InMemoryGrantRows implements GrantRows {

    private final Map<UUID, IntentHoldEntity> holds;
    private final SecretCryptoService crypto;
    private final TaskKeyIds tasks;
    /** Each request's chain end, as its row keeps it. */
    public final Map<UUID, GrantChain.End> ends = new ConcurrentHashMap<>();

    public InMemoryGrantRows(Map<UUID, IntentHoldEntity> holds, SecretCryptoService crypto, TaskKeyIds tasks) {
        this.holds = holds;
        this.crypto = crypto;
        this.tasks = tasks;
    }

    /** A chain store over the hold table, with each request sealed with the key {@code keys} gives its calls. */
    public static GrantChainStore store(Map<UUID, IntentHoldEntity> holds, SecretCryptoService crypto,
                                        TaskKeyIds tasks) {
        return new GrantChainStore(new InMemoryGrantRows(holds, crypto, tasks), crypto, tasks);
    }

    /** The store over these rows. */
    public GrantChainStore store() {
        return new GrantChainStore(this, crypto, tasks);
    }

    /** Takes a request's chain end away, as someone with the database could. */
    public void takeEnd(UUID taskId) {
        ends.put(taskId, new GrantChain.End(null, null, null));
    }

    @Override
    public synchronized Optional<Snapshot> read(UUID taskId) {
        GrantChain.End end = ends.computeIfAbsent(taskId,
                id -> new GrantChain.End(0, null, GrantChain.end(crypto, tasks.keyIdOf(id), id, 0, null)));
        List<GrantChain.Row> rows;
        synchronized (holds) {
            rows = holds.values().stream().filter(h -> taskId.equals(h.getTaskId()) && answered(h))
                    .sorted(Comparator.comparing(IntentHoldEntity::getCreatedAt,
                            Comparator.nullsFirst(Comparator.naturalOrder())).thenComparing(IntentHoldEntity::getId))
                    .map(h -> new GrantChain.Row(h.getId(), h.getAddKey(), h.getStatus(), h.getGrantSeq(),
                            h.getGrantAnswer(), h.getGrantAt(), h.getGrantLink()))
                    .toList();
        }
        return Optional.of(new Snapshot(end, rows));
    }

    /** The holds whose answers a request's chain keeps: a value to add, and since build order step 114 its plan. */
    private static boolean answered(IntentHoldEntity h) {
        return "ADD".equals(h.getKind()) || "PLAN".equals(h.getKind());
    }

    @Override
    public Optional<Snapshot> readLocked(UUID taskId) {
        return read(taskId);
    }

    @Override
    public synchronized int writeLink(UUID holdId, int seq, String answer, LocalDateTime at, String link) {
        synchronized (holds) {
            IntentHoldEntity h = holds.get(holdId);
            if (h == null || !answered(h) || h.getGrantSeq() != null || h.getGrantAnswer() != null
                    || h.getGrantAt() != null || h.getGrantLink() != null) {
                return 0;
            }
            h.setGrantSeq(seq);
            h.setGrantAnswer(answer);
            h.setGrantAt(at);
            h.setGrantLink(link);
            return 1;
        }
    }

    @Override
    public synchronized int moveEnd(UUID taskId, int from, int count, String last, String seal) {
        GrantChain.End end = ends.get(taskId);
        if (end == null || end.count() == null || end.count() != from) {
            return 0;
        }
        ends.put(taskId, new GrantChain.End(count, last, seal));
        return 1;
    }
}
