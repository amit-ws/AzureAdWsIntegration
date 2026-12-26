package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.intent.entity.IntentHoldEntity;
import com.ws.wsAgenticSecurityGateway.intent.repository.IntentHoldRepository;
import org.springframework.dao.DataIntegrityViolationException;

import java.time.LocalDateTime;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * The hold table in memory, for tests that run the real {@link HoldStore} (intent-authZ MVP, pieces 8 and 9, and the
 * finance golden net): the two
 * unique keys, the lookups, and every guarded status change with the same conditions as the real queries, each one
 * atomic, so only one caller can win it. The real queries have their own database tests.
 */
public final class InMemoryHoldRepository {

    private InMemoryHoldRepository() {
    }

    public static IntentHoldRepository over(Map<UUID, IntentHoldEntity> rows) {
        IntentHoldRepository repository = mock(IntentHoldRepository.class);
        when(repository.save(any())).thenAnswer(inv -> {
            IntentHoldEntity e = inv.getArgument(0);
            synchronized (rows) {
                boolean clash = rows.values().stream().anyMatch(r -> !r.getId().equals(e.getId())
                        && r.getTaskId().equals(e.getTaskId())
                        && ((e.getCallMac() != null && e.getCallMac().equals(r.getCallMac()))
                        || (e.getBudgetSlot() != null && e.getBudgetSlot().equals(r.getBudgetSlot()))
                        || (e.getAddKey() != null && e.getAddKey().equals(r.getAddKey()))));
                if (clash) {
                    throw new DataIntegrityViolationException("duplicate key");
                }
                if (e.getVersion() == null) {
                    e.setVersion(0L);
                }
                rows.put(e.getId(), e);
                return e;
            }
        });
        when(repository.findById(any())).thenAnswer(inv -> {
            synchronized (rows) {
                return Optional.ofNullable(rows.get((UUID) inv.getArgument(0)));
            }
        });
        when(repository.findByTaskIdAndCallMac(any(), any())).thenAnswer(inv -> find(rows, r ->
                r.getTaskId().equals(inv.getArgument(0)) && inv.getArgument(1).equals(r.getCallMac())));
        when(repository.findByTaskIdAndBudgetSlot(any(), any())).thenAnswer(inv -> find(rows, r ->
                r.getTaskId().equals(inv.getArgument(0)) && inv.getArgument(1).equals(r.getBudgetSlot())));
        when(repository.findByTaskIdAndAddKey(any(), any())).thenAnswer(inv -> find(rows, r ->
                r.getTaskId().equals(inv.getArgument(0)) && inv.getArgument(1).equals(r.getAddKey())));
        when(repository.findByTaskIdAndKindOrderByCreatedAtAsc(any(), any())).thenAnswer(inv -> list(rows, r ->
                r.getTaskId().equals(inv.getArgument(0)) && r.getKind().equals(inv.getArgument(1))));
        when(repository.countByTaskIdAndKindAndStatusAndExpiresAtAfter(any(), any(), any(), any())).thenAnswer(inv ->
                count(rows, r -> r.getTaskId().equals(inv.getArgument(0)) && r.getKind().equals(inv.getArgument(1))
                        && r.getStatus().equals(inv.getArgument(2))
                        && r.getExpiresAt().isAfter(inv.getArgument(3, LocalDateTime.class))));
        when(repository.countByTaskIdAndKind(any(), any())).thenAnswer(inv -> count(rows, r ->
                r.getTaskId().equals(inv.getArgument(0)) && r.getKind().equals(inv.getArgument(1))));
        when(repository.findTop200ByStatusAndExpiresAtLessThanEqualOrderByExpiresAtAsc(any(), any()))
                .thenAnswer(inv -> list(rows, r -> r.getStatus().equals(inv.getArgument(0))
                        && !r.getExpiresAt().isAfter(inv.getArgument(1, LocalDateTime.class))));
        when(repository.findByWsTenantNameAndOwnerSubAndStatusAndExpiresAtAfterOrderByCreatedAtAsc(any(), any(), any(),
                any())).thenAnswer(inv -> list(rows, r -> Objects.equals(r.getWsTenantName(), inv.getArgument(0))
                && Objects.equals(r.getOwnerSub(), inv.getArgument(1)) && r.getStatus().equals(inv.getArgument(2))
                && r.getExpiresAt().isAfter(inv.getArgument(3, LocalDateTime.class))));
        when(repository.findTop50ByTaskIdOrderByCreatedAtDesc(any())).thenAnswer(inv -> {
            synchronized (rows) {
                return rows.values().stream().filter(r -> r.getTaskId().equals(inv.getArgument(0)))
                        .sorted(Comparator.comparing(IntentHoldEntity::getCreatedAt).reversed()).limit(50).toList();
            }
        });
        when(repository.findTop20ByWsTenantNameAndOwnerSubAndStatusChangedAtAfterOrderByStatusChangedAtDesc(any(),
                any(), any())).thenAnswer(inv -> {
            synchronized (rows) {
                return rows.values().stream().filter(r -> Objects.equals(r.getWsTenantName(), inv.getArgument(0))
                                && Objects.equals(r.getOwnerSub(), inv.getArgument(1)) && r.getStatusChangedAt() != null
                                && r.getStatusChangedAt().isAfter(inv.getArgument(2, LocalDateTime.class)))
                        .sorted(Comparator.comparing(IntentHoldEntity::getStatusChangedAt).reversed()).limit(20)
                        .toList();
            }
        });

        when(repository.markExecuting(any(), any(), any(), any())).thenAnswer(inv -> change(rows, inv.getArgument(0),
                r -> "PENDING".equals(r.getStatus()) && !"ADD".equals(r.getKind()) && !"PLAN".equals(r.getKind())
                        && r.getExpiresAt().equals(inv.getArgument(3))
                        && r.getExpiresAt().isAfter(inv.getArgument(2, LocalDateTime.class)),
                "EXECUTING", inv.getArgument(1), inv.getArgument(2), true));
        when(repository.markAdded(any(), any(), any(), any(), any())).thenAnswer(inv -> {
            synchronized (rows) {
                IntentHoldEntity r = rows.get((UUID) inv.getArgument(0));
                if (r == null || !"PENDING".equals(r.getStatus()) || !"ADD".equals(r.getKind())
                        || !r.getExpiresAt().equals(inv.getArgument(3))
                        || !r.getExpiresAt().isAfter(inv.getArgument(2, LocalDateTime.class))) {
                    return 0;
                }
                set(r, "APPROVED", inv.getArgument(1), inv.getArgument(2), false);
                r.setAddGrantMac(inv.getArgument(4));
                return 1;
            }
        });
        when(repository.markPlanConfirmed(any(), any(), any(), any(), any(), any())).thenAnswer(inv -> {
            synchronized (rows) {
                IntentHoldEntity r = rows.get((UUID) inv.getArgument(0));
                if (r == null || !"PENDING".equals(r.getStatus()) || !"PLAN".equals(r.getKind())
                        || !r.getExpiresAt().equals(inv.getArgument(3))
                        || !r.getExpiresAt().isAfter(inv.getArgument(2, LocalDateTime.class))) {
                    return 0;
                }
                set(r, "APPROVED", inv.getArgument(1), inv.getArgument(2), false);
                r.setAddGrantMac(inv.getArgument(4));
                r.setPlanAnswerEnc(inv.getArgument(5));
                return 1;
            }
        });
        when(repository.markPlanGoing(any(), any(), any())).thenAnswer(inv -> change(rows, inv.getArgument(0),
                r -> "APPROVED".equals(r.getStatus()) && "PLAN".equals(r.getKind()), "DONE", inv.getArgument(1),
                inv.getArgument(2), false));
        when(repository.markAddedRunning(any(), any(), any(), any())).thenAnswer(inv -> change(rows,
                inv.getArgument(0), r -> "APPROVED".equals(r.getStatus()) && "ADD".equals(r.getKind())
                        && r.getArgsEnc() != null && r.getExpiresAt().equals(inv.getArgument(3))
                        && r.getExpiresAt().isAfter(inv.getArgument(2, LocalDateTime.class)),
                "EXECUTING", inv.getArgument(1), inv.getArgument(2), false));
        when(repository.markFinished(any(), any(), any(), any())).thenAnswer(inv -> change(rows, inv.getArgument(0),
                r -> "EXECUTING".equals(r.getStatus()), inv.getArgument(1), inv.getArgument(2), inv.getArgument(3),
                false));
        when(repository.markClosed(any(), any(), any(), any(), any())).thenAnswer(inv -> change(rows,
                inv.getArgument(0), r -> "PENDING".equals(r.getStatus()) && r.getExpiresAt().equals(inv.getArgument(4))
                        && r.getExpiresAt().isAfter(inv.getArgument(3, LocalDateTime.class)),
                inv.getArgument(1), inv.getArgument(2), inv.getArgument(3), true));
        when(repository.markContinued(any(), any(), any(), any())).thenAnswer(inv -> change(rows, inv.getArgument(0),
                r -> "PENDING".equals(r.getStatus()) && "BUDGET".equals(r.getKind()) && r.getCallMac() == null
                        && r.getExpiresAt().equals(inv.getArgument(3))
                        && r.getExpiresAt().isAfter(inv.getArgument(2, LocalDateTime.class)),
                "DONE", inv.getArgument(1), inv.getArgument(2), true));
        when(repository.markExpired(any(), any(), any())).thenAnswer(inv -> change(rows, inv.getArgument(0),
                r -> "PENDING".equals(r.getStatus()) && !r.getExpiresAt().isAfter(inv.getArgument(2,
                        LocalDateTime.class)), "EXPIRED", inv.getArgument(1), inv.getArgument(2), true));
        when(repository.markCancelledForTask(any(), any(), any())).thenAnswer(inv -> {
            synchronized (rows) {
                int n = 0;
                for (IntentHoldEntity r : rows.values()) {
                    if (r.getTaskId().equals(inv.getArgument(0)) && "PENDING".equals(r.getStatus())) {
                        set(r, "CANCELLED", inv.getArgument(1), inv.getArgument(2), true);
                        n++;
                    }
                }
                return n;
            }
        });
        when(repository.markWithdrawn(any(), any(), any())).thenAnswer(inv -> change(rows, inv.getArgument(0),
                r -> "PENDING".equals(r.getStatus())
                        && r.getExpiresAt().isAfter(inv.getArgument(2, LocalDateTime.class)),
                "CANCELLED", inv.getArgument(1), inv.getArgument(2), true));
        when(repository.markUnknownAfterRestart(any(), any(), any())).thenAnswer(inv -> {
            synchronized (rows) {
                int n = 0;
                for (IntentHoldEntity r : rows.values()) {
                    if ("EXECUTING".equals(r.getStatus()) && r.getStatusChangedAt() != null
                            && r.getStatusChangedAt().isBefore(inv.getArgument(2, LocalDateTime.class))) {
                        set(r, "OUTCOME_UNKNOWN", inv.getArgument(0), inv.getArgument(1), false);
                        n++;
                    }
                }
                return n;
            }
        });
        when(repository.countHoldConstraints()).thenReturn(3L);
        return repository;
    }

    private static Optional<IntentHoldEntity> find(Map<UUID, IntentHoldEntity> rows,
                                                   java.util.function.Predicate<IntentHoldEntity> p) {
        synchronized (rows) {
            return rows.values().stream().filter(p).findFirst();
        }
    }

    private static long count(Map<UUID, IntentHoldEntity> rows, java.util.function.Predicate<IntentHoldEntity> p) {
        synchronized (rows) {
            return rows.values().stream().filter(p).count();
        }
    }

    private static List<IntentHoldEntity> list(Map<UUID, IntentHoldEntity> rows,
                                               java.util.function.Predicate<IntentHoldEntity> p) {
        synchronized (rows) {
            return rows.values().stream().filter(p)
                    .sorted(Comparator.comparing(IntentHoldEntity::getCreatedAt)).toList();
        }
    }

    private static int change(Map<UUID, IntentHoldEntity> rows, UUID id,
                              java.util.function.Predicate<IntentHoldEntity> guard, String status, String reason,
                              LocalDateTime at, boolean freeSlot) {
        synchronized (rows) {
            IntentHoldEntity r = rows.get(id);
            if (r == null || !guard.test(r)) {
                return 0;
            }
            set(r, status, reason, at, freeSlot);
            return 1;
        }
    }

    private static void set(IntentHoldEntity r, String status, String reason, LocalDateTime at, boolean freeSlot) {
        r.setStatus(status);
        r.setStatusReason(reason);
        r.setStatusChangedAt(at);
        if (freeSlot) {
            r.setBudgetSlot(null);
        }
        r.setVersion((r.getVersion() != null ? r.getVersion() : 0L) + 1);
    }
}
