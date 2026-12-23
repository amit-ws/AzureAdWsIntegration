package com.ws.wsAgenticSecurityGateway.intent.money;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.List;
import java.util.Objects;
import java.util.UUID;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * The money tables in memory, for tests that run the real {@link MoneyTotals} (build order step 101): the one limit
 * per request and currency, and every reservation change with the same conditions as the real queries, each one
 * atomic. The real queries have their own database test.
 */
public final class InMemoryMoneyTotals {

    /** The rows, as a test may read them. */
    public static final class Tables {
        public final List<IntentMoneyLimitEntity> limits = new ArrayList<>();
        public final List<IntentMoneyReservationEntity> reservations = new ArrayList<>();
        /** When set, every call fails, as a database that can't be reached does. */
        public volatile boolean down;

        public synchronized List<IntentMoneyReservationEntity> inState(String state) {
            return reservations.stream().filter(r -> r.getState().equals(state)).toList();
        }
    }

    private InMemoryMoneyTotals() {
    }

    public static MoneyTotals over(Tables t) {
        return new MoneyTotals(limits(t), reservations(t));
    }

    private static void up(Tables t) {
        if (t.down) {
            throw new IllegalStateException("database down");
        }
    }

    private static IntentMoneyLimitRepository limits(Tables t) {
        IntentMoneyLimitRepository repository = mock(IntentMoneyLimitRepository.class);
        when(repository.insertIfAbsent(any(), any(), any(), any(), anyLong(), any())).thenAnswer(inv -> {
            synchronized (t) {
                up(t);
                UUID task = inv.getArgument(2);
                String currency = inv.getArgument(3);
                if (t.limits.stream().anyMatch(l -> l.getTaskId().equals(task) && l.getCurrency().equals(currency))) {
                    return 0;
                }
                t.limits.add(IntentMoneyLimitEntity.builder().id(inv.getArgument(0)).wsTenantName(inv.getArgument(1))
                        .taskId(task).currency(currency).limitMinor(inv.getArgument(4))
                        .createdAt(inv.getArgument(5)).build());
                return 1;
            }
        });
        when(repository.lockLimit(any(), any(), any())).thenAnswer(inv -> {
            synchronized (t) {
                up(t);
                return t.limits.stream().filter(l -> Objects.equals(l.getWsTenantName(), inv.getArgument(0))
                                && l.getTaskId().equals(inv.getArgument(1))
                                && l.getCurrency().equals(inv.getArgument(2)))
                        .map(IntentMoneyLimitEntity::getLimitMinor).findFirst().orElse(null);
            }
        });
        when(repository.findByTaskIdAndWsTenantNameOrderByCurrencyAsc(any(), any())).thenAnswer(inv -> {
            synchronized (t) {
                up(t);
                return t.limits.stream().filter(l -> l.getTaskId().equals(inv.getArgument(0))
                                && Objects.equals(l.getWsTenantName(), inv.getArgument(1)))
                        .sorted(Comparator.comparing(IntentMoneyLimitEntity::getCurrency)).toList();
            }
        });
        return repository;
    }

    private static IntentMoneyReservationRepository reservations(Tables t) {
        IntentMoneyReservationRepository repository = mock(IntentMoneyReservationRepository.class);
        when(repository.counted(any(), any(), any(), any(), any())).thenAnswer(inv -> {
            synchronized (t) {
                up(t);
                LocalDateTime now = inv.getArgument(3);
                String fingerprint = inv.getArgument(4);
                return t.reservations.stream().filter(r -> Objects.equals(r.getWsTenantName(), inv.getArgument(0))
                                && r.getTaskId().equals(inv.getArgument(1))
                                && r.getCurrency().equals(inv.getArgument(2)))
                        .filter(r -> IntentMoneyReservationEntity.SPENT.equals(r.getState())
                                || (IntentMoneyReservationEntity.RESERVED.equals(r.getState())
                                && r.getExpiresAt().isAfter(now) && (r.getHoldId() == null
                                || !Objects.equals(r.getCallFingerprint() == null ? "" : r.getCallFingerprint(),
                                fingerprint))))
                        .mapToLong(IntentMoneyReservationEntity::getAmountMinor).sum();
            }
        });
        when(repository.countedFinishing(any(), any(), any(), any(), any())).thenAnswer(inv -> {
            synchronized (t) {
                up(t);
                LocalDateTime now = inv.getArgument(3);
                String fingerprint = inv.getArgument(4);
                return t.reservations.stream().filter(r -> Objects.equals(r.getWsTenantName(), inv.getArgument(0))
                                && r.getTaskId().equals(inv.getArgument(1))
                                && r.getCurrency().equals(inv.getArgument(2)))
                        .filter(r -> IntentMoneyReservationEntity.SPENT.equals(r.getState())
                                || (IntentMoneyReservationEntity.RESERVED.equals(r.getState())
                                && r.getExpiresAt().isAfter(now)))
                        .filter(r -> r.getHoldId() == null || !Objects.equals(
                                r.getCallFingerprint() == null ? "" : r.getCallFingerprint(), fingerprint))
                        .mapToLong(IntentMoneyReservationEntity::getAmountMinor).sum();
            }
        });
        when(repository.save(any())).thenAnswer(inv -> {
            synchronized (t) {
                up(t);
                IntentMoneyReservationEntity e = inv.getArgument(0);
                t.reservations.removeIf(r -> r.getId().equals(e.getId()));
                t.reservations.add(e);
                return e;
            }
        });
        when(repository.findByTaskIdAndWsTenantNameOrderByCreatedAtAsc(any(), any())).thenAnswer(inv -> {
            synchronized (t) {
                up(t);
                return t.reservations.stream().filter(r -> r.getTaskId().equals(inv.getArgument(0))
                        && Objects.equals(r.getWsTenantName(), inv.getArgument(1))).toList();
            }
        });
        when(repository.findByHoldIdAndStateOrderByCreatedAtAsc(any(), any())).thenAnswer(inv -> {
            synchronized (t) {
                up(t);
                return t.reservations.stream().filter(r -> Objects.equals(r.getHoldId(), inv.getArgument(0))
                        && r.getState().equals(inv.getArgument(1))).toList();
            }
        });
        when(repository.settle(any(), any(), any())).thenAnswer(inv -> {
            synchronized (t) {
                up(t);
                Collection<UUID> ids = inv.getArgument(0);
                int n = 0;
                for (IntentMoneyReservationEntity r : t.reservations) {
                    if (ids.contains(r.getId()) && IntentMoneyReservationEntity.RESERVED.equals(r.getState())) {
                        r.setState(inv.getArgument(1));
                        r.setSettledAt(inv.getArgument(2));
                        n++;
                    }
                }
                return n;
            }
        });
        when(repository.keepFor(any(), any(), any())).thenAnswer(inv -> {
            synchronized (t) {
                up(t);
                Collection<UUID> ids = inv.getArgument(0);
                int n = 0;
                for (IntentMoneyReservationEntity r : t.reservations) {
                    if (ids.contains(r.getId()) && IntentMoneyReservationEntity.RESERVED.equals(r.getState())) {
                        r.setHoldId(inv.getArgument(1));
                        r.setExpiresAt(inv.getArgument(2));
                        n++;
                    }
                }
                return n;
            }
        });
        when(repository.extendForRun(any(), any(), any())).thenAnswer(inv -> {
            synchronized (t) {
                up(t);
                LocalDateTime now = inv.getArgument(1);
                LocalDateTime until = inv.getArgument(2);
                int n = 0;
                for (IntentMoneyReservationEntity r : t.reservations) {
                    if (Objects.equals(r.getHoldId(), inv.getArgument(0))
                            && IntentMoneyReservationEntity.RESERVED.equals(r.getState())
                            && r.getExpiresAt().isAfter(now)) {
                        if (until.isAfter(r.getExpiresAt())) {
                            r.setExpiresAt(until);
                        }
                        n++;
                    }
                }
                return n;
            }
        });
        when(repository.releaseHold(any(), any())).thenAnswer(inv -> {
            synchronized (t) {
                up(t);
                int n = 0;
                for (IntentMoneyReservationEntity r : t.reservations) {
                    if (Objects.equals(r.getHoldId(), inv.getArgument(0))
                            && IntentMoneyReservationEntity.RESERVED.equals(r.getState())) {
                        r.setState(IntentMoneyReservationEntity.RELEASED);
                        r.setSettledAt(inv.getArgument(1));
                        n++;
                    }
                }
                return n;
            }
        });
        return repository;
    }
}
