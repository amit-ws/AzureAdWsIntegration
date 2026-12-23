package com.ws.wsAgenticSecurityGateway.intent.money;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.LocalDateTime;
import java.util.Collection;
import java.util.List;
import java.util.UUID;

/**
 * What each step of a request counts against its money limits (build order step 101). Every lookup of a request names
 * its tenant; a card's reservations are found by the card's own id.
 */
public interface IntentMoneyReservationRepository extends JpaRepository<IntentMoneyReservationEntity, UUID> {

    /**
     * What counts against a request's limit in a currency now: everything spent, and every reservation still in time,
     * except a card's that waits on the very call being checked (that call can only become the same card).
     */
    @Query(value = "select coalesce(sum(amount_minor), 0) from ws_agentic_security.intent_money_reservation where "
            + "task_id = :taskId and currency = :currency and ws_tenant_name = :tenant and (state = 'SPENT' or "
            + "(state = 'RESERVED' and expires_at > :now and (hold_id is null or "
            + "coalesce(call_fingerprint, '') <> :fingerprint)))", nativeQuery = true)
    long counted(@Param("tenant") String tenant, @Param("taskId") UUID taskId, @Param("currency") String currency,
                 @Param("now") LocalDateTime now, @Param("fingerprint") String fingerprint);

    /**
     * Build order step 106: what counts in a turn that finishes the request: as {@link #counted}, and a card's spent
     * money doesn't count against the very call it ran either. That call can only become the same card again, which
     * never runs twice: its kept answer is handed back once, else it is refused as already handled.
     */
    @Query(value = "select coalesce(sum(amount_minor), 0) from ws_agentic_security.intent_money_reservation where "
            + "task_id = :taskId and currency = :currency and ws_tenant_name = :tenant and (state = 'SPENT' or "
            + "(state = 'RESERVED' and expires_at > :now)) and (hold_id is null or "
            + "coalesce(call_fingerprint, '') <> :fingerprint)", nativeQuery = true)
    long countedFinishing(@Param("tenant") String tenant, @Param("taskId") UUID taskId,
                          @Param("currency") String currency, @Param("now") LocalDateTime now,
                          @Param("fingerprint") String fingerprint);

    /** A request's reservations, oldest first, in its tenant. */
    List<IntentMoneyReservationEntity> findByTaskIdAndWsTenantNameOrderByCreatedAtAsc(UUID taskId,
                                                                                      String wsTenantName);

    /** The reservations a card's step keeps while it waits. */
    List<IntentMoneyReservationEntity> findByHoldIdAndStateOrderByCreatedAtAsc(UUID holdId, String state);

    /** Settles reservations not yet settled: spent or given back. The number settled. */
    @Modifying
    @Query(value = "update ws_agentic_security.intent_money_reservation set state = :to, settled_at = :at "
            + "where id in (:ids) and state = 'RESERVED'", nativeQuery = true)
    int settle(@Param("ids") Collection<UUID> ids, @Param("to") String to, @Param("at") LocalDateTime at);

    /** Keeps reservations for the card their step waits on, until the card's step can no longer run. */
    @Modifying
    @Query(value = "update ws_agentic_security.intent_money_reservation set hold_id = :holdId, expires_at = :until "
            + "where id in (:ids) and state = 'RESERVED'", nativeQuery = true)
    int keepFor(@Param("ids") Collection<UUID> ids, @Param("holdId") UUID holdId,
                @Param("until") LocalDateTime until);

    /**
     * Takes a card's reservations still in time for its approved run, for at least the run's own time. The number
     * taken.
     */
    @Modifying
    @Query(value = "update ws_agentic_security.intent_money_reservation set expires_at = greatest(expires_at, "
            + ":until) where hold_id = :holdId and state = 'RESERVED' and expires_at > :now", nativeQuery = true)
    int extendForRun(@Param("holdId") UUID holdId, @Param("now") LocalDateTime now,
                     @Param("until") LocalDateTime until);

    /** Gives back a card's reservations not yet settled: the person declined it, or its run didn't happen. */
    @Modifying
    @Query(value = "update ws_agentic_security.intent_money_reservation set state = 'RELEASED', settled_at = :at "
            + "where hold_id = :holdId and state = 'RESERVED'", nativeQuery = true)
    int releaseHold(@Param("holdId") UUID holdId, @Param("at") LocalDateTime at);
}
