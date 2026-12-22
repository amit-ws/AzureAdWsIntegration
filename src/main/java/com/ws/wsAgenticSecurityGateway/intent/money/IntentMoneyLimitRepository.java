package com.ws.wsAgenticSecurityGateway.intent.money;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.LocalDateTime;
import java.util.List;
import java.util.UUID;

/** The money limits of requests, one for each currency a request moves money in (build order step 101). */
public interface IntentMoneyLimitRepository extends JpaRepository<IntentMoneyLimitEntity, UUID> {

    /** Keeps a request's limit in a currency, unless it is kept already. 1 when written. */
    @Modifying
    @Query(value = "insert into ws_agentic_security.intent_money_limit (id, ws_tenant_name, task_id, currency, "
            + "limit_minor, created_at) values (:id, :tenant, :taskId, :currency, :limitMinor, :at) "
            + "on conflict (task_id, currency) do nothing", nativeQuery = true)
    int insertIfAbsent(@Param("id") UUID id, @Param("tenant") String tenant, @Param("taskId") UUID taskId,
                       @Param("currency") String currency, @Param("limitMinor") long limitMinor,
                       @Param("at") LocalDateTime at);

    /**
     * Takes a request's limit in a currency for the rest of the caller's transaction: a second check of the same
     * request and currency, on any gateway copy, waits until the first one is done. Null when none is kept.
     */
    @Query(value = "select limit_minor from ws_agentic_security.intent_money_limit where task_id = :taskId and "
            + "currency = :currency and ws_tenant_name = :tenant for update", nativeQuery = true)
    Long lockLimit(@Param("tenant") String tenant, @Param("taskId") UUID taskId,
                   @Param("currency") String currency);

    /** A request's limits, by currency, in its tenant. */
    List<IntentMoneyLimitEntity> findByTaskIdAndWsTenantNameOrderByCurrencyAsc(UUID taskId, String wsTenantName);
}
