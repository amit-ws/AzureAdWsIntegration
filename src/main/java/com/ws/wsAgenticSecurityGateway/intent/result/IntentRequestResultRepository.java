package com.ws.wsAgenticSecurityGateway.intent.result;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.List;
import java.util.UUID;

/** Kept results of approved calls (build order step 71). Every lookup names the tenant. */
public interface IntentRequestResultRepository extends JpaRepository<IntentRequestResultEntity, UUID> {

    /** A new kept result, unless the hold already has one (a hold runs once, so it never should). 1 when written. */
    @Modifying
    @Query(value = "insert into ws_agentic_security.intent_request_result (id, ws_tenant_name, task_id, outcome, "
            + "result_enc, result_mac, key_id, stored_at, keep_until) values (:id, :tenant, :taskId, :outcome, :enc, "
            + ":mac, :keyId, :at, :keepUntil) on conflict (id) do nothing", nativeQuery = true)
    int insertIfAbsent(@Param("id") UUID id, @Param("tenant") String tenant, @Param("taskId") UUID taskId,
                       @Param("outcome") String outcome, @Param("enc") String enc, @Param("mac") String mac,
                       @Param("keyId") String keyId, @Param("at") LocalDateTime at,
                       @Param("keepUntil") LocalDateTime keepUntil);

    /** A request's kept results, in its tenant. */
    List<IntentRequestResultEntity> findByTaskIdAndWsTenantName(UUID taskId, String wsTenantName);

    /** Marks a kept result handed over, once: 1 only for the first caller while it is still kept. */
    @Modifying
    @Query(value = "update ws_agentic_security.intent_request_result set served_at = :at, served_run_id = :runId "
            + "where id = :id and ws_tenant_name = :tenant and served_at is null and keep_until > :at",
            nativeQuery = true)
    int markServed(@Param("id") UUID id, @Param("tenant") String tenant, @Param("runId") UUID runId,
                   @Param("at") LocalDateTime at);

    /** Build order step 98: a held answer the person released, sealed again as a finished step's answer. */
    @Modifying
    @Query(value = "update ws_agentic_security.intent_request_result set outcome = 'DONE', result_mac = :mac "
            + "where id = :id and ws_tenant_name = :tenant and outcome = 'HELD' and served_at is null "
            + "and keep_until > :at", nativeQuery = true)
    int release(@Param("id") UUID id, @Param("tenant") String tenant, @Param("mac") String mac,
                @Param("at") LocalDateTime at);

    /**
     * Deletes every result kept until before this time. Returns how many. It brings its own transaction (build order
     * step 89): the regular clean-up calls it from inside the results store, where the store's own transactions don't
     * apply, so without one every clean-up was refused and nothing was ever deleted.
     */
    @Modifying
    @Transactional(timeout = 5)
    @Query(value = "delete from ws_agentic_security.intent_request_result where keep_until <= :at",
            nativeQuery = true)
    int deleteKeptUntil(@Param("at") LocalDateTime at);
}
