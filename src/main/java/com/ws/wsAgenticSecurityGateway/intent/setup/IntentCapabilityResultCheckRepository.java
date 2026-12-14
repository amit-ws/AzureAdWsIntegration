package com.ws.wsAgenticSecurityGateway.intent.setup;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.LocalDateTime;
import java.util.List;
import java.util.UUID;

/** How tools' answers compared with their declared output shapes, per tool version (engine M2, design 5.9). */
public interface IntentCapabilityResultCheckRepository extends JpaRepository<IntentCapabilityResultCheckEntity, UUID> {

    /** Every row of one owner, every version. */
    List<IntentCapabilityResultCheckEntity> findByWsTenantNameAndProtocolAndOwnerName(String wsTenantName,
                                                                                      String protocol,
                                                                                      String ownerName);

    /**
     * Counts one answer: a new row for a version not seen yet, else each counter grows by this answer's ones. One
     * statement, so two gateways counting the same version at once lose nothing. The id is used only when the row is
     * new; a time left null keeps the stored one.
     */
    @Modifying
    @Query(value = "insert into ws_agentic_security.intent_capability_result_check as r (id, ws_tenant_name, "
            + "protocol, owner_name, upstream_key_s256, pin, results, conforming, missing_structured, nonconforming, "
            + "unchecked, tool_errors, first_at, last_at, last_conforming_at, last_problem_at, last_reason) "
            + "values (:id, :tenant, :protocol, :owner, :keyS256, :pin, 1, :conforming, :missing, :nonconforming, "
            + ":unchecked, :toolErrors, :at, :at, cast(:conformingAt as timestamp), cast(:problemAt as timestamp), "
            + ":reason) "
            + "on conflict on constraint uk_intent_capability_result_check_pin do update set "
            + "results = r.results + 1, "
            + "conforming = r.conforming + excluded.conforming, "
            + "missing_structured = r.missing_structured + excluded.missing_structured, "
            + "nonconforming = r.nonconforming + excluded.nonconforming, "
            + "unchecked = r.unchecked + excluded.unchecked, "
            + "tool_errors = r.tool_errors + excluded.tool_errors, "
            + "last_at = greatest(r.last_at, excluded.last_at), "
            + "last_conforming_at = greatest(r.last_conforming_at, excluded.last_conforming_at), "
            + "last_problem_at = greatest(r.last_problem_at, excluded.last_problem_at), "
            + "last_reason = case when excluded.last_at >= r.last_at then excluded.last_reason "
            + "else r.last_reason end",
            nativeQuery = true)
    int count(@Param("id") UUID id, @Param("tenant") String tenant, @Param("protocol") String protocol,
              @Param("owner") String owner, @Param("keyS256") String keyS256, @Param("pin") String pin,
              @Param("conforming") long conforming, @Param("missing") long missing,
              @Param("nonconforming") long nonconforming, @Param("unchecked") long unchecked,
              @Param("toolErrors") long toolErrors, @Param("at") LocalDateTime at,
              @Param("conformingAt") LocalDateTime conformingAt, @Param("problemAt") LocalDateTime problemAt,
              @Param("reason") String reason);
}
