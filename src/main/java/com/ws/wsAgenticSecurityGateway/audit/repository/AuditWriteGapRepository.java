package com.ws.wsAgenticSecurityGateway.audit.repository;

import com.ws.wsAgenticSecurityGateway.audit.entity.AuditWriteGapEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.Collection;
import java.util.List;
import java.util.UUID;

/** The stored lost-record counts (build order step 56). */
public interface AuditWriteGapRepository extends JpaRepository<AuditWriteGapEntity, UUID> {

    /** Adds a count to its minute, tenant and reason, making the row when there is none, in one statement. */
    @Modifying
    @Transactional
    @Query(value = "INSERT INTO ws_agentic_security.audit_write_gap "
            + "(id, ws_tenant_name, gap_minute, reason, lost_count, first_at, last_at) "
            + "VALUES (:id, :tenant, :minute, :reason, :n, :firstAt, :lastAt) "
            + "ON CONFLICT (ws_tenant_name, gap_minute, reason) DO UPDATE SET "
            + "lost_count = audit_write_gap.lost_count + EXCLUDED.lost_count, "
            + "first_at = LEAST(audit_write_gap.first_at, EXCLUDED.first_at), "
            + "last_at = GREATEST(audit_write_gap.last_at, EXCLUDED.last_at)", nativeQuery = true)
    int addCount(@Param("id") UUID id, @Param("tenant") String tenant, @Param("minute") LocalDateTime minute,
                 @Param("reason") String reason, @Param("n") long n, @Param("firstAt") LocalDateTime firstAt,
                 @Param("lastAt") LocalDateTime lastAt);

    /** The counts of these tenants whose minute is in the window, both ends included. */
    List<AuditWriteGapEntity> findByWsTenantNameInAndGapMinuteBetween(Collection<String> tenants, LocalDateTime from,
                                                                     LocalDateTime to);

    /** Whether the unique key the counts are added under exists (1 when the table was made correctly). */
    @Query(value = "select count(*) from pg_constraint where conname = 'uk_audit_write_gap_minute' "
            + "and conrelid = to_regclass('ws_agentic_security.audit_write_gap')", nativeQuery = true)
    long countMinuteKey();
}
