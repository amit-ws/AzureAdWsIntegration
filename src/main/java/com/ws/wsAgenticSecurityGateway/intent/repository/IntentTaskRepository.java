package com.ws.wsAgenticSecurityGateway.intent.repository;

import com.ws.wsAgenticSecurityGateway.intent.entity.IntentTaskEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.Optional;
import java.util.UUID;

public interface IntentTaskRepository extends JpaRepository<IntentTaskEntity, UUID> {

    /** The task for one console turn, if any (unique per tenant, person, front door and turn). */
    Optional<IntentTaskEntity> findByWsTenantNameAndOwnerSubAndFrontDoorAzpAndTurnId(
            String wsTenantName, String ownerSub, String frontDoorAzp, String turnId);

    /** Stops an active task. Returns 1 if it was active and is now stopped, 0 otherwise. */
    @Modifying
    @Transactional
    @Query("UPDATE IntentTaskEntity t SET t.status = 'STOPPED', t.statusReason = :reason, "
            + "t.statusChangedAt = :at, t.version = t.version + 1 WHERE t.id = :id AND t.status = 'ACTIVE'")
    int markStopped(@Param("id") UUID id, @Param("reason") String reason, @Param("at") LocalDateTime at);

    /** An On step used a task a Watch only step captured (M0b). Returns 1 if it was marked, 0 otherwise. */
    @Modifying
    @Transactional
    @Query("UPDATE IntentTaskEntity t SET t.watchOnly = false, t.version = t.version + 1 "
            + "WHERE t.id = :id AND t.watchOnly = true")
    int markEnforced(@Param("id") UUID id);

    /** Intent engine M0b step 10: how a task's request was read, for its run's report. Never the words. */
    interface CaptureView {
        Integer getCaptureMs();

        String getCaptureMode();
    }

    /** Intent engine M0b step 10: the capture time and state of one tenant's task. */
    @Query("SELECT t.captureMs AS captureMs, t.captureMode AS captureMode FROM IntentTaskEntity t "
            + "WHERE t.id = :id AND t.wsTenantName = :tenant")
    Optional<CaptureView> findCapture(@Param("id") UUID id, @Param("tenant") String tenant);
}
