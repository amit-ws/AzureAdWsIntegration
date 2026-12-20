package com.ws.wsAgenticSecurityGateway.intent.setup;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.Collection;
import java.util.List;
import java.util.UUID;

/** The steps worked out for labels in preview (build order step 42). */
public interface IntentPreviewStepRepository extends JpaRepository<IntentPreviewStepEntity, UUID> {

    /** How the steps of one preview were decided and would have been: rows of (decided, would, count). */
    @Query("select s.decided, s.would, count(s) from IntentPreviewStepEntity s where s.previewId = :id "
            + "and s.wsTenantName = :tenant group by s.decided, s.would")
    List<Object[]> tally(@Param("tenant") String tenant, @Param("id") UUID previewId);

    /** The newest steps of one preview where it would have gone another way. */
    List<IntentPreviewStepEntity> findTop20ByWsTenantNameAndPreviewIdAndDiffersOrderByAtDesc(String wsTenantName,
                                                                                           UUID previewId,
                                                                                           boolean differs);

    /** The preview steps of these correlation ids, for the run reports. */
    List<IntentPreviewStepEntity> findByWsTenantNameAndCorrelationIdIn(String wsTenantName,
                                                                      Collection<String> correlationIds);
}
