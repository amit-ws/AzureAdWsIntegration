package com.ws.wsAgenticSecurityGateway.intent.setup;

import org.springframework.data.repository.Repository;

import java.util.List;
import java.util.UUID;

/**
 * Labels' history (engine M3). Only adds and reads: there is no way to change or remove an entry through it.
 */
public interface IntentReviewEventRepository extends Repository<IntentReviewEventEntity, UUID> {

    IntentReviewEventEntity save(IntentReviewEventEntity event);

    List<IntentReviewEventEntity> findByWsTenantNameAndLabelIdOrderBySeqAsc(String wsTenantName, UUID labelId);
}
