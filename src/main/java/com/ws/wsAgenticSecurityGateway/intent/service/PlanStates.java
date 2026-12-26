package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.intent.model.PlanState;
import com.ws.wsAgenticSecurityGateway.intent.model.RequestPlan;

import java.time.Instant;
import java.util.UUID;

/**
 * Where a request's plan stands (build order step 114): asked of the cards each time a request with a plan is read, so
 * the request read is always the one the person confirmed, or one that runs nothing yet.
 */
public interface PlanStates {

    /**
     * Where the plan sealed in this request stands now. Throws only when the cards can't be read (a decision then fails
     * as any unread answer does).
     */
    PlanState planState(UUID taskId, RequestPlan plan, Instant now);
}
