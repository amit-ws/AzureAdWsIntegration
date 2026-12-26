package com.ws.wsAgenticSecurityGateway.intent.repository;

import com.ws.wsAgenticSecurityGateway.intent.entity.IntentHoldEntity;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredHold;
import com.ws.wsAgenticSecurityGateway.intent.run.IntentRunRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.Repository;
import org.springframework.data.repository.query.Param;

import java.time.LocalDateTime;
import java.util.Collection;
import java.util.List;
import java.util.UUID;

/**
 * Build order step 115: the cards people were asked, counted as they saw them, from the kept holds (a hold is never
 * deleted, so a count never changes for the past). A held action, a "continue?" question and a plan are one card each.
 * The values a request asks the person to add share one card for as long as it waits: a value asked for while an
 * earlier one still waits joins that card, and one asked for after it was answered is a card of its own. Times are kept
 * to the second, so a value asked for in the very second an earlier one was answered counts as asked before it.
 *
 * <p>The tenant is always named. Every query starts from the requests it is about ("req", their tasks).
 */
public interface IntentCardRepository extends Repository<IntentHoldEntity, UUID> {

    /**
     * One row per card of the requests in "req" (task): its reason, when it was asked, the id of one of its holds, and
     * how it was answered: {@code approved} (also a plan confirmed, a value added or a "continue"), {@code declined},
     * {@code waiting} (still open at {@code now}), {@code unanswered} (nobody answered in time) or {@code closed}
     * (withdrawn, replaced by a newer request's card, or closed because the person meant another earlier value).
     */
    String CARDS = "asked AS (SELECT h.task_id, h.id, h.kind, h.card, h.status, h.status_reason, h.created_at, "
            + "h.expires_at, MAX(CASE WHEN h.status IN ('PENDING', 'EXPIRED') THEN h.expires_at "
            + "ELSE COALESCE(h.grant_at, h.status_changed_at) END) OVER (PARTITION BY h.task_id, h.kind "
            + "ORDER BY h.created_at, h.id ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING) AS open_until "
            + "FROM ws_agentic_security.intent_hold h "
            + "WHERE h.ws_tenant_name = :tenant AND h.task_id IN (SELECT req.task FROM req)), "
            + "numbered AS (SELECT a.*, SUM(CASE WHEN a.kind = 'ADD' AND a.created_at <= a.open_until THEN 0 ELSE 1 END) "
            + "OVER (PARTITION BY a.task_id, a.kind ORDER BY a.created_at, a.id) AS card_no FROM asked a), "
            + "cards AS (SELECT n.task_id AS task, MIN(n.card) AS card, MIN(n.created_at) AS first_at, "
            + "MIN(CAST(n.id AS varchar)) AS hold, "
            + "CASE WHEN BOOL_OR(n.status IN ('APPROVED', 'EXECUTING', 'DONE', 'FAILED', 'OUTCOME_UNKNOWN')) "
            + "THEN 'approved' "
            + "WHEN BOOL_OR(n.status = 'REJECTED' AND COALESCE(n.status_reason, '') NOT LIKE '"
            + StoredHold.PICKED_OTHER + "%') THEN 'declined' "
            + "WHEN BOOL_OR(n.status = 'PENDING' AND n.expires_at > :now) THEN 'waiting' "
            + "WHEN BOOL_OR(n.status IN ('PENDING', 'EXPIRED')) THEN 'unanswered' ELSE 'closed' END AS answer "
            + "FROM numbered n GROUP BY n.task_id, n.kind, n.card_no) ";

    /** The requests the run list picks that started with intent checks on: only such a request can ask anything. */
    String LISTED_REQUESTS = "WITH req AS (SELECT r.id AS run, r.task_id AS task FROM ws_agentic_security.intent_run r "
            + IntentRunRepository.LISTED + "AND r.task_id IS NOT NULL AND upper(r.mode_at_start) = 'ON'), ";

    /** The cards of these requests of one tenant, oldest first: task, hold id, reason, answer. */
    @Query(value = "WITH req AS (SELECT r.task_id AS task FROM ws_agentic_security.intent_run r "
            + "WHERE r.ws_tenant_name = :tenant AND r.task_id IN (:tasks)), " + CARDS
            + "SELECT CAST(c.task AS varchar), c.hold, c.card, c.answer FROM cards c ORDER BY c.first_at, c.hold",
            nativeQuery = true)
    List<Object[]> cardsOf(@Param("tenant") String tenant, @Param("tasks") Collection<UUID> tasks,
                           @Param("now") LocalDateTime now);

    /**
     * The run list's requests by what they ask for, as the gateway read them: {@code act} (a change or a send),
     * {@code look} (only look-ups) or {@code unread} (it couldn't be read, or its reading isn't on record). Columns:
     * that, requests, requests that asked their person, cards, the most cards of one request.
     */
    @Query(value = LISTED_REQUESTS + "said AS (SELECT req.task, COALESCE((SELECT CASE "
            + "WHEN g.request_payload ->> 'fallback' = 'true' THEN 'unread' "
            + "WHEN g.request_payload ->> 'kind' = 'change' OR g.request_payload ->> 'send' IS NOT NULL THEN 'act' "
            + "ELSE 'look' END FROM ws_agentic_security.gateway_audit_log g WHERE g.ws_tenant_name = :tenant "
            + "AND g.run_id = req.run AND g.event_type = 'INTENT_TASK_CREATED' ORDER BY g.timestamp LIMIT 1), "
            + "'unread') AS asks FROM req), " + CARDS
            + ", per AS (SELECT c.task, COUNT(*) AS n FROM cards c GROUP BY c.task) "
            + "SELECT s.asks, COUNT(*), COUNT(per.task), COALESCE(SUM(per.n), 0), COALESCE(MAX(per.n), 0) "
            + "FROM said s LEFT JOIN per ON per.task = s.task GROUP BY s.asks", nativeQuery = true)
    List<Object[]> perRequest(@Param("tenant") String tenant, @Param("from") LocalDateTime from,
                              @Param("to") LocalDateTime to, @Param("door") String door,
                              @Param("person") String person, @Param("state") String state,
                              @Param("agent") String agent, @Param("tool") String tool,
                              @Param("outcome") String outcome, @Param("conversation") String conversation,
                              @Param("now") LocalDateTime now);

    /**
     * The same requests' cards by reason, the most asked first. Columns: reason, cards, approved, declined, unanswered,
     * closed, waiting.
     */
    @Query(value = LISTED_REQUESTS + CARDS + "SELECT c.card, COUNT(*), "
            + "COUNT(*) FILTER (WHERE c.answer = 'approved'), COUNT(*) FILTER (WHERE c.answer = 'declined'), "
            + "COUNT(*) FILTER (WHERE c.answer = 'unanswered'), COUNT(*) FILTER (WHERE c.answer = 'closed'), "
            + "COUNT(*) FILTER (WHERE c.answer = 'waiting') FROM cards c GROUP BY c.card "
            + "ORDER BY COUNT(*) DESC, c.card", nativeQuery = true)
    List<Object[]> perReason(@Param("tenant") String tenant, @Param("from") LocalDateTime from,
                             @Param("to") LocalDateTime to, @Param("door") String door,
                             @Param("person") String person, @Param("state") String state,
                             @Param("agent") String agent, @Param("tool") String tool,
                             @Param("outcome") String outcome, @Param("conversation") String conversation,
                             @Param("now") LocalDateTime now);
}
