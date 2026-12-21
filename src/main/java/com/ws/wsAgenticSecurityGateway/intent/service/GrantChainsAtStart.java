package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.common.crypto.KeyUnavailableException;
import com.ws.wsAgenticSecurityGateway.common.crypto.SecretCryptoService;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldStatus;
import com.ws.wsAgenticSecurityGateway.intent.repository.IntentTaskRepository;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.SmartInitializingSingleton;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Starts, once, the chains of the person's answers about values to add (build order step 70) for the requests made
 * before them: each request's answered values are chained in the order they were answered, and its end sealed. It runs
 * when the gateway starts, before it takes any call, and only while no request has a chain end yet: from then on every
 * request starts its chain when it is made and every answer joins it, so a request found without one had it taken
 * away, and no value it doesn't name is used. A value whose status says added without the answer's keyed fingerprint
 * was edited, and is left out, so its request's chain shows it. A request whose key isn't on this gateway is left
 * without one (it can't be checked here either way). All or nothing: if any can't be written, none is, and the next
 * start tries again.
 */
@Slf4j
@Component
public class GrantChainsAtStart implements SmartInitializingSingleton {

    private static final String SCHEMA = "ws_agentic_security";
    private static final String ANSWERED = "('APPROVED', 'EXECUTING', 'DONE', 'FAILED', 'OUTCOME_UNKNOWN', 'REJECTED')";

    /** A request from before the chains, by its key. */
    record OldTask(UUID id, String keyId) {
    }

    /** An answered value of such a request. */
    record OldAnswer(UUID id, UUID taskId, String keyId, String addKey, String status, LocalDateTime at,
                     String grantMac) {
    }

    private final IntentTaskRepository repository;
    private final SecretCryptoService crypto;
    private final HoldKeys keys;
    private final JdbcTemplate jdbc;
    private final TransactionTemplate transactions;

    public GrantChainsAtStart(IntentTaskRepository repository, SecretCryptoService crypto, HoldKeys keys,
                              JdbcTemplate jdbc, PlatformTransactionManager transactionManager) {
        this.repository = repository;
        this.crypto = crypto;
        this.keys = keys;
        this.jdbc = jdbc;
        this.transactions = new TransactionTemplate(transactionManager);
    }

    @Override
    public void afterSingletonsInstantiated() {
        try {
            int chained = chainOldRequests();
            if (chained > 0) {
                log.info("Started the record of answers about values to add for {} request(s) made before it", chained);
            }
        } catch (RuntimeException e) {
            log.error("Couldn't start the record of answers about values to add for the requests made before it ({}); "
                    + "they use no value they don't name until a start does", e.getClass().getSimpleName());
        }
    }

    /** Chains every request with no chain end, when none has one yet. Returns how many were chained. */
    int chainOldRequests() {
        if (repository.existsByGrantsSealIsNotNull()) {
            return 0;
        }
        return chainUnsealed();
    }

    /** One answer's link, worked out before anything is written. */
    private record Link(UUID holdId, int seq, GrantChain.Answer answer, LocalDateTime at, String link) {
    }

    /**
     * Chains every request with no chain end, in one transaction. A request whose key this gateway doesn't have is left
     * without one (its record can't be checked here either way). Returns how many were chained.
     */
    private int chainUnsealed() {
        List<OldTask> tasks = jdbc.query("select id, key_id from " + SCHEMA + ".intent_task where grants_seal is null",
                (rs, n) -> new OldTask(rs.getObject("id", UUID.class), rs.getString("key_id")));
        if (tasks.isEmpty()) {
            return 0;
        }
        Map<UUID, List<OldAnswer>> answers = new LinkedHashMap<>();
        jdbc.query("select id, task_id, key_id, add_key, status, coalesce(status_changed_at, created_at) as answered_at, "
                + "add_grant_mac from " + SCHEMA + ".intent_hold where kind = 'ADD' and status in " + ANSWERED
                + " and grant_link is null order by task_id, answered_at, created_at, id", rs -> {
                    OldAnswer a = new OldAnswer(rs.getObject("id", UUID.class), rs.getObject("task_id", UUID.class),
                            rs.getString("key_id"), rs.getString("add_key"), rs.getString("status"),
                            rs.getObject("answered_at", LocalDateTime.class), rs.getString("add_grant_mac"));
                    answers.computeIfAbsent(a.taskId(), k -> new ArrayList<>()).add(a);
                });
        int[] skipped = {0};
        Integer chained = transactions.execute(status -> {
            int n = 0;
            for (OldTask t : tasks) {
                List<Link> links = new ArrayList<>();
                String end;
                try {
                    String prev = null;
                    for (OldAnswer a : answers.getOrDefault(t.id(), List.of())) {
                        GrantChain.Answer answer = answerOf(a);
                        if (answer == null) {
                            log.warn("Hold {} says its value was added, but the answer doesn't match its seal; it "
                                    + "isn't kept in its request's record of answers", a.id());
                            continue;
                        }
                        int seq = links.size() + 1;
                        prev = GrantChain.link(crypto, t.keyId(), t.id(), seq, a.id(), a.addKey(), answer, a.at(),
                                prev);
                        links.add(new Link(a.id(), seq, answer, a.at(), prev));
                    }
                    end = GrantChain.end(crypto, t.keyId(), t.id(), links.size(), prev);
                } catch (KeyUnavailableException e) {
                    skipped[0]++;
                    continue;
                }
                for (Link l : links) {
                    if (jdbc.update("update " + SCHEMA + ".intent_hold set grant_seq = ?, grant_answer = ?, "
                            + "grant_at = ?, grant_link = ? where id = ? and grant_link is null", l.seq(),
                            l.answer().name(), l.at(), l.link(), l.holdId()) != 1) {
                        throw new IllegalStateException("An answer's link couldn't be written");
                    }
                }
                n += jdbc.update("update " + SCHEMA + ".intent_task set grants_count = ?, grants_head = ?, "
                                + "grants_seal = ? where id = ? and grants_seal is null", links.size(),
                        links.isEmpty() ? null : links.get(links.size() - 1).link(), end, t.id());
            }
            return n;
        });
        if (skipped[0] > 0) {
            log.warn("{} request(s) made before the record of answers were left without one: their key isn't on this "
                    + "gateway", skipped[0]);
        }
        return chained == null ? 0 : chained;
    }

    /** The person's answer a stored value shows: left out, or added with the answer's keyed fingerprint; else none. */
    private GrantChain.Answer answerOf(OldAnswer a) {
        HoldStatus s = HoldStatus.valueOf(a.status());
        if (s == HoldStatus.REJECTED) {
            return GrantChain.Answer.NOT_ADDED;
        }
        return s.isAdded() && a.grantMac() != null && HoldKeys.same(keys.addGrantId(a.keyId(), a.id()), a.grantMac())
                ? GrantChain.Answer.ADDED : null;
    }
}
