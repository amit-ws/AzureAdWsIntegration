package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.common.crypto.SecretCryptoService;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.time.LocalDateTime;
import java.util.Optional;
import java.util.UUID;

/**
 * Keeps each request's chain of the person's answers about values to add (build order step 70; see
 * {@link GrantChain}). An answer joins the chain in the transaction that records it: the request's row is locked, its
 * chain checked, the answer written as the next link and the end moved, so answers to one request join it one at a
 * time, in any gateway copy, and a chain that doesn't check out is never extended.
 */
@Slf4j
@Component
public class GrantChainStore {

    /** Where the next answer of a request goes: checked under the request's row lock, in the caller's transaction. */
    public record Next(UUID taskId, String keyId, int seq, String prev) {
    }

    /** A value can't be added: its request's record of answers doesn't check out. Nothing was changed. */
    public static final class Changed extends RuntimeException {

        public Changed(UUID taskId) {
            super("The record of the values added to request " + taskId + " doesn't check out");
        }
    }

    private final GrantRows rows;
    private final SecretCryptoService crypto;
    private final TaskKeyIds tasks;

    public GrantChainStore(GrantRows rows, SecretCryptoService crypto, TaskKeyIds tasks) {
        this.rows = rows;
        this.crypto = crypto;
        this.tasks = tasks;
    }

    /**
     * A request's chain, read fresh and checked. A request that isn't there has no chain: changed. Throws only when the
     * rows can't be read (a decision then fails as any unread answer does).
     */
    public GrantChain.Check check(UUID taskId) {
        if (taskId == null) {
            return GrantChain.Check.changed(GrantChain.Problem.NO_END);
        }
        Optional<GrantRows.Snapshot> s = rows.read(taskId);
        if (s.isEmpty()) {
            return GrantChain.Check.changed(GrantChain.Problem.NO_END);
        }
        GrantChain.Check c = GrantChain.check(crypto, keyIdOf(taskId), taskId, s.get().end(), s.get().rows());
        if (!c.intact()) {
            log.warn("Request {}: its record of the values the person added or didn't add doesn't check out ({}); no "
                    + "value it doesn't name counts as added", taskId, c.problem() != null ? c.problem() : c.state());
        }
        return c;
    }

    /**
     * In the caller's transaction: locks the request's row, checks its chain and says where the next answer goes. Null
     * when the chain doesn't check out (or the request isn't there): nothing may join it then.
     */
    public Next lockNext(UUID taskId) {
        if (taskId == null) {
            return null;
        }
        Optional<GrantRows.Snapshot> s = rows.readLocked(taskId);
        if (s.isEmpty()) {
            return null;
        }
        String keyId = keyIdOf(taskId);
        GrantChain.Check c = GrantChain.check(crypto, keyId, taskId, s.get().end(), s.get().rows());
        if (!c.intact()) {
            log.warn("Request {}: its record of the values the person added or didn't add doesn't check out ({}); no "
                    + "answer joins it", taskId, c.problem() != null ? c.problem() : c.state());
            return null;
        }
        return new Next(taskId, keyId, c.count() + 1, c.last());
    }

    /**
     * Writes an answer as the chain's next link and moves the request's end to it, in the caller's transaction (the one
     * that changed the hold's status and records the answer). Under the request's row lock either write misses only
     * when the rows were changed outside the gateway (a link already on the hold, an end that moved): it throws
     * {@link Changed} then, and the caller undoes its answer or keeps it out of the chain.
     */
    public String append(Next next, UUID holdId, String addKey, GrantChain.Answer answer, LocalDateTime at) {
        if (next == null || holdId == null || answer == null || at == null) {
            throw new IllegalArgumentException("An answer joins a checked chain with its hold, answer and time");
        }
        String link = GrantChain.link(crypto, next.keyId(), next.taskId(), next.seq(), holdId, addKey, answer, at,
                next.prev());
        if (rows.writeLink(holdId, next.seq(), answer.name(), at, link) != 1) {
            log.warn("Request {}: hold {} already carries a link or isn't a value to add; its answer doesn't join the "
                    + "chain", next.taskId(), holdId);
            throw new Changed(next.taskId());
        }
        String end = GrantChain.end(crypto, next.keyId(), next.taskId(), next.seq(), link);
        if (rows.moveEnd(next.taskId(), next.seq() - 1, next.seq(), link, end) != 1) {
            log.warn("Request {}: its chain's end moved while it was locked; the answer doesn't join the chain",
                    next.taskId());
            throw new Changed(next.taskId());
        }
        return link;
    }

    /** The key the request was sealed with, for its whole life; null for a request from before keys had ids. */
    private String keyIdOf(UUID taskId) {
        return tasks.keyIdOf(taskId);
    }
}
