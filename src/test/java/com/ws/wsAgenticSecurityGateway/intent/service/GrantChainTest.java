package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.common.crypto.SecretCryptoService;
import com.ws.wsAgenticSecurityGateway.common.crypto.TestCrypto;
import com.ws.wsAgenticSecurityGateway.intent.entity.IntentHoldEntity;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Build order step 70: a request's chain of the person's answers about values to add. Without the request's key,
 * nobody can add, remove, change, reorder or move an answer and still have the chain check out.
 */
class GrantChainTest {

    private static final String TENANT = "tenant-grants";
    private static final LocalDateTime AT = LocalDateTime.of(2026, 12, 21, 9, 30, 0);

    private final Map<UUID, IntentHoldEntity> holds = new LinkedHashMap<>();
    private SecretCryptoService crypto;
    private String keyId;
    private UUID taskId;
    private InMemoryGrantRows grantRows;
    private GrantChainStore chains;

    @BeforeEach
    void setUp() {
        crypto = TestCrypto.crypto();
        keyId = crypto.activeKeyId(TENANT);
        taskId = UUID.randomUUID();
        grantRows = new InMemoryGrantRows(holds, crypto, t -> keyId);
        chains = grantRows.store();
    }

    private IntentHoldEntity hold(String value, String status) {
        IntentHoldEntity h = new IntentHoldEntity();
        h.setId(UUID.randomUUID());
        h.setTaskId(taskId);
        h.setKind("ADD");
        h.setAddKey("add:" + value);
        h.setStatus(status);
        h.setCreatedAt(AT.minusMinutes(10).plusSeconds(holds.size()));
        holds.put(h.getId(), h);
        return h;
    }

    /** The person answers: the hold's status moves and the answer joins the chain, as one answer transaction does. */
    private IntentHoldEntity answer(IntentHoldEntity h, GrantChain.Answer a, int minute) {
        GrantChainStore.Next next = chains.lockNext(taskId);
        assertThat(next).isNotNull();
        h.setStatus(a == GrantChain.Answer.ADDED ? "APPROVED" : "REJECTED");
        chains.append(next, h.getId(), h.getAddKey(), a, AT.plusMinutes(minute));
        return h;
    }

    private GrantChain.Check check() {
        GrantRows.Snapshot s = grantRows.read(taskId).orElseThrow();
        return GrantChain.check(crypto, keyId, taskId, s.end(), s.rows());
    }

    private void expectChanged(GrantChain.Problem problem) {
        GrantChain.Check c = check();
        assertThat(c.state()).isEqualTo(GrantChain.State.CHANGED);
        assertThat(c.problem()).isEqualTo(problem);
        assertThat(c.answers()).isEmpty();
        assertThat(chains.lockNext(taskId)).as("nothing joins a chain that doesn't check out").isNull();
    }

    private IntentHoldEntity[] threeAnswers() {
        IntentHoldEntity msft = answer(hold("MSFT", "PENDING"), GrantChain.Answer.ADDED, 1);
        IntentHoldEntity nvda = answer(hold("NVDA", "PENDING"), GrantChain.Answer.NOT_ADDED, 2);
        IntentHoldEntity aapl = answer(hold("AAPL", "PENDING"), GrantChain.Answer.ADDED, 3);
        return new IntentHoldEntity[]{msft, nvda, aapl};
    }

    @Test
    @DisplayName("a new request's chain checks out with no answers; a value still waiting isn't in it")
    void empty() {
        hold("MSFT", "PENDING");
        GrantChain.Check c = check();
        assertThat(c.intact()).isTrue();
        assertThat(c.count()).isZero();
        assertThat(c.answers()).isEmpty();
        assertThat(chains.lockNext(taskId)).isEqualTo(new GrantChainStore.Next(taskId, keyId, 1, null));
    }

    @Test
    @DisplayName("each answer joins in the order given, kept with its hold, and the end follows the last one")
    void answersInOrder() {
        IntentHoldEntity[] h = threeAnswers();
        GrantChain.Check c = check();
        assertThat(c.intact()).isTrue();
        assertThat(c.answers()).containsExactly(Map.entry(h[0].getId(), GrantChain.Answer.ADDED),
                Map.entry(h[1].getId(), GrantChain.Answer.NOT_ADDED), Map.entry(h[2].getId(), GrantChain.Answer.ADDED));
        assertThat(c.count(GrantChain.Answer.ADDED)).isEqualTo(2);
        assertThat(c.count(GrantChain.Answer.NOT_ADDED)).isEqualTo(1);
        assertThat(h).extracting(IntentHoldEntity::getGrantSeq).containsExactly(1, 2, 3);
        assertThat(grantRows.ends.get(taskId).count()).isEqualTo(3);
        assertThat(grantRows.ends.get(taskId).last()).isEqualTo(h[2].getGrantLink());
        assertThat(c.last()).isEqualTo(h[2].getGrantLink());
        assertThat(c.at()).as("build order step 115: and when each was given").containsExactly(
                Map.entry(h[0].getId(), h[0].getGrantAt()), Map.entry(h[1].getId(), h[1].getGrantAt()),
                Map.entry(h[2].getId(), h[2].getGrantAt()));
        h[2].setGrantAt(h[2].getGrantAt().plusMinutes(5));
        assertThat(check().at()).as("a time changed in the tables: the chain doesn't check out").isEmpty();
    }

    @Test
    @DisplayName("a value added and then run (running, done, failed, outcome unknown) still agrees with its answer")
    void addedThenRun() {
        IntentHoldEntity h = answer(hold("MSFT", "PENDING"), GrantChain.Answer.ADDED, 1);
        for (String later : List.of("EXECUTING", "DONE", "FAILED", "OUTCOME_UNKNOWN")) {
            h.setStatus(later);
            assertThat(check().intact()).as(later).isTrue();
        }
    }

    @Test
    @DisplayName("a value left out set to added in the database: the answer no longer agrees")
    void declinedSetToAdded() {
        threeAnswers()[1].setStatus("APPROVED");
        expectChanged(GrantChain.Problem.ANSWER_CHANGED);
    }

    @Test
    @DisplayName("an added value set back to waiting in the database: the answer no longer agrees")
    void addedSetBackToWaiting() {
        threeAnswers()[0].setStatus("PENDING");
        expectChanged(GrantChain.Problem.ANSWER_CHANGED);
    }

    @Test
    @DisplayName("an answer's link changed with its status (the answer turned around): the link no longer matches")
    void answerTurnedAround() {
        IntentHoldEntity nvda = threeAnswers()[1];
        nvda.setStatus("APPROVED");
        nvda.setGrantAnswer("ADDED");
        expectChanged(GrantChain.Problem.LINK_CHANGED);
    }

    @Test
    @DisplayName("an answer's time, value or place changed: the link no longer matches")
    void linkFieldsChanged() {
        IntentHoldEntity[] h = threeAnswers();
        h[0].setGrantAt(AT.plusMinutes(30));
        expectChanged(GrantChain.Problem.LINK_CHANGED);
        h[0].setGrantAt(AT.plusMinutes(1));
        assertThat(check().intact()).isTrue();
        h[0].setAddKey("add:TSLA");
        expectChanged(GrantChain.Problem.LINK_CHANGED);
        h[0].setAddKey("add:MSFT");
        h[0].setGrantSeq(2);
        h[1].setGrantSeq(1);
        expectChanged(GrantChain.Problem.LINK_CHANGED);
    }

    @Test
    @DisplayName("an answer moved onto another value's hold: the link names its own hold")
    void linkMovedToAnotherHold() {
        IntentHoldEntity msft = answer(hold("MSFT", "PENDING"), GrantChain.Answer.ADDED, 1);
        IntentHoldEntity tsla = hold("TSLA", "PENDING");
        tsla.setStatus("APPROVED");
        tsla.setGrantSeq(msft.getGrantSeq());
        tsla.setGrantAnswer(msft.getGrantAnswer());
        tsla.setGrantAt(msft.getGrantAt());
        tsla.setGrantLink(msft.getGrantLink());
        holds.remove(msft.getId());
        expectChanged(GrantChain.Problem.LINK_CHANGED);
    }

    @Test
    @DisplayName("an answer's place number changed: the chain has a gap")
    void placeChanged() {
        threeAnswers()[2].setGrantSeq(5);
        expectChanged(GrantChain.Problem.MISSING);
    }

    @Test
    @DisplayName("a chain forked by putting back an earlier copy of an answer over a later one: every link checks, but "
            + "the end names the other one")
    void forked() {
        answer(hold("MSFT", "PENDING"), GrantChain.Answer.ADDED, 1);
        answer(hold("NVDA", "PENDING"), GrantChain.Answer.NOT_ADDED, 2);
        GrantChain.End afterTwo = grantRows.ends.get(taskId);
        IntentHoldEntity aapl = answer(hold("AAPL", "PENDING"), GrantChain.Answer.ADDED, 3);
        Integer seq = aapl.getGrantSeq();
        String answer = aapl.getGrantAnswer();
        LocalDateTime at = aapl.getGrantAt();
        String link = aapl.getGrantLink();
        // The added value taken back with the end of before it (the honest limit: this alone checks out) ...
        unlink(aapl);
        grantRows.ends.put(taskId, afterTwo);
        assertThat(check().intact()).isTrue();
        // ... another answer given in its place, then the first copy put back over it.
        IntentHoldEntity tsla = answer(hold("TSLA", "PENDING"), GrantChain.Answer.NOT_ADDED, 4);
        unlink(tsla);
        aapl.setStatus("APPROVED");
        aapl.setGrantSeq(seq);
        aapl.setGrantAnswer(answer);
        aapl.setGrantAt(at);
        aapl.setGrantLink(link);
        expectChanged(GrantChain.Problem.END_CHANGED);
    }

    private static void unlink(IntentHoldEntity h) {
        h.setStatus("PENDING");
        h.setGrantSeq(null);
        h.setGrantAnswer(null);
        h.setGrantAt(null);
        h.setGrantLink(null);
    }

    @Test
    @DisplayName("an answer's row removed, so the value would be offered again: links are missing")
    void answerRemoved() {
        holds.remove(threeAnswers()[1].getId());
        expectChanged(GrantChain.Problem.MISSING);
    }

    @Test
    @DisplayName("the newest answer's row removed: the end still counts it")
    void newestAnswerRemoved() {
        holds.remove(threeAnswers()[2].getId());
        expectChanged(GrantChain.Problem.MISSING);
    }

    @Test
    @DisplayName("an answer's link taken off its row: the answer isn't in the chain")
    void linkTakenOff() {
        IntentHoldEntity nvda = threeAnswers()[1];
        nvda.setGrantSeq(null);
        nvda.setGrantAnswer(null);
        nvda.setGrantAt(null);
        nvda.setGrantLink(null);
        expectChanged(GrantChain.Problem.UNCHAINED_ANSWER);
    }

    @Test
    @DisplayName("a value set to added in the database with no link at all: an answer that isn't in the chain")
    void addedWithoutAnswer() {
        threeAnswers();
        hold("TSLA", "APPROVED");
        expectChanged(GrantChain.Problem.UNCHAINED_ANSWER);
    }

    @Test
    @DisplayName("the end's count or last link changed, or taken away: the end doesn't match its check")
    void endChanged() {
        threeAnswers();
        GrantChain.End end = grantRows.ends.get(taskId);
        grantRows.ends.put(taskId, new GrantChain.End(2, end.last(), end.seal()));
        expectChanged(GrantChain.Problem.END_CHANGED);
        grantRows.ends.put(taskId, new GrantChain.End(3, "x".repeat(43), end.seal()));
        expectChanged(GrantChain.Problem.END_CHANGED);
        grantRows.ends.put(taskId, new GrantChain.End(3, end.last(), "y".repeat(43)));
        expectChanged(GrantChain.Problem.END_CHANGED);
        grantRows.takeEnd(taskId);
        expectChanged(GrantChain.Problem.NO_END);
        grantRows.ends.put(taskId, end);
        assertThat(check().intact()).isTrue();
    }

    @Test
    @DisplayName("the end of an earlier moment with its last answer removed: the remaining links don't end there")
    void endRolledBack() {
        answer(hold("MSFT", "PENDING"), GrantChain.Answer.ADDED, 1);
        GrantChain.End afterOne = grantRows.ends.get(taskId);
        IntentHoldEntity nvda = answer(hold("NVDA", "PENDING"), GrantChain.Answer.NOT_ADDED, 2);
        answer(hold("AAPL", "PENDING"), GrantChain.Answer.ADDED, 3);
        holds.remove(nvda.getId());
        grantRows.ends.put(taskId, afterOne);
        expectChanged(GrantChain.Problem.MISSING);
    }

    @Test
    @DisplayName("a chain moved to another request: neither its links nor its end check out there")
    void movedToAnotherRequest() {
        IntentHoldEntity[] h = threeAnswers();
        GrantChain.End end = grantRows.ends.get(taskId);
        UUID other = UUID.randomUUID();
        List<GrantChain.Row> rows = new ArrayList<>();
        for (IntentHoldEntity e : h) {
            rows.add(new GrantChain.Row(e.getId(), e.getAddKey(), e.getStatus(), e.getGrantSeq(), e.getGrantAnswer(),
                    e.getGrantAt(), e.getGrantLink()));
        }
        assertThat(GrantChain.check(crypto, keyId, other, end, rows).problem())
                .isEqualTo(GrantChain.Problem.END_CHANGED);
        assertThat(GrantChain.check(crypto, keyId, other, new GrantChain.End(3, end.last(),
                GrantChain.end(crypto, keyId, other, 3, end.last())), rows).problem())
                .isEqualTo(GrantChain.Problem.LINK_CHANGED);
    }

    @Test
    @DisplayName("a key the gateway doesn't have: can't be checked, and nothing joins it")
    void keyUnavailable() {
        threeAnswers();
        GrantRows.Snapshot s = grantRows.read(taskId).orElseThrow();
        GrantChain.Check c = GrantChain.check(crypto, "no-such-key", taskId, s.end(), s.rows());
        assertThat(c.state()).isEqualTo(GrantChain.State.KEY_UNAVAILABLE);
        assertThat(c.intact()).isFalse();
        assertThat(c.answers()).isEmpty();
    }

    @Test
    @DisplayName("another key's chain: nothing checks out with this request's key")
    void anotherKey() {
        threeAnswers();
        GrantRows.Snapshot s = grantRows.read(taskId).orElseThrow();
        String otherKey = crypto.activeKeyId("another-tenant");
        assertThat(GrantChain.check(crypto, otherKey, taskId, s.end(), s.rows()).problem())
                .isEqualTo(GrantChain.Problem.END_CHANGED);
    }

    @Test
    @DisplayName("an answer joins only a checked place: a link already written, or an end that moved, undoes it")
    void appendOnlyOnce() {
        IntentHoldEntity msft = hold("MSFT", "PENDING");
        GrantChainStore.Next next = chains.lockNext(taskId);
        msft.setStatus("APPROVED");
        chains.append(next, msft.getId(), msft.getAddKey(), GrantChain.Answer.ADDED, AT);
        assertThatThrownBy(() -> chains.append(next, msft.getId(), msft.getAddKey(), GrantChain.Answer.ADDED, AT))
                .as("the hold already carries a link").isInstanceOf(GrantChainStore.Changed.class);
        IntentHoldEntity nvda = hold("NVDA", "PENDING");
        nvda.setStatus("REJECTED");
        assertThatThrownBy(() -> chains.append(next, nvda.getId(), nvda.getAddKey(), GrantChain.Answer.NOT_ADDED, AT))
                .as("the end moved since this place was checked").isInstanceOf(GrantChainStore.Changed.class);
        assertThatThrownBy(() -> chains.append(null, nvda.getId(), nvda.getAddKey(), GrantChain.Answer.NOT_ADDED, AT))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    @DisplayName("a request that isn't there, or no request at all: changed, and nothing joins it")
    void noRequest() {
        assertThat(chains.check(null).problem()).isEqualTo(GrantChain.Problem.NO_END);
        assertThat(chains.lockNext(null)).isNull();
        GrantChainStore none = new GrantChainStore(new GrantRows() {
            @Override
            public java.util.Optional<Snapshot> read(UUID id) {
                return java.util.Optional.empty();
            }

            @Override
            public java.util.Optional<Snapshot> readLocked(UUID id) {
                return java.util.Optional.empty();
            }

            @Override
            public int writeLink(UUID holdId, int seq, String answer, LocalDateTime at, String link) {
                return 0;
            }

            @Override
            public int moveEnd(UUID id, int from, int count, String last, String seal) {
                return 0;
            }
        }, crypto, t -> keyId);
        assertThat(none.check(taskId).problem()).isEqualTo(GrantChain.Problem.NO_END);
        assertThat(none.lockNext(taskId)).isNull();
    }
}
