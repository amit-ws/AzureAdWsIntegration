package com.ws.wsAgenticSecurityGateway.audit.service;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.AbstractPlatformTransactionManager;
import org.springframework.transaction.support.DefaultTransactionStatus;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Build order step 56: the records that must be saved before the gateway acts are written in one transaction with a
 * time limit. When they can't be, nothing of them is kept, the loss is counted, and the caller is told so it can refuse
 * what the record was for (NIST SP 800-53 AU-5).
 */
class MustWriteRecordsTest {

    private static final String SECRET = "password=hunter2 at db-host";

    /** A transaction manager that only notes what happened. */
    static final class NotingTransactions extends AbstractPlatformTransactionManager {
        final List<String> events = new ArrayList<>();
        int timeout;

        @Override
        protected Object doGetTransaction() {
            return new Object();
        }

        @Override
        protected void doBegin(Object transaction, TransactionDefinition definition) {
            timeout = definition.getTimeout();
            events.add("begin");
        }

        @Override
        protected void doCommit(DefaultTransactionStatus status) {
            events.add("commit");
        }

        @Override
        protected void doRollback(DefaultTransactionStatus status) {
            events.add("rollback");
        }
    }

    private final AuditGapTracker gaps = new AuditGapTracker();
    private ListAppender<ILoggingEvent> logs;

    @BeforeEach
    void setUp() {
        logs = new ListAppender<>();
        logs.start();
        ((Logger) LoggerFactory.getLogger(MustWriteRecords.class)).addAppender(logs);
    }

    @AfterEach
    void tearDown() {
        ((Logger) LoggerFactory.getLogger(MustWriteRecords.class)).detachAppender(logs);
    }

    @Test
    @DisplayName("saves that go in: one transaction, committed; nothing counted")
    void saved() {
        NotingTransactions tm = new NotingTransactions();
        MustWriteRecords writer = new MustWriteRecords(tm, gaps, Duration.ofSeconds(5));
        List<String> saved = new ArrayList<>();
        writer.write("acme", AuditGapTracker.Reason.STEP_REFUSED, () -> {
            saved.add("ledger");
            saved.add("timeline");
        });
        assertThat(saved).containsExactly("ledger", "timeline");
        assertThat(tm.events).containsExactly("begin", "commit");
        assertThat(tm.timeout).isEqualTo(5);
        assertThat(gaps.total()).isZero();
    }

    @Test
    @DisplayName("saves that fail: rolled back, counted under the tenant and reason, the caller told; the log says what "
            + "it means and never the failure's own text")
    void notSaved() {
        NotingTransactions tm = new NotingTransactions();
        MustWriteRecords writer = new MustWriteRecords(tm, gaps, Duration.ofSeconds(5));
        assertThatThrownBy(() -> writer.write("acme", AuditGapTracker.Reason.ANSWER_REFUSED, () -> {
            throw new IllegalStateException(SECRET);
        })).isInstanceOf(RecordNotSavedException.class).hasMessageNotContaining("hunter2")
                .hasCauseInstanceOf(IllegalStateException.class);
        assertThat(tm.events).containsExactly("begin", "rollback");
        assertThat(gaps.countsBetween("acme", Instant.now().minusSeconds(120), Instant.now().plusSeconds(60)))
                .singleElement().satisfies(c -> {
                    assertThat(c.reason()).isEqualTo(AuditGapTracker.Reason.ANSWER_REFUSED);
                    assertThat(c.count()).isEqualTo(1);
                });
        assertThat(logs.list).anySatisfy(e -> assertThat(e.getFormattedMessage())
                .contains("the person's answer wasn't used and nothing ran"));
        assertThat(logs.list).noneMatch(e -> e.getFormattedMessage().contains("hunter2"));
    }

    @Test
    @DisplayName("the time limit is whole seconds, at least two (each statement gets the whole seconds left) and at "
            + "most five minutes; five by default")
    void timeLimit() {
        NotingTransactions tm = new NotingTransactions();
        assertThat(MustWriteRecords.template(tm, Duration.ofMillis(2500)).getTimeout()).isEqualTo(3);
        assertThat(MustWriteRecords.template(tm, Duration.ofSeconds(1)).getTimeout()).isEqualTo(2);
        assertThat(MustWriteRecords.template(tm, Duration.ofMillis(10)).getTimeout()).isEqualTo(2);
        assertThat(MustWriteRecords.template(tm, Duration.ZERO).getTimeout()).isEqualTo(2);
        assertThat(MustWriteRecords.template(tm, Duration.ofHours(2)).getTimeout()).isEqualTo(300);
        assertThat(MustWriteRecords.template(tm, null).getTimeout()).isEqualTo(5);
    }

    @Test
    @DisplayName("each reason's meaning, for the log")
    void meanings() {
        assertThat(MustWriteRecords.meaning(AuditGapTracker.Reason.STEP_REFUSED))
                .isEqualTo("the step was refused and nothing was sent");
        assertThat(MustWriteRecords.meaning(AuditGapTracker.Reason.SAVE_FAILED)).isEqualTo("the record is missing");
        assertThat(MustWriteRecords.meaning(null)).isEqualTo("the record is missing");
    }
}
