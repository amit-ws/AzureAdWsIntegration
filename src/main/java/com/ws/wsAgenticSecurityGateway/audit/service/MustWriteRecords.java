package com.ws.wsAgenticSecurityGateway.audit.service;

import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionOperations;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Duration;
import java.time.Instant;

/**
 * Writes the records that must be saved before the gateway acts (engine plan, build order step 56): the decision the
 * intent engine made for a step, and a person's approval answer. They are written on the caller's own thread and in
 * one transaction (the caller's, when it has one, so a record and the change it records commit together or not at
 * all), within a time limit ({@code ws.gateway.audit.must-write-timeout}, which the database applies to each statement).
 * When they can't be saved, the loss is counted under its tenant and reason and the caller is told, so it refuses what
 * the record was for: NIST SP 800-53 AU-5's "take this action when an audit write fails". Every other record is still
 * written in the background (AuditAsyncConfig).
 */
@Slf4j
@Component
public class MustWriteRecords {

    private final TransactionOperations transactions;
    private final AuditGapTracker gaps;

    @Autowired
    public MustWriteRecords(PlatformTransactionManager transactionManager, AuditGapTracker gaps,
                            @Value("${ws.gateway.audit.must-write-timeout:5s}") Duration timeout) {
        this(template(transactionManager, timeout), gaps);
    }

    MustWriteRecords(TransactionOperations transactions, AuditGapTracker gaps) {
        this.transactions = transactions != null ? transactions : TransactionOperations.withoutTransaction();
        this.gaps = gaps;
    }

    /** Writes without a transaction of its own (for code built without Spring, such as tests). */
    public static MustWriteRecords direct(AuditGapTracker gaps) {
        return new MustWriteRecords(TransactionOperations.withoutTransaction(), gaps);
    }

    /** The shortest time limit: each statement is given the whole seconds left, so one second would leave none. */
    static final int MIN_SECONDS = 2;

    /**
     * A transaction with the must-write time limit, in whole seconds (at least {@value #MIN_SECONDS}, at most five
     * minutes). Its statements are given the time that is left, so a database that doesn't answer in time fails the
     * write instead of holding the step.
     */
    public static TransactionTemplate template(PlatformTransactionManager transactionManager, Duration timeout) {
        TransactionTemplate t = new TransactionTemplate(transactionManager);
        long seconds = timeout != null ? Math.max(MIN_SECONDS, (timeout.toMillis() + 999) / 1000) : 5L;
        t.setTimeout((int) Math.min(seconds, 300L));
        return t;
    }

    /**
     * Runs {@code saves} (each a save that reaches the database inside the call) in one transaction. When anything in
     * it fails, nothing of it is kept, the loss is counted under {@code tenant} and {@code ifLost}, and
     * {@link RecordNotSavedException} is thrown.
     */
    public void write(String tenant, AuditGapTracker.Reason ifLost, Runnable saves) {
        try {
            transactions.executeWithoutResult(status -> saves.run());
        } catch (RuntimeException e) {
            if (gaps != null) {
                gaps.noteDropped(ifLost, tenant, Instant.now());
            }
            log.error("A record that must be saved before the gateway acts couldn't be saved ({}): {}",
                    e.getClass().getSimpleName(), meaning(ifLost));
            throw new RecordNotSavedException("The record couldn't be saved", e);
        }
    }

    /** What the loss means, for the log line. */
    static String meaning(AuditGapTracker.Reason reason) {
        if (reason == null) {
            return "the record is missing";
        }
        return switch (reason) {
            case STEP_REFUSED -> "the step was refused and nothing was sent";
            case ANSWER_REFUSED -> "the person's answer wasn't used and nothing ran";
            default -> "the record is missing";
        };
    }
}
