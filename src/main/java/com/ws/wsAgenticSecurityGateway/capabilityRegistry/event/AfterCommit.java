package com.ws.wsAgenticSecurityGateway.capabilityRegistry.event;

import lombok.extern.slf4j.Slf4j;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;

/**
 * Publishes an event once the current transaction has committed, or at once when there is none. A listener that fails
 * is logged as one warning and never rethrown: the change it reacts to was already made, so the admin who made it gets
 * a success, and the next event of the same kind brings the listener up to date. Spring runs after-commit callbacks with
 * no error handler of its own, so without this catch a listener's failure would reach the caller after the commit.
 */
@Slf4j
public final class AfterCommit {

    private AfterCommit() {
    }

    public static void publish(ApplicationEventPublisher publisher, Object event) {
        if (TransactionSynchronizationManager.isSynchronizationActive()) {
            TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
                @Override
                public void afterCommit() {
                    publishNow(publisher, event);
                }
            });
        } else {
            publishNow(publisher, event);
        }
    }

    private static void publishNow(ApplicationEventPublisher publisher, Object event) {
        try {
            publisher.publishEvent(event);
        } catch (RuntimeException e) {
            log.warn("A listener of {} failed after the change was saved: {}", event.getClass().getSimpleName(),
                    e.getMessage());
        }
    }
}
