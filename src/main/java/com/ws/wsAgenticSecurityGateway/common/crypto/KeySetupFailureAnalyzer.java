package com.ws.wsAgenticSecurityGateway.common.crypto;

import org.springframework.boot.diagnostics.AbstractFailureAnalyzer;
import org.springframework.boot.diagnostics.FailureAnalysis;

/**
 * Shows why the gateway refused to start over its keys, and what to do, as Spring Boot's "APPLICATION FAILED TO
 * START" report instead of a stack trace (registered in META-INF/spring.factories).
 */
public class KeySetupFailureAnalyzer extends AbstractFailureAnalyzer<KeySetupException> {

    @Override
    protected FailureAnalysis analyze(Throwable rootFailure, KeySetupException cause) {
        return new FailureAnalysis(cause.getMessage(), cause.action(), cause);
    }
}
