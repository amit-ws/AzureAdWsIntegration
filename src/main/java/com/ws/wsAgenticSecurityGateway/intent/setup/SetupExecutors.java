package com.ws.wsAgenticSecurityGateway.intent.setup;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.concurrent.ThreadPoolTaskExecutor;

import java.util.concurrent.Executor;

/**
 * The setup writers' own thread, beside the audit executor: one worker, so one owner's listings are kept in the order
 * they arrive, and a bounded queue that refuses when full (a refused listing is healed by the owner's next one; a
 * refused removal is applied by the caller). A bean, so a test can replace it.
 */
@Configuration
public class SetupExecutors {

    /** The bean name of the writer's executor. */
    public static final String CAPABILITY_PIN_EXECUTOR = "capabilityPinExecutor";

    /** Listings waiting to be kept at most. */
    static final int QUEUE = 1000;

    @Bean(name = CAPABILITY_PIN_EXECUTOR)
    public Executor capabilityPinExecutor() {
        ThreadPoolTaskExecutor executor = new ThreadPoolTaskExecutor();
        executor.setCorePoolSize(1);
        executor.setMaxPoolSize(1);
        executor.setQueueCapacity(QUEUE);
        executor.setThreadNamePrefix("gw-setup-pin-");
        executor.setWaitForTasksToCompleteOnShutdown(true);
        executor.setAwaitTerminationSeconds(10);
        // the default refusal policy throws, so the caller learns the queue is full
        executor.initialize();
        return executor;
    }
}
