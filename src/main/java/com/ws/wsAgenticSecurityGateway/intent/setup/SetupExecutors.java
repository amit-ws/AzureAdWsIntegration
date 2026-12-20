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

    /** The bean name of the output-shape checker's executor (engine M2, design 5.9). */
    public static final String RESULT_CHECK_EXECUTOR = "resultCheckExecutor";

    /** Tool answers waiting for their shape check at most; past that an answer is skipped, never waited for. */
    static final int RESULT_QUEUE = 500;

    /** The bean name of the label drafter's executor (build order step 36). */
    public static final String LABEL_DRAFT_EXECUTOR = "labelDraftExecutor";

    /** Drafting runs waiting at most: requests are merged, so at most one run waits at a time. */
    static final int DRAFT_QUEUE = 16;

    /** The bean name of the writer of steps worked out for labels in preview (build order step 42). */
    public static final String PREVIEW_STEP_EXECUTOR = "previewStepExecutor";

    /** Preview steps waiting to be written at most; past that a step is counted as unrecorded, never waited for. */
    static final int PREVIEW_QUEUE = 1000;

    /** The bean name of the local model's suggestions for drafts' blanks (build order step 42). */
    public static final String MODEL_SUGGEST_EXECUTOR = "modelSuggestExecutor";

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

    /**
     * The output-shape checker's own thread, never the audit executor's: one worker and a bounded queue that refuses
     * when full, so a burst of answers costs at most skipped counts, never a caller's time.
     */
    @Bean(name = RESULT_CHECK_EXECUTOR)
    public Executor resultCheckExecutor() {
        ThreadPoolTaskExecutor executor = new ThreadPoolTaskExecutor();
        executor.setCorePoolSize(1);
        executor.setMaxPoolSize(1);
        executor.setQueueCapacity(RESULT_QUEUE);
        executor.setThreadNamePrefix("gw-result-check-");
        executor.setWaitForTasksToCompleteOnShutdown(true);
        executor.setAwaitTerminationSeconds(5);
        // the default refusal policy throws, so the checker learns the queue is full
        executor.initialize();
        return executor;
    }

    /**
     * The label drafter's own thread (build order step 36): one worker, so drafts are written one run at a time, off
     * the thread that keeps what servers and agents declare.
     */
    @Bean(name = LABEL_DRAFT_EXECUTOR)
    public Executor labelDraftExecutor() {
        ThreadPoolTaskExecutor executor = new ThreadPoolTaskExecutor();
        executor.setCorePoolSize(1);
        executor.setMaxPoolSize(1);
        executor.setQueueCapacity(DRAFT_QUEUE);
        executor.setThreadNamePrefix("gw-setup-draft-");
        executor.setWaitForTasksToCompleteOnShutdown(true);
        executor.setAwaitTerminationSeconds(10);
        // the default refusal policy throws, so the listener learns the queue is full
        executor.initialize();
        return executor;
    }

    /**
     * The writer of steps worked out for labels in preview (build order step 42): one worker and a bounded queue that
     * refuses when full, so a busy gateway costs at most unrecorded preview steps, never a person's time.
     */
    @Bean(name = PREVIEW_STEP_EXECUTOR)
    public Executor previewStepExecutor() {
        ThreadPoolTaskExecutor executor = new ThreadPoolTaskExecutor();
        executor.setCorePoolSize(1);
        executor.setMaxPoolSize(1);
        executor.setQueueCapacity(PREVIEW_QUEUE);
        executor.setThreadNamePrefix("gw-preview-step-");
        executor.setWaitForTasksToCompleteOnShutdown(true);
        executor.setAwaitTerminationSeconds(5);
        // the default refusal policy throws, so the recorder counts the step as unrecorded
        executor.initialize();
        return executor;
    }

    /**
     * The local model's suggestions for drafts' blanks (build order step 42): one worker, one pass at a time, a
     * pass waiting at most. A pass that can't be queued is simply run by the next one.
     */
    @Bean(name = MODEL_SUGGEST_EXECUTOR)
    public Executor modelSuggestExecutor() {
        ThreadPoolTaskExecutor executor = new ThreadPoolTaskExecutor();
        executor.setCorePoolSize(1);
        executor.setMaxPoolSize(1);
        executor.setQueueCapacity(1);
        executor.setThreadNamePrefix("gw-model-suggest-");
        executor.setWaitForTasksToCompleteOnShutdown(false);
        executor.initialize();
        return executor;
    }
}
