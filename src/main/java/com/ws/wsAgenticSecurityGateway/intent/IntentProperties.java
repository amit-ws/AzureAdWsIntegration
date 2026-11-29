package com.ws.wsAgenticSecurityGateway.intent;

import com.ws.wsAgenticSecurityGateway.intent.capture.IntentCaptureDefaults;
import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

import java.time.Duration;

/**
 * Settings for task-aware authorization (the intent-authZ MVP).
 *
 * <p>{@link #enabled} is the one on/off switch. Off (the default) means the gateway decides exactly as it did
 * before this feature existed: nothing intent-related is loaded or checked. Every intent component reads this
 * switch first and does nothing while it is off.
 *
 * <p>The timers are the MVP defaults (MVP doc §5). A task's lifetime is fixed when it is created and never extended.
 */
@Component
@ConfigurationProperties(prefix = "ws.gateway.intent")
@Data
public class IntentProperties {

    /** Master switch. Off by default. */
    private boolean enabled = false;

    /** How long a read-only task stays valid after it is created. */
    private Duration readTaskTtl = Duration.ofMinutes(15);

    /** How long a task that may change something or send something stays valid (shorter: the riskier, the shorter). */
    private Duration writeTaskTtl = Duration.ofMinutes(5);

    /** How long a held action waits for a person's approval; a pending approval keeps its task usable until then. */
    private Duration approvalTtl = Duration.ofMinutes(10);

    /**
     * The front door: the client id ({@code azp}) of the console whose sign-in may carry the person's words. Words
     * on any other call are "from the wrong place".
     */
    private String frontDoorAzp = "agent-console";

    /**
     * Loop: how many times the same agent may send the exact same call in one task. The next identical call is a loop
     * (the only rule that ends a request).
     */
    private int loopCap = 5;

    /** Open task (the person named no company): at most this many different companies may be looked up. */
    private int openTargetLimit = 10;

    /** Step allowance: this many steps per company the person named (at least one), up to {@link #maxCalls}. */
    private int perTargetCalls = 30;

    /** Step allowance ceiling; an open or fallback task gets this allowance. Continue adds another allowance. */
    private int maxCalls = 100;

    /** Hold: at most this many held calls may wait for the person in one task (the "continue?" question is extra). */
    private int maxPendingHoldsPerTask = 3;

    /** Hold: at most this many holds in one task in all, whatever their status (a declined one doesn't free a place). */
    private int maxHoldsPerTask = 20;

    /** Hold: a held call's arguments may be at most this many bytes (canonical JSON); a card must show them all. */
    private int maxHeldArgsBytes = 65536;

    /**
     * Approvals (piece 9): every answer (Approve, Decline, Continue, Stop) needs a sign-in at most this old. A refreshed
     * token keeps its sign-in time, so only a new sign-in counts. Between 30 seconds and 15 minutes.
     */
    private Duration approvalLoginMaxAge = Duration.ofMinutes(5);

    /** Capture: the local model that writes the task from the person's words. */
    private Capture capture = new Capture();

    /** Settings for capture ({@code ws.gateway.intent.capture.*}). */
    @Data
    public static class Capture {

        /** The local model server's address (llama-server, OpenAI-compatible). */
        private String url = IntentCaptureDefaults.URL;

        /** The whole capture call must finish within this, or the fallback applies. */
        private Duration timeout = Duration.ofSeconds(4);

        /** How long to wait to connect to the model server (never longer than {@link #timeout}). */
        private Duration connectTimeout = Duration.ofSeconds(1);

        /** The model id the server was started with. */
        private String modelId = IntentCaptureDefaults.MODEL_ID;

        /** SHA-256 of the pinned model file, recorded with every task the model writes. */
        private String modelFileS256 = IntentCaptureDefaults.MODEL_FILE_S256;

        /** At most this many named targets per request. */
        private int maxTargets = 10;

        /** Cap on the model's answer length. */
        private int maxOutputTokens = 256;

        /** The shape a target value must have (checked in code). */
        private String targetPattern = IntentCaptureDefaults.TARGET_PATTERN;

        /** Send one capture in the background at startup, so the first real one isn't slowed by warm-up. */
        private boolean warmUp = true;

        /**
         * At most this many new captures (new messages) per person in any rolling minute, so one person can't keep
         * the single local model busy and push others into the fallback. Zero or less = no limit.
         */
        private int maxNewTasksPerPersonPerMinute = 10;
    }
}
