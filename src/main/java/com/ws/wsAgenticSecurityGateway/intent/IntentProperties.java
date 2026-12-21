package com.ws.wsAgenticSecurityGateway.intent;

import com.ws.wsAgenticSecurityGateway.intent.capture.IntentCaptureDefaults;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode;
import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

import java.time.Duration;

/**
 * Settings for task-aware authorization (the intent-authZ MVP).
 *
 * <p>Each step runs in one intent state, stamped on it when it starts: Off decides exactly as the gateway did before
 * this feature existed; On reads the person's request and lets the intent rules decide too. The gateway starts in
 * {@link #startingModeValue()}: {@link #startingMode} when it is set, else {@link #enabled}.
 *
 * <p>The timers are the MVP defaults (MVP doc §5). A task's lifetime is fixed when it is created and never extended.
 */
@Component
@ConfigurationProperties(prefix = "ws.gateway.intent")
@Data
public class IntentProperties {

    /**
     * Fallback for the starting state when {@link #startingMode} is blank: true starts in On, false in Off. Until the
     * intent services always load, it also decides with {@link #startingMode} whether the ones that serve people load.
     */
    private boolean enabled = true;

    /**
     * The state a tenant runs in until its own state is stored: "off", "watch" (Watch only) or "on". Blank:
     * {@link #enabled} decides. Once a tenant's state is stored, admins switch it on the dashboard, and this no
     * longer applies to that tenant.
     */
    private String startingMode = "";

    /** How often the stored intent states are read again, in milliseconds. */
    private long modeRefreshMs = 5000;

    /**
     * Whether a tenant with a sign-in but no stored intent state gets one written, in the starting state, by the
     * refresh (only where {@link #backgroundJobs} is on too; never while serving a request). Once written, the stored
     * state is what counts for that tenant, whatever the starting state later becomes.
     */
    private boolean modeSeedWrites = true;

    /**
     * Whether this gateway runs the intent background jobs: the hold and task clean-up sweeps, and marking at startup
     * the approved runs a stop interrupted. Off for a test context that shares a running gateway's database.
     */
    private boolean backgroundJobs = true;

    /**
     * How long a read-only task stays valid after it is created: the gateway's own, which each door's config pack may
     * shorten (build order step 62).
     */
    private Duration readTaskTtl = Duration.ofMinutes(15);

    /**
     * How long a task that may change something or send something stays valid (shorter: the riskier, the shorter): the
     * gateway's own, which each door's config pack may shorten (build order step 62).
     */
    private Duration writeTaskTtl = Duration.ofMinutes(5);

    /** How long a held action waits for a person's approval; a pending approval keeps its task usable until then. */
    private Duration approvalTtl = Duration.ofMinutes(10);

    /**
     * Build order step 71: how long past its card's own expiry the result of an approved call is kept, encrypted, so
     * the person can finish the answer with it ("Finish the answer"). Cards wait {@link #approvalTtl}, outcomes this
     * much more; the request stays usable for finishing until then.
     */
    private Duration resultKeep = Duration.ofMinutes(2);

    /**
     * Build order step 71: the largest approved result kept for finishing the answer, in bytes of its stored form; a
     * larger one shows on the person's card only, and finishing then answers without it.
     */
    private int maxKeptResultBytes = 262144;

    /**
     * The default door (build order step 44): the client id ({@code azp}) of the console whose sign-in may carry the
     * person's words in every tenant, before any admin sets up other doors. Words on a call from an app that isn't a
     * door taking words are "from the wrong place".
     */
    private String frontDoorAzp = "agent-console";

    /**
     * The default door's name (build order step 44): every tenant's door for the app above is shown with this name
     * until an admin renames it. 1 to 60 characters. The deployment settings name it (application.yml); this is the
     * name when they don't.
     */
    private String frontDoorName = "Default door";

    /**
     * Loop: how many times the same agent may try the exact same call in one task. Tries that were refused count;
     * tries waiting for the person don't. The next identical try is a loop, which ends the request.
     */
    private int loopCap = 5;

    /**
     * A request is stopped when this many of its steps were refused, whatever they were. Waits and faults don't count.
     * Must be greater than loop-cap.
     */
    private int refusalCap = 50;

    /**
     * The most values one request may ask the person to add (build order step 69): a read of a value the request
     * doesn't name asks the person, on the request's "Add these?" card, and past this many it is refused. From 1 to 3.
     * The gateway's own, which each door's config pack may lower (build order step 62).
     */
    private int openTargetLimit = 3;

    /**
     * Step allowance: this many steps per value the person named (at least one), up to {@link #maxCalls}; the gateway's
     * own, which each door's config pack may lower (build order step 62). An open
     * or fallback request gets the same as a closed one.
     */
    private int perTargetCalls = 30;

    /** Step allowance ceiling; each door's config pack may lower it (build order step 62). Continue adds another. */
    private int maxCalls = 100;

    /** Hold: at most this many held calls may wait for the person in one task (the "continue?" question is extra). */
    private int maxPendingHoldsPerTask = 3;

    /** Hold: at most this many holds in one task in all, whatever their status (a declined one doesn't free a place). */
    private int maxHoldsPerTask = 20;

    /** Hold: a held call's arguments may be at most this many bytes (canonical JSON); a card must show them all. */
    private int maxHeldArgsBytes = 65536;

    /**
     * Approvals (piece 9): Approve needs a sign-in at most this old (since engine plan step 14, Decline, Continue and
     * Stop need only the person's own sign-in). A refreshed token keeps its sign-in time, so only a new sign-in counts.
     * Between 30 seconds and 15 minutes.
     */
    private Duration approvalLoginMaxAge = Duration.ofMinutes(5);

    /** Capture: the local model that writes the task from the person's words. */
    private Capture capture = new Capture();

    /** Setup: keeping what tool servers and agents declare, with fingerprints and their history. */
    private Setup setup = new Setup();

    /** Labels: each tenant's approved labels, kept in the gateway's database (engine M3). */
    private Labels labels = new Labels();

    /** Settings for the label store ({@code ws.gateway.intent.labels.*}). */
    @Data
    public static class Labels {

        /**
         * Development only: install the finance reference pack's labels for every tenant as drafts, for the tools the
         * gateway has seen under the same server or agent, and approve the drafts written for the exact tool version
         * the gateway sees, recorded as approved by the automatic development setup. A draft for another version is
         * never approved this way. Off by default: where it is off, nothing is installed and a person approves every
         * label.
         */
        private boolean devSeed = false;

        /**
         * Development only, with {@link #devSeed} on (build order step 45): the shipped config pack installed on each
         * tenant's default door, its items approved automatically once the labels they rely on decide, recorded as
         * approved by the automatic development setup. A door that has ever had a pack is left as it is, so a pack an
         * admin removed stays removed. Empty: none is installed.
         */
        private String devSeedPack = "";

        /**
         * How often a tenant's approved labels are read again from the database, so an approval made on another
         * gateway copy applies here too. An approval made on this copy applies at once.
         */
        private long refreshMs = 5000;
    }

    /** Config packs: each door's approved setup (build order step 45). */
    private Packs packs = new Packs();

    /** Settings for the config packs ({@code ws.gateway.intent.packs.*}). */
    @Data
    public static class Packs {

        /**
         * How often the gateway checks whether approved pack items still decide, recording in their history and the
         * audit trail when one stops (a label it relies on stopped deciding as when it was approved) or decides again.
         * Every read of a door's request forms checks this itself; the upkeep keeps the record.
         */
        private long upkeepMs = 10000;
    }

    /** Settings for keeping what servers and agents declare ({@code ws.gateway.intent.setup.*}). */
    @Data
    public static class Setup {

        /**
         * Keep what tool servers and agents declare, with fingerprints and their history. Writes only where
         * {@link IntentProperties#backgroundJobs} is on too, so test boots never write these records.
         */
        private boolean enabled = true;

        /**
         * Days an admin has to review a draft after the gateway writes it, for a server or agent whose queue has no
         * target of its own (build order step 42). Between 1 and 90.
         */
        private int reviewDays = 7;

        /** How often, in milliseconds, labels in preview are checked for their end (build order step 42). */
        private long previewSweepMs = 60_000L;

        /** The local model's suggestions for what drafts leave blank (build order step 42). */
        private Model model = new Model();
    }

    /**
     * Settings for the local model's suggestions ({@code ws.gateway.intent.setup.model.*}): it is asked only about what
     * a draft leaves blank, in the background, with its own budget, and gives way to reading people's requests. What it
     * says is shown as evidence only; it never changes a draft.
     */
    @Data
    public static class Model {

        /** Ask the local model about drafts' blanks. Writes only where setup writes are on. */
        private boolean enabled = true;

        /** How often, in milliseconds, a pass looks for drafts to ask about. */
        private long passMs = 60_000L;

        /** At most this many drafts asked about in one pass. */
        private int perPass = 10;

        /** At most this many questions to the model in any rolling hour. */
        private int perHour = 60;

        /** One question may take at most this long. */
        private Duration timeout = Duration.ofSeconds(30);

        /** Cap on the model's answer length. */
        private int maxOutputTokens = 300;

        /** A draft is asked at most this many times; after that it stays without a suggestion. */
        private int maxTries = 3;

        /** A question waits until no request has been read for this long, in milliseconds. */
        private long quietMs = 1_500L;
    }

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

        /**
         * SHA-256 of the pinned model file, recorded with every task the model writes. Since build order step 76 the
         * gateway measures the file the reader says it loaded against it before every read: another file, or one
         * that can't be checked, is a reading failure (the model isn't asked, and requests fall back to the safe
         * defaults). Approving a different file means pinning its fingerprint here.
         */
        private String modelFileS256 = IntentCaptureDefaults.MODEL_FILE_S256;

        /**
         * Build order step 76: how often a model file that hasn't changed on disk is measured again anyway, in the
         * background (its verdict stands meanwhile). A file that changes (its size, times or identity on disk) is
         * measured again at once, and reads fall back until it is.
         */
        private Duration modelFileRecheck = Duration.ofHours(24);

        /** At most this many named targets per request; each door's config pack may lower it (build order step 62). */
        private int maxTargets = 10;

        /**
         * The gateway's own currency (ISO 4217; build order step 64): what an amount written with a sign or word several
         * currencies share ("$", "dollars", "¥") reads as at a door whose config pack names no currency of that
         * family. An amount whose currency can't be told is not kept. Blank: such amounts are kept only at doors whose
         * config pack names their currency.
         */
        private String baseCurrency = "USD";

        /** The base currency as the reader takes it: null when blank. */
        public String baseCurrencyOrNull() {
            return baseCurrency == null || baseCurrency.isBlank() ? null : baseCurrency.trim();
        }

        /** Cap on the model's answer length. */
        private int maxOutputTokens = 256;

        /**
         * Build order step 77: which request form each door's requests are read with: {@code generated} (the form built
         * from the door's config pack) or {@code legacy} (the hand-written form every door was read with before, kept
         * until the generated forms have passed their gate). Any other value stops the gateway from starting.
         */
        private String form = "generated";

        /** Send one capture in the background at startup, so the first real one isn't slowed by warm-up. */
        private boolean warmUp = true;

        /**
         * At most this many new captures (new messages) per person in any rolling minute, so one person can't keep
         * the single local model busy and push others into the fallback. Zero or less = no limit.
         */
        private int maxNewTasksPerPersonPerMinute = 10;

        /**
         * How often, in milliseconds, a gateway that runs background jobs checks that the reader is up and runs the
         * approved model (build order step 19). The scheduled check reads the same key.
         */
        private long healthCheckMs = 20_000L;

        /** How long one of those checks may take before the reader counts as down. */
        private Duration healthCheckTimeout = Duration.ofSeconds(3);
    }

    /**
     * The state the gateway starts in: {@link #startingMode} when it is set, else On when {@link #enabled} is true and
     * Off when it is false. A starting mode it can't read stops the gateway from starting.
     */
    public IntentMode startingModeValue() {
        if (startingMode != null && !startingMode.isBlank()) {
            return IntentMode.parse(startingMode).orElseThrow(() -> new IllegalStateException(
                    "ws.gateway.intent.starting-mode must be " + IntentMode.choices()));
        }
        return enabled ? IntentMode.ON : IntentMode.OFF;
    }

    /** Which setting gave the starting state, for the startup log: "starting-mode" or "enabled". */
    public String startingModeKey() {
        return startingMode != null && !startingMode.isBlank() ? "starting-mode" : "enabled";
    }
}
