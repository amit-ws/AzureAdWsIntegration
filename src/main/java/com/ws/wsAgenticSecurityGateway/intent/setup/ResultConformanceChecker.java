package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.DeclaredCapability;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.capability.pin.McpDefinitions;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.service.ToolResultObserver;
import io.modelcontextprotocol.spec.JsonSchemaValidator;
import io.modelcontextprotocol.spec.McpSchema;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.stereotype.Component;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

import java.io.IOException;
import java.io.OutputStream;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executor;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Counts how each tool's answers compare with the output shape the tool declares (engine M2, design 5.9; engine plan
 * build order step 32). Recorded only: nothing is refused because of it (enforcing comes in M17). It hears every answer
 * the gateway receives, governed, approved and direct, and only queues it on its own worker; on that worker:
 * <ol>
 *   <li>a tool that declares no output shape gets no row;</li>
 *   <li>an answer the tool flagged as its error is counted as a tool error, not checked (the shape applies to
 *       successful answers);</li>
 *   <li>an answer with no structured part is counted as missing it;</li>
 *   <li>a structured part over 1 MiB is not checked ({@code RESULT_TOO_LARGE});</li>
 *   <li>a shape the {@link SchemaGuard} refuses, or one the library couldn't read before, is not checked
 *       ({@code SCHEMA_NOT_CHECKABLE});</li>
 *   <li>otherwise the library's check decides: matching or not matching.</li>
 * </ol>
 * Counts are kept per tool version (its pin), each answer in one additive write of its own transaction. Nothing from
 * an answer or from the library's message is stored or logged. Runs only while the setup records are kept.
 */
@Component
@Slf4j
public class ResultConformanceChecker implements ToolResultObserver {

    /** The largest structured part checked, in bytes of its JSON. */
    static final int MAX_RESULT_BYTES = 1024 * 1024;

    /** Each write's time limit. */
    static final int TIMEOUT_SECONDS = 5;

    /** At most one warning a minute about skipped answers or failed writes. */
    private static final long WARN_EVERY_MS = 60_000;

    private static final ObjectMapper JSON = new ObjectMapper();

    /** One answer's outcome, as kept in last_reason. */
    public enum Outcome {
        CONFORMING, NO_STRUCTURED_RESULT, NOT_CONFORMING, TOOL_ERROR, SCHEMA_NOT_CHECKABLE, RESULT_TOO_LARGE;

        boolean problem() {
            return this != CONFORMING;
        }

        /**
         * Build order step 96: whether On withholds an answer with this outcome. Only an answer the gateway checked and
         * found not matching, or one that left out the structured part its tool declares (the MCP specification: a tool
         * that declares an output shape must answer with structured content that matches it). A tool's own error
         * passes as it came, and an answer the gateway can't check passes not checked.
         */
        public boolean withheld() {
            return this == NOT_CONFORMING || this == NO_STRUCTURED_RESULT;
        }
    }

    private final SetupGate gate;
    private final Executor executor;
    private final IntentCapabilityResultCheckRepository checks;
    private final TransactionTemplate tx;
    private final PinScopedSchemaValidator validator = new PinScopedSchemaValidator();

    /** Digests of shapes the library couldn't read: not tried again until the gateway restarts. */
    private final Set<String> unreadable = ConcurrentHashMap.newKeySet();

    private final AtomicInteger skipped = new AtomicInteger();
    private final AtomicLong lastSkipWarn = new AtomicLong();
    private final AtomicLong lastFailWarn = new AtomicLong();

    public ResultConformanceChecker(SetupGate gate,
                                    @Qualifier(SetupExecutors.RESULT_CHECK_EXECUTOR) Executor executor,
                                    IntentCapabilityResultCheckRepository checks,
                                    PlatformTransactionManager transactions) {
        this.gate = gate;
        this.executor = executor;
        this.checks = checks;
        this.tx = new TransactionTemplate(transactions);
        this.tx.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        this.tx.setTimeout(TIMEOUT_SECONDS);
    }

    /** The transaction each count is written in (its own, 5 seconds); for tests. */
    TransactionTemplate transaction() {
        return tx;
    }

    /** Queues the answer when its tool declares an output shape. Never throws and never waits. */
    @Override
    public void toolAnswered(String tenant, String serverName, McpSchema.Tool tool, McpSchema.CallToolResult answer) {
        try {
            if (!gate.isOpen() || tool == null || tool.outputSchema() == null || answer == null
                    || blank(tenant) || blank(serverName)) {
                return;
            }
            Instant at = Instant.now();
            executor.execute(() -> check(tenant, serverName, tool, answer, at));
        } catch (RejectedExecutionException full) {
            int n = skipped.incrementAndGet();
            if (due(lastSkipWarn)) {
                skipped.set(0);
                log.warn("{} tool answer(s) were not checked against their declared output shape: the queue is "
                        + "full. Answers were returned as usual.", n);
            }
        } catch (Exception e) {
            warnFailure("A tool answer couldn't be queued for its shape check", e);
        }
    }

    /** Checks and counts one answer. Never throws. */
    void check(String tenant, String serverName, McpSchema.Tool tool, McpSchema.CallToolResult answer, Instant at) {
        DeclaredCapability item;
        try {
            item = McpDefinitions.tool(serverName, tool);
        } catch (RuntimeException e) {
            log.debug("Tool '{}' on '{}' has no record to count its answers against", tool.name(), serverName);
            return;
        }
        try {
            Outcome outcome = outcome(tool.outputSchema(), answer);
            LocalDateTime when = LocalDateTime.ofInstant(at, ZoneOffset.UTC);
            tx.executeWithoutResult(status -> checks.count(UUID.randomUUID(), tenant, "MCP", serverName,
                    item.upstreamKeyS256(), item.pin(), one(outcome == Outcome.CONFORMING),
                    one(outcome == Outcome.NO_STRUCTURED_RESULT), one(outcome == Outcome.NOT_CONFORMING),
                    one(outcome == Outcome.SCHEMA_NOT_CHECKABLE || outcome == Outcome.RESULT_TOO_LARGE),
                    one(outcome == Outcome.TOOL_ERROR), when, outcome == Outcome.CONFORMING ? when : null,
                    outcome.problem() ? when : null, outcome.name()));
            log.debug("Tool '{}' on '{}': answer {}", tool.name(), serverName, outcome);
            noteShape(tenant, serverName, item, outcome);
        } catch (Exception e) {
            warnFailure("The shape check of an answer from '" + serverName + "' couldn't be kept", e);
        }
    }

    /**
     * Whether each version's answers all matched its shape so far, as last seen here (build order step 41): a version
     * starts or stops being one whose output shape agents may be shown. False stays false (counts only grow).
     */
    private final Map<String, Boolean> allMatched = new ConcurrentHashMap<>();

    /** Tells the doors when a version starts or stops matching its shape; none in tests that build the checker. */
    private volatile ListingRefresh listingRefresh;

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setListingRefresh(ListingRefresh listingRefresh) {
        this.listingRefresh = listingRefresh;
    }

    /** Tells the doors when this answer made its version start or stop matching its shape. Never throws. */
    void noteShape(String tenant, String owner, DeclaredCapability item, Outcome outcome) {
        ListingRefresh r = listingRefresh;
        if (r == null || outcome == Outcome.TOOL_ERROR) {
            return;
        }
        String key = tenant + "|" + owner + "|" + item.upstreamKeyS256() + "|" + item.pin();
        try {
            if (outcome.problem()) {
                if (!Boolean.FALSE.equals(allMatched.put(key, false))) {
                    r.changed("a tool's answers stopped matching its output shape");
                }
                return;
            }
            if (allMatched.containsKey(key)) {
                return; // already matching, or a problem seen before: that stays
            }
            boolean now = false;
            for (IntentCapabilityResultCheckEntity row : checks.findByWsTenantNameAndProtocolAndOwnerName(tenant,
                    "MCP", owner)) {
                if (item.upstreamKeyS256().equals(row.getUpstreamKeyS256()) && item.pin().equals(row.getPin())) {
                    now = row.allMatched();
                }
            }
            allMatched.put(key, now);
            if (now) {
                r.changed("a tool's answers match its output shape");
            }
        } catch (RuntimeException e) {
            allMatched.remove(key); // read again on the next answer
        }
    }

    /** What one answer was, against the shape. */
    Outcome outcome(Map<String, Object> schema, McpSchema.CallToolResult answer) {
        return judge(schema, Boolean.TRUE.equals(answer.isError()), answer.structuredContent());
    }

    /**
     * Build order step 96 (M17 enforces what M2 counts): one answer against the output shape its tool declares, as the
     * gateway's record of the tool keeps it, decided on the caller's thread before the agent sees the answer. Null when
     * the tool declares no shape. A shape whose text can't be read counts as one the gateway can't check. Never throws.
     *
     * @param schemaJson the declared output shape, as JSON text
     * @param toolError  whether the tool flagged the answer as its own error
     * @param structured the answer's structured part, or null when it has none
     */
    public Outcome verdict(String schemaJson, boolean toolError, Map<String, Object> structured) {
        if (schemaJson == null || schemaJson.isBlank()) {
            return null;
        }
        Map<String, Object> schema;
        try {
            schema = JSON.readValue(schemaJson, SHAPE);
        } catch (IOException | RuntimeException e) {
            return toolError ? Outcome.TOOL_ERROR : Outcome.SCHEMA_NOT_CHECKABLE;
        }
        try {
            return schema == null ? Outcome.SCHEMA_NOT_CHECKABLE : judge(schema, toolError, structured);
        } catch (RuntimeException e) {
            return Outcome.SCHEMA_NOT_CHECKABLE; // the library failed on it: passes not checked, as M2 counts it
        }
    }

    private static final com.fasterxml.jackson.core.type.TypeReference<Map<String, Object>> SHAPE =
            new com.fasterxml.jackson.core.type.TypeReference<>() {
            };

    /** One answer against a shape, as {@link #outcome} reads an MCP answer. */
    Outcome judge(Map<String, Object> schema, boolean toolError, Map<String, Object> structured) {
        if (toolError) {
            return Outcome.TOOL_ERROR;
        }
        if (structured == null) {
            return Outcome.NO_STRUCTURED_RESULT;
        }
        if (!fits(structured)) {
            return Outcome.RESULT_TOO_LARGE;
        }
        String digest;
        try {
            if (SchemaGuard.refusal(JSON.valueToTree(schema)) != null) {
                return Outcome.SCHEMA_NOT_CHECKABLE;
            }
            digest = PinScopedSchemaValidator.digest(schema);
        } catch (RuntimeException e) {
            return Outcome.SCHEMA_NOT_CHECKABLE;
        }
        if (unreadable.contains(digest)) {
            return Outcome.SCHEMA_NOT_CHECKABLE;
        }
        JsonSchemaValidator.ValidationResponse r = validator.check(schema, structured);
        if (r.valid()) {
            return Outcome.CONFORMING;
        }
        String message = r.errorMessage();
        if (message != null && message.startsWith(PinScopedSchemaValidator.NOT_MATCHING)) {
            return Outcome.NOT_CONFORMING;
        }
        unreadable.add(digest); // the library couldn't read the shape: don't try it again this run
        return Outcome.SCHEMA_NOT_CHECKABLE;
    }

    /** True when the structured part's JSON is at most {@value #MAX_RESULT_BYTES} bytes; stops counting past it. */
    static boolean fits(Map<String, Object> structured) {
        CountingStream counter = new CountingStream();
        try {
            JSON.writeValue(counter, structured);
            return true;
        } catch (IOException e) {
            return false; // over the limit, or not writable as JSON at all
        }
    }

    private static long one(boolean yes) {
        return yes ? 1 : 0;
    }

    private static boolean blank(String s) {
        return s == null || s.isBlank();
    }

    private static boolean due(AtomicLong last) {
        long now = System.currentTimeMillis();
        long before = last.get();
        return now - before >= WARN_EVERY_MS && last.compareAndSet(before, now);
    }

    private void warnFailure(String what, Exception e) {
        if (due(lastFailWarn)) {
            log.warn("{} ({}); answers are returned as usual", what, e.getClass().getSimpleName());
        } else {
            log.debug("{} ({})", what, e.getClass().getSimpleName());
        }
    }

    /** Counts bytes and refuses past the limit, so a huge answer is never held twice. */
    private static final class CountingStream extends OutputStream {
        private long count;

        @Override
        public void write(int b) throws IOException {
            add(1);
        }

        @Override
        public void write(byte[] b, int off, int len) throws IOException {
            add(len);
        }

        private void add(long n) throws IOException {
            count += n;
            if (count > MAX_RESULT_BYTES) {
                throw new IOException("over the limit");
            }
        }
    }
}
