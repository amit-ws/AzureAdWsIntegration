package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.DeclaredCapability;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.capability.pin.McpDefinitions;
import io.modelcontextprotocol.spec.McpSchema;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;

import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Executor;
import java.util.concurrent.RejectedExecutionException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * How one tool answer is counted against the tool's declared output shape (engine M2, design 5.9): every counter,
 * the queue that never makes a caller wait, the setting that turns it off, and its own short transaction.
 */
class ResultConformanceCheckerTest {

    private static final String TENANT = "shape-tenant";
    private static final String SERVER = "broker";
    private static final Map<String, Object> ECHO = Map.of("type", "object",
            "properties", Map.of("echo", Map.of("type", "string")), "required", List.of("echo"));
    private static final Instant AT = Instant.parse("2026-12-14T09:00:00Z");
    private static final LocalDateTime WHEN = LocalDateTime.ofInstant(AT, ZoneOffset.UTC);

    private final SetupGate gate = mock(SetupGate.class);
    private final IntentCapabilityResultCheckRepository repo = mock(IntentCapabilityResultCheckRepository.class);
    private final PlatformTransactionManager transactions = mock(PlatformTransactionManager.class);
    private Executor executor;
    private ResultConformanceChecker checker;

    @BeforeEach
    void setUp() {
        when(gate.isOpen()).thenReturn(true);
        executor = mock(Executor.class);
        checker = new ResultConformanceChecker(gate, executor, repo, transactions);
    }

    private static McpSchema.Tool tool(String name, Map<String, Object> output) {
        return new McpSchema.Tool(name, null, "Answers with an echo.",
                new McpSchema.JsonSchema("object", Map.of("text", Map.of("type", "string")), List.of("text"), false,
                        null, null), output, null, null);
    }

    private static McpSchema.CallToolResult structured(Map<String, Object> s) {
        return new McpSchema.CallToolResult(List.of(new McpSchema.TextContent("{}")), false, s);
    }

    /** Checks the answer on this thread and returns nothing; the repository records what was counted. */
    private void checkNow(McpSchema.Tool tool, McpSchema.CallToolResult answer) {
        checker.check(TENANT, SERVER, tool, answer, AT);
    }

    private void verifyCounted(McpSchema.Tool tool, long conforming, long missing, long nonconforming, long unchecked,
                               long toolErrors, String reason) {
        DeclaredCapability item = McpDefinitions.tool(SERVER, tool);
        boolean ok = "CONFORMING".equals(reason);
        verify(repo).count(any(UUID.class), eq(TENANT), eq("MCP"), eq(SERVER), eq(item.upstreamKeyS256()),
                eq(item.pin()), eq(conforming), eq(missing), eq(nonconforming), eq(unchecked), eq(toolErrors),
                eq(WHEN), ok ? eq(WHEN) : isNull(), ok ? isNull() : eq(WHEN), eq(reason));
    }

    private IntentCapabilityResultCheckEntity counts(DeclaredCapability item, long conforming, long missing,
                                                    long nonconforming, long unchecked) {
        return IntentCapabilityResultCheckEntity.builder().id(UUID.randomUUID()).wsTenantName(TENANT).protocol("MCP")
                .ownerName(SERVER).upstreamKeyS256(item.upstreamKeyS256()).pin(item.pin())
                .results(conforming + missing + nonconforming + unchecked).conforming(conforming)
                .missingStructured(missing).nonconforming(nonconforming).unchecked(unchecked).lastReason("X").build();
    }

    @Test
    @DisplayName("Build order step 41: the doors are told when a version's answers start, or stop, all matching its "
            + "shape; not again while that stays so, and never for the tool's own errors")
    void tellsTheDoorsWhenMatchingChanges() {
        ListingRefresh refresh = mock(ListingRefresh.class);
        checker.setListingRefresh(refresh);
        McpSchema.Tool t = tool("check_output_conforming", ECHO);
        DeclaredCapability item = McpDefinitions.tool(SERVER, t);
        when(repo.findByWsTenantNameAndProtocolAndOwnerName(TENANT, "MCP", SERVER))
                .thenReturn(List.of(counts(item, 1, 0, 0, 0)));
        checkNow(t, structured(Map.of("echo", "hello")));
        verify(refresh, times(1)).changed(any());
        checkNow(t, structured(Map.of("echo", "again")));
        verify(refresh, times(1)).changed(any());
        checkNow(t, new McpSchema.CallToolResult(List.of(new McpSchema.TextContent("failed")), true, null));
        verify(refresh, times(1)).changed(any());

        checkNow(t, structured(Map.of("echo", 5)));
        verify(refresh, times(2)).changed(any());
        checkNow(t, structured(Map.of("echo", 7)));
        checkNow(t, structured(Map.of("echo", "fine again")));
        verify(refresh, times(2)).changed(any()); // once a version didn't match, it can't be shown: nothing to tell
    }

    @Test
    @DisplayName("Build order step 41: a version whose counts say it doesn't all match isn't told as matching; a "
            + "count that can't be read is read again on the next answer")
    void notMatchingOrUnreadable() {
        ListingRefresh refresh = mock(ListingRefresh.class);
        checker.setListingRefresh(refresh);
        McpSchema.Tool t = tool("check_output_conforming", ECHO);
        DeclaredCapability item = McpDefinitions.tool(SERVER, t);
        when(repo.findByWsTenantNameAndProtocolAndOwnerName(TENANT, "MCP", SERVER))
                .thenThrow(new IllegalStateException("database down"))
                .thenReturn(List.of(counts(item, 2, 1, 0, 0)))
                .thenReturn(List.of(counts(item, 3, 0, 0, 0)));
        checkNow(t, structured(Map.of("echo", "a")));
        checkNow(t, structured(Map.of("echo", "b")));
        verify(refresh, never()).changed(any());
        checkNow(t, structured(Map.of("echo", "c")));
        verify(refresh, never()).changed(any()); // decided not matching on the second read: stays so
        verify(repo, times(2)).findByWsTenantNameAndProtocolAndOwnerName(TENANT, "MCP", SERVER);
    }

    @Test
    @DisplayName("build order step 96: the verdict on one answer, from the tool's stored shape: only an answer that "
            + "doesn't match, or leaves out the structured part, is withheld; a tool's own error, a shape the gateway "
            + "can't check and an oversized part pass; no shape, no verdict")
    void verdictFromTheStoredShape() {
        String echo = "{\"type\":\"object\",\"properties\":{\"echo\":{\"type\":\"string\"}},"
                + "\"required\":[\"echo\"]}";
        assertThat(checker.verdict(echo, false, Map.of("echo", "hi")))
                .isEqualTo(ResultConformanceChecker.Outcome.CONFORMING);
        assertThat(checker.verdict(echo, false, Map.of("echo", 5)))
                .isEqualTo(ResultConformanceChecker.Outcome.NOT_CONFORMING);
        assertThat(checker.verdict(echo, false, null)).isEqualTo(ResultConformanceChecker.Outcome.NO_STRUCTURED_RESULT);
        assertThat(checker.verdict(echo, true, Map.of("echo", 5)))
                .isEqualTo(ResultConformanceChecker.Outcome.TOOL_ERROR);
        assertThat(checker.verdict(echo, false, Map.of("echo", "x".repeat(ResultConformanceChecker.MAX_RESULT_BYTES))))
                .isEqualTo(ResultConformanceChecker.Outcome.RESULT_TOO_LARGE);
        assertThat(checker.verdict("{\"type\":\"object\",\"properties\":{\"echo\":{\"type\":\"string\","
                + "\"pattern\":\"^a+$\"}}}", false, Map.of("echo", 5)))
                .isEqualTo(ResultConformanceChecker.Outcome.SCHEMA_NOT_CHECKABLE);
        assertThat(checker.verdict("{not json", false, Map.of("echo", 5)))
                .isEqualTo(ResultConformanceChecker.Outcome.SCHEMA_NOT_CHECKABLE);
        assertThat(checker.verdict("{not json", true, Map.of())).isEqualTo(ResultConformanceChecker.Outcome.TOOL_ERROR);
        assertThat(checker.verdict(null, false, null)).isNull();
        assertThat(checker.verdict("  ", false, Map.of("echo", 5))).isNull();

        assertThat(java.util.Arrays.stream(ResultConformanceChecker.Outcome.values())
                .filter(ResultConformanceChecker.Outcome::withheld))
                .containsExactlyInAnyOrder(ResultConformanceChecker.Outcome.NOT_CONFORMING,
                        ResultConformanceChecker.Outcome.NO_STRUCTURED_RESULT);
    }

    @Test
    @DisplayName("a structured answer that matches: counted as matching")
    void conforming() {
        McpSchema.Tool t = tool("check_output_conforming", ECHO);
        checkNow(t, structured(Map.of("echo", "hello")));
        verifyCounted(t, 1, 0, 0, 0, 0, "CONFORMING");
    }

    @Test
    @DisplayName("a structured answer that doesn't match: counted as not matching")
    void nonconforming() {
        McpSchema.Tool t = tool("check_output_wrong", ECHO);
        checkNow(t, structured(Map.of("echo", 5)));
        verifyCounted(t, 0, 0, 1, 0, 0, "NOT_CONFORMING");
    }

    @Test
    @DisplayName("no structured part: counted as missing it")
    void missing() {
        McpSchema.Tool t = tool("check_output_missing", ECHO);
        checkNow(t, new McpSchema.CallToolResult(List.of(new McpSchema.TextContent("{\"echo\":\"x\"}")), false));
        verifyCounted(t, 0, 1, 0, 0, 0, "NO_STRUCTURED_RESULT");
    }

    @Test
    @DisplayName("the tool's own error: counted as a tool error, never checked against the shape")
    void toolError() {
        McpSchema.Tool t = tool("check_output_conforming", ECHO);
        checkNow(t, new McpSchema.CallToolResult(List.of(new McpSchema.TextContent("failed")), true,
                Map.of("echo", 5)));
        verifyCounted(t, 0, 0, 0, 0, 1, "TOOL_ERROR");
    }

    @Test
    @DisplayName("a structured part over 1 MiB: not checked")
    void tooLarge() {
        McpSchema.Tool t = tool("big", ECHO);
        checkNow(t, structured(Map.of("echo", "x".repeat(ResultConformanceChecker.MAX_RESULT_BYTES))));
        verifyCounted(t, 0, 0, 0, 1, 0, "RESULT_TOO_LARGE");
        assertThat(ResultConformanceChecker.fits(Map.of("echo", "x".repeat(1000)))).isTrue();
    }

    @Test
    @DisplayName("a shape the guard refuses: not checked")
    void guarded() {
        McpSchema.Tool t = tool("patterned", Map.of("type", "object",
                "properties", Map.of("echo", Map.of("type", "string", "pattern", "^(a+)+$"))));
        checkNow(t, structured(Map.of("echo", "aaaa")));
        verifyCounted(t, 0, 0, 0, 1, 0, "SCHEMA_NOT_CHECKABLE");
    }

    @Test
    @DisplayName("a shape the library can't use: not checked, now and on later answers")
    void unusable() {
        Map<String, Object> broken = Map.of("type", "object",
                "properties", Map.of("echo", Map.of("$ref", "#/$defs/missing")));
        McpSchema.Tool t = tool("broken", broken);
        assertThat(checker.outcome(broken, structured(Map.of("echo", "x"))))
                .isEqualTo(ResultConformanceChecker.Outcome.SCHEMA_NOT_CHECKABLE);
        assertThat(checker.outcome(broken, structured(Map.of("echo", "x"))))
                .isEqualTo(ResultConformanceChecker.Outcome.SCHEMA_NOT_CHECKABLE);
        checkNow(t, structured(Map.of("echo", "x")));
        verifyCounted(t, 0, 0, 0, 1, 0, "SCHEMA_NOT_CHECKABLE");
    }

    @Test
    @DisplayName("an answer is queued, never checked on the caller's thread")
    void queued() {
        checker.toolAnswered(TENANT, SERVER, tool("a", ECHO), structured(Map.of("echo", "x")));
        verify(executor).execute(any(Runnable.class));
        verifyNoInteractions(repo);
    }

    @Test
    @DisplayName("nothing is queued for a tool with no declared shape, an unknown tool, or a blank tenant")
    void notQueued() {
        checker.toolAnswered(TENANT, SERVER, tool("a", null), structured(Map.of("echo", "x")));
        checker.toolAnswered(TENANT, SERVER, null, structured(Map.of("echo", "x")));
        checker.toolAnswered(" ", SERVER, tool("a", ECHO), structured(Map.of("echo", "x")));
        checker.toolAnswered(TENANT, null, tool("a", ECHO), structured(Map.of("echo", "x")));
        checker.toolAnswered(TENANT, SERVER, tool("a", ECHO), null);
        verifyNoInteractions(executor, repo);
    }

    @Test
    @DisplayName("with the setup records off, nothing is ever queued")
    void gateOff() {
        when(gate.isOpen()).thenReturn(false);
        checker.toolAnswered(TENANT, SERVER, tool("a", ECHO), structured(Map.of("echo", "x")));
        verify(executor, never()).execute(any());
        verifyNoInteractions(repo);
    }

    @Test
    @DisplayName("a full queue skips the answer; the caller never waits or fails")
    void fullQueue() {
        doThrow(new RejectedExecutionException("full")).when(executor).execute(any());
        assertThatCode(() -> {
            for (int i = 0; i < 3; i++) {
                checker.toolAnswered(TENANT, SERVER, tool("a", ECHO), structured(Map.of("echo", "x")));
            }
        }).doesNotThrowAnyException();
        verifyNoInteractions(repo);
    }

    @Test
    @DisplayName("never throws: not on a failing executor, not on a failing write, not on a tool with no record")
    void neverThrows() {
        doThrow(new IllegalStateException("down")).when(executor).execute(any());
        assertThatCode(() -> checker.toolAnswered(TENANT, SERVER, tool("a", ECHO), structured(Map.of("echo", "x"))))
                .doesNotThrowAnyException();

        when(repo.count(any(), anyString(), anyString(), anyString(), anyString(), anyString(), anyLong(), anyLong(),
                anyLong(), anyLong(), anyLong(), any(), any(), any(), anyString()))
                .thenThrow(new IllegalStateException("database down"));
        assertThatCode(() -> checkNow(tool("a", ECHO), structured(Map.of("echo", "x"))))
                .doesNotThrowAnyException();

        McpSchema.Tool noName = new McpSchema.Tool(null, null, null, null, ECHO, null, null);
        assertThatCode(() -> checkNow(noName, structured(Map.of("echo", "x")))).doesNotThrowAnyException();
    }

    @Test
    @DisplayName("each count is written in its own new transaction of at most 5 seconds")
    void ownTransaction() {
        assertThat(checker.transaction().getPropagationBehavior())
                .isEqualTo(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        assertThat(checker.transaction().getTimeout()).isEqualTo(ResultConformanceChecker.TIMEOUT_SECONDS).isEqualTo(5);
    }

    @Test
    @DisplayName("a new version of the tool is counted under its own pin")
    void perVersion() {
        McpSchema.Tool v1 = tool("a", ECHO);
        McpSchema.Tool v2 = new McpSchema.Tool("a", null, "Answers with an echo, now in capitals.", v1.inputSchema(),
                ECHO, null, null);
        checkNow(v1, structured(Map.of("echo", "x")));
        checkNow(v2, structured(Map.of("echo", "x")));
        verifyCounted(v1, 1, 0, 0, 0, 0, "CONFORMING");
        verifyCounted(v2, 1, 0, 0, 0, 0, "CONFORMING");
        assertThat(McpDefinitions.tool(SERVER, v1).pin()).isNotEqualTo(McpDefinitions.tool(SERVER, v2).pin());
        assertThat(McpDefinitions.tool(SERVER, v1).upstreamKeyS256())
                .isEqualTo(McpDefinitions.tool(SERVER, v2).upstreamKeyS256());
    }
}
