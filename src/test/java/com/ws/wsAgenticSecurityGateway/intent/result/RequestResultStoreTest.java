package com.ws.wsAgenticSecurityGateway.intent.result;

import com.ws.wsAgenticSecurityGateway.common.crypto.SecretCryptoService;
import com.ws.wsAgenticSecurityGateway.common.crypto.TestCrypto;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.service.HoldKeys;
import com.ws.wsAgenticSecurityGateway.intent.service.TestHoldKeys;
import io.modelcontextprotocol.spec.McpSchema;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Build order step 71: the results of approved calls, kept so the person can finish the answer. Kept encrypted and
 * bound to their hold, request, outcome and keep time; handed over once, only while kept; anything changed outside the
 * gateway is never used.
 */
class RequestResultStoreTest {

    private static final String TENANT = "amitdev.local";
    private static final Instant EXP = Instant.parse("2026-12-21T10:10:00Z"); // the card's own expiry
    private static final Instant RAN = Instant.parse("2026-12-21T10:07:00Z"); // approved at minute 7

    private final Map<UUID, IntentRequestResultEntity> rows = new LinkedHashMap<>();
    private final IntentRequestResultRepository repository = mock(IntentRequestResultRepository.class);
    private final SecretCryptoService crypto = TestCrypto.crypto();
    private final HoldKeys keys = TestHoldKeys.of(crypto, TENANT);
    private final IntentProperties properties = new IntentProperties();
    private RequestResultStore store;

    private final UUID hold = UUID.randomUUID();
    private final UUID task = UUID.randomUUID();
    private final UUID run = UUID.randomUUID();

    @BeforeEach
    void setUp() {
        when(repository.insertIfAbsent(any(), any(), any(), any(), any(), any(), any(), any(), any()))
                .thenAnswer(i -> {
                    UUID id = i.getArgument(0);
                    if (rows.containsKey(id)) {
                        return 0;
                    }
                    rows.put(id, IntentRequestResultEntity.builder().id(id).wsTenantName(i.getArgument(1))
                            .taskId(i.getArgument(2)).outcome(i.getArgument(3)).resultEnc(i.getArgument(4))
                            .resultMac(i.getArgument(5)).keyId(i.getArgument(6)).storedAt(i.getArgument(7))
                            .keepUntil(i.getArgument(8)).build());
                    return 1;
                });
        when(repository.findById(any())).thenAnswer(i -> Optional.ofNullable(rows.get((UUID) i.getArgument(0))));
        when(repository.findByTaskIdAndWsTenantName(any(), any())).thenAnswer(i -> {
            List<IntentRequestResultEntity> out = new ArrayList<>();
            for (IntentRequestResultEntity r : rows.values()) {
                if (r.getTaskId().equals(i.getArgument(0)) && r.getWsTenantName().equals(i.getArgument(1))) {
                    out.add(r);
                }
            }
            return out;
        });
        when(repository.markServed(any(), any(), any(), any())).thenAnswer(i -> {
            IntentRequestResultEntity r = rows.get((UUID) i.getArgument(0));
            LocalDateTime at = i.getArgument(3);
            if (r == null || !r.getWsTenantName().equals(i.getArgument(1)) || r.getServedAt() != null
                    || !r.getKeepUntil().isAfter(at)) {
                return 0;
            }
            r.setServedAt(at);
            r.setServedRunId(i.getArgument(2));
            return 1;
        });
        store = new RequestResultStore(repository, crypto, keys, properties);
    }

    private static List<McpSchema.Content> answer(String text) {
        return List.of(new McpSchema.TextContent(text));
    }

    private boolean keep(UUID holdId, Object content, boolean toolError, Map<String, Object> structured) {
        return store.keep(holdId, task, TENANT, RequestResultStore.DONE, EXP, content, toolError, structured, RAN);
    }

    @Test
    @DisplayName("build order step 98: a held answer is kept but neither counted nor handed out; released, it becomes "
            + "the request's finished answer, served once; it can't be released twice, by another tenant, for another "
            + "request, after its time, or once changed outside the gateway")
    void heldThenReleased() {
        when(repository.release(any(), any(), any(), any())).thenAnswer(i -> {
            IntentRequestResultEntity r = rows.get((UUID) i.getArgument(0));
            LocalDateTime at = i.getArgument(3);
            if (r == null || !r.getWsTenantName().equals(i.getArgument(1)) || !RequestResultStore.HELD.equals(
                    r.getOutcome()) || r.getServedAt() != null || !r.getKeepUntil().isAfter(at)) {
                return 0;
            }
            r.setOutcome(RequestResultStore.DONE);
            r.setResultMac(i.getArgument(2));
            return 1;
        });
        Map<String, Object> structured = Map.of("holding", Map.of("symbol", "GM", "owner", "someone@example.com"));
        assertThat(store.keep(hold, task, TENANT, RequestResultStore.HELD, EXP, answer("GM: 40 shares"), false,
                structured, RAN)).isTrue();
        assertThat(store.window(task, TENANT, RAN.plusSeconds(10))).as("not the request's to finish with").isEmpty();
        assertThat(store.serveOnce(hold, task, TENANT, run, RAN.plusSeconds(10))).as("not handed out").isEmpty();

        assertThat(store.release(hold, task, "another-tenant", RAN.plusSeconds(20))).isFalse();
        assertThat(store.release(hold, UUID.randomUUID(), TENANT, RAN.plusSeconds(20))).isFalse();
        assertThat(store.release(hold, task, TENANT, EXP.plus(Duration.ofMinutes(3)))).as("time up").isFalse();
        assertThat(store.release(hold, task, TENANT, RAN.plusSeconds(20))).isTrue();
        assertThat(rows.get(hold).getOutcome()).isEqualTo(RequestResultStore.DONE);
        assertThat(store.release(hold, task, TENANT, RAN.plusSeconds(21))).as("only once").isFalse();

        assertThat(store.window(task, TENANT, RAN.plusSeconds(30)).get().kept()).isEqualTo(1);
        Optional<RequestResultStore.Served> served = store.serveOnce(hold, task, TENANT, run, RAN.plusSeconds(30));
        assertThat(served).isPresent();
        assertThat(served.get().outcome()).isEqualTo(RequestResultStore.DONE);
        assertThat(served.get().answer().toolResult().structuredContent()).isEqualTo(structured);

        UUID edited = UUID.randomUUID();
        assertThat(store.keep(edited, task, TENANT, RequestResultStore.HELD, EXP, answer("F: 2 shares"), false,
                Map.of(), RAN)).isTrue();
        rows.get(edited).setResultEnc(rows.get(hold).getResultEnc());
        assertThat(store.release(edited, task, TENANT, RAN.plusSeconds(40))).as("changed outside").isFalse();
        assertThat(rows.get(edited).getOutcome()).isEqualTo(RequestResultStore.HELD);
    }

    @Test
    @DisplayName("an approved call's whole answer is kept until its card's expiry plus two minutes, then handed to the "
            + "agent finishing the answer exactly as it came, and only once")
    void keptThenServedOnce() {
        Map<String, Object> structured = Map.of("orderId", "ord-1", "filled", 10);
        assertThat(keep(hold, answer("Order placed: 10 shares"), false, structured)).isTrue();

        Optional<RequestResultStore.Window> window = store.window(task, TENANT, RAN.plusSeconds(60));
        assertThat(window).isPresent();
        assertThat(window.get().until()).isEqualTo(EXP.plus(Duration.ofMinutes(2)));
        assertThat(window.get().kept()).isEqualTo(1);
        assertThat(window.get().served()).isZero();
        assertThat(window.get().unused()).as("when it was kept").isEqualTo(Map.of(hold, RAN));

        Optional<RequestResultStore.Served> served = store.serveOnce(hold, task, TENANT, run, RAN.plusSeconds(60));
        assertThat(served).isPresent();
        assertThat(served.get().outcome()).isEqualTo(RequestResultStore.DONE);
        McpSchema.CallToolResult back = served.get().answer().toolResult();
        assertThat(back.content()).hasSize(1);
        assertThat(((McpSchema.TextContent) back.content().get(0)).text()).isEqualTo("Order placed: 10 shares");
        assertThat(back.structuredContent()).isEqualTo(structured);
        assertThat(back.isError()).isFalse();
        assertThat(rows.get(hold).getServedRunId()).isEqualTo(run);

        assertThat(store.serveOnce(hold, task, TENANT, run, RAN.plusSeconds(61))).as("only once").isEmpty();
        assertThat(store.window(task, TENANT, RAN.plusSeconds(62)).get().served()).isEqualTo(1);
        assertThat(store.window(task, TENANT, RAN.plusSeconds(62)).get().unused()).as("used").isEmpty();
    }

    @Test
    @DisplayName("the stored answer is encrypted: none of its words are in the row")
    void storedEncrypted() {
        keep(hold, answer("Order placed: 10 shares of TSLA"), false, Map.of("symbol", "TSLA"));
        IntentRequestResultEntity row = rows.get(hold);
        assertThat(crypto.isEncryptedValue(row.getResultEnc())).isTrue();
        assertThat(row.getResultEnc()).doesNotContain("TSLA").doesNotContain("Order placed");
        assertThat(row.getKeyId()).isEqualTo(SecretCryptoService.keyIdOf(row.getResultEnc()));
    }

    @Test
    @DisplayName("the tool's own failure is kept and handed back as one")
    void toolFailureKept() {
        store.keep(hold, task, TENANT, RequestResultStore.FAILED, EXP, answer("Market closed"), true, null, RAN);
        Optional<RequestResultStore.Served> served = store.serveOnce(hold, task, TENANT, run, RAN.plusSeconds(5));
        assertThat(served).isPresent();
        assertThat(served.get().outcome()).isEqualTo(RequestResultStore.FAILED);
        assertThat(served.get().answer().toolError()).isTrue();
        assertThat(served.get().answer().toolResult().isError()).isTrue();
    }

    @Test
    @DisplayName("nothing is kept past its time: after the card's expiry plus two minutes there is no window and "
            + "nothing to hand over")
    void notPastItsTime() {
        keep(hold, answer("ok"), false, null);
        Instant end = EXP.plus(Duration.ofMinutes(2));
        assertThat(store.window(task, TENANT, end.minusSeconds(1))).isPresent();
        assertThat(store.window(task, TENANT, end)).isEmpty();
        assertThat(store.serveOnce(hold, task, TENANT, run, end)).isEmpty();
        assertThat(rows.get(hold).getServedAt()).isNull();
    }

    @Test
    @DisplayName("an answer is not kept when the card's time is already up, when it isn't a tool's answer, when it is "
            + "larger than allowed, or for an outcome other than ran or failed")
    void notKept() {
        assertThat(store.keep(hold, task, TENANT, RequestResultStore.DONE, EXP, answer("late"), false, null,
                EXP.plus(Duration.ofMinutes(2)))).isFalse();
        assertThat(keep(hold, "not blocks", false, null)).isFalse();
        assertThat(keep(hold, List.of("not a content block"), false, null)).isFalse();
        assertThat(store.keep(hold, task, TENANT, "OUTCOME_UNKNOWN", EXP, answer("maybe"), false, null, RAN))
                .isFalse();
        properties.setMaxKeptResultBytes(64);
        assertThat(keep(hold, answer("x".repeat(200)), false, null)).isFalse();
        assertThat(rows).isEmpty();
        verify(repository, never()).insertIfAbsent(any(), any(), any(), any(), any(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("Build order step 88: an approved prompt's or resource read's answer is kept and handed back as its "
            + "own kind of answer; one that isn't its kind's answer isn't kept")
    void promptsAndReadsKept() {
        McpSchema.GetPromptResult prompt = new McpSchema.GetPromptResult("Brief for BA117", List.of(
                new McpSchema.PromptMessage(McpSchema.Role.USER, new McpSchema.TextContent("Summarise BA117"))));
        assertThat(store.keep(hold, task, TENANT, RequestResultStore.DONE, EXP, KeptAnswer.PROMPT, prompt, false,
                null, RAN)).isTrue();
        KeptAnswer back = store.serveOnce(hold, task, TENANT, run, RAN.plusSeconds(5)).orElseThrow().answer();
        assertThat(back.kind()).isEqualTo(KeptAnswer.PROMPT);
        assertThat(back.prompt().description()).isEqualTo("Brief for BA117");
        assertThat(((McpSchema.TextContent) back.prompt().messages().get(0).content()).text())
                .isEqualTo("Summarise BA117");

        UUID read = UUID.randomUUID();
        List<McpSchema.ResourceContents> contents = List.of(new McpSchema.TextResourceContents(
                "flights://BA117/status", "application/json", "{\"status\":\"on time\"}"));
        assertThat(store.keep(read, task, TENANT, RequestResultStore.DONE, EXP, KeptAnswer.RESOURCE, contents, false,
                null, RAN)).isTrue();
        KeptAnswer readBack = store.serveOnce(read, task, TENANT, run, RAN.plusSeconds(5)).orElseThrow().answer();
        assertThat(readBack.kind()).isEqualTo(KeptAnswer.RESOURCE);
        assertThat(readBack.contents()).hasSize(1);
        assertThat(((McpSchema.TextResourceContents) readBack.contents().get(0)).text())
                .isEqualTo("{\"status\":\"on time\"}");
        assertThat(rows.get(read).getResultEnc()).doesNotContain("on time");

        int kept = rows.size();
        assertThat(store.keep(UUID.randomUUID(), task, TENANT, RequestResultStore.DONE, EXP, KeptAnswer.PROMPT,
                answer("blocks, not a prompt"), false, null, RAN)).isFalse();
        assertThat(store.keep(UUID.randomUUID(), task, TENANT, RequestResultStore.DONE, EXP, KeptAnswer.RESOURCE,
                answer("blocks, not contents"), false, null, RAN)).isFalse();
        assertThat(store.keep(UUID.randomUUID(), task, TENANT, RequestResultStore.DONE, EXP, KeptAnswer.TOOL, prompt,
                false, null, RAN)).isFalse();
        assertThat(store.keep(UUID.randomUUID(), task, TENANT, RequestResultStore.DONE, EXP, "SKILL",
                answer("blocks, not another agent's reply"), false, null, RAN)).isFalse();
        assertThat(rows).hasSize(kept);
    }

    @Test
    @DisplayName("Build order step 88: a tool's answer is stored exactly as before; a prompt's or read's names its kind, "
            + "and a stored form that doesn't fit its kind isn't read")
    void storedFormByKind() {
        assertThat(new KeptAnswer(answer("one"), false, null).toJson()).startsWith("{\"v\":1,\"content\":[")
                .doesNotContain("kind\":\"");
        KeptAnswer prompt = KeptAnswer.ofPrompt(new McpSchema.GetPromptResult(null, List.of()));
        assertThat(prompt.toJson()).startsWith("{\"v\":2,\"kind\":\"PROMPT\"");
        assertThat(KeptAnswer.fromJson(prompt.toJson()).kind()).isEqualTo(KeptAnswer.PROMPT);
        KeptAnswer read = KeptAnswer.ofResource(List.of(new McpSchema.BlobResourceContents("file://a", "image/png",
                "AAAA")));
        assertThat(((McpSchema.BlobResourceContents) KeptAnswer.fromJson(read.toJson()).contents().get(0)).blob())
                .isEqualTo("AAAA");
        assertThat(read.toString()).isEqualTo("KeptAnswer[resource, 1 item(s)]");
        for (String bad : List.of("{\"v\":2,\"kind\":\"PROMPT\"}", "{\"v\":2,\"kind\":\"RESOURCE\",\"contents\":{}}",
                "{\"v\":2,\"kind\":\"TOOL\",\"content\":[],\"isError\":false}",
                "{\"v\":2,\"kind\":\"PROMPT\",\"prompt\":{\"description\":\"no messages\"}}")) {
            org.assertj.core.api.Assertions.assertThatThrownBy(() -> KeptAnswer.fromJson(bad)).as(bad)
                    .isInstanceOf(IllegalArgumentException.class);
        }
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> new KeptAnswer(KeptAnswer.PROMPT, null, false, null,
                null, null, null)).isInstanceOf(IllegalArgumentException.class);
    }

    private static com.fasterxml.jackson.databind.JsonNode reply(String text) {
        com.fasterxml.jackson.databind.node.ObjectNode task = new com.fasterxml.jackson.databind.ObjectMapper()
                .createObjectNode();
        task.put("kind", "task").put("id", "t-1").putObject("status").put("state", "completed");
        task.putArray("artifacts").addObject().putArray("parts").addObject().put("kind", "text").put("text", text);
        return task;
    }

    @Test
    @DisplayName("Build order step 89: the other agent's reply to work handed to it is kept whole, encrypted, and handed "
            + "back once as a handover's answer; anything but a reply object isn't kept")
    void handoverRepliesKept() {
        assertThat(store.keep(hold, task, TENANT, RequestResultStore.DONE, EXP, KeptAnswer.SKILL,
                reply("Refund RF-1 accepted"), false, null, RAN)).isTrue();
        assertThat(rows.get(hold).getResultEnc()).doesNotContain("RF-1");
        KeptAnswer back = store.serveOnce(hold, task, TENANT, run, RAN.plusSeconds(5)).orElseThrow().answer();
        assertThat(back.kind()).isEqualTo(KeptAnswer.SKILL);
        assertThat(back.reply()).isEqualTo(reply("Refund RF-1 accepted"));
        assertThat(store.serveOnce(hold, task, TENANT, run, RAN.plusSeconds(6))).as("once").isEmpty();

        ((com.fasterxml.jackson.databind.node.ObjectNode) back.reply()).put("id", "changed");
        assertThat(back.reply().path("id").asText()).as("the kept reply never changes").isEqualTo("t-1");

        int kept = rows.size();
        for (Object notAReply : List.of(new com.fasterxml.jackson.databind.ObjectMapper().createArrayNode(),
                com.fasterxml.jackson.databind.node.TextNode.valueOf("text"), "text")) {
            assertThat(store.keep(UUID.randomUUID(), task, TENANT, RequestResultStore.DONE, EXP, KeptAnswer.SKILL,
                    notAReply, false, null, RAN)).as(String.valueOf(notAReply)).isFalse();
        }
        assertThat(store.keep(UUID.randomUUID(), task, TENANT, RequestResultStore.DONE, EXP, KeptAnswer.TOOL,
                reply("a reply, not blocks"), false, null, RAN)).isFalse();
        assertThat(rows).hasSize(kept);
    }

    @Test
    @DisplayName("Build order step 89: a reply's stored form names its kind and reads back exactly; one without a reply "
            + "object isn't read, and a kept reply never shows in logs")
    void storedReplyForm() {
        KeptAnswer a = KeptAnswer.ofSkill(reply("secret refund details"));
        assertThat(a.toJson()).startsWith("{\"v\":2,\"kind\":\"SKILL\"");
        assertThat(KeptAnswer.fromJson(a.toJson()).reply()).isEqualTo(reply("secret refund details"));
        assertThat(a.toString()).isEqualTo("KeptAnswer[reply]");
        for (String bad : List.of("{\"v\":2,\"kind\":\"SKILL\"}", "{\"v\":2,\"kind\":\"SKILL\",\"reply\":[]}",
                "{\"v\":2,\"kind\":\"SKILL\",\"reply\":\"text\"}", "{\"v\":1,\"kind\":\"SKILL\",\"reply\":{}}")) {
            org.assertj.core.api.Assertions.assertThatThrownBy(() -> KeptAnswer.fromJson(bad)).as(bad)
                    .isInstanceOf(IllegalArgumentException.class);
        }
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> KeptAnswer.ofSkill(null))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    @DisplayName("a hold's result is kept once: a second keep doesn't replace it")
    void keptOnce() {
        assertThat(keep(hold, answer("first"), false, null)).isTrue();
        assertThat(keep(hold, answer("second"), false, null)).isFalse();
        Optional<RequestResultStore.Served> served = store.serveOnce(hold, task, TENANT, run, RAN);
        assertThat(((McpSchema.TextContent) served.get().answer().content().get(0)).text()).isEqualTo("first");
    }

    @Test
    @DisplayName("a row changed outside the gateway is never used: a longer life, another outcome, another request, "
            + "another hold's answer, or a missing key")
    void changedRowsNotUsed() {
        UUID other = UUID.randomUUID();
        keep(hold, answer("approved order"), false, null);
        keep(other, answer("another order"), false, null);

        rows.get(hold).setKeepUntil(rows.get(hold).getKeepUntil().plusHours(1)); // a longer life
        assertThat(store.serveOnce(hold, task, TENANT, run, RAN)).isEmpty();
        assertThat(store.window(task, TENANT, RAN).get().kept()).as("only the intact one counts").isEqualTo(1);
        rows.get(hold).setKeepUntil(rows.get(hold).getKeepUntil().minusHours(1));
        assertThat(store.window(task, TENANT, RAN).get().kept()).isEqualTo(2);

        rows.get(hold).setOutcome(RequestResultStore.FAILED); // another outcome
        assertThat(store.serveOnce(hold, task, TENANT, run, RAN)).isEmpty();
        rows.get(hold).setOutcome(RequestResultStore.DONE);

        String mine = rows.get(hold).getResultEnc();
        rows.get(hold).setResultEnc(rows.get(other).getResultEnc()); // another hold's answer
        assertThat(store.serveOnce(hold, task, TENANT, run, RAN)).isEmpty();
        rows.get(hold).setResultEnc(mine);

        UUID otherTask = UUID.randomUUID();
        rows.get(hold).setTaskId(otherTask); // moved to another request
        assertThat(store.serveOnce(hold, otherTask, TENANT, run, RAN)).isEmpty();
        rows.get(hold).setTaskId(task);

        rows.get(hold).setKeyId("another-key"); // sealed with a key it doesn't name
        assertThat(store.serveOnce(hold, task, TENANT, run, RAN)).isEmpty();
        assertThat(rows.get(hold).getServedAt()).as("never marked handed over").isNull();
    }

    @Test
    @DisplayName("only for its own request and tenant")
    void ownRequestAndTenantOnly() {
        keep(hold, answer("ok"), false, null);
        assertThat(store.serveOnce(hold, UUID.randomUUID(), TENANT, run, RAN)).isEmpty();
        assertThat(store.serveOnce(hold, task, "other.tenant", run, RAN)).isEmpty();
        assertThat(store.window(task, "other.tenant", RAN)).isEmpty();
        assertThat(store.serveOnce(hold, task, TENANT, run, RAN)).isPresent();
    }

    @Test
    @DisplayName("a kept answer never shows its content in logs")
    void neverPrinted() {
        KeptAnswer a = new KeptAnswer(answer("secret order details"), false, Map.of("k", "v"));
        assertThat(a.toString()).doesNotContain("secret").doesNotContain("v");
    }

    @Test
    @DisplayName("the stored form reads back exactly, and anything else isn't read as a kept answer")
    void storedForm() {
        KeptAnswer a = new KeptAnswer(List.of(new McpSchema.TextContent("one"), new McpSchema.TextContent("two")), true,
                Map.of("n", 2));
        KeptAnswer back = KeptAnswer.fromJson(a.toJson());
        assertThat(back.content()).hasSize(2);
        assertThat(back.toolError()).isTrue();
        assertThat(back.structured()).containsEntry("n", 2);
        for (String bad : List.of("{}", "[]", "{\"v\":2,\"content\":[],\"isError\":false}",
                "{\"v\":1,\"content\":{},\"isError\":false}", "{\"v\":1,\"content\":[],\"isError\":\"no\"}", "nope")) {
            org.assertj.core.api.Assertions.assertThatThrownBy(() -> KeptAnswer.fromJson(bad)).as(bad)
                    .isInstanceOf(IllegalArgumentException.class);
        }
    }

    @Test
    @DisplayName("results whose time is up are deleted by the clean-up, only on a gateway that runs the background jobs")
    void sweep() {
        when(repository.deleteKeptUntil(any())).thenReturn(3);
        properties.setBackgroundJobs(false);
        store.sweep();
        verify(repository, never()).deleteKeptUntil(any());
        properties.setBackgroundJobs(true);
        store.sweep();
        verify(repository).deleteKeptUntil(any());
        assertThat(store.deleteEnded(Instant.now())).isEqualTo(3);
    }

    @Test
    @DisplayName("times are stored in UTC")
    void utc() {
        keep(hold, answer("ok"), false, null);
        assertThat(rows.get(hold).getKeepUntil())
                .isEqualTo(LocalDateTime.ofInstant(EXP.plus(Duration.ofMinutes(2)), ZoneOffset.UTC));
    }
}
