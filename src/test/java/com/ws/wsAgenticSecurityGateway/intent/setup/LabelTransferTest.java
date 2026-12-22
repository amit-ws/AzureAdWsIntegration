package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.ws.wsAgenticSecurityGateway.intent.model.LabelRiskTier;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolEffect;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.capability.service.McpCapabilityRegistrar;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Predicate;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.InstanceOfAssertFactories.LIST;
import static org.assertj.core.api.InstanceOfAssertFactories.MAP;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * Export and import of reviewed labels (build order step 38), without a database: what goes into an exported file,
 * and every way a file to import is refused, in the file's own terms.
 */
class LabelTransferTest {

    private static final Instant NOW = Instant.parse("2026-12-20T09:30:00Z");
    private static final String PIN = "ME-h35xaWt9pV45QgZeahwbJQJ_eXSMzgAM9igjG9sM";

    private final LabelStore labels = mock(LabelStore.class);
    private final SetupService setup = mock(SetupService.class);
    private final IntentPendingChangeRepository changes = mock(IntentPendingChangeRepository.class);
    private final LabelTransfer transfer = new LabelTransfer(labels, setup, changes);

    @Test
    @DisplayName("export writes one label per tool, newest approved first; a low change goes out as medium; what the "
            + "file can't carry is left out and counted; drafts never go out")
    void export() throws Exception {
        LocalDateTime t = LocalDateTime.of(2026, 12, 19, 8, 0);
        List<IntentLabelEntity> rows = new ArrayList<>();
        rows.add(row("alphavantage", "GLOBAL_QUOTE", "READ", "NONE", "APPROVED", "e-1", t.plusHours(2))
                .targetArg("symbol").build());
        rows.add(row("alphavantage", "GLOBAL_QUOTE", "READ", "NONE", "STALE", "e-old", t.plusHours(5))
                .targetArg("ticker").build()); // the same tool at its old address: left out
        rows.add(row("broker", "place_order", "WRITE", "LOW", "APPROVED", "e-2", t)
                .targetArg("symbol").sideArg("side").quantityArg("quantity").note("Paper orders only.").build());
        rows.add(row("broker", "send_report", "SEND", "HIGH", "DRAFT", "e-2", null).recipientArg("to").build());
        rows.add(row("broker", "news_sentiment", "READ", "NONE", "APPROVED", "e-2", t)
                .publishedName("renamed_news").build()); // a name the file format can't carry: left out
        when(labels.rows("acme")).thenReturn(rows);

        LabelTransfer.Export out = transfer.export("acme", NOW);
        assertThat(out.fileName()).isEqualTo("gateway-labels-2026-12-20.json");
        assertThat(out.written()).isEqualTo(2);
        assertThat(out.raised()).isEqualTo(1);
        assertThat(out.leftOut()).isEqualTo(2);
        String text = new String(out.body(), StandardCharsets.UTF_8);
        assertThat(text).endsWith("}\n").doesNotContain("\"sideArg\" : null").doesNotContain("e-old")
                .doesNotContain("send_report").doesNotContain("acme");

        LabelPack back = LabelPack.parse(new ByteArrayInputStream(out.body()), "exported");
        assertThat(back.source()).isEqualTo("pack:" + LabelTransfer.EXPORT_PACK + "/1");
        assertThat(back.labels()).extracting(LabelPack.PackLabel::key).containsExactly("GLOBAL_QUOTE",
                "place_order");
        assertThat(back.labels().get(0).label().targetArg()).as("the label approved at the current address")
                .isEqualTo("symbol");
        LabelPack.PackLabel order = back.labels().get(1);
        assertThat(order.riskTier()).isEqualTo(LabelRiskTier.MEDIUM);
        assertThat(order.label().effect()).isEqualTo(ToolEffect.WRITE);
        assertThat(order.label().sideArg()).isEqualTo("side");
        assertThat(order.label().note()).isEqualTo("Paper orders only.");
        assertThat(text).contains(LabelTransfer.about("2026-12-20", 2, 1, 2));
        assertThat(LabelTransfer.about("2026-12-20", 2, 1, 2)).isEqualTo("Tool and skill labels exported from the "
                + "gateway on 2026-12-20: 2 labels. Importing the file drafts each one for review; nothing changes "
                + "until an admin approves it. 1 label an admin marked low risk comes in as medium: a file can't mark "
                + "a change or a handover low. 2 labels were left out: an older label of a tool also labelled at "
                + "another address, "
                + "or one this file can't carry.");
        // Build order step 43: an export of chosen labels names its setup and version, and says a chosen label that no
        // longer decides was left out.
        assertThat(LabelTransfer.about("finance", 3, "2026-12-20", 16, 0, 1, true)).isEqualTo("The finance setup, "
                + "version 3, reviewed on the Intent setup page. Tool and skill labels exported from the gateway on "
                + "2026-12-20: 16 labels. Importing the file drafts each one for review; nothing changes until an "
                + "admin approves it. 1 label was left out: an older label of a tool also labelled at another "
                + "address, one this file can't carry, or one chosen that no longer decides.");

        when(labels.rows("empty")).thenReturn(List.of(rows.get(3)));
        assertThat(transfer.export("empty", NOW)).as("only drafts: nothing to export").isNull();
    }

    @Test
    @DisplayName("a file that is empty, too big or holds too many labels is refused before anything is drafted")
    void refusedBySize() {
        assertThat(transfer.importFile("acme", null, NOW).refusal()).isEqualTo(LabelTransfer.EMPTY);
        assertThat(transfer.importFile("acme", new byte[0], NOW).refusal()).isEqualTo(LabelTransfer.EMPTY);
        assertThat(transfer.importFile("acme", new byte[LabelTransfer.MAX_BYTES + 1], NOW).refusal())
                .isEqualTo(LabelTransfer.TOO_BIG);
        StringBuilder many = new StringBuilder("{\"version\":2,\"pack\":\"many\",\"packVersion\":1,\"labels\":[");
        for (int i = 0; i <= LabelTransfer.MAX_LABELS; i++) {
            String key = "k" + i;
            many.append(i == 0 ? "" : ",").append(label("o", key, "\"READ\"", "NONE"));
        }
        byte[] body = many.append("]}").toString().getBytes(StandardCharsets.UTF_8);
        assertThat(body.length).isLessThanOrEqualTo(LabelTransfer.MAX_BYTES);
        assertThat(transfer.importFile("acme", body, NOW).refusal()).isEqualTo(LabelTransfer.TOO_MANY);
        verifyNoInteractions(setup);
    }

    @Test
    @DisplayName("a file that can't be read or used is refused with every problem, in the file's own terms and never "
            + "the reader's internals")
    void refusedWithProblems() {
        Map<String, String> cases = Map.of(
                "not json", "it isn't valid JSON (line 1)",
                "{\"version\":2,\"version\":2}", "a field appears twice (line 1)",
                "{\"version\":2,\"pack\":\"x\",\"packVersion\":1,\"labels\":[],\"extra\":1}",
                "\"extra\" isn't a field of a setup file",
                "{\"version\":2} {\"x\":1}", "it isn't a setup file: the file must be one JSON object, with nothing "
                        + "after it",
                "[1,2]", "it isn't a setup file: the file must be one JSON object, with nothing after it",
                "{\"version\":2,\"pack\":\"x\",\"packVersion\":1,\"labels\":[" + label("o", "k", "\"DELETE\"", "NONE")
                        + "]}", "the value \"DELETE\" isn't allowed (at labels #1, effect)",
                "{\"version\":2,\"pack\":\"x\",\"packVersion\":1,\"labels\":[{\"type\":\"TOOL\",\"colour\":1}]}",
                "\"colour\" isn't a field of a setup file (at labels #1)",
                "{\"version\":\"two\"}", "the value \"two\" isn't allowed (at version)");
        for (Map.Entry<String, String> c : cases.entrySet()) {
            LabelTransfer.Imported r = transfer.importFile("acme", c.getKey().getBytes(StandardCharsets.UTF_8), NOW);
            assertThat(r.refusal()).as(c.getKey()).isEqualTo(LabelTransfer.UNREADABLE);
            assertThat(r.body()).as(c.getKey()).extractingByKey("problems").asInstanceOf(LIST)
                    .containsExactly(c.getValue());
        }

        String wrong = "{\"version\":1,\"pack\":\"Bad Id\",\"packVersion\":0,\"labels\":["
                + label("o", "k", "\"WRITE\"", "LOW") + "]}";
        LabelTransfer.Imported r = transfer.importFile("acme", wrong.getBytes(StandardCharsets.UTF_8), NOW);
        assertThat(r.refusal()).isEqualTo(LabelTransfer.UNREADABLE);
        assertThat(r.body()).extractingByKey("problems").asInstanceOf(LIST).contains(
                "version must be 4, 3 or 2 (found 1)", "packVersion must be 1 or more");
        assertThat(String.valueOf(r.body())).contains("only an admin can mark a change LOW");

        for (String raw : List.of("not json", "{\"version\":2} {\"x\":1}", "{\"x\":1}", "{\"version\":\"two\"}")) {
            String said = String.valueOf(transfer.importFile("acme", raw.getBytes(StandardCharsets.UTF_8), NOW)
                    .body());
            assertThat(said).as(raw).doesNotContain("com.ws").doesNotContain("LabelPack").doesNotContain("RawFile")
                    .doesNotContain("Exception").doesNotContain("class ").doesNotContain("Jackson");
        }
        verifyNoInteractions(setup);
    }

    @Test
    @DisplayName("a usable file goes to the drafter with its fingerprint as the source, and the answer counts each "
            + "label's outcome; a draft with a change waiting is asked about by tenant")
    @SuppressWarnings("unchecked")
    void importsThroughTheDrafter() {
        byte[] body = ("{\"version\":2,\"pack\":\"x\",\"packVersion\":1,\"labels\":["
                + label("o", "a", "\"READ\"", "NONE") + "," + label("o", "b", "\"READ\"", "NONE") + "]}")
                .getBytes(StandardCharsets.UTF_8);
        String source = SetupService.IMPORT_SOURCE + LabelTransfer.fingerprint(body);
        assertThat(source).hasSize(SetupService.IMPORT_SOURCE.length() + 12);
        when(setup.importDrafts(eq("acme"), any(), eq(source), any(), eq(NOW))).thenReturn(List.of(
                new SetupService.ImportOutcome("TOOL", "MCP", "o", "o_a", SetupService.DRAFTED, "Drafted for review.", "d"),
                new SetupService.ImportOutcome("TOOL", "MCP", "o", "o_b", SetupService.NOT_HERE, "Not here.", null)));
        LabelTransfer.Imported r = transfer.importFile("acme", body, NOW);
        assertThat(r.refusal()).isNull();
        assertThat(r.body()).containsEntry("labels", 2).containsEntry("drafted", 1);
        assertThat(r.body()).extractingByKey("counts").asInstanceOf(MAP).containsEntry(SetupService.DRAFTED, 1)
                .containsEntry(SetupService.NOT_HERE, 1);

        ArgumentCaptor<Predicate<UUID>> waiting = ArgumentCaptor.forClass(Predicate.class);
        verify(setup).importDrafts(eq("acme"), any(), eq(source), waiting.capture(), eq(NOW));
        UUID draft = UUID.randomUUID();
        when(changes.findFirstByWsTenantNameAndKindAndSubjectIdAndStatus("acme",
                IntentPendingChangeEntity.LABEL_LOOSEN, draft, IntentPendingChangeEntity.WAITING))
                .thenReturn(Optional.of(new IntentPendingChangeEntity()));
        assertThat(waiting.getValue().test(draft)).isTrue();
        assertThat(waiting.getValue().test(UUID.randomUUID())).isFalse();
    }

    // ── Helpers ────────────────────────────────────────────────────────────────────────────────────────

    private static IntentLabelEntity.IntentLabelEntityBuilder row(String owner, String key, String effect,
                                                                   String tier, String status, String endpoint,
                                                                   LocalDateTime approvedAt) {
        return IntentLabelEntity.builder().id(UUID.randomUUID()).wsTenantName("acme").protocol("MCP")
                .ownerName(owner).kind("TOOL").upstreamKey(key)
                .publishedName(McpCapabilityRegistrar.buildPublicName(owner, key)).version(1).status(status)
                .effect(effect).riskTier(tier).pinFormat("mcp.tool/1").pin(PIN).endpointS256(endpoint)
                .source("pack:finance/3").approvedAt(approvedAt);
    }

    private static String label(String owner, String key, String effect, String tier) {
        return "{\"type\":\"TOOL\",\"protocol\":\"MCP\",\"owner\":\"" + owner + "\",\"key\":\"" + key
                + "\",\"name\":\"" + McpCapabilityRegistrar.buildPublicName(owner, key)
                + "\",\"pinFormat\":\"mcp.tool/1\",\"pin\":\"" + PIN + "\",\"effect\":" + effect
                + ",\"targetArg\":\"symbol\",\"outsideContent\":false,\"riskTier\":\"" + tier + "\"}";
    }
}
