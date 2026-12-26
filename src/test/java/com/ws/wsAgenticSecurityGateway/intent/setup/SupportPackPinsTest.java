package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.DeclaredCapability;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelRole;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolEffect;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolLabel;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.core.io.ClassPathResource;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The support labels (build order step 104): the labels the gateway drafted for the support servers and agents once
 * they were connected, approved as drafted on the Intent setup page and exported as the "support" setup; version 2 has
 * one more, for the billing server's look-up of one payment by its number (build order step 115). Each pin
 * is worked out again here, offline, from what the servers and agents declare (saved from them as they ran) through
 * the very projections the gateway uses when it connects, and must equal the file's, so importing the file drafts each
 * label for the exact tool or skill version the support samples declare.
 */
class SupportPackPinsTest {

    static final String LABELS = "intent/packs/support/labels.json";

    /** Where each owner's saved declaration is kept. */
    private static final Map<String, String> SAVED = Map.of(
            "helpdesk", "intent/packs/support/helpdesk-tools.json",
            "commerce", "intent/packs/support/commerce-tools.json",
            "billing", "intent/packs/support/billing-tools.json",
            "support-desk", "intent/packs/support/card-support-desk.json",
            "support-billing", "intent/packs/support/card-support-billing.json",
            "support-accounts", "intent/packs/support/card-support-accounts.json");

    private static String read(String path) throws IOException {
        try (InputStream in = new ClassPathResource(path).getInputStream()) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    private static JsonNode tool(String owner, String key) throws IOException {
        for (JsonNode t : new ObjectMapper().readTree(read(SAVED.get(owner))).path("tools")) {
            if (key.equals(t.path("name").asText())) {
                return t;
            }
        }
        return null;
    }

    @Test
    @DisplayName("the support setup file reads, and every pin in it is the pin the gateway works out for that tool or "
            + "skill, under the same name")
    void pinsMatchTheDeclarations() throws IOException {
        LabelPack pack = LabelPack.load(LABELS);
        assertThat(pack.id()).isEqualTo("support");
        assertThat(pack.packVersion()).isEqualTo(2);
        Map<String, DeclaredCapability> byKey = new HashMap<>();
        for (Map.Entry<String, String> e : SAVED.entrySet()) {
            for (DeclaredCapability d : OfflinePins.pinsOf(e.getKey(), read(e.getValue())).items()) {
                byKey.put(e.getKey() + "\u0000" + d.kind() + "\u0000" + d.upstreamKey(), d);
            }
        }
        assertThat(pack.labels()).hasSize(13);
        for (LabelPack.PackLabel p : pack.labels()) {
            DeclaredCapability d = byKey.get(p.owner() + "\u0000" + p.type().name() + "\u0000" + p.key());
            assertThat(d).as("a saved declaration for %s", p.label().name()).isNotNull();
            assertThat(d.pin()).as("pin of %s", p.label().name()).isEqualTo(p.pin());
            assertThat(d.format().tag()).as("format of %s", p.label().name()).isEqualTo(p.pinFormat());
            assertThat(d.publishedName()).as("name of %s", p.label().name()).isEqualTo(p.label().name());
        }
    }

    @Test
    @DisplayName("every support tool and skill has a label, each with what it does as the drafter wrote it")
    void everyToolAndSkillLabelled() throws IOException {
        Map<String, ToolEffect> effects = new HashMap<>();
        for (LabelPack.PackLabel p : LabelPack.load(LABELS).labels()) {
            effects.put(p.owner() + "." + p.key(), p.label().effect());
        }
        assertThat(effects).containsOnly(
                Map.entry("helpdesk.search_tickets", ToolEffect.READ),
                Map.entry("helpdesk.get_ticket", ToolEffect.READ),
                Map.entry("helpdesk.reply_to_ticket", ToolEffect.SEND),
                Map.entry("commerce.get_order", ToolEffect.READ),
                Map.entry("commerce.get_customer", ToolEffect.READ),
                Map.entry("commerce.update_customer", ToolEffect.WRITE),
                Map.entry("billing.list_payments", ToolEffect.READ),
                Map.entry("billing.get_payment", ToolEffect.READ),
                Map.entry("billing.create_refund", ToolEffect.WRITE),
                Map.entry("billing.update_subscription", ToolEffect.WRITE),
                Map.entry("support-desk.help", ToolEffect.HANDOVER),
                Map.entry("support-billing.billing", ToolEffect.HANDOVER),
                Map.entry("support-accounts.accounts", ToolEffect.HANDOVER));
    }

    @Test
    @DisplayName("the false read-only hint doesn't decide: the customer update is labelled a change, and the reply a "
            + "send to the group the request names")
    void hintsAndRolesAsDrafted() throws IOException {
        Map<String, ToolLabel> byKey = new HashMap<>();
        for (LabelPack.PackLabel p : LabelPack.load(LABELS).labels()) {
            byKey.put(p.key(), p.label());
        }
        assertThat(tool("commerce", "update_customer").path("annotations").path("readOnlyHint").asBoolean())
                .as("the server says it only reads").isTrue();
        ToolLabel update = byKey.get("update_customer");
        assertThat(update.effect()).isEqualTo(ToolEffect.WRITE);
        assertThat(update.targetArg()).isEqualTo("customer_id");
        assertThat(update.inputsWith(LabelRole.NEW_VALUE)).containsExactlyInAnyOrder("email", "phone",
                "shipping_address");
        ToolLabel reply = byKey.get("reply_to_ticket");
        assertThat(reply.targetArg()).isEqualTo("ticket_id");
        assertThat(reply.recipientArg()).as("the help desk picks the addresses").isNull();
        assertThat(reply.inputsWith(LabelRole.AUDIENCE)).containsExactly("audience");
        ToolLabel refund = byKey.get("create_refund");
        assertThat(refund.targetArg()).isEqualTo("payment_id");
        assertThat(refund.sideArg()).isEqualTo("reason");
        assertThat(refund.quantityArg()).isEqualTo("amount");
    }

    @Test
    @DisplayName("every input of every support tool has a role but the refund's currency, the amount's unit that two "
            + "admins set later (build order step 105), so only a refund is asked about an input")
    void everyInputHasARoleButTheAmountsUnit() throws IOException {
        List<String> roleless = new ArrayList<>();
        int inputs = 0;
        for (LabelPack.PackLabel p : LabelPack.load(LABELS).labels()) {
            if (p.type() != CapabilityType.TOOL) {
                assertThat(p.label().inputs()).as("a skill gives no input roles").isEmpty();
                continue;
            }
            JsonNode tool = tool(p.owner(), p.key());
            assertThat(tool).as("a saved declaration for %s", p.label().name()).isNotNull();
            ToolLabel label = p.label();
            Map<String, Object> everything = new HashMap<>();
            for (Iterator<String> it = tool.path("inputSchema").path("properties").fieldNames(); it.hasNext(); ) {
                String input = it.next();
                if (label.role(input) == null) {
                    roleless.add(p.key() + "." + input);
                }
                com.ws.wsAgenticSecurityGateway.intent.model.ScopeSet set = label.scopes().get(input);
                everything.put(input, set != null && !set.any() ? set.values().get(0) : "x");
                inputs++;
            }
            assertThat(label.notAllowed(everything)).as("inputs of %s not allowed", label.name()).isEmpty();
            assertThat(label.uncovered(everything)).as("inputs of %s nobody reviewed", label.name())
                    .isEqualTo("create_refund".equals(p.key()) ? List.of("currency") : List.of());
        }
        assertThat(roleless).containsExactly("create_refund.currency");
        assertThat(inputs).isEqualTo(22);
    }

    @Test
    @DisplayName("the saved tool lists hold only declarations, never the servers' key")
    void savedListsHoldNoKey() throws IOException {
        for (String owner : List.of("helpdesk", "commerce", "billing")) {
            String text = read(SAVED.get(owner));
            assertThat(text.toLowerCase()).as(owner).doesNotContain("x-demo-tools-key").doesNotContain("apikey");
            assertThat(OfflinePins.pinsOf(owner, text).items()).as(owner).hasSize("billing".equals(owner) ? 4 : 3);
        }
    }
}
