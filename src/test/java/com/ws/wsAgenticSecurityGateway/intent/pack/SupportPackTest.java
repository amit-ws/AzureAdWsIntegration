package com.ws.wsAgenticSecurityGateway.intent.pack;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.intent.kind.ValueKind;
import com.ws.wsAgenticSecurityGateway.intent.setup.LabelPack;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.core.io.ClassPathResource;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The support config pack (build order step 104), written by hand while drafting packs waits (steps 80 to 82): a second
 * business set up with no engine change. It ships with the gateway, passes the validator, relies only on the exact tool
 * versions its labels were approved for, and reads requests in the words and record numbers of the support samples.
 */
class SupportPackTest {

    private static final String LABELS = "intent/packs/support/labels.json";
    private static final String BILLING = "intent/packs/support/billing-tools.json";
    private static final String HELPDESK = "intent/packs/support/helpdesk-tools.json";

    private static PackFile pack() {
        return new PackFiles().find("support").orElseThrow();
    }

    /** The shipped support pack's file, as it is stored. */
    static String json() {
        try (InputStream in = new ClassPathResource("intent/packs/support/pack.json").getInputStream()) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }

    /** The support tools as their labels say: a refund changes things and moves money, a reply is sent. */
    static PackValidator.Tool support(PackFile.Need n) {
        boolean refund = "create_refund".equals(n.key());
        return new PackValidator.Tool(n.owner() + "_" + n.key(), Set.of(refund ? "CHANGE" : "SEND"), refund, refund,
                false);
    }

    private static JsonNode tool(String file, String name) throws IOException {
        try (InputStream in = new ClassPathResource(file).getInputStream()) {
            for (JsonNode t : new ObjectMapper().readTree(new String(in.readAllBytes(), StandardCharsets.UTF_8))
                    .path("tools")) {
                if (name.equals(t.path("name").asText())) {
                    return t;
                }
            }
        }
        throw new AssertionError(name);
    }

    @Test
    @DisplayName("the support pack ships, and the validator refuses nothing in it, alone or with the tools' labels; "
            + "like the finance order, a refund is flagged as asking the person every time")
    void shipsClean() {
        PackFile p = pack();
        assertThat(p.packVersion()).isEqualTo(4);
        assertThat(p.items()).hasSizeLessThanOrEqualTo(PackFile.MAX_ITEMS);
        List<PackValidator.Finding> alone = PackValidator.check(p.items(), PackValidatorTest.GATEWAY, null);
        assertThat(PackValidatorTest.refusals(alone)).isEmpty();
        List<PackValidator.Finding> withTools = PackValidator.check(p.items(), PackValidatorTest.GATEWAY,
                SupportPackTest::support);
        assertThat(withTools).singleElement().satisfies(f -> {
            assertThat(f.code()).isEqualTo(PackValidator.NO_AMOUNT);
            assertThat(f.level()).isEqualTo(PackValidator.Level.FLAG);
            assertThat(f.items()).containsExactly("ACTION/refund", "FORM/refund");
        });
    }

    @Test
    @DisplayName("the refund and the reply rely on the exact tool versions their labels were approved for, and nothing "
            + "else relies on a tool")
    void needsAreTheReviewedVersions() {
        Map<String, LabelPack.PackLabel> labels = new HashMap<>();
        for (LabelPack.PackLabel l : LabelPack.load(LABELS).labels()) {
            labels.put(l.owner() + "." + l.key(), l);
        }
        Set<String> relying = new TreeSet<>();
        for (PackFile.Item i : pack().items()) {
            for (PackFile.Need n : i.needs()) {
                LabelPack.PackLabel l = labels.get(n.owner() + "." + n.key());
                assertThat(l).as("a label for what %s/%s relies on", i.section(), i.key()).isNotNull();
                assertThat(n.protocol()).isEqualTo(l.protocol());
                assertThat(n.pinFormat()).isEqualTo(l.pinFormat());
                assertThat(n.pin()).as("%s/%s relies on the approved version", i.section(), i.key()).isEqualTo(l.pin());
                relying.add(i.section() + "/" + i.key() + " " + n.owner() + "." + n.key());
            }
        }
        assertThat(relying).containsExactly("ACTION/refund billing.create_refund",
                "ACTION/reply helpdesk.reply_to_ticket",
                "APPROVAL/refund billing.create_refund", "APPROVAL/reply helpdesk.reply_to_ticket",
                "FORM/refund billing.create_refund", "FORM/reply helpdesk.reply_to_ticket");
    }

    @Test
    @DisplayName("one form for each part of a request, each reading what it's about as a support record, which reads "
            + "every record number the support samples use and nothing else")
    void formsAndRecords() {
        PackFile p = pack();
        Map<String, String> partOf = new HashMap<>();
        for (PackFile.Item i : p.items()) {
            if (i.section() == PackSection.FORM) {
                assertThat(partOf.put(i.body().path("part").asText(), i.key())).as("one form for a part").isNull();
                assertThat(i.body().path("slots").get(0).path("kind").asText()).isEqualTo("record");
            }
        }
        assertThat(partOf).containsOnly(Map.entry("read", "records"), Map.entry("change", "refund"),
                Map.entry("send", "reply"));
        ValueKind record = PackKinds.kind(PackFileTest.item(p, PackSection.KIND, "record"));
        for (String code : List.of("T-10482", "ORD-55120", "PAY-90312", "SUB-7780", "C-2001")) {
            assertThat(record.read(code, ZoneOffset.UTC).map(ValueKind.Read::key)).as(code).contains(code);
            assertThat(record.read(code.toLowerCase(Locale.ROOT), ZoneOffset.UTC).map(ValueKind.Read::key))
                    .as("in lower case").contains(code);
        }
        for (String other : List.of("10482", "INV-10482", "T-12", "PAY-123456789", "AAPL")) {
            assertThat(record.read(other, ZoneOffset.UTC)).as(other).isEmpty();
        }
    }

    @Test
    @DisplayName("every example lists as a target each support record its words name, so the request reader is never "
            + "shown a request with a record left out (build order step 106: a refund and a reply in one request)")
    void examplesListEveryRecordTheyName() {
        PackFile p = pack();
        ValueKind record = PackKinds.kind(PackFileTest.item(p, PackSection.KIND, "record"));
        int examples = 0;
        for (PackFile.Item i : p.items()) {
            if (i.section() != PackSection.EXAMPLE) {
                continue;
            }
            examples++;
            Set<String> named = new TreeSet<>();
            for (String word : i.body().path("words").asText().split("[^A-Za-z0-9-]+")) {
                record.read(word, ZoneOffset.UTC).ifPresent(r -> named.add(r.key()));
            }
            Set<String> listed = new TreeSet<>();
            for (JsonNode v : i.body().path("reading").path("values")) {
                if ("target".equals(v.path("role").asText())) {
                    record.read(v.path("quote").asText(), ZoneOffset.UTC).ifPresent(r -> listed.add(r.key()));
                }
            }
            assertThat(listed).as(i.key()).isEqualTo(named);
        }
        assertThat(examples).isPositive();
    }

    @Test
    @DisplayName("a refund's reasons are the refund tool's own, and a reply's groups are the reply tool's own")
    void waysAndGroupsAreTheTools() throws IOException {
        PackFile p = pack();
        List<String> reasons = new ArrayList<>();
        tool(BILLING, "create_refund").path("inputSchema").path("properties").path("reason").path("enum")
                .forEach(r -> reasons.add(r.asText().toUpperCase(Locale.ROOT)));
        List<String> ways = new ArrayList<>();
        PackFileTest.item(p, PackSection.ACTION, "refund").body().path("directions").fieldNames()
                .forEachRemaining(ways::add);
        assertThat(ways).containsExactlyInAnyOrderElementsOf(reasons).hasSize(3);
        List<String> groups = new ArrayList<>();
        tool(HELPDESK, "reply_to_ticket").path("inputSchema").path("properties").path("audience").path("enum")
                .forEach(g -> groups.add(g.asText()));
        List<String> choices = new ArrayList<>();
        PackFileTest.item(p, PackSection.KIND, "reply-audience").body().path("choices").fieldNames()
                .forEachRemaining(choices::add);
        assertThat(choices).containsExactlyInAnyOrderElementsOf(groups).containsExactlyInAnyOrder("REQUESTER", "CCS");
    }

    @Test
    @DisplayName("a refund moves money, reads an amount in dollars, and like every reply asks the person every time")
    void moneyAndApprovals() {
        PackFile p = pack();
        JsonNode refund = PackFileTest.item(p, PackSection.ACTION, "refund").body();
        assertThat(refund.path("money").asBoolean()).isTrue();
        JsonNode amount = PackFileTest.item(p, PackSection.KIND, "amount").body();
        assertThat(amount.path("format").asText()).isEqualTo("money");
        assertThat(amount.path("currency").asText()).isEqualTo("USD");
        for (String action : List.of("refund", "reply")) {
            JsonNode approval = PackFileTest.item(p, PackSection.APPROVAL, action).body();
            assertThat(approval.path("action").asText()).isEqualTo(action);
            assertThat(approval.path("asks").asText()).isEqualTo("every time");
            assertThat(approval.path("waitMinutes").asInt()).isBetween(1, PackValidatorTest.GATEWAY.waitMinutes());
        }
    }
}
