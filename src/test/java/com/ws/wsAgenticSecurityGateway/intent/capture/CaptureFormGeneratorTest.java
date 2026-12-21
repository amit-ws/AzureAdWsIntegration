package com.ws.wsAgenticSecurityGateway.intent.capture;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.ws.wsAgenticSecurityGateway.intent.pack.PackFile;
import com.ws.wsAgenticSecurityGateway.intent.pack.PackFiles;
import com.ws.wsAgenticSecurityGateway.intent.pack.PackSection;
import com.ws.wsAgenticSecurityGateway.intent.pack.PackStore;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.core.io.ClassPathResource;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Build order step 77: the request reader's form is generated from a door's config pack. The finance pack's form is
 * today's hand-written form, field for field; another business's pack gives its own form with none of finance in it;
 * the pack's example requests are shown with the records they read as; and every form has a budget and a version.
 */
class CaptureFormGeneratorTest {

    static final ObjectMapper JSON = new ObjectMapper();

    static CaptureFormGenerator gen() {
        return new CaptureFormGenerator(Duration.ofSeconds(4), 256, 10);
    }

    static List<PackStore.FormItem> finance() {
        return PackStore.formItemsOf(new PackFiles().find("finance").orElseThrow());
    }

    static List<PackStore.FormItem> desk() {
        return PackStore.formItemsOf(PackFile.read(resource("intent/testpacks/support-desk/pack.json")));
    }

    static String resource(String path) {
        try {
            return new String(new ClassPathResource(path).getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @Test
    @DisplayName("The finance pack's output form is today's hand-written one, field for field, with neutral names")
    void financeIsTodaysForm() throws Exception {
        CaptureForm f = gen().form(finance());
        assertThat(f.problems()).isEmpty();
        assertThat(f.usable()).isTrue();
        assertThat(f.source()).isEqualTo(CaptureForm.Source.GENERATED);
        JsonNode legacy = JSON.readTree(resource("intent/capture-schema-v1.json"));
        JsonNode renamed = rename(legacy);
        assertThat(JSON.readTree(f.schemaJson())).isEqualTo(renamed);
        assertThat(f.fields()).extracting(CaptureForm.Field::name).containsExactly("mode", "targets",
                "unnamedTargets", "direction", "quantity", "sendAsked", "recipient");
        assertThat(f.fieldOf(CaptureForm.DIRECTION)).isEqualTo("direction");
        assertThat(f.modeWord(CaptureOutput.CHANGE)).isEqualTo("CHANGE");
        assertThat(f.notAsked()).isEmpty();
        assertThat(f.fields().get(1).holds()).isEqualTo("Each company the request names: the stock ticker symbol and "
                + "the exact words that name it");
        assertThat(f.fields().get(1).from()).containsExactly("A company", "An order", "Research on companies");
        assertThat(f.fields().get(3).holds()).isEqualTo("Which way the change goes (BUY, SELL) and the word that "
                + "says it");
    }

    @Test
    @DisplayName("Its instructions come from the pack: the actions, the code it writes, the ways and words of a change")
    void financeInstructions() {
        String p = gen().form(finance()).prompt();
        String legacy = resource("intent/capture-prompt-v1.txt");
        String opening = legacy.substring(0, legacy.indexOf("- mode:"));
        assertThat(p).startsWith(opening).endsWith("Every quote must be copied exactly from the message. Output only "
                + "the record.\n");
        assertThat(p).contains("- mode: \"CHANGE\" only if the person asks for this to be done now: place an order. "
                + "Asked for only if something happens first, it is \"CHANGE\" too. Questions are \"READ\", even "
                + "questions about doing it, and so are requests to look up companies.");
        assertThat(p).contains("- targets: every company the person names. value = its stock ticker symbol in capital "
                + "letters. quote = the exact words from the message that name it, copied character for character. "
                + "If you don't know a named company's stock ticker symbol, leave it out and set unnamedTargets to "
                + "true.");
        assertThat(p).contains("- unnamedTargets: true if the person refers to companies without naming them, such as "
                + "a group of them or the ones they compare with. Otherwise false.");
        assertThat(p).contains("- direction: only for CHANGE. value = \"BUY\" (said with \"buy\" or \"purchase\") or "
                + "\"SELL\" (said with \"sell\"). quote = the exact word that says it. Otherwise null.");
        assertThat(p).contains("- quantity: only for CHANGE. quote = the number of shares exactly as written, never an "
                + "amount of money or a number from a condition. Otherwise null.");
        assertThat(p).contains("- sendAsked: true only if the person asks for something to be sent to someone, with "
                + "words like \"email\", \"e-mail\", \"mail\", \"send\", \"sent\" or \"forward\". \"share me\", "
                + "\"give me\", \"tell me\" and \"show me\" don't ask for a send. Otherwise false.");
        assertThat(p).contains("- recipient: only if sendAsked. quote = \"me\" or \"myself\" if they want it sent to "
                + "themselves, or the email address exactly as written. Otherwise null.");
    }

    @Test
    @DisplayName("Every example request is shown with its record, in the form's own fields, and reads back as itself")
    void examplesShown() throws Exception {
        CaptureForm f = gen().form(finance());
        assertThat(f.examples()).hasSize(12).allSatisfy(e -> assertThat(e.why()).isNull());
        String p = f.prompt();
        assertThat(p).contains("\nExamples of messages and their records:\n");
        Matcher m = Pattern.compile("Message: (.*)\nRecord: (.*)\n").matcher(p);
        List<String> messages = new ArrayList<>();
        while (m.find()) {
            messages.add(m.group(1));
            CaptureOutput read = f.read(m.group(2));
            assertThat(read).as(m.group(1)).isNotNull();
            assertThat(read.mode()).isIn(CaptureOutput.READ, CaptureOutput.CHANGE);
        }
        assertThat(messages).containsExactlyElementsOf(f.examples().stream().map(CaptureForm.Example::words)
                .toList());
        assertThat(p).contains("Message: sell 3 shares of Intel\nRecord: {\"mode\":\"CHANGE\",\"targets\":[{\"quote\":"
                + "\"Intel\",\"value\":\"INTC\"}],\"unnamedTargets\":false,\"direction\":{\"value\":\"SELL\",\"quote\":"
                + "\"sell\"},\"quantity\":{\"quote\":\"3\"},\"sendAsked\":false,\"recipient\":null}\n");
        assertThat(p).contains("Message: email me the Oracle news\nRecord: {\"mode\":\"READ\",\"targets\":[{\"quote\":"
                + "\"Oracle\",\"value\":\"ORCL\"}],\"unnamedTargets\":false,\"direction\":null,\"quantity\":null,"
                + "\"sendAsked\":true,\"recipient\":{\"quote\":\"me\"}}\n");
        assertThat(p).contains("Message: what's moving in chip stocks?\nRecord: {\"mode\":\"READ\",\"targets\":[],"
                + "\"unnamedTargets\":true,");
        assertThat(p.indexOf("Examples of messages")).as("after every field's instructions")
                .isGreaterThan(p.indexOf("- recipient:"));
    }

    @Test
    @DisplayName("Another business's pack gives its own form: its words only, and the parts the model isn't asked for")
    void neutral() {
        CaptureForm f = gen().form(desk());
        assertThat(f.usable()).isTrue();
        assertThat(f.fields()).extracting(CaptureForm.Field::name).containsExactly("mode", "targets",
                "unnamedTargets", "sendAsked", "recipient");
        assertThat(f.notAsked()).containsExactly(new CaptureForm.NotAsked("An amount", "A refund",
                "The gateway reads amounts of money from the words itself, never from the model."));
        String p = f.prompt();
        assertThat(p).contains("- targets: every ticket the person names. value = its code in capital letters.")
                .contains("asks for this to be done now: refund.").contains("and so are requests to read tickets.")
                .contains("with words like \"notify\", \"email\" or \"tell\".")
                .contains("- recipient: only if sendAsked. quote = the customer's email address exactly as written.")
                .contains("Message: show me ticket T-1001 and what the customer asked\nRecord: {\"mode\":\"READ\","
                        + "\"targets\":[{\"quote\":\"T-1001\",\"value\":\"T-1001\"}],\"unnamedTargets\":false,"
                        + "\"sendAsked\":false,\"recipient\":null}\n")
                .doesNotContain("direction").doesNotContain("quantity").doesNotContain("If you don't know");
        String lower = p.toLowerCase(Locale.ROOT);
        for (String word : List.of("company", "companies", "stock", "ticker", "share", "buy", "sell", "order",
                "market", "price", "portfolio", "trade")) {
            assertThat(lower).as(word).doesNotContain(word);
        }
        assertThat(f.version()).isNotEqualTo(gen().form(finance()).version());
    }

    @Test
    @DisplayName("Examples a door's form can't read are left out, each with why; the form reads only what's in force")
    void leftOut() {
        CaptureForm noOrder = gen().form(without(finance(), PackSection.FORM, "order"));
        assertThat(noOrder.fields()).extracting(CaptureForm.Field::name).doesNotContain("direction", "quantity");
        assertThat(noOrder.examples()).filteredOn(e -> e.why() != null).extracting(CaptureForm.Example::key)
                .containsExactly("order-on-condition", "sell-shares");
        assertThat(noOrder.examples()).filteredOn(e -> e.key().equals("sell-shares")).singleElement()
                .extracting(CaptureForm.Example::why)
                .isEqualTo("It asks for a change, and the door has no request form for one in force.");
        assertThat(noOrder.prompt()).doesNotContain("sell 3 shares").contains("- mode: \"CHANGE\" only if the person "
                + "asks for something to be changed now. Questions are \"READ\", and so are requests to look up "
                + "companies. Use \"UNCLEAR\" only if you can't tell whether they want something changed.");

        CaptureForm noSend = gen().form(without(finance(), PackSection.FORM, "send"));
        assertThat(noSend.fields()).extracting(CaptureForm.Field::name).contains("sendAsked")
                .doesNotContain("recipient");
        assertThat(noSend.examples()).filteredOn(e -> e.why() != null).singleElement().satisfies(e -> {
            assertThat(e.key()).isEqualTo("email-to-self");
            assertThat(e.why()).isEqualTo("It asks for something to be sent, and the door has no request form for "
                    + "that in force.");
        });
        assertThat(noSend.prompt()).contains("- sendAsked: true only if the person asks for something to be sent to "
                + "someone. Otherwise false.");

        CaptureForm noKind = gen().form(without(finance(), PackSection.KIND, "company"));
        assertThat(noKind.fields()).extracting(CaptureForm.Field::name).doesNotContain("targets", "unnamedTargets");
        assertThat(noKind.notAsked()).extracting(CaptureForm.NotAsked::why)
                .contains("Its kind of value isn't in force at this door.");
        assertThat(noKind.examples()).filteredOn(e -> e.key().equals("two-codes")).singleElement()
                .extracting(CaptureForm.Example::why)
                .isEqualTo("It names what it's about, and this form doesn't read that.");

        CaptureForm badValue = gen().form(with(finance(), PackSection.EXAMPLE, "compare-with-peers",
                b -> ((ObjectNode) b.path("reading").path("values").get(0)).put("value", "NFLX INC")));
        assertThat(badValue.examples()).filteredOn(e -> e.key().equals("compare-with-peers")).singleElement()
                .extracting(CaptureForm.Example::why).isEqualTo("\"NFLX INC\" isn't a value of \"A company\".");

        CaptureForm one = new CaptureFormGenerator(Duration.ofSeconds(4), 256, 1).form(finance());
        assertThat(one.examples()).filteredOn(e -> e.key().equals("two-codes")).singleElement()
                .extracting(CaptureForm.Example::why).isEqualTo("It names more values than one request may.");
        assertThat(one.schemaJson()).contains("\"maxItems\" : 1");
    }

    @Test
    @DisplayName("Its budget: the gateway's own time and tokens, or less where the door's pack lowers them")
    void budget() {
        CaptureForm.Budget same = gen().form(finance()).budget();
        assertThat(same).isEqualTo(new CaptureForm.Budget(Duration.ofSeconds(4), 256, true, true,
                Duration.ofSeconds(4), 256));
        List<PackStore.FormItem> lower = with(with(finance(), PackSection.LIMIT, "read-seconds",
                b -> b.put("value", 2)), PackSection.LIMIT, "read-tokens", b -> b.put("value", 512));
        assertThat(gen().form(lower).budget()).isEqualTo(new CaptureForm.Budget(Duration.ofSeconds(2), 256, true,
                false, Duration.ofSeconds(4), 256));
        List<PackStore.FormItem> none = without(without(finance(), PackSection.LIMIT, "read-seconds"),
                PackSection.LIMIT, "read-tokens");
        assertThat(gen().form(none).budget()).isEqualTo(new CaptureForm.Budget(Duration.ofSeconds(4), 256, false,
                false, Duration.ofSeconds(4), 256));
        assertThat(new CaptureFormGenerator(Duration.ofSeconds(3), 200, 10).form(finance()).budget())
                .as("a gateway set lower than the pack keeps its own").isEqualTo(new CaptureForm.Budget(
                        Duration.ofSeconds(3), 200, false, false, Duration.ofSeconds(3), 200));
    }

    @Test
    @DisplayName("Its version: the same items always give the same form; anything the reader is given changes it")
    void version() {
        CaptureFormGenerator g = gen();
        CaptureForm a = g.form(finance());
        assertThat(a.version()).matches("form-v1/[A-Za-z0-9_-]{43}");
        assertThat(g.form(finance())).as("cached").isSameAs(a);
        assertThat(gen().form(finance()).version()).as("another gateway, the same form").isEqualTo(a.version());
        assertThat(g.form(with(finance(), PackSection.EXAMPLE, "sell-shares",
                b -> b.put("words", "sell 3 shares of Intel now")
        )).version()).isNotEqualTo(a.version());
        assertThat(g.form(with(finance(), PackSection.LIMIT, "read-seconds", b -> b.put("value", 3))).version())
                .isNotEqualTo(a.version());
        assertThat(new CaptureFormGenerator(Duration.ofSeconds(4), 300, 10).form(finance()).version())
                .as("the gateway's own budget is the form's").isEqualTo(a.version());
        assertThat(new CaptureFormGenerator(Duration.ofSeconds(4), 256, 9).form(finance()).version())
                .isNotEqualTo(a.version());
        // An item the form isn't built from changes nothing.
        List<PackStore.FormItem> plus = new ArrayList<>(finance());
        plus.add(new PackStore.FormItem(PackSection.WORDING, "request-read", "A request that only reads",
                JSON.createObjectNode().put("text", "research")));
        assertThat(g.form(plus).version()).isEqualTo(a.version());
        // The cache keeps the forms in use.
        for (int i = 0; i < CaptureFormGenerator.CACHE_MOST; i++) {
            int n = i;
            g.form(with(finance(), PackSection.EXAMPLE, "two-codes", b -> b.put("words",
                    "price of AAPL and MSFT " + n)));
        }
        CaptureForm again = g.form(finance());
        assertThat(again).isNotSameAs(a);
        assertThat(again.version()).isEqualTo(a.version());
    }

    @Test
    @DisplayName("A door with no request form in force has a form that can't be used")
    void nothingInForce() {
        assertThat(gen().form(List.of()).problems()).containsExactly("The door has no request form in force.");
        assertThat(gen().form(null).usable()).isFalse();
        assertThat(gen().form(without(without(without(finance(), PackSection.FORM, "research"), PackSection.FORM,
                "order"), PackSection.FORM, "send")).usable()).isFalse();
    }

    @Test
    @DisplayName("The legacy form: today's files, the names it gives each part, the gateway's own budget")
    void legacy() {
        CaptureForm l = gen().legacy(resource("intent/capture-prompt-v1.txt"), resource("intent/capture-schema-v1.json"),
                "capture-v1");
        assertThat(l.source()).isEqualTo(CaptureForm.Source.LEGACY);
        assertThat(l.usable()).isTrue();
        assertThat(l.version()).isEqualTo("capture-v1");
        assertThat(l.fieldOf(CaptureForm.DIRECTION)).isEqualTo("side");
        assertThat(l.modeWord(CaptureOutput.CHANGE)).isEqualTo("WRITE");
        assertThat(l.budget()).isEqualTo(new CaptureForm.Budget(Duration.ofSeconds(4), 256, false, false,
                Duration.ofSeconds(4), 256));
        assertThat(gen().legacy("p", "{", "v").problems()).containsExactly("The legacy output form isn't JSON.");
        assertThat(gen().legacy("p", "{\"type\":\"object\",\"properties\":{\"a\":{\"type\":\"boolean\"}},"
                + "\"required\":[\"a\"]}", "v").problems()).containsExactly(
                "The form must refuse fields it doesn't list (additionalProperties false).");
        CaptureFormGenerator.Names n = CaptureFormGenerator.legacyNames();
        assertThat(n.fields().keySet()).containsExactlyElementsOf(CaptureForm.PARTS);
        assertThat(n.modes()).containsEntry("WRITE", CaptureOutput.CHANGE).containsEntry("READ", CaptureOutput.READ)
                .containsEntry("UNCLEAR", CaptureOutput.UNCLEAR);
    }

    @Test
    @DisplayName("Words are shown once each, not every form of them, and at most eight")
    void shown() {
        ArrayNode w = JSON.createArrayNode().add("send").add("sends").add("sending").add("sent").add("purchase")
                .add("purchasing").add("Purchased").add("e-mail");
        assertThat(CaptureFormGenerator.shown(w)).containsExactly("send", "sent", "purchase", "e-mail");
        ArrayNode many = JSON.createArrayNode();
        for (String s : List.of("a1", "b1", "c1", "d1", "e1", "f1", "g1", "h1", "i1", "j1")) {
            many.add(s);
        }
        assertThat(CaptureFormGenerator.shown(many)).hasSize(8);
        assertThat(CaptureFormGenerator.shown(JSON.createArrayNode().add(1).add("ok"))).containsExactly("ok");
    }

    // ── helpers ──────────────────────────────────────────────────────────────────────────────────────────

    /** Today's form with the neutral names: "side" is "direction" and "WRITE" is "CHANGE". */
    private static JsonNode rename(JsonNode legacy) {
        ObjectNode out = legacy.deepCopy();
        ObjectNode props = (ObjectNode) out.get("properties");
        ObjectNode renamed = JSON.createObjectNode();
        for (Iterator<String> it = props.fieldNames(); it.hasNext(); ) {
            String k = it.next();
            renamed.set(k.equals("side") ? "direction" : k, props.get(k));
        }
        out.set("properties", renamed);
        ArrayNode required = JSON.createArrayNode();
        out.get("required").forEach(r -> required.add(r.asText().equals("side") ? "direction" : r.asText()));
        out.set("required", required);
        ArrayNode modes = JSON.createArrayNode();
        renamed.get("mode").get("enum").forEach(m -> modes.add(m.asText().equals("WRITE") ? "CHANGE" : m.asText()));
        ((ObjectNode) renamed.get("mode")).set("enum", modes);
        return out;
    }

    static List<PackStore.FormItem> without(List<PackStore.FormItem> items, PackSection section, String key) {
        List<PackStore.FormItem> out = new ArrayList<>(items);
        assertThat(out.removeIf(i -> i.section() == section && i.key().equals(key))).as(section + "/" + key).isTrue();
        return out;
    }

    static List<PackStore.FormItem> with(List<PackStore.FormItem> items, PackSection section, String key,
                                         Consumer<ObjectNode> change) {
        List<PackStore.FormItem> out = new ArrayList<>();
        boolean found = false;
        for (PackStore.FormItem i : items) {
            if (i.section() == section && i.key().equals(key)) {
                ObjectNode b = i.body().deepCopy();
                change.accept(b);
                out.add(new PackStore.FormItem(i.section(), i.key(), i.title(), b));
                found = true;
            } else {
                out.add(i);
            }
        }
        assertThat(found).as(section + "/" + key).isTrue();
        return out;
    }
}
