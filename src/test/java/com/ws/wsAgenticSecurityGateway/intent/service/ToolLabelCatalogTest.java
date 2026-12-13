package com.ws.wsAgenticSecurityGateway.intent.service;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolEffect;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolLabel;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.core.io.ClassPathResource;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The tool-label catalog (intent-authZ MVP, piece 2): the shipped labels file and the loader's checks.
 *
 * <p>The shipped file is the source of truth for what each demo tool and skill does. These tests pin every label
 * to the evidence it was written from (the tools the sample agents really call and their real argument names), and
 * pin the loader to refuse anything ambiguous: a typo, a duplicate, a wildcard, or a role that makes no sense for the
 * effect. With intent off nothing is loaded at all, so the gateway decides exactly as before.
 */
class ToolLabelCatalogTest {

    private static Map<ToolLabelCatalog.Key, ToolLabel> parse(String json) {
        return ToolLabelCatalog.parse(new ByteArrayInputStream(json.getBytes(StandardCharsets.UTF_8)), "test.json");
    }

    private static String file(String labels) {
        return "{\"version\": 1, \"labels\": [" + labels + "]}";
    }

    private static final String GOOD_READ = "{\"type\":\"TOOL\",\"name\":\"srv_quote\",\"effect\":\"READ\","
            + "\"targetArg\":\"symbol\",\"outsideContent\":false}";

    private static IntentProperties props(boolean enabled) {
        IntentProperties p = new IntentProperties();
        p.setEnabled(enabled);
        return p;
    }

    // ── The shipped file ─────────────────────────────────────────────────────────────────────────────

    @Nested
    @DisplayName("shipped labels file")
    class Shipped {

        private Map<ToolLabelCatalog.Key, ToolLabel> shipped() throws IOException {
            try (InputStream in = new ClassPathResource(ToolLabelCatalog.RESOURCE_PATH).getInputStream()) {
                return ToolLabelCatalog.parse(in, ToolLabelCatalog.RESOURCE_PATH);
            }
        }

        private ToolLabel label(Map<ToolLabelCatalog.Key, ToolLabel> all, CapabilityType type, String name) {
            ToolLabel l = all.get(new ToolLabelCatalog.Key(type, name));
            assertThat(l).as("label for %s %s", type, name).isNotNull();
            return l;
        }

        @Test
        @DisplayName("loads cleanly with exactly the 8 Alpha Vantage tools, the 4 demo tools and the 4 demo skills")
        void loadsCleanly() throws IOException {
            assertThat(shipped()).hasSize(16);
        }

        @Test
        @DisplayName("Alpha Vantage single-target reads: target is `symbol`, no outside content")
        void singleTargetReads() throws IOException {
            Map<ToolLabelCatalog.Key, ToolLabel> all = shipped();
            for (String name : new String[]{"alphavantage_GLOBAL_QUOTE", "alphavantage_COMPANY_OVERVIEW",
                    "alphavantage_EARNINGS", "alphavantage_BALANCE_SHEET", "alphavantage_TIME_SERIES_DAILY",
                    "alphavantage_TIME_SERIES_INTRADAY"}) {
                ToolLabel l = label(all, CapabilityType.TOOL, name);
                assertThat(l.effect()).as(name).isEqualTo(ToolEffect.READ);
                assertThat(l.targetArg()).as(name).isEqualTo("symbol");
                assertThat(l.targetIsList()).as(name).isFalse();
                assertThat(l.outsideContent()).as(name).isFalse();
                assertThat(l.sideArg()).as(name).isNull();
                assertThat(l.quantityArg()).as(name).isNull();
                assertThat(l.recipientArg()).as(name).isNull();
            }
        }

        @Test
        @DisplayName("news tool: read, comma-list target `tickers`, brings in outside content")
        void newsTool() throws IOException {
            ToolLabel l = label(shipped(), CapabilityType.TOOL, "alphavantage_NEWS_SENTIMENT");
            assertThat(l.effect()).isEqualTo(ToolEffect.READ);
            assertThat(l.targetArg()).isEqualTo("tickers");
            assertThat(l.targetIsList()).isTrue();
            assertThat(l.outsideContent()).isTrue();
        }

        @Test
        @DisplayName("market-wide movers tool: read with no target, no outside content")
        void moversTool() throws IOException {
            ToolLabel l = label(shipped(), CapabilityType.TOOL, "alphavantage_TOP_GAINERS_LOSERS");
            assertThat(l.effect()).isEqualTo(ToolEffect.READ);
            assertThat(l.targetArg()).isNull();
            assertThat(l.outsideContent()).isFalse();
        }

        @Test
        @DisplayName("demo tools (pieces 10 and 11): the paper order, the outbox, the news fixture and the sample market "
                + "data carry the roles the facts read")
        void demoTools() throws IOException {
            Map<ToolLabelCatalog.Key, ToolLabel> all = shipped();

            ToolLabel order = label(all, CapabilityType.TOOL, "broker_place_order");
            assertThat(order.effect()).isEqualTo(ToolEffect.WRITE);
            assertThat(order.targetArg()).isEqualTo("symbol");
            assertThat(order.targetIsList()).isFalse();
            assertThat(order.sideArg()).isEqualTo("side");
            assertThat(order.quantityArg()).isEqualTo("quantity");
            assertThat(order.recipientArg()).isNull();
            assertThat(order.outsideContent()).isFalse();

            ToolLabel send = label(all, CapabilityType.TOOL, "broker_send_report");
            assertThat(send.effect()).isEqualTo(ToolEffect.SEND);
            assertThat(send.recipientArg()).isEqualTo("to");
            assertThat(send.targetArg()).isNull();
            assertThat(send.sideArg()).isNull();
            assertThat(send.quantityArg()).isNull();
            assertThat(send.outsideContent()).isFalse();

            ToolLabel news = label(all, CapabilityType.TOOL, "broker_news_sentiment");
            assertThat(news.effect()).isEqualTo(ToolEffect.READ);
            assertThat(news.targetArg()).isEqualTo("tickers");
            assertThat(news.targetIsList()).isTrue();
            assertThat(news.outsideContent()).isTrue();
            assertThat(news.sideArg()).isNull();
            assertThat(news.quantityArg()).isNull();
            assertThat(news.recipientArg()).isNull();

            // The sample stand-in for the data provider's reads (piece 11): the same shape as the Alpha Vantage
            // single-target reads, so off-task, loop and budget facts come out exactly as they would for live reads.
            ToolLabel marketData = label(all, CapabilityType.TOOL, "broker_market_data");
            assertThat(marketData.effect()).isEqualTo(ToolEffect.READ);
            assertThat(marketData.targetArg()).isEqualTo("symbol");
            assertThat(marketData.targetIsList()).isFalse();
            assertThat(marketData.sideArg()).isNull();
            assertThat(marketData.quantityArg()).isNull();
            assertThat(marketData.recipientArg()).isNull();
            assertThat(marketData.outsideContent()).isFalse();
        }

        @Test
        @DisplayName("the 4 skills are reads with no argument roles; only the news skill brings in outside content")
        void skills() throws IOException {
            Map<ToolLabelCatalog.Key, ToolLabel> all = shipped();
            for (String name : new String[]{"advisor.analyze", "market-data.quote", "fundamentals.earnings",
                    "news.sentiment"}) {
                ToolLabel l = label(all, CapabilityType.SKILL, name);
                assertThat(l.effect()).as(name).isEqualTo(ToolEffect.READ);
                assertThat(l.targetArg()).as(name).isNull();
                assertThat(l.outsideContent()).as(name).isEqualTo(name.equals("news.sentiment"));
            }
        }

        @Test
        @DisplayName("nothing in the file names a company: no ticker values anywhere, only argument names")
        void noTickerValues() throws IOException {
            String text;
            try (InputStream in = new ClassPathResource(ToolLabelCatalog.RESOURCE_PATH).getInputStream()) {
                text = new String(in.readAllBytes(), StandardCharsets.UTF_8);
            }
            assertThat(text).doesNotContainPattern("(?i)\\b(tsla|aapl|msft|nvda|ibm|tesla|apple|microsoft|nvidia)\\b");
        }

        @Test
        @DisplayName("every label carries a note saying where its evidence came from")
        void everyLabelHasANote() throws IOException {
            shipped().values().forEach(l ->
                    assertThat(l.note()).as("note for %s", l.name()).isNotBlank());
        }
    }

    // ── Loading in every state ───────────────────────────────────────────────────────────────────────

    @Nested
    @DisplayName("loading")
    class Switch {

        @Test
        @DisplayName("starting in Off still loads the labels: a step may run in On whatever state the gateway "
                + "started in")
        void off_stillLoads() {
            ToolLabelCatalog catalog = new ToolLabelCatalog(props(false));
            assertThat(catalog.size()).isEqualTo(16);
            assertThat(catalog.find(CapabilityType.TOOL, "alphavantage_GLOBAL_QUOTE")).isPresent();
        }

        @Test
        @DisplayName("M1: the start-up line counts tools and skills apart")
        void countsByType() {
            ListAppender<ILoggingEvent> logs = new ListAppender<>();
            logs.start();
            Logger logger = (Logger) LoggerFactory.getLogger(ToolLabelCatalog.class);
            logger.addAppender(logs);
            try {
                new ToolLabelCatalog(props(true));
            } finally {
                logger.detachAppender(logs);
            }
            assertThat(logs.list).extracting(ILoggingEvent::getFormattedMessage)
                    .anyMatch(m -> m.startsWith("Tool labels loaded: 12 tools, 4 skills, from "));
        }

        @Test
        @DisplayName("the shipped file is loaded; lookups are exact on type and name")
        void on_loadsShippedFile() {
            ToolLabelCatalog catalog = new ToolLabelCatalog(props(true));
            assertThat(catalog.size()).isEqualTo(16);

            Optional<ToolLabel> quote = catalog.find(CapabilityType.TOOL, "alphavantage_GLOBAL_QUOTE");
            assertThat(quote).isPresent();
            assertThat(quote.get().effect()).isEqualTo(ToolEffect.READ);

            // Same name, different capability type: not the same thing.
            assertThat(catalog.find(CapabilityType.PROMPT, "alphavantage_GLOBAL_QUOTE")).isEmpty();
            // Exact and case-sensitive, like the capability registry.
            assertThat(catalog.find(CapabilityType.TOOL, "ALPHAVANTAGE_GLOBAL_QUOTE")).isEmpty();
            assertThat(catalog.find(CapabilityType.TOOL, "alphavantage_GLOBAL_QUOTE ")).isEmpty();
            // Unknown or missing names: no label.
            assertThat(catalog.find(CapabilityType.TOOL, "other_TOOL")).isEmpty();
            assertThat(catalog.find(CapabilityType.TOOL, null)).isEmpty();
            assertThat(catalog.find(null, "alphavantage_GLOBAL_QUOTE")).isEmpty();
        }
    }

    // ── The loader's checks ──────────────────────────────────────────────────────────────────────────

    @Nested
    @DisplayName("loader checks")
    class Checks {

        @Test
        @DisplayName("a well-formed file loads")
        void wellFormed() {
            Map<ToolLabelCatalog.Key, ToolLabel> labels = parse(file(GOOD_READ));
            assertThat(labels).containsKey(new ToolLabelCatalog.Key(CapabilityType.TOOL, "srv_quote"));
        }

        @Test
        @DisplayName("not JSON, or trailing junk → refused")
        void notJson() {
            assertThatThrownBy(() -> parse("not json")).isInstanceOf(IllegalStateException.class);
            assertThatThrownBy(() -> parse(file(GOOD_READ) + " {}")).isInstanceOf(IllegalStateException.class);
        }

        @Test
        @DisplayName("an unknown field (a typo) → refused")
        void unknownField() {
            String typo = "{\"type\":\"TOOL\",\"name\":\"srv_quote\",\"effect\":\"READ\","
                    + "\"targetArgs\":\"symbol\",\"outsideContent\":false}";
            assertThatThrownBy(() -> parse(file(typo))).isInstanceOf(IllegalStateException.class);
        }

        @Test
        @DisplayName("a key written twice inside one label → refused")
        void duplicateJsonKey() {
            String twice = "{\"type\":\"TOOL\",\"name\":\"srv_quote\",\"effect\":\"READ\",\"effect\":\"WRITE\","
                    + "\"targetArg\":\"symbol\",\"outsideContent\":false}";
            assertThatThrownBy(() -> parse(file(twice))).isInstanceOf(IllegalStateException.class);
        }

        @Test
        @DisplayName("an effect or type outside the allowed values, or given as a number → refused")
        void badEnums() {
            assertThatThrownBy(() -> parse(file(GOOD_READ.replace("\"READ\"", "\"read\""))))
                    .isInstanceOf(IllegalStateException.class);
            assertThatThrownBy(() -> parse(file(GOOD_READ.replace("\"READ\"", "\"UPDATE\""))))
                    .isInstanceOf(IllegalStateException.class);
            assertThatThrownBy(() -> parse(file(GOOD_READ.replace("\"READ\"", "0"))))
                    .isInstanceOf(IllegalStateException.class);
            assertThatThrownBy(() -> parse(file(GOOD_READ.replace("\"TOOL\"", "\"FUNCTION\""))))
                    .isInstanceOf(IllegalStateException.class);
        }

        @Test
        @DisplayName("wrong version, missing version, or no labels → refused")
        void versionAndEmpty() {
            assertThatThrownBy(() -> parse("{\"version\": 2, \"labels\": [" + GOOD_READ + "]}"))
                    .isInstanceOf(IllegalStateException.class).hasMessageContaining("version");
            assertThatThrownBy(() -> parse("{\"labels\": [" + GOOD_READ + "]}"))
                    .isInstanceOf(IllegalStateException.class).hasMessageContaining("version");
            assertThatThrownBy(() -> parse(file("")))
                    .isInstanceOf(IllegalStateException.class).hasMessageContaining("no labels");
        }

        @Test
        @DisplayName("the same type and name labelled twice → refused")
        void duplicateLabel() {
            assertThatThrownBy(() -> parse(file(GOOD_READ + "," + GOOD_READ)))
                    .isInstanceOf(IllegalStateException.class).hasMessageContaining("more than once");
        }

        @Test
        @DisplayName("same name as a TOOL and a SKILL is allowed: they are different capabilities")
        void sameNameDifferentType() {
            String skill = "{\"type\":\"SKILL\",\"name\":\"srv_quote\",\"effect\":\"READ\",\"outsideContent\":false}";
            assertThat(parse(file(GOOD_READ + "," + skill))).hasSize(2);
        }

        @Test
        @DisplayName("names must be exact: no wildcards, no blanks, no spaces, no invisible or non-ASCII characters")
        void exactNamesOnly() {
            for (String bad : new String[]{"srv_*", "srv_?", "", "  ", " srv_quote", "srv quote",
                    "srv\u00A0quote", "srv\u200Bquote", "\uFEFFsrv_quote", "srv_quot\u00E9", "srv_\u0000"}) {
                String json = file(GOOD_READ.replace("\"srv_quote\"", "\"" + bad + "\""));
                assertThatThrownBy(() -> parse(json)).as("name '%s'", bad)
                        .isInstanceOf(IllegalStateException.class);
            }
            assertThatThrownBy(() -> parse(file(GOOD_READ.replace("\"name\":\"srv_quote\",", ""))))
                    .isInstanceOf(IllegalStateException.class).hasMessageContaining("name");
        }

        @Test
        @DisplayName("type and effect are required; outside content must be stated, never assumed")
        void requiredFields() {
            assertThatThrownBy(() -> parse(file(GOOD_READ.replace("\"type\":\"TOOL\",", ""))))
                    .isInstanceOf(IllegalStateException.class).hasMessageContaining("type");
            assertThatThrownBy(() -> parse(file(GOOD_READ.replace("\"effect\":\"READ\",", ""))))
                    .isInstanceOf(IllegalStateException.class).hasMessageContaining("effect");
            assertThatThrownBy(() -> parse(file(GOOD_READ.replace(",\"outsideContent\":false", ""))))
                    .isInstanceOf(IllegalStateException.class).hasMessageContaining("outsideContent");
        }

        @Test
        @DisplayName("prompts and resources are not labelled in the MVP (they count as reads) → refused")
        void promptsAndResourcesRefused() {
            for (String type : new String[]{"PROMPT", "RESOURCE"}) {
                String json = file(GOOD_READ.replace("\"TOOL\"", "\"" + type + "\""));
                assertThatThrownBy(() -> parse(json)).as(type)
                        .isInstanceOf(IllegalStateException.class).hasMessageContaining(type);
            }
        }

        @Test
        @DisplayName("skills carry only free text, so a skill with any argument role → refused")
        void skillWithRoles() {
            String skill = "{\"type\":\"SKILL\",\"name\":\"a.b\",\"effect\":\"READ\",\"targetArg\":\"input\","
                    + "\"outsideContent\":false}";
            assertThatThrownBy(() -> parse(file(skill)))
                    .isInstanceOf(IllegalStateException.class).hasMessageContaining("skill");
        }

        @Test
        @DisplayName("a read may name only a target: side, quantity or recipient on a read → refused")
        void readWithOtherRoles() {
            for (String role : new String[]{"sideArg", "quantityArg", "recipientArg"}) {
                String json = file(GOOD_READ.replace("\"outsideContent\"", "\"" + role + "\":\"x\",\"outsideContent\""));
                assertThatThrownBy(() -> parse(json)).as(role).isInstanceOf(IllegalStateException.class);
            }
        }

        @Test
        @DisplayName("a write must name its target, and may not name a recipient")
        void writeRules() {
            String noTarget = "{\"type\":\"TOOL\",\"name\":\"srv_order\",\"effect\":\"WRITE\",\"sideArg\":\"side\","
                    + "\"outsideContent\":false}";
            assertThatThrownBy(() -> parse(file(noTarget)))
                    .isInstanceOf(IllegalStateException.class).hasMessageContaining("target");

            String withRecipient = "{\"type\":\"TOOL\",\"name\":\"srv_order\",\"effect\":\"WRITE\","
                    + "\"targetArg\":\"symbol\",\"recipientArg\":\"to\",\"outsideContent\":false}";
            assertThatThrownBy(() -> parse(file(withRecipient))).isInstanceOf(IllegalStateException.class);

            String good = "{\"type\":\"TOOL\",\"name\":\"srv_order\",\"effect\":\"WRITE\",\"targetArg\":\"symbol\","
                    + "\"sideArg\":\"side\",\"quantityArg\":\"qty\",\"outsideContent\":false}";
            assertThat(parse(file(good))).hasSize(1);
        }

        @Test
        @DisplayName("a send must name its recipient, and may not name a side or quantity")
        void sendRules() {
            String noRecipient = "{\"type\":\"TOOL\",\"name\":\"srv_send\",\"effect\":\"SEND\",\"outsideContent\":false}";
            assertThatThrownBy(() -> parse(file(noRecipient)))
                    .isInstanceOf(IllegalStateException.class).hasMessageContaining("recipient");

            String withQty = "{\"type\":\"TOOL\",\"name\":\"srv_send\",\"effect\":\"SEND\",\"recipientArg\":\"to\","
                    + "\"quantityArg\":\"n\",\"outsideContent\":false}";
            assertThatThrownBy(() -> parse(file(withQty))).isInstanceOf(IllegalStateException.class);

            String good = "{\"type\":\"TOOL\",\"name\":\"srv_send\",\"effect\":\"SEND\",\"recipientArg\":\"to\","
                    + "\"outsideContent\":false}";
            assertThat(parse(file(good))).hasSize(1);
        }

        @Test
        @DisplayName("targetIsList left out means a single value")
        void targetIsListOmitted_meansSingle() {
            ToolLabel l = parse(file(GOOD_READ)).get(new ToolLabelCatalog.Key(CapabilityType.TOOL, "srv_quote"));
            assertThat(l.targetIsList()).isFalse();
            assertThat(l.targets(Map.of("symbol", "AAA,BBB"))).containsExactly("AAA,BBB");
        }

        @Test
        @DisplayName("a list target needs a target argument")
        void listWithoutTarget() {
            String json = "{\"type\":\"TOOL\",\"name\":\"srv_x\",\"effect\":\"READ\",\"targetIsList\":true,"
                    + "\"outsideContent\":false}";
            assertThatThrownBy(() -> parse(file(json))).isInstanceOf(IllegalStateException.class);
        }

        @Test
        @DisplayName("one argument can't play two roles")
        void argumentInTwoRoles() {
            String json = "{\"type\":\"TOOL\",\"name\":\"srv_order\",\"effect\":\"WRITE\",\"targetArg\":\"symbol\","
                    + "\"quantityArg\":\"symbol\",\"outsideContent\":false}";
            assertThatThrownBy(() -> parse(file(json)))
                    .isInstanceOf(IllegalStateException.class).hasMessageContaining("symbol");
        }

        @Test
        @DisplayName("argument names must be exact too: no blanks, spaces, invisible or non-ASCII characters (a hidden character would silently switch off the target check)")
        void badArgumentNames() {
            for (String bad : new String[]{"", " ", "sym bol", " symbol",
                    "symbol\u00A0", "sym\u200Bbol", "symb\u00F6l"}) {
                String json = file(GOOD_READ.replace("\"symbol\"", "\"" + bad + "\""));
                assertThatThrownBy(() -> parse(json)).as("arg '%s'", bad).isInstanceOf(IllegalStateException.class);
            }
        }

        @Test
        @DisplayName("every problem in the file is reported together, not just the first")
        void allProblemsReported() {
            String a = GOOD_READ.replace("\"srv_quote\"", "\"srv_*\"");
            String b = "{\"type\":\"TOOL\",\"name\":\"srv_send\",\"effect\":\"SEND\",\"outsideContent\":false}";
            assertThatThrownBy(() -> parse(file(a + "," + b)))
                    .isInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("srv_*")
                    .hasMessageContaining("srv_send");
        }
    }

    // ── A review that fits its tool (engine plan M1) ───────────────────────────────────────────────────

    @Nested
    @DisplayName("matchesSchema")
    class MatchesSchema {

        private final ToolLabel order = new ToolLabel(CapabilityType.TOOL, "srv_order", ToolEffect.WRITE, "symbol",
                false, "side", "quantity", null, false, "n");
        private final ToolLabel movers = new ToolLabel(CapabilityType.TOOL, "srv_movers", ToolEffect.READ, null, false,
                null, null, null, false, "n");

        @Test
        @DisplayName("fits when the tool has every input the review names; extra inputs don't matter")
        void fits() {
            assertThat(ToolLabelCatalog.matchesSchema(order,
                    "{\"properties\":{\"symbol\":{},\"side\":{},\"quantity\":{},\"note\":{}}}")).isTrue();
        }

        @Test
        @DisplayName("doesn't fit when an input it names is gone or renamed, or the tool shows no readable inputs")
        void doesNotFit() {
            assertThat(ToolLabelCatalog.matchesSchema(order, "{\"properties\":{\"symbol\":{},\"side\":{},"
                    + "\"qty\":{}}}")).isFalse();
            assertThat(ToolLabelCatalog.matchesSchema(order, null)).isFalse();
            assertThat(ToolLabelCatalog.matchesSchema(order, "not json")).isFalse();
            assertThat(ToolLabelCatalog.matchesSchema(null, "{\"properties\":{}}")).isFalse();
        }

        @Test
        @DisplayName("a review naming no inputs always fits")
        void namesNoInputs() {
            assertThat(ToolLabelCatalog.matchesSchema(movers, null)).isTrue();
            assertThat(ToolLabelCatalog.matchesSchema(movers, "{\"properties\":{\"anything\":{}}}")).isTrue();
        }
    }
}
