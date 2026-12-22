package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.ws.wsAgenticSecurityGateway.intent.model.LabelRiskTier;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelRole;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolEffect;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolLabel;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.core.io.ClassPathResource;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The finance reference pack and the pack reader's checks (engine M3, build order step 34). The pack is the source of
 * the demo's labels: each label is bound to the server or agent it belongs to, the tool's own name there and the exact
 * tool version it was written for, and carries the risk tier the plan gives its effect. The reader refuses anything
 * ambiguous: a typo, a duplicate, a wildcard, a name the gateway wouldn't give the tool, an unknown fingerprint
 * format, a role that makes no sense for the effect, or a risk tier a pack may not set.
 */
class LabelPackTest {

    static final String PIN = "ME-h35xaWt9pV45QgZeahwbJQJ_eXSMzgAM9igjG9sM";

    private static LabelPack parse(String json) {
        return LabelPack.parse(new ByteArrayInputStream(json.getBytes(StandardCharsets.UTF_8)), "test.json");
    }

    private static String file(String labels) {
        return "{\"version\": 2, \"pack\": \"test\", \"packVersion\": 1, \"labels\": [" + labels + "]}";
    }

    private static String tool(String owner, String key, String effect, String roles, String tier) {
        return "{\"type\":\"TOOL\",\"protocol\":\"MCP\",\"owner\":\"" + owner + "\",\"key\":\"" + key
                + "\",\"name\":\"" + owner + "_" + key + "\",\"pinFormat\":\"mcp.tool/1\",\"pin\":\"" + PIN
                + "\",\"effect\":\"" + effect + "\"" + roles + ",\"outsideContent\":false,\"riskTier\":\"" + tier
                + "\"}";
    }

    private static final String GOOD_READ = tool("srv", "quote", "READ", ",\"targetArg\":\"symbol\"", "NONE");

    private static final String GOOD_SKILL = "{\"type\":\"SKILL\",\"protocol\":\"A2A\",\"owner\":\"news\","
            + "\"key\":\"sentiment\",\"name\":\"news.sentiment\",\"pinFormat\":\"a2a.skill/1\",\"pin\":\"" + PIN
            + "\",\"effect\":\"READ\",\"outsideContent\":true,\"riskTier\":\"NONE\"}";

    // ── The finance reference pack ──────────────────────────────────────────────────────────────────────

    @Nested
    @DisplayName("finance reference pack")
    class Finance {

        private final LabelPack pack = LabelPack.load(LabelPack.FINANCE);

        private ToolLabel label(CapabilityType type, String name) {
            return pack.labels().stream().map(LabelPack.PackLabel::label)
                    .filter(l -> l.type() == type && l.name().equals(name)).findFirst()
                    .orElseThrow(() -> new AssertionError("no label for " + type + " " + name));
        }

        private LabelPack.PackLabel packLabel(String name) {
            return pack.labels().stream().filter(p -> p.label().name().equals(name)).findFirst().orElseThrow();
        }

        @Test
        @DisplayName("loads cleanly: the 8 Alpha Vantage tools, the 4 demo tools and the 4 demo skills, as the "
                + "finance setup's version 4, exported from the Intent setup page")
        void loadsCleanly() {
            assertThat(pack.labels()).hasSize(16);
            assertThat(pack.labels().stream().filter(p -> p.type() == CapabilityType.TOOL)).hasSize(12);
            assertThat(pack.labels().stream().filter(p -> p.type() == CapabilityType.SKILL)).hasSize(4);
            assertThat(pack.id()).isEqualTo("finance");
            assertThat(pack.packVersion()).isEqualTo(4);
            assertThat(pack.source()).isEqualTo("pack:finance/4");
            assertThat(pack.displayName()).isEqualTo("Finance reference pack");
        }

        @Test
        @DisplayName("each label is bound to its real server or agent, the tool's own name there and a fingerprint")
        void bindings() {
            Map<String, Set<String>> byOwner = pack.labels().stream().collect(Collectors.groupingBy(
                    LabelPack.PackLabel::owner, Collectors.mapping(LabelPack.PackLabel::key, Collectors.toSet())));
            assertThat(byOwner).containsOnlyKeys("alphavantage", "broker", "advisor", "market-data", "fundamentals",
                    "news");
            assertThat(byOwner.get("alphavantage")).containsExactlyInAnyOrder("GLOBAL_QUOTE", "COMPANY_OVERVIEW",
                    "EARNINGS", "BALANCE_SHEET", "TIME_SERIES_DAILY", "TIME_SERIES_INTRADAY", "NEWS_SENTIMENT",
                    "TOP_GAINERS_LOSERS");
            assertThat(byOwner.get("broker")).containsExactlyInAnyOrder("place_order", "send_report",
                    "news_sentiment", "market_data");
            for (LabelPack.PackLabel p : pack.labels()) {
                assertThat(p.pin()).as(p.label().name()).matches("[A-Za-z0-9_-]{43}");
                assertThat(p.protocol()).as(p.label().name())
                        .isEqualTo(p.type() == CapabilityType.TOOL ? "MCP" : "A2A");
                assertThat(p.pinFormat()).as(p.label().name())
                        .isEqualTo(p.type() == CapabilityType.TOOL ? "mcp.tool/1" : "a2a.skill/1");
            }
        }

        @Test
        @DisplayName("risk tiers: reads none, handovers medium, the paper order and the outbox high")
        void riskTiers() {
            for (LabelPack.PackLabel p : pack.labels()) {
                LabelRiskTier expected = switch (p.label().effect()) {
                    case READ -> LabelRiskTier.NONE;
                    case HANDOVER -> LabelRiskTier.MEDIUM; // work handed to an agent that acts through the gateway
                    case WRITE, SEND -> LabelRiskTier.HIGH;
                };
                assertThat(p.riskTier()).as(p.label().name()).isEqualTo(expected);
            }
            assertThat(packLabel("broker_place_order").riskTier()).isEqualTo(LabelRiskTier.HIGH);
            assertThat(packLabel("broker_send_report").riskTier()).isEqualTo(LabelRiskTier.HIGH);
        }

        @Test
        @DisplayName("Alpha Vantage single-target reads: target is `symbol`, no outside content")
        void singleTargetReads() {
            for (String name : new String[]{"alphavantage_GLOBAL_QUOTE", "alphavantage_COMPANY_OVERVIEW",
                    "alphavantage_EARNINGS", "alphavantage_BALANCE_SHEET", "alphavantage_TIME_SERIES_DAILY",
                    "alphavantage_TIME_SERIES_INTRADAY"}) {
                ToolLabel l = label(CapabilityType.TOOL, name);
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
        void newsTool() {
            ToolLabel l = label(CapabilityType.TOOL, "alphavantage_NEWS_SENTIMENT");
            assertThat(l.effect()).isEqualTo(ToolEffect.READ);
            assertThat(l.targetArg()).isEqualTo("tickers");
            assertThat(l.targetIsList()).isTrue();
            assertThat(l.outsideContent()).isTrue();
        }

        @Test
        @DisplayName("market-wide movers tool: read with no target, no outside content")
        void moversTool() {
            ToolLabel l = label(CapabilityType.TOOL, "alphavantage_TOP_GAINERS_LOSERS");
            assertThat(l.effect()).isEqualTo(ToolEffect.READ);
            assertThat(l.targetArg()).isNull();
            assertThat(l.outsideContent()).isFalse();
        }

        @Test
        @DisplayName("demo tools: the paper order, the outbox, the news fixture and the sample market data carry the "
                + "roles the facts read")
        void demoTools() {
            ToolLabel order = label(CapabilityType.TOOL, "broker_place_order");
            assertThat(order.effect()).isEqualTo(ToolEffect.WRITE);
            assertThat(order.targetArg()).isEqualTo("symbol");
            assertThat(order.targetIsList()).isFalse();
            assertThat(order.sideArg()).isEqualTo("side");
            assertThat(order.quantityArg()).isEqualTo("quantity");
            assertThat(order.recipientArg()).isNull();
            assertThat(order.outsideContent()).isFalse();

            ToolLabel send = label(CapabilityType.TOOL, "broker_send_report");
            assertThat(send.effect()).isEqualTo(ToolEffect.SEND);
            assertThat(send.recipientArg()).isEqualTo("to");
            assertThat(send.targetArg()).isNull();
            assertThat(send.sideArg()).isNull();
            assertThat(send.quantityArg()).isNull();
            assertThat(send.outsideContent()).isFalse();

            ToolLabel news = label(CapabilityType.TOOL, "broker_news_sentiment");
            assertThat(news.effect()).isEqualTo(ToolEffect.READ);
            assertThat(news.targetArg()).isEqualTo("tickers");
            assertThat(news.targetIsList()).isTrue();
            assertThat(news.outsideContent()).isTrue();
            assertThat(news.sideArg()).isNull();
            assertThat(news.quantityArg()).isNull();
            assertThat(news.recipientArg()).isNull();

            ToolLabel marketData = label(CapabilityType.TOOL, "broker_market_data");
            assertThat(marketData.effect()).isEqualTo(ToolEffect.READ);
            assertThat(marketData.targetArg()).isEqualTo("symbol");
            assertThat(marketData.targetIsList()).isFalse();
            assertThat(marketData.sideArg()).isNull();
            assertThat(marketData.quantityArg()).isNull();
            assertThat(marketData.recipientArg()).isNull();
            assertThat(marketData.outsideContent()).isFalse();
        }

        @Test
        @DisplayName("the 4 skills are handovers with no argument roles; only the news skill brings in outside content")
        void skills() {
            for (String name : new String[]{"advisor.analyze", "market-data.quote", "fundamentals.earnings",
                    "news.sentiment"}) {
                ToolLabel l = label(CapabilityType.SKILL, name);
                assertThat(l.effect()).as(name).isEqualTo(ToolEffect.HANDOVER); // each agent acts through the gateway
                assertThat(l.targetArg()).as(name).isNull();
                assertThat(l.outsideContent()).as(name).isEqualTo(name.equals("news.sentiment"));
            }
        }

        @Test
        @DisplayName("nothing in the pack names a company: no ticker values anywhere, only argument names")
        void noTickerValues() throws IOException {
            String text;
            try (InputStream in = new ClassPathResource(LabelPack.FINANCE).getInputStream()) {
                text = new String(in.readAllBytes(), StandardCharsets.UTF_8);
            }
            assertThat(text).doesNotContainPattern("(?i)\\b(tsla|aapl|msft|nvda|ibm|tesla|apple|microsoft|nvidia)\\b");
        }

        @Test
        @DisplayName("every label carries a note saying where its evidence came from")
        void everyLabelHasANote() {
            pack.labels().forEach(p -> assertThat(p.label().note()).as("note for %s", p.label().name()).isNotBlank());
        }

        @Test
        @DisplayName("a label's content digest changes with what the checks read, its risk tier and its note, and "
                + "nothing else")
        void contentDigest() {
            LabelPack.PackLabel order = packLabel("broker_place_order");
            ToolLabel l = order.label();
            String same = LabelPack.contentJson(new ToolLabel(l.type(), l.name(), l.effect(), l.targetArg(),
                    l.targetIsList(), l.sideArg(), l.quantityArg(), l.recipientArg(), l.outsideContent(), l.note()),
                    order.riskTier());
            assertThat(same).isEqualTo(order.contentJson());
            String otherQty = LabelPack.contentJson(new ToolLabel(l.type(), l.name(), l.effect(), l.targetArg(),
                    l.targetIsList(), l.sideArg(), "qty", l.recipientArg(), l.outsideContent(), l.note()),
                    order.riskTier());
            assertThat(otherQty).isNotEqualTo(order.contentJson());
            assertThat(LabelPack.contentJson(l, LabelRiskTier.MEDIUM)).isNotEqualTo(order.contentJson());
            assertThat(order.contentS256()).matches("[A-Za-z0-9_-]{43}");
        }
    }

    // ── Input roles (build order step 83) ───────────────────────────────────────────────────────────────

    @Nested
    @DisplayName("what a tool's other inputs are for")
    class InputRoles {

        private String withInputs(String inputs) {
            return GOOD_READ.substring(0, GOOD_READ.length() - 1) + "," + inputs + "}";
        }

        private String format3(String labels) {
            return file(labels).replace("\"version\": 2", "\"version\": 3");
        }

        @Test
        @DisplayName("format 3 reads each input's role and a fixed input's value into the label, and its content")
        void read() {
            LabelPack pack = parse(format3(withInputs("\"inputs\":{\"limit\":\"PAGE_SIZE\",\"region\":\"PINNED\","
                    + "\"debug\":\"FORBIDDEN\"},\"pinned\":{\"region\":\"EU\"}")));
            ToolLabel l = pack.labels().get(0).label();
            assertThat(l.inputs()).containsExactlyInAnyOrderEntriesOf(Map.of("limit", LabelRole.PAGE_SIZE, "region",
                    LabelRole.PINNED, "debug", LabelRole.FORBIDDEN));
            assertThat(l.pinned()).containsExactlyEntriesOf(Map.of("region", "EU"));
            assertThat(pack.labels().get(0).contentJson())
                    .contains("\"inputs\":{\"debug\":\"FORBIDDEN\",\"limit\":\"PAGE_SIZE\",\"region\":\"PINNED\"}")
                    .contains("\"pinned\":{\"region\":\"EU\"}");
        }

        @Test
        @DisplayName("a label with no input roles keeps the content it always had, in either format")
        void sameContentWithout() {
            LabelPack.PackLabel two = parse(file(GOOD_READ)).labels().get(0);
            LabelPack.PackLabel three = parse(format3(GOOD_READ)).labels().get(0);
            assertThat(three.contentJson()).isEqualTo(two.contentJson()).doesNotContain("inputs")
                    .doesNotContain("pinned");
            assertThat(three.contentS256()).isEqualTo(two.contentS256());
            LabelPack.PackLabel roles = parse(format3(withInputs("\"inputs\":{\"limit\":\"PAGE_SIZE\"}")))
                    .labels().get(0);
            assertThat(roles.contentS256()).isNotEqualTo(two.contentS256());
        }

        @Test
        @DisplayName("format 2 can't carry input roles: they need format 3")
        void needsFormat3() {
            assertThatThrownBy(() -> parse(file(withInputs("\"inputs\":{\"limit\":\"PAGE_SIZE\"}"))))
                    .isInstanceOf(IllegalStateException.class).hasMessageContaining("need format 3");
            assertThatThrownBy(() -> parse(file(withInputs("\"pinned\":{}"))))
                    .isInstanceOf(IllegalStateException.class).hasMessageContaining("need format 3");
        }

        @Test
        @DisplayName("refused: a skill with roles, a checked input listed again, a missing role, an inexact name")
        void refused() {
            String skill = GOOD_SKILL.substring(0, GOOD_SKILL.length() - 1) + ",\"inputs\":{\"q\":\"QUERY\"}}";
            assertThatThrownBy(() -> parse(format3(skill))).isInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("a skill carries only free text");
            assertThatThrownBy(() -> parse(format3(withInputs("\"inputs\":{\"symbol\":\"SCOPE\"}"))))
                    .isInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("input 'symbol' already has its role from the label's checks");
            assertThatThrownBy(() -> parse(format3(withInputs("\"inputs\":{\"limit\":null}"))))
                    .isInstanceOf(IllegalStateException.class).hasMessageContaining("input 'limit' has no role");
            assertThatThrownBy(() -> parse(format3(withInputs("\"inputs\":{\"page size\":\"PAGE_SIZE\"}"))))
                    .isInstanceOf(IllegalStateException.class).hasMessageContaining("name each input exactly");
            assertThatThrownBy(() -> parse(format3(withInputs("\"inputs\":{\"limit\":\"SOMETHING\"}"))))
                    .isInstanceOf(IllegalStateException.class);
        }

        private String format4(String labels) {
            return file(labels).replace("\"version\": 2", "\"version\": 4");
        }

        @Test
        @DisplayName("Build order step 84: format 4 reads the values approved for each scope input into the label and "
                + "its content; a scope input of an older format takes any value, as it did")
        void scopes() {
            LabelPack.PackLabel l = parse(format4(withInputs("\"inputs\":{\"range\":\"SCOPE\",\"month\":"
                    + "\"SCOPE\"},\"scopes\":{\"range\":{\"values\":[\"5y\",\"1y\"]},\"month\":{\"any\":true}}")))
                    .labels().get(0);
            assertThat(l.label().scopes()).containsExactlyInAnyOrderEntriesOf(Map.of("range",
                    com.ws.wsAgenticSecurityGateway.intent.model.ScopeSet.of(List.of("1y", "5y")), "month",
                    com.ws.wsAgenticSecurityGateway.intent.model.ScopeSet.ANY));
            assertThat(l.contentJson()).contains("\"scopes\":{\"month\":{\"any\":true},\"range\":{\"values\":"
                    + "[\"1y\",\"5y\"]}}");
            LabelPack.PackLabel old = parse(format3(withInputs("\"inputs\":{\"range\":\"SCOPE\"}"))).labels().get(0);
            assertThat(old.label().scopes()).containsExactlyEntriesOf(Map.of("range",
                    com.ws.wsAgenticSecurityGateway.intent.model.ScopeSet.ANY));
            assertThat(old.contentJson()).as("what it means, in its content")
                    .contains("\"scopes\":{\"range\":{\"any\":true}}");
            assertThat(parse(format3(withInputs("\"inputs\":{\"limit\":\"PAGE_SIZE\"}"))).labels().get(0)
                    .contentJson()).as("no scope input: the content it always had").doesNotContain("scopes");
            LabelPack.PackLabel none = parse(format4(withInputs("\"inputs\":{\"range\":\"SCOPE\"}"))).labels()
                    .get(0);
            assertThat(none.label().scopes()).as("format 4 with no values: every value asks").isEmpty();

            assertThatThrownBy(() -> parse(format3(withInputs("\"inputs\":{\"range\":\"SCOPE\"},\"scopes\":"
                    + "{\"range\":{\"any\":true}}")))).isInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("scopes need format 4");
            for (String[] bad : new String[][]{
                    {"{\"limit\":{\"any\":true}}", "which inputs doesn't mark SCOPE"},
                    {"{\"range\":{}}", "must list at least one value or take any value"},
                    {"{\"range\":{\"values\":[]}}", "must list at least one value or take any value"},
                    {"{\"range\":{\"any\":true,\"values\":[\"1y\"]}}", "takes any value, so it lists none"},
                    {"{\"range\":{\"values\":[\"" + "x".repeat(101) + "\"]}}", "must be plain text of 1 to 100"}}) {
                assertThatThrownBy(() -> parse(format4(withInputs("\"inputs\":{\"range\":\"SCOPE\",\"limit\":"
                        + "\"PAGE_SIZE\"},\"scopes\":" + bad[0])))).as(bad[0])
                        .isInstanceOf(IllegalStateException.class).hasMessageContaining(bad[1]);
            }
        }

        @Test
        @DisplayName("a fixed input needs its one value, and only a fixed input has one: plain, short, no spaces around")
        void pinned() {
            assertThatThrownBy(() -> parse(format3(withInputs("\"inputs\":{\"region\":\"PINNED\"}"))))
                    .isInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("input 'region' is pinned, so pinned must give its one value");
            assertThatThrownBy(() -> parse(format3(withInputs("\"inputs\":{\"region\":\"SCOPE\"},"
                    + "\"pinned\":{\"region\":\"EU\"}")))).isInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("pinned gives a value for 'region', which inputs doesn't mark PINNED");
            for (String bad : List.of("\"\"", "\" EU\"", "\"" + "x".repeat(257) + "\"")) {
                assertThatThrownBy(() -> parse(format3(withInputs("\"inputs\":{\"region\":\"PINNED\"},"
                        + "\"pinned\":{\"region\":" + bad + "}")))).as(bad).isInstanceOf(IllegalStateException.class)
                        .hasMessageContaining("the pinned value of 'region' must be plain text");
            }
            assertThat(parse(format3(withInputs("\"inputs\":{\"region\":\"PINNED\"},\"pinned\":{\"region\":\""
                    + "x".repeat(256) + "\"}"))).labels().get(0).label().pinned()).containsKey("region");
        }

        @Test
        @DisplayName("at most 64 inputs get roles")
        void most() {
            StringBuilder many = new StringBuilder("\"inputs\":{");
            for (int i = 0; i < 65; i++) {
                many.append(i == 0 ? "" : ",").append("\"in").append(i).append("\":\"IGNORABLE\"");
            }
            assertThatThrownBy(() -> parse(format3(withInputs(many + "}")))).isInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("at most 64 inputs");
        }
    }

    // ── Names for people ────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("where a label came from reads as a name for people; another source is shown as it is")
    void displayNames() {
        assertThat(LabelPack.displayName("pack:finance/1")).isEqualTo("Finance reference pack");
        assertThat(LabelPack.displayName("pack:customer-support/3")).isEqualTo("Customer support reference pack");
        assertThat(LabelPack.displayName("admin")).isEqualTo("admin");
        assertThat(LabelPack.displayName(null)).isNull();
        LabelPack pack = parse(file(GOOD_READ));
        assertThat(pack.isSourceOf("pack:test/1")).isTrue();
        assertThat(pack.isSourceOf("pack:test/7")).isTrue();
        assertThat(pack.isSourceOf("pack:testing/1")).isFalse();
        assertThat(pack.isSourceOf(null)).isFalse();
    }

    // ── The reader's checks ─────────────────────────────────────────────────────────────────────────────

    @Nested
    @DisplayName("reader checks")
    class Checks {

        @Test
        @DisplayName("a well-formed pack loads")
        void wellFormed() {
            LabelPack pack = parse(file(GOOD_READ + "," + GOOD_SKILL));
            assertThat(pack.labels()).hasSize(2);
            LabelPack.PackLabel p = pack.labels().get(0);
            assertThat(p.owner()).isEqualTo("srv");
            assertThat(p.key()).isEqualTo("quote");
            assertThat(p.label().name()).isEqualTo("srv_quote");
            assertThat(p.pin()).isEqualTo(PIN);
            assertThat(p.riskTier()).isEqualTo(LabelRiskTier.NONE);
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
            assertThatThrownBy(() -> parse(file(GOOD_READ.replace("\"targetArg\"", "\"targetArgs\""))))
                    .isInstanceOf(IllegalStateException.class);
        }

        @Test
        @DisplayName("a key written twice inside one label → refused")
        void duplicateJsonKey() {
            String twice = GOOD_READ.replace("\"effect\":\"READ\"", "\"effect\":\"READ\",\"effect\":\"WRITE\"");
            assertThatThrownBy(() -> parse(file(twice))).isInstanceOf(IllegalStateException.class);
        }

        @Test
        @DisplayName("an effect, type or risk tier outside the allowed values, or given as a number → refused")
        void badEnums() {
            for (String bad : new String[]{
                    GOOD_READ.replace("\"READ\"", "\"read\""),
                    GOOD_READ.replace("\"READ\"", "\"UPDATE\""),
                    GOOD_READ.replace("\"READ\"", "0"),
                    GOOD_READ.replace("\"TOOL\"", "\"FUNCTION\""),
                    GOOD_READ.replace("\"NONE\"", "\"none\""),
                    GOOD_READ.replace("\"NONE\"", "\"CRITICAL\"")}) {
                assertThatThrownBy(() -> parse(file(bad))).as(bad).isInstanceOf(IllegalStateException.class);
            }
        }

        @Test
        @DisplayName("wrong or missing format version, a bad pack id or version, or no labels → refused")
        void fileFields() {
            assertThatThrownBy(() -> parse(file(GOOD_READ).replace("\"version\": 2", "\"version\": 1")))
                    .isInstanceOf(IllegalStateException.class).hasMessageContaining("version must be 4, 3 or 2");
            assertThatThrownBy(() -> parse(file(GOOD_READ).replace("\"version\": 2", "\"version\": 5")))
                    .isInstanceOf(IllegalStateException.class).hasMessageContaining("version must be 4, 3 or 2");
            assertThatThrownBy(() -> parse(file(GOOD_READ).replace("\"version\": 2, ", "")))
                    .isInstanceOf(IllegalStateException.class).hasMessageContaining("version must be 4, 3 or 2");
            assertThatThrownBy(() -> parse(file(GOOD_READ).replace("\"pack\": \"test\"", "\"pack\": \"Test Pack\"")))
                    .isInstanceOf(IllegalStateException.class).hasMessageContaining("pack must be a short id");
            assertThatThrownBy(() -> parse(file(GOOD_READ).replace("\"pack\": \"test\", ", "")))
                    .isInstanceOf(IllegalStateException.class).hasMessageContaining("pack must be a short id");
            assertThatThrownBy(() -> parse(file(GOOD_READ).replace("\"packVersion\": 1", "\"packVersion\": 0")))
                    .isInstanceOf(IllegalStateException.class).hasMessageContaining("packVersion");
            assertThatThrownBy(() -> parse(file("")))
                    .isInstanceOf(IllegalStateException.class).hasMessageContaining("no labels");
        }

        @Test
        @DisplayName("the same server or agent and name labelled twice → refused")
        void duplicateLabel() {
            assertThatThrownBy(() -> parse(file(GOOD_READ + "," + GOOD_READ)))
                    .isInstanceOf(IllegalStateException.class).hasMessageContaining("more than once");
        }

        @Test
        @DisplayName("two tools that would get the same public name (server 'a' tool 'b_c', server 'a_b' tool 'c') → "
                + "refused")
        void sameNameTwoRegistrations() {
            String one = tool("a", "b_c", "READ", "", "NONE");
            String two = tool("a_b", "c", "READ", "", "NONE");
            assertThatThrownBy(() -> parse(file(one + "," + two)))
                    .isInstanceOf(IllegalStateException.class).hasMessageContaining("more than once");
        }

        @Test
        @DisplayName("a tool and a skill may share a public name: they are different capabilities")
        void sameNameDifferentType() {
            String t = tool("a.b", "c", "READ", "", "NONE");
            String s = GOOD_SKILL.replace("\"owner\":\"news\"", "\"owner\":\"a\"")
                    .replace("\"key\":\"sentiment\"", "\"key\":\"b_c\"")
                    .replace("\"name\":\"news.sentiment\"", "\"name\":\"a.b_c\"");
            assertThat(parse(file(t + "," + s)).labels()).hasSize(2);
        }

        @Test
        @DisplayName("the name must be the one the gateway gives the tool or skill: <server>_<tool>, <agent>.<skill>")
        void nameMustBePublished() {
            assertThatThrownBy(() -> parse(file(GOOD_READ.replace("\"name\":\"srv_quote\"", "\"name\":\"srv.quote\""))))
                    .isInstanceOf(IllegalStateException.class).hasMessageContaining("srv_quote");
            assertThatThrownBy(() -> parse(file(GOOD_SKILL.replace("\"name\":\"news.sentiment\"",
                    "\"name\":\"news_sentiment\"")))).isInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("news.sentiment");
        }

        @Test
        @DisplayName("names, servers and tool names must be exact: no wildcards, blanks, spaces, invisible or "
                + "non-ASCII characters")
        void exactNamesOnly() {
            for (String bad : new String[]{"srv_*", "srv_?", "", "  ", " srv_quote", "srv quote",
                    "srv quote", "srv​quote", "﻿srv_quote", "srv_quoté", "srv_\u0000"}) {
                String json = file(GOOD_READ.replace("\"srv_quote\"", "\"" + bad + "\""));
                assertThatThrownBy(() -> parse(json)).as("name '%s'", bad).isInstanceOf(IllegalStateException.class);
            }
            for (String bad : new String[]{"*", "s?v", "", " srv", "s​rv", "sré"}) {
                assertThatThrownBy(() -> parse(file(GOOD_READ.replace("\"owner\":\"srv\"", "\"owner\":\"" + bad
                        + "\"")))).as("owner '%s'", bad).isInstanceOf(IllegalStateException.class);
                assertThatThrownBy(() -> parse(file(GOOD_READ.replace("\"key\":\"quote\"", "\"key\":\"" + bad
                        + "\"")))).as("key '%s'", bad).isInstanceOf(IllegalStateException.class);
            }
            assertThatThrownBy(() -> parse(file(GOOD_READ.replace("\"name\":\"srv_quote\",", ""))))
                    .isInstanceOf(IllegalStateException.class).hasMessageContaining("name is missing");
            assertThatThrownBy(() -> parse(file(GOOD_READ.replace("\"owner\":\"srv\",", ""))))
                    .isInstanceOf(IllegalStateException.class).hasMessageContaining("owner is missing");
            assertThatThrownBy(() -> parse(file(GOOD_READ.replace("\"key\":\"quote\",", ""))))
                    .isInstanceOf(IllegalStateException.class).hasMessageContaining("key is missing");
        }

        @Test
        @DisplayName("the protocol must match the kind: MCP for a tool, A2A for a skill")
        void protocol() {
            assertThatThrownBy(() -> parse(file(GOOD_READ.replace("\"MCP\"", "\"A2A\""))))
                    .isInstanceOf(IllegalStateException.class).hasMessageContaining("protocol must be MCP");
            assertThatThrownBy(() -> parse(file(GOOD_SKILL.replace("\"A2A\"", "\"MCP\""))))
                    .isInstanceOf(IllegalStateException.class).hasMessageContaining("protocol must be A2A");
            assertThatThrownBy(() -> parse(file(GOOD_READ.replace("\"protocol\":\"MCP\",", ""))))
                    .isInstanceOf(IllegalStateException.class).hasMessageContaining("protocol is missing");
        }

        @Test
        @DisplayName("the version written for needs a released fingerprint format for the same kind, and a "
                + "fingerprint of the right shape")
        void fingerprint() {
            assertThatThrownBy(() -> parse(file(GOOD_READ.replace("mcp.tool/1", "mcp.tool/9"))))
                    .isInstanceOf(IllegalStateException.class).hasMessageContaining("released fingerprint format");
            assertThatThrownBy(() -> parse(file(GOOD_READ.replace("mcp.tool/1", "a2a.skill/1"))))
                    .isInstanceOf(IllegalStateException.class).hasMessageContaining("another kind");
            assertThatThrownBy(() -> parse(file(GOOD_READ.replace("\"pinFormat\":\"mcp.tool/1\",", ""))))
                    .isInstanceOf(IllegalStateException.class).hasMessageContaining("pinFormat is missing");
            for (String bad : new String[]{PIN.substring(1), PIN + "A", PIN.replace('-', '+'), PIN.replace('_', '/'),
                    PIN.substring(1) + "="}) {
                assertThatThrownBy(() -> parse(file(GOOD_READ.replace(PIN, bad)))).as(bad)
                        .isInstanceOf(IllegalStateException.class).hasMessageContaining("pin must be a fingerprint");
            }
            assertThatThrownBy(() -> parse(file(GOOD_READ.replace("\"pin\":\"" + PIN + "\",", ""))))
                    .isInstanceOf(IllegalStateException.class).hasMessageContaining("pin is missing");
        }

        @Test
        @DisplayName("risk tiers: a read is none, a write medium or high (never low: only an admin marks a change "
                + "low), a send high; it must be stated")
        void riskTierRules() {
            assertThatThrownBy(() -> parse(file(GOOD_READ.replace("\"NONE\"", "\"LOW\""))))
                    .isInstanceOf(IllegalStateException.class).hasMessageContaining("a read's riskTier must be NONE");
            String write = tool("srv", "order", "WRITE", ",\"targetArg\":\"symbol\"", "%s");
            assertThat(parse(file(String.format(write, "MEDIUM"))).labels()).hasSize(1);
            assertThat(parse(file(String.format(write, "HIGH"))).labels()).hasSize(1);
            assertThatThrownBy(() -> parse(file(String.format(write, "LOW"))))
                    .isInstanceOf(IllegalStateException.class).hasMessageContaining("only an admin");
            assertThatThrownBy(() -> parse(file(String.format(write, "NONE"))))
                    .isInstanceOf(IllegalStateException.class).hasMessageContaining("MEDIUM or HIGH");
            String send = tool("srv", "send", "SEND", ",\"recipientArg\":\"to\"", "%s");
            assertThat(parse(file(String.format(send, "HIGH"))).labels()).hasSize(1);
            assertThatThrownBy(() -> parse(file(String.format(send, "MEDIUM"))))
                    .isInstanceOf(IllegalStateException.class).hasMessageContaining("a send's riskTier must be HIGH");
            assertThatThrownBy(() -> parse(file(GOOD_READ.replace(",\"riskTier\":\"NONE\"", ""))))
                    .isInstanceOf(IllegalStateException.class).hasMessageContaining("riskTier is missing");
        }

        @Test
        @DisplayName("step 39: only a skill hands work to another agent, and a handover is medium or high (only an "
                + "admin marks one low)")
        void handoverRules() {
            String handover = GOOD_SKILL.replace("\"effect\":\"READ\"", "\"effect\":\"HANDOVER\"");
            for (String tier : new String[]{"MEDIUM", "HIGH"}) {
                assertThat(parse(file(handover.replace("\"NONE\"", "\"" + tier + "\""))).labels()).as(tier)
                        .singleElement().satisfies(l -> assertThat(l.label().effect()).isEqualTo(ToolEffect.HANDOVER));
            }
            assertThatThrownBy(() -> parse(file(handover.replace("\"NONE\"", "\"LOW\""))))
                    .isInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("a handover's riskTier must be MEDIUM or HIGH");
            assertThatThrownBy(() -> parse(file(handover)))
                    .isInstanceOf(IllegalStateException.class).hasMessageContaining("only an admin can mark one LOW");
            assertThatThrownBy(() -> parse(file(tool("srv", "delegate", "HANDOVER", "", "MEDIUM"))))
                    .isInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("only a skill can hand work to another agent");
        }

        @Test
        @DisplayName("type and effect are required; outside content must be stated, never assumed")
        void requiredFields() {
            assertThatThrownBy(() -> parse(file(GOOD_READ.replace("\"type\":\"TOOL\",", ""))))
                    .isInstanceOf(IllegalStateException.class).hasMessageContaining("type is missing");
            assertThatThrownBy(() -> parse(file(GOOD_READ.replace("\"effect\":\"READ\",", ""))))
                    .isInstanceOf(IllegalStateException.class).hasMessageContaining("effect is missing");
            assertThatThrownBy(() -> parse(file(GOOD_READ.replace(",\"outsideContent\":false", ""))))
                    .isInstanceOf(IllegalStateException.class).hasMessageContaining("outsideContent");
        }

        @Test
        @DisplayName("a config pack labels tools and skills only: a prompt or resource is labelled on the setup page "
                + "(build order step 85) → refused, saying so")
        void promptsAndResourcesRefused() {
            for (String type : new String[]{"PROMPT", "RESOURCE", "RESOURCE_TEMPLATE"}) {
                String json = file(GOOD_READ.replace("\"TOOL\"", "\"" + type + "\""));
                assertThatThrownBy(() -> parse(json)).as(type)
                        .isInstanceOf(IllegalStateException.class).hasMessageContaining(type)
                        .hasMessageContaining("prompts and resources are labelled on the setup page");
            }
        }

        @Test
        @DisplayName("skills carry only free text, so a skill with any argument role → refused")
        void skillWithRoles() {
            String skill = GOOD_SKILL.replace("\"outsideContent\"", "\"targetArg\":\"input\",\"outsideContent\"");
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
            assertThatThrownBy(() -> parse(file(tool("srv", "order", "WRITE", ",\"sideArg\":\"side\"", "HIGH"))))
                    .isInstanceOf(IllegalStateException.class).hasMessageContaining("target");
            assertThatThrownBy(() -> parse(file(tool("srv", "order", "WRITE",
                    ",\"targetArg\":\"symbol\",\"recipientArg\":\"to\"", "HIGH"))))
                    .isInstanceOf(IllegalStateException.class);
            assertThat(parse(file(tool("srv", "order", "WRITE",
                    ",\"targetArg\":\"symbol\",\"sideArg\":\"side\",\"quantityArg\":\"qty\"", "HIGH"))).labels())
                    .hasSize(1);
        }

        @Test
        @DisplayName("a send must name its recipient, and may not name a side or quantity")
        void sendRules() {
            assertThatThrownBy(() -> parse(file(tool("srv", "send", "SEND", "", "HIGH"))))
                    .isInstanceOf(IllegalStateException.class).hasMessageContaining("recipient");
            assertThatThrownBy(() -> parse(file(tool("srv", "send", "SEND",
                    ",\"recipientArg\":\"to\",\"quantityArg\":\"n\"", "HIGH"))))
                    .isInstanceOf(IllegalStateException.class);
            assertThat(parse(file(tool("srv", "send", "SEND", ",\"recipientArg\":\"to\"", "HIGH"))).labels())
                    .hasSize(1);
        }

        @Test
        @DisplayName("targetIsList left out means a single value")
        void targetIsListOmitted_meansSingle() {
            ToolLabel l = parse(file(GOOD_READ)).labels().get(0).label();
            assertThat(l.targetIsList()).isFalse();
            assertThat(l.targets(Map.of("symbol", "AAA,BBB"))).containsExactly("AAA,BBB");
        }

        @Test
        @DisplayName("a list target needs a target argument")
        void listWithoutTarget() {
            assertThatThrownBy(() -> parse(file(tool("srv", "x", "READ", ",\"targetIsList\":true", "NONE"))))
                    .isInstanceOf(IllegalStateException.class);
        }

        @Test
        @DisplayName("one argument can't play two roles")
        void argumentInTwoRoles() {
            assertThatThrownBy(() -> parse(file(tool("srv", "order", "WRITE",
                    ",\"targetArg\":\"symbol\",\"quantityArg\":\"symbol\"", "HIGH"))))
                    .isInstanceOf(IllegalStateException.class).hasMessageContaining("symbol");
        }

        @Test
        @DisplayName("argument names must be exact too: a hidden character would silently switch off the check")
        void badArgumentNames() {
            for (String bad : new String[]{"", " ", "sym bol", " symbol", "symbol ", "sym​bol",
                    "symböl"}) {
                String json = file(GOOD_READ.replace("\"symbol\"", "\"" + bad + "\""));
                assertThatThrownBy(() -> parse(json)).as("arg '%s'", bad).isInstanceOf(IllegalStateException.class);
            }
        }

        @Test
        @DisplayName("every problem in the pack is reported together, not just the first")
        void allProblemsReported() {
            String a = GOOD_READ.replace("\"srv_quote\"", "\"srv_*\"");
            String b = tool("srv", "send", "SEND", "", "HIGH");
            assertThatThrownBy(() -> parse(file(a + "," + b)))
                    .isInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("srv_*")
                    .hasMessageContaining("srv_send");
        }

        @Test
        @DisplayName("a missing pack can't be loaded")
        void missing() {
            assertThatThrownBy(() -> LabelPack.load("intent/packs/none/labels.json"))
                    .isInstanceOf(IllegalStateException.class).hasMessageContaining("missing");
        }
    }

    @Test
    @DisplayName("the bundled labels file of the earlier releases is gone: the pack is the only place labels ship")
    void oldFileGone() {
        assertThat(new ClassPathResource("intent/tool-labels.json").exists()).isFalse();
        assertThat(List.of(LabelPack.FINANCE)).allMatch(p -> new ClassPathResource(p).exists());
    }
}
