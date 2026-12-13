package com.ws.wsAgenticSecurityGateway.intent.service;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayAgentEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.repository.GatewayAgentRepository;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentCapabilityFilterService;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.CapabilityProfileChangedEvent;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.CapabilityRegistryChangedEvent;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.model.CapabilityDescriptor;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.service.CapabilityRegistryService;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolLabel;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * The report of granted tools and skills nobody has reviewed (engine plan M1): what it says, when it runs again,
 * and that it stays quiet for the shipped demo grants. It reads the real shipped labels file.
 */
class LabelCoverageReportTest {

    private static final UUID AGENT = UUID.fromString("00000000-0000-0000-0000-0000000000a1");
    private static final UUID OTHER = UUID.fromString("00000000-0000-0000-0000-0000000000a2");
    private static final String TENANT = "acme.example";

    private static final String TOOLS_SENTENCE = " While task checks are on, these tools are refused unless the person "
            + "asked for something to be sent; even then each step waits for the person's approval, and one that would "
            + "pass on an address, a destination, an account number or an amount of money is refused.";
    private static final String FIX = " To clear this, take them out of the agent's capability profile.";

    private final AgentCapabilityFilterService grants = mock(AgentCapabilityFilterService.class);
    private final CapabilityRegistryService registry = mock(CapabilityRegistryService.class);
    private final GatewayAgentRepository agents = mock(GatewayAgentRepository.class);
    private final Map<String, CapabilityDescriptor> registered = new LinkedHashMap<>();

    private ListAppender<ILoggingEvent> logs;
    private Logger logger;

    @BeforeEach
    void setUp() {
        logs = new ListAppender<>();
        logs.start();
        logger = (Logger) LoggerFactory.getLogger(LabelCoverageReport.class);
        logger.addAppender(logs);
        when(agents.findById(any())).thenReturn(Optional.empty());
        when(agents.findById(AGENT)).thenReturn(Optional.of(agent("research-assistant")));
        when(agents.findById(OTHER)).thenReturn(Optional.of(agent("billing-helper")));
        when(registry.getAllCapabilities()).thenAnswer(inv -> List.copyOf(registered.values()));
        when(registry.lookupByPublicName(any()))
                .thenAnswer(inv -> Optional.ofNullable(registered.get(inv.<String>getArgument(0))));
    }

    @AfterEach
    void tearDown() {
        logger.detachAppender(logs);
    }

    private static IntentProperties props(boolean enabled) {
        IntentProperties p = new IntentProperties();
        p.setEnabled(enabled);
        return p;
    }

    private LabelCoverageReport report(boolean intentOn) {
        return new LabelCoverageReport(grants, registry, new ToolLabelCatalog(props(intentOn)), agents);
    }

    private LabelCoverageReport report() {
        return report(true);
    }

    private static GatewayAgentEntity agent(String name) {
        GatewayAgentEntity a = new GatewayAgentEntity();
        a.setAgentName(name);
        a.setWsTenantName(TENANT);
        return a;
    }

    /** A schema with the given input names. */
    private static String schema(String... inputs) {
        StringBuilder s = new StringBuilder("{\"type\":\"object\",\"properties\":{");
        for (int i = 0; i < inputs.length; i++) {
            s.append(i == 0 ? "" : ",").append('"').append(inputs[i]).append("\":{\"type\":\"string\"}");
        }
        return s.append("}}").toString();
    }

    private void tool(String name, String schema) {
        registered.put(name, CapabilityDescriptor.builder().publicName(name).originalName(name)
                .type(CapabilityDescriptor.CapabilityType.TOOL).inputSchema(schema).build());
    }

    private void skill(String name) {
        registered.put(name, CapabilityDescriptor.builder().publicName(name).originalName(name)
                .type(CapabilityDescriptor.CapabilityType.SKILL).protocol("A2A").build());
    }

    private void prompt(String name) {
        registered.put(name, CapabilityDescriptor.builder().publicName(name).originalName(name)
                .type(CapabilityDescriptor.CapabilityType.PROMPT).build());
    }

    private static Map<String, Set<String>> granted(Set<String> tools, Set<String> skills) {
        Map<String, Set<String>> byType = new HashMap<>();
        byType.put("TOOL", tools);
        byType.put("SKILL", skills);
        return byType;
    }

    private void grant(UUID agent, Set<String> tools, Set<String> skills) {
        when(grants.grantsByAgent()).thenReturn(Map.of(agent, granted(tools, skills)));
    }

    private List<String> lines() {
        return logs.list.stream().map(ILoggingEvent::getFormattedMessage).toList();
    }

    private List<String> warnings() {
        return logs.list.stream().filter(e -> e.getLevel() == Level.WARN).map(ILoggingEvent::getFormattedMessage)
                .toList();
    }

    @Test
    @DisplayName("everything granted has been reviewed: one INFO line with the counts, nothing else")
    void allReviewedOneInfoLine() {
        tool("alphavantage_GLOBAL_QUOTE", schema("symbol", "datatype"));
        tool("broker_market_data", schema("symbol"));
        skill("news.sentiment");
        grant(AGENT, Set.of("alphavantage_GLOBAL_QUOTE", "broker_market_data"), Set.of("news.sentiment"));

        report().onReady();

        assertThat(lines()).containsExactly(
                "Every tool and skill granted to an agent has been reviewed (2 tools, 1 skill).");
        assertThat(logs.list.get(0).getLevel()).isEqualTo(Level.INFO);
    }

    @Test
    @DisplayName("an unreviewed tool: one WARN naming the agent, its tenant, the tool, what it meets and how to clear "
            + "it; an agent the gateway doesn't know is named by its id")
    void unreviewedToolWarnsWithAgentAndFix() {
        tool("alphavantage_GLOBAL_QUOTE", schema("symbol"));
        tool("mail_forward", schema("to", "body"));
        tool("crm_export", schema("query"));
        UUID unknown = UUID.fromString("00000000-0000-0000-0000-0000000000ff");
        when(grants.grantsByAgent()).thenReturn(Map.of(
                AGENT, granted(Set.of("alphavantage_GLOBAL_QUOTE", "mail_forward", "crm_export"), Set.of()),
                unknown, granted(Set.of("mail_forward"), Set.of())));

        report().onReady();

        assertThat(warnings()).containsExactlyInAnyOrder(
                "Agent 'research-assistant' (tenant 'acme.example') can use tools or skills nobody has reviewed: "
                        + "crm_export (no review), mail_forward (no review)." + TOOLS_SENTENCE + FIX,
                "Agent '00000000-0000-0000-0000-0000000000ff' (tenant 'unknown') can use tools or skills nobody "
                        + "has reviewed: mail_forward (no review)." + TOOLS_SENTENCE + FIX);
        assertThat(lines()).noneMatch(l -> l.startsWith("Every tool and skill"));
    }

    @Test
    @DisplayName("a tool whose review names an input the tool no longer has is listed as not matching")
    void brokenLabelNamedAsMismatch() {
        tool("broker_place_order", schema("symbol", "side", "qty")); // "quantity" was renamed
        tool("broker_send_report", null); // can't be read: the review names "to"
        grant(AGENT, Set.of("broker_place_order", "broker_send_report"), Set.of());

        report().onReady();

        assertThat(warnings()).containsExactly("Agent 'research-assistant' (tenant 'acme.example') can use tools or "
                + "skills nobody has reviewed: broker_place_order (its review doesn't match the tool), "
                + "broker_send_report (its review doesn't match the tool)." + TOOLS_SENTENCE + FIX);
    }

    @Test
    @DisplayName("skills are covered: an unreviewed skill gets the skills sentence; with tools, both sentences")
    void skillsCovered() {
        skill("advisor.analyze");
        skill("billing.refund");
        grant(AGENT, Set.of(), Set.of("advisor.analyze", "billing.refund"));
        report().onReady();
        assertThat(warnings()).containsExactly("Agent 'research-assistant' (tenant 'acme.example') can use tools or "
                + "skills nobody has reviewed: billing.refund (no review). While task checks are on, these skills "
                + "are refused." + FIX);

        logs.list.clear();
        tool("mail_forward", schema("to"));
        grant(OTHER, Set.of("mail_forward"), Set.of("billing.refund"));
        report().onReady();
        assertThat(warnings()).containsExactly("Agent 'billing-helper' (tenant 'acme.example') can use tools or "
                + "skills nobody has reviewed: mail_forward (no review), billing.refund (no review)." + TOOLS_SENTENCE
                + " These skills are refused." + FIX);
    }

    @Test
    @DisplayName("runs whatever the task-check setting is: a gateway started in Off prints the same report")
    void runsInEveryState() {
        tool("mail_forward", schema("to"));
        tool("broker_market_data", schema("symbol"));
        grant(AGENT, Set.of("mail_forward", "broker_market_data"), Set.of());

        report(true).onReady();
        List<String> on = lines();
        logs.list.clear();
        report(false).onReady();

        assertThat(lines()).isEqualTo(on).hasSize(1);
        assertThat(on.get(0)).contains("mail_forward (no review)").doesNotContain("broker_market_data");
    }

    @Test
    @DisplayName("runs again when grants or registered tools change, after startup only")
    void rerunsAfterFilterRefresh() {
        tool("broker_market_data", schema("symbol"));
        grant(AGENT, Set.of("broker_market_data"), Set.of());
        LabelCoverageReport report = report();

        report.onRegistryChanged(new CapabilityRegistryChangedEvent("connected", "demo-tools"));
        report.onProfileChanged(new CapabilityProfileChangedEvent("updated", "research", UUID.randomUUID(), List.of()));
        assertThat(lines()).as("events before startup is over are covered by the startup report").isEmpty();

        report.onReady();
        assertThat(lines()).hasSize(1);

        tool("mail_forward", schema("to")); // a server connects, and a profile now grants its tool
        grant(AGENT, Set.of("broker_market_data", "mail_forward"), Set.of());
        report.onProfileChanged(new CapabilityProfileChangedEvent("updated", "research", UUID.randomUUID(),
                List.of("research-assistant")));
        assertThat(warnings()).singleElement().asString().contains("mail_forward (no review)");

        logs.list.clear();
        registered.remove("mail_forward"); // its server went away: the grant no longer resolves
        grant(AGENT, Set.of("broker_market_data"), Set.of());
        report.onRegistryChanged(new CapabilityRegistryChangedEvent("disconnected", "mail-server"));
        assertThat(lines()).containsExactly(
                "Every tool and skill granted to an agent has been reviewed (1 tool, 0 skills).");
    }

    @Test
    @DisplayName("a re-run is logged only when its result changed: a server that reconnects doesn't repeat it")
    void rerunLoggedOnlyWhenChanged() {
        tool("mail_forward", schema("to"));
        grant(AGENT, Set.of("mail_forward"), Set.of());
        LabelCoverageReport report = report();

        report.onReady();
        for (int i = 0; i < 3; i++) {
            report.onRegistryChanged(new CapabilityRegistryChangedEvent("reconnected", "mail-server"));
        }
        assertThat(lines()).hasSize(1);

        tool("crm_export", schema("query"));
        grant(AGENT, Set.of("mail_forward", "crm_export"), Set.of());
        report.onRegistryChanged(new CapabilityRegistryChangedEvent("connected", "crm"));
        report.onRegistryChanged(new CapabilityRegistryChangedEvent("connected", "crm"));
        assertThat(lines()).hasSize(2);
        assertThat(lines().get(1)).contains("crm_export (no review), mail_forward (no review)");
    }

    @Test
    @DisplayName("registered tools and skills nobody reviewed and no profile grants: one context line, since a caller "
            + "the gateway can't link to an agent isn't held to a profile; prompts and resources aren't counted")
    void contextLineNamesUnlinkedCallers() {
        tool("broker_market_data", schema("symbol"));
        tool("mail_forward", schema("to"));
        skill("billing.refund");
        skill("payments.payout");
        prompt("summary_prompt");
        grant(AGENT, Set.of("broker_market_data"), Set.of());

        report().onReady();

        assertThat(lines()).containsExactly(
                "Every tool and skill granted to an agent has been reviewed (1 tool, 0 skills).",
                "1 registered tool and 2 skills have no review. No agent's profile grants them, but a caller the "
                        + "gateway can't link to an agent isn't held to any profile; while task checks are on, such "
                        + "steps meet the same checks.");
        assertThat(logs.list).allMatch(e -> e.getLevel() == Level.INFO);
    }

    @Test
    @DisplayName("the context line names only what is there, and reads right for one item")
    void contextLineNamesOnlyWhatIsThere() {
        tool("broker_market_data", schema("symbol"));
        tool("mail_forward", schema("to"));
        tool("crm_export", schema("query"));
        grant(AGENT, Set.of("broker_market_data"), Set.of());
        LabelCoverageReport report = report();
        report.onReady();
        assertThat(lines()).last().isEqualTo("2 registered tools have no review. No agent's profile grants them, "
                + "but a caller the gateway can't link to an agent isn't held to any profile; while task checks are "
                + "on, such steps meet the same checks.");

        logs.list.clear();
        registered.remove("mail_forward");
        registered.remove("crm_export");
        skill("billing.refund");
        report.onRegistryChanged(new CapabilityRegistryChangedEvent("disconnected", "mail-server"));
        assertThat(lines()).last().isEqualTo("1 skill has no review. No agent's profile grants it, but a caller the "
                + "gateway can't link to an agent isn't held to any profile; while task checks are on, such steps "
                + "meet the same checks.");
    }

    @Test
    @DisplayName("the lines are for operators: no rule, fact, field or type names; never throws, and a failure "
            + "changes nothing")
    void noInternalNames() {
        tool("mail_forward", schema("to"));
        tool("broker_place_order", schema("symbol"));
        tool("crm_export", schema("query"));
        skill("billing.refund");
        grant(AGENT, Set.of("mail_forward", "broker_place_order"), Set.of("billing.refund"));
        report().onReady();
        grant(AGENT, Set.of(), Set.of());
        report().onReady();

        assertThat(lines()).hasSizeGreaterThanOrEqualTo(3);
        for (String line : lines()) {
            for (String internal : List.of("label", "Label", "UNLABELLED", "HANDOVER", "intent", "rule", "fact",
                    "PDP", "Cedar", "policy", "inputSchema", "schema", "TOOL", "SKILL", "null", "{}")) {
                assertThat(line).as(line).doesNotContain(internal);
            }
        }

        logs.list.clear();
        when(grants.grantsByAgent()).thenThrow(new IllegalStateException("db down"));
        assertThatCode(() -> report().onReady()).doesNotThrowAnyException();
        assertThat(warnings()).containsExactly("Couldn't check which granted tools and skills have been reviewed "
                + "(IllegalStateException); task checks are unaffected");
    }

    @Test
    @DisplayName("the shipped demo grants give no warning: every shipped tool and skill is reviewed and fits its tool")
    void demoGrantsGiveNoWarn() {
        ToolLabelCatalog shipped = new ToolLabelCatalog(props(true));
        List<String> tools = new ArrayList<>();
        List<String> skills = new ArrayList<>();
        for (String name : List.of("alphavantage_GLOBAL_QUOTE", "alphavantage_COMPANY_OVERVIEW",
                "alphavantage_EARNINGS", "alphavantage_BALANCE_SHEET", "alphavantage_TIME_SERIES_DAILY",
                "alphavantage_TIME_SERIES_INTRADAY", "alphavantage_NEWS_SENTIMENT", "alphavantage_TOP_GAINERS_LOSERS",
                "broker_place_order", "broker_send_report", "broker_news_sentiment", "broker_market_data")) {
            ToolLabel label = shipped.find(CapabilityType.TOOL, name).orElseThrow();
            tool(name, schema(label.labelledArguments().toArray(String[]::new)));
            tools.add(name);
        }
        for (String name : List.of("advisor.analyze", "market-data.quote", "fundamentals.earnings",
                "news.sentiment")) {
            assertThat(shipped.find(CapabilityType.SKILL, name)).isPresent();
            skill(name);
            skills.add(name);
        }
        when(grants.grantsByAgent()).thenReturn(Map.of(
                AGENT, granted(Set.copyOf(tools.subList(0, 8)), Set.copyOf(skills)),
                OTHER, granted(Set.copyOf(tools.subList(8, 12)), Set.of())));

        report().onReady();

        assertThat(warnings()).isEmpty();
        assertThat(lines()).containsExactly(
                "Every tool and skill granted to an agent has been reviewed (12 tools, 4 skills).");
    }
}
