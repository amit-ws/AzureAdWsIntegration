package com.ws.wsAgenticSecurityGateway.intent.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.AgentCapabilityProfile;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayAgentEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.repository.AgentCapabilityProfileRepository;
import com.ws.wsAgenticSecurityGateway.agentRegistry.repository.GatewayAgentRepository;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentCapabilityFilterService;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.model.CapabilityDescriptor;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.service.CapabilityRegistryService;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelStatus;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolEffect;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolLabel;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredLabel;
import com.ws.wsAgenticSecurityGateway.intent.setup.DeclaredBaseline;
import com.ws.wsAgenticSecurityGateway.intent.setup.DevSeed;
import com.ws.wsAgenticSecurityGateway.intent.setup.TestLabels;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.entity.GatewayServerConfigEntity;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.repository.GatewayServerConfigRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.time.LocalDateTime;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * The admin's view of the labels (engine plan, build order steps 7 and 34): every label of the admin's own tenant from
 * the label store, in every state, with who approved it, why, its version and who uses it; and which of the tenant's
 * tools and skills nobody reviewed, by agent, profile and server, never showing another tenant's. The tenant's labels
 * are the finance reference pack's, as the development setup installs and approves them.
 */
class LabelReviewViewTest {

    private static final String MINE = "acme.example";
    private static final String THEIRS = "other.example";
    private static final UUID HELPER = UUID.fromString("00000000-0000-0000-0000-0000000000b1");
    private static final UUID STRANGER = UUID.fromString("00000000-0000-0000-0000-0000000000b2");
    private static final UUID READER = UUID.fromString("00000000-0000-0000-0000-0000000000b3");
    private static final UUID PROFILE = UUID.fromString("00000000-0000-0000-0000-0000000000c1");
    private static final UUID THEIR_PROFILE = UUID.fromString("00000000-0000-0000-0000-0000000000c2");

    private final AgentCapabilityFilterService grants = mock(AgentCapabilityFilterService.class);
    private final CapabilityRegistryService registry = mock(CapabilityRegistryService.class);
    private final GatewayAgentRepository agents = mock(GatewayAgentRepository.class);
    private final AgentCapabilityProfileRepository profiles = mock(AgentCapabilityProfileRepository.class);
    private final GatewayServerConfigRepository servers = mock(GatewayServerConfigRepository.class);
    private final DeclaredBaseline baseline = mock(DeclaredBaseline.class);
    private final Map<UUID, DeclaredBaseline.Changed> changedSinceApproval = new HashMap<>();
    private final Map<String, CapabilityDescriptor> registered = new LinkedHashMap<>();
    private final Map<UUID, Map<String, Set<String>>> byAgent = new HashMap<>();
    private final DevSeed devSeed = mock(DevSeed.class);

    private TestLabels.Fake labels;
    private LabelReviewView view;

    @BeforeEach
    void setUp() {
        labels = TestLabels.financePackFor(MINE);
        ToolLabelCatalog catalog = labels.catalog(registry);
        LabelCoverageReport coverage = new LabelCoverageReport(grants, registry, catalog, agents, servers);
        view = new LabelReviewView(labels.store(), coverage, registry, grants, agents, profiles, servers, baseline,
                devSeed, catalog);
        when(devSeed.isOn()).thenReturn(true);
        when(baseline.byLabel(anyString(), any())).thenAnswer(inv -> MINE.equals(inv.getArgument(0))
                ? Map.copyOf(changedSinceApproval) : Map.of());

        when(registry.getAllCapabilities()).thenAnswer(inv -> List.copyOf(registered.values()));
        when(registry.lookupByPublicName(anyString()))
                .thenAnswer(inv -> Optional.ofNullable(registered.get(inv.<String>getArgument(0))));
        when(grants.grantsByAgent()).thenAnswer(inv -> byAgent);
        when(grants.grantsOfProfile(any())).thenReturn(granted(Set.of(), Set.of()));

        when(servers.findAllByWsTenantNameOrderByServerNameAsc(MINE)).thenReturn(List.of(server("alphavantage")));
        when(servers.findAllByWsTenantNameOrderByServerNameAsc(THEIRS)).thenReturn(List.of(server("ledger")));
        when(agents.findAllByWsTenantName(MINE)).thenReturn(List.of(agent(HELPER, "helper", MINE),
                agent(READER, "news", MINE)));
        when(agents.findAllByWsTenantName(THEIRS)).thenReturn(List.of(agent(STRANGER, "stranger", THEIRS)));
        when(profiles.findAllByWsTenantName(MINE)).thenReturn(List.of(profile(PROFILE, "Helper Access", MINE)));
        when(profiles.findAllByWsTenantName(THEIRS))
                .thenReturn(List.of(profile(THEIR_PROFILE, "Ledger Access", THEIRS)));

        tool("alphavantage", "GLOBAL_QUOTE", schema("symbol"));
        tool("alphavantage", "WEEKLY_REPORT", schema("symbol"));
        tool("alphavantage", "UNUSED_TOOL", schema("q"));
        tool("ledger", "WIPE", schema("id"));
        skill("news", "sentiment");
        skill("news", "gossip");
        skill("stranger", "secret");
    }

    @Test
    @DisplayName("Every label of the tenant is listed with its inputs, state, version, approver, reason and where it "
            + "came from, and whether this tenant has its tool registered and it fits")
    void labelsInUse() {
        Map<String, Object> out = view.forTenant(MINE);
        assertThat(out.get("source")).isEqualTo("store");
        assertThat(out.get("autoApproved")).isEqualTo(true);
        assertThat(map(out.get("counts"))).containsEntry("approved", 16).containsEntry("draft", 0)
                .containsEntry("stale", 0).containsEntry("retired", 0);
        List<Map<String, Object>> labels = rows(out.get("labels"));
        assertThat(labels).hasSize(16);
        assertThat(labels.stream().filter(l -> "TOOL".equals(l.get("type")))).hasSize(12);
        assertThat(labels.stream().filter(l -> "SKILL".equals(l.get("type")))).hasSize(4);
        Map<String, Object> quote = byPublicName(labels, "alphavantage_GLOBAL_QUOTE");
        assertThat(quote).containsEntry("type", "TOOL").containsEntry("protocol", "MCP")
                .containsEntry("server", "alphavantage").containsEntry("name", "GLOBAL_QUOTE")
                .containsEntry("effect", "read").containsEntry("targetArg", "symbol")
                .containsEntry("targetIsList", false).containsEntry("outsideContent", false)
                .containsEntry("riskTier", "none").containsEntry("status", "APPROVED").containsEntry("version", 1)
                .containsEntry("source", "Finance reference pack")
                .containsEntry("approvedBy", "Automatic development setup")
                .containsEntry("approvedAt", "2026-12-14T00:00:00Z")
                .containsEntry("registered", true).containsEntry("fits", true);
        assertThat((String) quote.get("reason")).contains("Finance reference pack");
        // Build order step 83: what the tool's other inputs are for, in name order; the input its check reads isn't
        // listed again, and nothing is fixed.
        assertThat(quote.get("inputs")).isEqualTo(Map.of("datatype", "IGNORABLE", "entitlement", "SCOPE",
                "return_full_data", "IGNORABLE"));
        assertThat(List.copyOf(((Map<?, ?>) quote.get("inputs")).keySet())).isEqualTo(List.of("datatype",
                "entitlement", "return_full_data"));
        assertThat(quote.get("pinned")).isEqualTo(Map.of());
        assertThat(byPublicName(labels, "news.sentiment")).containsEntry("inputs", Map.of())
                .containsEntry("pinned", Map.of());
        assertThat((String) quote.get("id")).isNotBlank();
        assertThat(byPublicName(labels, "broker_place_order")).containsEntry("effect", "write")
                .containsEntry("riskTier", "high").containsEntry("registered", false).containsEntry("fits", null);
        assertThat(byPublicName(labels, "news.sentiment")).containsEntry("type", "SKILL")
                .containsEntry("protocol", "A2A").containsEntry("server", "news").containsEntry("registered", true);
        // Tools first, then skills; each by server or agent and name.
        assertThat(labels.get(0).get("type")).isEqualTo("TOOL");
        assertThat(labels.get(labels.size() - 1).get("type")).isEqualTo("SKILL");
    }

    @Test
    @DisplayName("Build order step 34: each label says which of the tenant's agents can use its tool or skill")
    void usedBy() {
        byAgent.put(HELPER, granted(Set.of("alphavantage_GLOBAL_QUOTE"), Set.of("news.sentiment")));
        byAgent.put(READER, granted(Set.of("alphavantage_GLOBAL_QUOTE"), Set.of()));
        byAgent.put(STRANGER, granted(Set.of("alphavantage_GLOBAL_QUOTE"), Set.of()));
        List<Map<String, Object>> labels = rows(view.forTenant(MINE).get("labels"));
        assertThat(byPublicName(labels, "alphavantage_GLOBAL_QUOTE").get("usedBy"))
                .isEqualTo(List.of("helper", "news"));
        assertThat(byPublicName(labels, "news.sentiment").get("usedBy")).isEqualTo(List.of("helper"));
        assertThat(byPublicName(labels, "broker_place_order").get("usedBy")).isEqualTo(List.of());
    }

    @Test
    @DisplayName("Build order step 34: a draft or a retired label is listed in its state but reviews nothing; a "
            + "stale label still does; the counts follow")
    void statesInTheList() {
        ToolLabel weekly = new ToolLabel(CapabilityType.TOOL, "alphavantage_WEEKLY_REPORT", ToolEffect.READ, "symbol",
                false, null, null, null, false, "n");
        labels.putFor(MINE, "alphavantage", "WEEKLY_REPORT", weekly, LabelStatus.DRAFT);
        Map<String, Object> out = view.forTenant(MINE);
        assertThat(map(out.get("counts"))).containsEntry("approved", 16).containsEntry("draft", 1);
        assertThat(byPublicName(rows(out.get("labels")), "alphavantage_WEEKLY_REPORT"))
                .containsEntry("status", "DRAFT").containsEntry("approvedBy", null).containsEntry("approvedAt", null);
        assertThat(byPublicName(rows(out.get("registered")), "alphavantage_WEEKLY_REPORT"))
                .containsEntry("review", "none").containsEntry("labelStatus", "DRAFT").containsEntry("labelVersion", 1);

        labels.putFor(MINE, "alphavantage", "WEEKLY_REPORT", weekly, LabelStatus.STALE);
        out = view.forTenant(MINE);
        assertThat(map(out.get("counts"))).containsEntry("stale", 1).containsEntry("draft", 0);
        assertThat(byPublicName(rows(out.get("registered")), "alphavantage_WEEKLY_REPORT"))
                .containsEntry("review", "reviewed").containsEntry("labelStatus", "STALE");

        labels.putFor(MINE, "alphavantage", "WEEKLY_REPORT", weekly, LabelStatus.RETIRED);
        out = view.forTenant(MINE);
        assertThat(map(out.get("counts"))).containsEntry("retired", 1).containsEntry("stale", 0);
        assertThat(byPublicName(rows(out.get("registered")), "alphavantage_WEEKLY_REPORT"))
                .containsEntry("review", "none").containsEntry("labelStatus", "RETIRED");
    }

    @Test
    @DisplayName("Build order step 34: a label's history is read only for a label of the admin's own tenant")
    void historyOfOwnLabelsOnly() {
        Map<String, Object> quote = byPublicName(rows(view.forTenant(MINE).get("labels")), "alphavantage_GLOBAL_QUOTE");
        UUID id = UUID.fromString((String) quote.get("id"));
        Map<String, Object> history = view.history(MINE, id).orElseThrow();
        assertThat(history).containsEntry("id", id.toString()).containsEntry("publicName", "alphavantage_GLOBAL_QUOTE")
                .containsEntry("type", "TOOL").containsEntry("status", "APPROVED").containsEntry("version", 1);
        assertThat(history.get("history")).isEqualTo(List.of());
        assertThat(view.history(THEIRS, id)).isEmpty();
        assertThat(view.history(MINE, UUID.randomUUID())).isEmpty();
    }

    @Test
    @DisplayName("Build order step 34: without the development setup the list says labels aren't approved "
            + "automatically")
    void notAutoApproved() {
        when(devSeed.isOn()).thenReturn(false);
        assertThat(view.forTenant(MINE).get("autoApproved")).isEqualTo(false);
    }

    @Test
    @DisplayName("Build order step 35: a label whose tool declares another version than the one it was approved for "
            + "is flagged; no other label is")
    void changedSinceApproval() {
        UUID item = UUID.randomUUID();
        LocalDateTime last = LocalDateTime.of(2026, 12, 14, 5, 1, 0);
        UUID quote = idOf("alphavantage_GLOBAL_QUOTE");
        changedSinceApproval.put(quote, new DeclaredBaseline.Changed(item, "TOOL", "alphavantage_GLOBAL_QUOTE", quote,
                1, "x".repeat(43), Instant.parse("2026-12-14T04:22:20Z"), last, 2));
        List<Map<String, Object>> labels = rows(view.forTenant(MINE).get("labels"));
        assertThat(map(byPublicName(labels, "alphavantage_GLOBAL_QUOTE").get("changed")))
                .containsEntry("item", item).containsEntry("approvedAt", "2026-12-14T04:22:20Z")
                .containsEntry("lastChangedAt", "2026-12-14T05:01:00Z").containsEntry("changes", 2);
        assertThat(byPublicName(labels, "broker_place_order")).containsEntry("changed", null);
        assertThat(byPublicName(labels, "alphavantage_COMPANY_OVERVIEW")).containsEntry("changed", null);
        // Another label's change never flags this one: the flag is by the label's own id.
        changedSinceApproval.clear();
        UUID order = idOf("broker_place_order");
        changedSinceApproval.put(order, new DeclaredBaseline.Changed(item, "TOOL", "broker_place_order", order, 1,
                "x".repeat(43), null, last, 1));
        labels = rows(view.forTenant(MINE).get("labels"));
        assertThat(byPublicName(labels, "alphavantage_GLOBAL_QUOTE")).containsEntry("changed", null);
        assertThat(map(byPublicName(labels, "broker_place_order").get("changed"))).containsEntry("approvedAt", null);
        verify(baseline, never()).byLabel(eq(THEIRS), any());
    }

    @Test
    @DisplayName("Build order step 35: each label says where it was reviewed and whether its server is there now; "
            + "a moved server's tools read not reviewed")
    void whereReviewed() {
        Map<String, Object> out = view.forTenant(MINE);
        Map<String, Object> quote = byPublicName(rows(out.get("labels")), "alphavantage_GLOBAL_QUOTE");
        assertThat(quote).containsEntry("origin", TestLabels.origin("alphavantage"))
                .containsEntry("atCurrentAddress", true).containsEntry("change", null)
                .containsEntry("changedParts", List.of());
        assertThat(byPublicName(rows(out.get("registered")), "alphavantage_GLOBAL_QUOTE"))
                .containsEntry("review", "reviewed").containsEntry("labelVersion", 1);

        labels.moveTo("MCP", "alphavantage", TestLabels.address("somewhere-else"));
        out = view.forTenant(MINE);
        assertThat(byPublicName(rows(out.get("labels")), "alphavantage_GLOBAL_QUOTE"))
                .containsEntry("atCurrentAddress", false).containsEntry("status", "APPROVED");
        Map<String, Object> row = byPublicName(rows(out.get("registered")), "alphavantage_GLOBAL_QUOTE");
        assertThat(row).containsEntry("review", "none").containsEntry("labelId", null)
                .containsEntry("labelVersion", null);
        // Another server's labels stay where they were.
        assertThat(byPublicName(rows(out.get("labels")), "broker_place_order"))
                .containsEntry("atCurrentAddress", true);
    }

    @Test
    @DisplayName("Build order step 35: a draft pre-filled for a renamed server says which name it came from, in words "
            + "that follow 'From the', never an id")
    void copiedSourceInWords() {
        StoredLabel from = labels.store().all(MINE).stream()
                .filter(l -> "alphavantage_GLOBAL_QUOTE".equals(l.publicName())).findFirst().orElseThrow();
        Map<UUID, StoredLabel> byId = Map.of(from.id(), from);
        assertThat(LabelReviewView.sourceWords("copy:" + from.id(), byId))
                .isEqualTo("label it had under the name 'alphavantage'");
        assertThat(LabelReviewView.sourceWords("copy:" + UUID.randomUUID(), byId))
                .isEqualTo("label it had under an earlier name");
        assertThat(LabelReviewView.sourceWords("copy:not-an-id", byId))
                .isEqualTo("label it had under an earlier name");
        assertThat(LabelReviewView.sourceWords("pack:finance/1", byId)).isEqualTo("Finance reference pack");
    }

    @Test
    @DisplayName("Build order step 41: a stale label's change reads WORDING only for a wording-only change; any other "
            + "kind, an unclear one or none yet reads CHANGED")
    void changeWords() {
        assertThat(LabelReviewView.changeWord("WORDING")).isEqualTo("WORDING");
        assertThat(LabelReviewView.changeWord("INPUT_ADDED")).as("build order step 83").isEqualTo("INPUT_ADDED");
        assertThat(LabelReviewView.changeWord("CHANGED")).isEqualTo("CHANGED");
        assertThat(LabelReviewView.changeWord("UNCLEAR")).isEqualTo("CHANGED");
        assertThat(LabelReviewView.changeWord(null)).isEqualTo("CHANGED");
        assertThat(LabelReviewView.changeWord("wording")).as("exact, never loosened by case").isEqualTo("CHANGED");
    }

    @Test
    @DisplayName("Build order step 41: a tool whose wording alone changed still reads reviewed and says so; one changed "
            + "beyond its wording reads not reviewed, says how it changed, and is named so on the agents granted it")
    void changedTools() {
        byAgent.put(HELPER, granted(Set.of("alphavantage_GLOBAL_QUOTE"), Set.of()));
        labels.changed("alphavantage", "GLOBAL_QUOTE", StoredLabel.WORDING, "description");
        Map<String, Object> out = view.forTenant(MINE);
        assertThat(byPublicName(rows(out.get("registered")), "alphavantage_GLOBAL_QUOTE"))
                .containsEntry("review", "reviewed").containsEntry("labelStatus", "STALE")
                .containsEntry("change", "WORDING").containsEntry("changedParts", List.of("description"));
        assertThat(byPublicName(rows(out.get("labels")), "alphavantage_GLOBAL_QUOTE"))
                .containsEntry("change", "WORDING");
        assertThat(rows(map(out.get("notReviewed")).get("agents"))).isEmpty();

        labels.changed("alphavantage", "GLOBAL_QUOTE", StoredLabel.CHANGED, "inputSchema,annotations");
        out = view.forTenant(MINE);
        assertThat(byPublicName(rows(out.get("registered")), "alphavantage_GLOBAL_QUOTE"))
                .containsEntry("review", "none").containsEntry("effect", null).containsEntry("labelStatus", "STALE")
                .containsEntry("change", "CHANGED").containsEntry("changedParts", List.of("inputs", "hints"));
        List<Map<String, Object>> helper = rows(rows(map(out.get("notReviewed")).get("agents")).get(0).get("tools"));
        assertThat(helper).singleElement().satisfies(t -> assertThat(t)
                .containsEntry("publicName", "alphavantage_GLOBAL_QUOTE").containsEntry("review", "none")
                .containsEntry("change", "CHANGED").containsEntry("changedParts", List.of("inputs", "hints")));

        labels.changed("alphavantage", "GLOBAL_QUOTE", StoredLabel.UNCLEAR, null);
        out = view.forTenant(MINE);
        assertThat(byPublicName(rows(out.get("registered")), "alphavantage_GLOBAL_QUOTE"))
                .containsEntry("review", "none").containsEntry("change", "CHANGED")
                .containsEntry("changedParts", List.of());
    }

    private UUID idOf(String publicName) {
        return labels.store().all(MINE).stream().filter(l -> publicName.equals(l.publicName())).findFirst()
                .orElseThrow().id();
    }

    @Test
    @DisplayName("A label that no longer fits its tool reads as not fitting, and the tool as a mismatch")
    void misfit() {
        tool("alphavantage", "GLOBAL_QUOTE", schema("ticker_code"));
        Map<String, Object> out = view.forTenant(MINE);
        assertThat(byPublicName(rows(out.get("labels")), "alphavantage_GLOBAL_QUOTE")).containsEntry("fits", false);
        Map<String, Object> row = byPublicName(rows(out.get("registered")), "alphavantage_GLOBAL_QUOTE");
        assertThat(row).containsEntry("review", "mismatch").containsEntry("effect", null);
    }

    @Test
    @DisplayName("Each of the tenant's registered tools and skills reads reviewed, with its effect, or not reviewed")
    void registeredByServer() {
        List<Map<String, Object>> reg = rows(view.forTenant(MINE).get("registered"));
        assertThat(reg).extracting(r -> r.get("publicName")).containsExactly(
                "alphavantage_GLOBAL_QUOTE", "alphavantage_UNUSED_TOOL", "alphavantage_WEEKLY_REPORT",
                "news.gossip", "news.sentiment");
        assertThat(byPublicName(reg, "alphavantage_GLOBAL_QUOTE")).containsEntry("server", "alphavantage")
                .containsEntry("name", "GLOBAL_QUOTE").containsEntry("type", "TOOL")
                .containsEntry("review", "reviewed").containsEntry("effect", "read")
                .containsEntry("labelStatus", "APPROVED").containsEntry("labelVersion", 1);
        assertThat((String) byPublicName(reg, "alphavantage_GLOBAL_QUOTE").get("labelId")).isNotBlank();
        assertThat(byPublicName(reg, "alphavantage_WEEKLY_REPORT")).containsEntry("review", "none")
                .containsEntry("effect", null);
        assertThat(byPublicName(reg, "news.gossip")).containsEntry("server", "news").containsEntry("type", "SKILL")
                .containsEntry("review", "none");
    }

    @Test
    @DisplayName("Agents and profiles granted something nobody reviewed are named with those tools; the rest are not")
    void gapsByAgentAndProfile() {
        byAgent.put(HELPER, granted(Set.of("alphavantage_GLOBAL_QUOTE", "alphavantage_WEEKLY_REPORT"),
                Set.of("news.gossip")));
        byAgent.put(READER, granted(Set.of("alphavantage_GLOBAL_QUOTE"), Set.of("news.sentiment")));
        when(grants.grantsOfProfile(PROFILE)).thenReturn(granted(Set.of("alphavantage_WEEKLY_REPORT"), Set.of()));

        Map<String, Object> notReviewed = map(view.forTenant(MINE).get("notReviewed"));
        List<Map<String, Object>> agentRows = rows(notReviewed.get("agents"));
        assertThat(agentRows).extracting(r -> r.get("name")).containsExactly("helper");
        Map<String, Object> helper = agentRows.get(0);
        assertThat(helper).containsEntry("id", HELPER.toString());
        assertThat(rows(helper.get("tools"))).singleElement().satisfies(t -> assertThat(t)
                .containsEntry("publicName", "alphavantage_WEEKLY_REPORT").containsEntry("server", "alphavantage")
                .containsEntry("name", "WEEKLY_REPORT").containsEntry("review", "none"));
        assertThat(rows(helper.get("skills"))).extracting(s -> s.get("publicName")).containsExactly("news.gossip");

        List<Map<String, Object>> profileRows = rows(notReviewed.get("profiles"));
        assertThat(profileRows).extracting(r -> r.get("name")).containsExactly("Helper Access");
        assertThat(rows(profileRows.get(0).get("tools"))).extracting(t -> t.get("publicName"))
                .containsExactly("alphavantage_WEEKLY_REPORT");

        // Registered, not reviewed and granted to no agent of this tenant: only UNUSED_TOOL.
        assertThat(notReviewed).containsEntry("ungrantedTools", 1).containsEntry("ungrantedSkills", 0);
    }

    @Test
    @DisplayName("Nothing unreviewed granted: no agent or profile is named, and the counts say what is left ungranted")
    void allReviewed() {
        byAgent.put(READER, granted(Set.of("alphavantage_GLOBAL_QUOTE"), Set.of("news.sentiment")));
        Map<String, Object> notReviewed = map(view.forTenant(MINE).get("notReviewed"));
        assertThat(rows(notReviewed.get("agents"))).isEmpty();
        assertThat(rows(notReviewed.get("profiles"))).isEmpty();
        assertThat(notReviewed).containsEntry("ungrantedTools", 2).containsEntry("ungrantedSkills", 1);
    }

    @Test
    @DisplayName("Build order step 85: a server's prompts, resources and address templates are listed like its tools; "
            + "one granted to an agent that nobody reviewed is named with that agent, and the rest are counted")
    void promptsAndResources() {
        read("alphavantage", "brief", CapabilityDescriptor.CapabilityType.PROMPT, null);
        read("alphavantage", "board", CapabilityDescriptor.CapabilityType.RESOURCE, "av://board");
        read("alphavantage", "status", CapabilityDescriptor.CapabilityType.RESOURCE, "av://{symbol}/status");
        read("alphavantage", "notes", CapabilityDescriptor.CapabilityType.PROMPT, null);
        labels.putFor(MINE, "alphavantage", "av://board", new ToolLabel(CapabilityType.RESOURCE, "alphavantage_board",
                ToolEffect.READ, null, false, null, null, null, true, "n"), LabelStatus.APPROVED);
        Map<String, Set<String>> helper = granted(Set.of("alphavantage_GLOBAL_QUOTE"), Set.of());
        helper.put("PROMPT", Set.of("alphavantage_brief"));
        helper.put("RESOURCE", Set.of("alphavantage_board", "alphavantage_status"));
        byAgent.put(HELPER, helper);

        Map<String, Object> forTenant = view.forTenant(MINE);
        List<Map<String, Object>> reg = rows(forTenant.get("registered"));
        assertThat(byPublicName(reg, "alphavantage_brief")).containsEntry("type", "PROMPT")
                .containsEntry("review", "none");
        assertThat(byPublicName(reg, "alphavantage_board")).containsEntry("type", "RESOURCE")
                .containsEntry("review", "reviewed").containsEntry("effect", "read");
        assertThat(byPublicName(reg, "alphavantage_status")).containsEntry("type", "RESOURCE_TEMPLATE")
                .containsEntry("review", "none");

        Map<String, Object> notReviewed = map(forTenant.get("notReviewed"));
        Map<String, Object> row = rows(notReviewed.get("agents")).get(0);
        assertThat(row).containsEntry("name", "helper");
        assertThat(rows(row.get("tools"))).isEmpty();
        assertThat(rows(row.get("prompts"))).extracting(r -> r.get("publicName")).containsExactly("alphavantage_brief");
        assertThat(rows(row.get("prompts"))).extracting(r -> r.get("type")).containsExactly("PROMPT");
        assertThat(rows(row.get("resources"))).extracting(r -> r.get("publicName"))
                .as("the labelled address is reviewed; the template isn't").containsExactly("alphavantage_status");
        assertThat(rows(row.get("resources"))).extracting(r -> r.get("type")).containsExactly("RESOURCE_TEMPLATE");
        assertThat(notReviewed).containsEntry("ungrantedPrompts", 1).containsEntry("ungrantedResources", 0);
    }

    @Test
    @DisplayName("Another tenant's servers, agents, skills and profiles never appear, even when they have gaps")
    void otherTenantsStayOut() throws Exception {
        byAgent.put(STRANGER, granted(Set.of("ledger_WIPE"), Set.of("stranger.secret")));
        when(grants.grantsOfProfile(THEIR_PROFILE)).thenReturn(granted(Set.of("ledger_WIPE"), Set.of()));
        String json = new ObjectMapper().writeValueAsString(view.forTenant(MINE));
        assertThat(json).doesNotContain("ledger").doesNotContain("stranger").doesNotContain("Ledger Access")
                .doesNotContain(STRANGER.toString()).doesNotContain(THEIR_PROFILE.toString());

        Map<String, Object> theirs = view.forTenant(THEIRS);
        assertThat(rows(theirs.get("labels"))).as("the other tenant has no labels of its own").isEmpty();
        assertThat(map(theirs.get("counts"))).containsEntry("approved", 0);
        assertThat(rows(theirs.get("registered"))).extracting(r -> r.get("publicName"))
                .containsExactly("ledger_WIPE", "stranger.secret");
        assertThat(rows(map(theirs.get("notReviewed")).get("agents"))).extracting(r -> r.get("name"))
                .containsExactly("stranger");
        assertThat(new ObjectMapper().writeValueAsString(theirs)).doesNotContain("alphavantage_WEEKLY_REPORT")
                .doesNotContain("helper");
    }

    // ── helpers ──────────────────────────────────────────────────────────────────────────────────

    private static String schema(String... inputs) {
        StringBuilder s = new StringBuilder("{\"type\":\"object\",\"properties\":{");
        for (int i = 0; i < inputs.length; i++) {
            s.append(i == 0 ? "" : ",").append('"').append(inputs[i]).append("\":{\"type\":\"string\"}");
        }
        return s.append("}}").toString();
    }

    private void tool(String server, String name, String schema) {
        String publicName = server + "_" + name;
        registered.put(publicName, CapabilityDescriptor.builder().publicName(publicName).originalName(name)
                .serverConfigName(server).type(CapabilityDescriptor.CapabilityType.TOOL).inputSchema(schema).build());
    }

    private void read(String server, String name, CapabilityDescriptor.CapabilityType type, String uri) {
        String publicName = server + "_" + name;
        registered.put(publicName, CapabilityDescriptor.builder().publicName(publicName).originalName(name)
                .serverConfigName(server).type(type).resourceUri(uri).build());
    }

    private void skill(String agent, String name) {
        String publicName = agent + "." + name;
        registered.put(publicName, CapabilityDescriptor.builder().publicName(publicName).originalName(name)
                .serverConfigName(agent).type(CapabilityDescriptor.CapabilityType.SKILL).protocol("A2A").build());
    }

    private static GatewayServerConfigEntity server(String name) {
        GatewayServerConfigEntity s = new GatewayServerConfigEntity();
        s.setServerName(name);
        return s;
    }

    private static GatewayAgentEntity agent(UUID id, String name, String tenant) {
        GatewayAgentEntity a = new GatewayAgentEntity();
        a.setId(id);
        a.setAgentName(name);
        a.setWsTenantName(tenant);
        return a;
    }

    private static AgentCapabilityProfile profile(UUID id, String name, String tenant) {
        AgentCapabilityProfile p = new AgentCapabilityProfile();
        p.setId(id);
        p.setName(name);
        p.setWsTenantName(tenant);
        return p;
    }

    private static Map<String, Set<String>> granted(Set<String> tools, Set<String> skills) {
        Map<String, Set<String>> m = new HashMap<>();
        m.put("TOOL", tools);
        m.put("SKILL", skills);
        return m;
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> rows(Object o) {
        return (List<Map<String, Object>>) o;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Object o) {
        return (Map<String, Object>) o;
    }

    private static Map<String, Object> byPublicName(List<Map<String, Object>> rows, String name) {
        return rows.stream().filter(r -> name.equals(r.get("publicName"))).findFirst().orElseThrow();
    }
}
