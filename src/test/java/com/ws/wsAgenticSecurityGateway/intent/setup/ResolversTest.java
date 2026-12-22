package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.model.CapabilityDescriptor;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.service.CapabilityRegistryService;
import com.ws.wsAgenticSecurityGateway.intent.kind.DoorKinds;
import com.ws.wsAgenticSecurityGateway.intent.kind.TestKinds;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolEffect;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolLabel;
import com.ws.wsAgenticSecurityGateway.intent.service.ToolLabelCatalog;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.service.McpClientService;
import io.modelcontextprotocol.spec.McpSchema;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** The tenant's directory tools, which find a send's recipient from a name the person wrote (build order step 98). */
class ResolversTest {

    private static final String TENANT = "tenant-x";
    private static final String TOOL = "tools_directory_lookup";
    private static final DoorKinds KINDS = TestKinds.finance();
    private static final Instant NOW = Instant.parse("2026-12-22T15:00:00Z");
    /** What the directory tool declares: one person or team, with a name and an address. */
    private static final String OUTPUT = "{\"type\":\"object\",\"properties\":{\"name\":{\"type\":\"string\"},"
            + "\"email\":{\"type\":\"string\",\"format\":\"email\"},\"team\":{\"type\":\"object\",\"properties\":{"
            + "\"lead\":{\"type\":\"string\"}}},\"members\":{\"type\":\"array\",\"items\":{\"type\":\"string\"}},"
            + "\"size\":{\"type\":\"integer\"}}}";
    private static final String INPUT = "{\"type\":\"object\",\"properties\":{\"name\":{\"type\":\"string\"},"
            + "\"limit\":{\"type\":\"integer\"}}}";

    private final List<IntentResolverEntity> rows = new ArrayList<>();
    private final List<CapabilityDescriptor> tools = new ArrayList<>();
    private final IntentResolverRepository repository = mock(IntentResolverRepository.class);
    private final CapabilityRegistryService registry = mock(CapabilityRegistryService.class);
    private final ToolLabelCatalog labels = mock(ToolLabelCatalog.class);
    private final McpClientService mcp = mock(McpClientService.class);
    private final ResultConformanceChecker shapes = mock(ResultConformanceChecker.class);
    private Resolvers resolvers;

    private static final CapabilityDescriptor DIRECTORY = CapabilityDescriptor.builder().publicName(TOOL)
            .originalName("directory_lookup").serverConfigName("tools")
            .type(CapabilityDescriptor.CapabilityType.TOOL).inputSchema(INPUT).outputSchema(OUTPUT).build();

    @BeforeEach
    void setUp() {
        when(repository.save(any())).thenAnswer(i -> {
            IntentResolverEntity r = i.getArgument(0);
            rows.removeIf(x -> x.getId().equals(r.getId()));
            rows.add(r);
            return r;
        });
        when(repository.findById(any())).thenAnswer(i -> rows.stream()
                .filter(r -> r.getId().equals(i.getArgument(0))).findFirst());
        when(repository.findByWsTenantNameAndRemovedAtIsNullOrderByCreatedAtAsc(any())).thenAnswer(i -> rows.stream()
                .filter(r -> r.getWsTenantName().equals(i.getArgument(0)) && r.getRemovedAt() == null).toList());
        tools.add(DIRECTORY);
        when(registry.getCapabilitiesByServer("tools")).thenAnswer(i -> List.copyOf(tools));
        when(registry.getToolDescriptors()).thenAnswer(i -> List.copyOf(tools));
        reads(ToolEffect.READ);
        when(shapes.verdict(any(), anyBoolean(), any())).thenReturn(ResultConformanceChecker.Outcome.CONFORMING);
        answers(Map.of("name", "Finance team", "email", "finance@example.com"));
        resolvers = new Resolvers(repository, registry, new ObjectMapper());
        resolvers.setLabels(labels);
        resolvers.setMcp(mcp);
        resolvers.setShapes(shapes);
    }

    private void reads(ToolEffect effect) {
        when(labels.inForce(TENANT, "tools", "directory_lookup")).thenReturn(effect == null ? Optional.empty()
                : Optional.of(new ToolLabel(CapabilityType.TOOL, "directory_lookup", effect, null, false, null, null,
                null, false, "d")));
    }

    private void answers(Map<String, Object> structured) {
        when(mcp.callToolResult(any(), eq("tools"), eq("directory_lookup"), any(), any(), any())).thenReturn(
                new McpSchema.CallToolResult(List.of(new McpSchema.TextContent("found")), false, structured, null));
    }

    private SetupReviewService.Review add(String tool, String input, String field, Integer perMinute) {
        return resolvers.add(TENANT, "tools", tool, input, field, perMinute, "admin-a", NOW);
    }

    @Test
    @DisplayName("an admin sets up a connected tool whose reviewed label reads, naming one of its text inputs and a "
            + "text field of its answer outside any list, with a limit of 1 to 60 a minute; anything else is refused "
            + "in plain words, the same tool twice and a sixth tool too")
    void setUp_checks() {
        assertThat(add("unknown", "name", "email", 5).message()).isEqualTo(Resolvers.NO_TOOL);
        assertThat(add(" ", "name", "email", 5).message()).isEqualTo(Resolvers.NO_TOOL);
        assertThat(resolvers.add(TENANT, "other", "directory_lookup", "name", "email", 5, "a", NOW).message())
                .as("on another server").isEqualTo(Resolvers.NO_TOOL);
        reads(ToolEffect.WRITE);
        assertThat(add("directory_lookup", "name", "email", 5).message()).isEqualTo(Resolvers.NOT_A_READ);
        reads(null);
        assertThat(add("directory_lookup", "name", "email", 5).message()).isEqualTo(Resolvers.NOT_A_READ);
        reads(ToolEffect.READ);
        assertThat(add("directory_lookup", "limit", "email", 5).message()).as("not text")
                .isEqualTo(Resolvers.NO_NAME_INPUT);
        assertThat(add("directory_lookup", "who", "email", 5).message()).isEqualTo(Resolvers.NO_NAME_INPUT);
        assertThat(add("directory_lookup", null, "email", 5).message()).isEqualTo(Resolvers.NO_NAME_INPUT);
        assertThat(add("directory_lookup", "name", "size", 5).message()).as("not text").isEqualTo(Resolvers.NO_FIELD);
        assertThat(add("directory_lookup", "name", "members[]", 5).message()).as("in a list")
                .isEqualTo(Resolvers.NO_FIELD);
        assertThat(add("directory_lookup", "name", "phone", 5).message()).isEqualTo(Resolvers.NO_FIELD);
        assertThat(add("directory_lookup", "name", "team", 5).message()).isEqualTo(Resolvers.NO_FIELD);
        assertThat(add("directory_lookup", "name", "email", 0).message()).isEqualTo(Resolvers.BAD_LIMIT);
        assertThat(add("directory_lookup", "name", "email", 61).message()).isEqualTo(Resolvers.BAD_LIMIT);
        assertThat(rows).isEmpty();

        SetupReviewService.Review made = add("directory_lookup", " name ", "team.lead", null);
        assertThat(made.status()).isEqualTo(SetupReviewService.Status.DONE);
        assertThat(rows).singleElement().satisfies(r -> {
            assertThat(r.getNameInput()).isEqualTo("name");
            assertThat(r.getAnswerField()).isEqualTo("team.lead");
            assertThat(r.getPerMinute()).isEqualTo(Resolvers.DEFAULT_PER_MINUTE);
            assertThat(r.getServerName()).isEqualTo("tools");
            assertThat(r.getToolName()).isEqualTo("directory_lookup");
            assertThat(r.getCreatedBy()).isEqualTo("admin-a");
        });
        assertThat(add("directory_lookup", "name", "email", 5).status()).isEqualTo(SetupReviewService.Status.CONFLICT);
        assertThat(add("directory_lookup", "name", "email", 5).message()).isEqualTo(Resolvers.ALREADY);

        for (int i = 0; i < Resolvers.MOST - 1; i++) {
            CapabilityDescriptor other = CapabilityDescriptor.builder().publicName("tools_dir" + i)
                    .originalName("dir" + i).serverConfigName("tools").type(CapabilityDescriptor.CapabilityType.TOOL)
                    .inputSchema(INPUT).outputSchema(OUTPUT).build();
            tools.add(other);
            when(labels.inForce(TENANT, "tools", "dir" + i)).thenReturn(Optional.of(new ToolLabel(CapabilityType.TOOL,
                    "dir" + i, ToolEffect.READ, null, false, null, null, null, false, "d")));
            assertThat(add("dir" + i, "name", "email", 5).status()).isEqualTo(SetupReviewService.Status.DONE);
        }
        CapabilityDescriptor sixth = CapabilityDescriptor.builder().publicName("tools_dir9").originalName("dir9")
                .serverConfigName("tools").type(CapabilityDescriptor.CapabilityType.TOOL).inputSchema(INPUT)
                .outputSchema(OUTPUT).build();
        tools.add(sixth);
        when(labels.inForce(TENANT, "tools", "dir9")).thenReturn(Optional.of(new ToolLabel(CapabilityType.TOOL,
                "dir9", ToolEffect.READ, null, false, null, null, null, false, "d")));
        assertThat(add("dir9", "name", "email", 5).message()).isEqualTo(Resolvers.TOO_MANY);
    }

    @Test
    @DisplayName("the list offers the connected reviewed reads with a text input and a text field, and says whether "
            + "each tool set up can run now and how many runs it used this minute; a removed one stops being used but "
            + "stays on record, and only its own tenant can remove it")
    void listAndRemove() {
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> offered = (List<Map<String, Object>>) resolvers.list(TENANT, NOW).body()
                .get("candidates");
        assertThat(offered).singleElement().satisfies(c -> {
            assertThat(c).containsEntry("owner", "tools").containsEntry("tool", "directory_lookup")
                    .containsEntry("publicName", TOOL);
            assertThat(c.get("inputs")).isEqualTo(List.of("name"));
            assertThat(c.get("fields")).isEqualTo(List.of("name", "email", "team.lead"));
        });
        add("directory_lookup", "name", "email", 2);
        assertThat((List<?>) resolvers.list(TENANT, NOW).body().get("candidates")).as("set up already").isEmpty();
        assertThat(resolvers.nameInput(TENANT, "Tools", "directory_lookup")).contains("name");
        assertThat(resolvers.nameInput(TENANT, "tools", "other_tool")).isEmpty();
        assertThat(resolvers.nameInput("other-tenant", "tools", "directory_lookup")).isEmpty();
        UUID id = rows.get(0).getId();
        @SuppressWarnings("unchecked")
        Map<String, Object> first = ((List<Map<String, Object>>) resolvers.list(TENANT, NOW).body()
                .get("resolvers")).get(0);
        assertThat(first).containsEntry("tool", TOOL).containsEntry("state", "Ready")
                .containsEntry("usedLastMinute", 0).containsEntry("perMinute", 2);
        reads(ToolEffect.WRITE);
        @SuppressWarnings("unchecked")
        Map<String, Object> notReady = ((List<Map<String, Object>>) resolvers.list(TENANT, NOW).body()
                .get("resolvers")).get(0);
        assertThat((String) notReady.get("state")).startsWith("Not used");

        assertThat(resolvers.remove("other-tenant", id, "admin-b", NOW).status())
                .isEqualTo(SetupReviewService.Status.NOT_FOUND);
        assertThat(resolvers.remove(TENANT, UUID.randomUUID(), "admin-b", NOW).status())
                .isEqualTo(SetupReviewService.Status.NOT_FOUND);
        assertThat(resolvers.remove(TENANT, id, "admin-b", NOW).status()).isEqualTo(SetupReviewService.Status.DONE);
        assertThat(rows.get(0).getRemovedBy()).isEqualTo("admin-b");
        assertThat(rows.get(0).getRemovedAt()).isNotNull();
        assertThat((List<?>) resolvers.list(TENANT, NOW).body().get("resolvers")).isEmpty();
        assertThat(resolvers.nameInput(TENANT, "tools", "directory_lookup")).as("removed").isEmpty();
        assertThat(resolvers.remove(TENANT, id, "admin-b", NOW).status())
                .as("removed once").isEqualTo(SetupReviewService.Status.NOT_FOUND);
    }

    @Test
    @DisplayName("a name finds the one address the tool's answer gives, the gateway running the tool itself with "
            + "the name tidied; an answer outside its declared shape, with no address, a list, an error, or 'me' "
            + "finds nothing")
    void resolves() {
        add("directory_lookup", "name", "email", 30);
        Optional<Resolvers.Found> found = resolvers.resolve(TENANT, "  the   finance team ", KINDS, "corr-1");
        assertThat(found).contains(new Resolvers.Found("finance@example.com", TOOL));
        ArgumentCaptor<JsonNode> args = ArgumentCaptor.forClass(JsonNode.class);
        verify(mcp).callToolResult(eq("corr-1"), eq("tools"), eq("directory_lookup"), args.capture(), any(), any());
        assertThat(args.getValue().toString()).isEqualTo("{\"name\":\"the finance team\"}");

        when(shapes.verdict(any(), anyBoolean(), any())).thenReturn(ResultConformanceChecker.Outcome.NOT_CONFORMING);
        assertThat(resolvers.resolve(TENANT, "finance", KINDS, "c")).as("outside its shape").isEmpty();
        when(shapes.verdict(any(), anyBoolean(), any())).thenReturn(ResultConformanceChecker.Outcome.CONFORMING);
        answers(Map.of("name", "Finance team"));
        assertThat(resolvers.resolve(TENANT, "finance", KINDS, "c")).as("no address").isEmpty();
        answers(Map.of("email", "not an address"));
        assertThat(resolvers.resolve(TENANT, "finance", KINDS, "c")).isEmpty();
        answers(Map.of("email", "me"));
        assertThat(resolvers.resolve(TENANT, "finance", KINDS, "c")).as("the person themself").isEmpty();
        when(mcp.callToolResult(any(), any(), any(), any(), any(), any())).thenReturn(new McpSchema.CallToolResult(
                List.of(new McpSchema.TextContent("down")), true, null, null));
        assertThat(resolvers.resolve(TENANT, "finance", KINDS, "c")).as("an error").isEmpty();
        when(mcp.callToolResult(any(), any(), any(), any(), any(), any())).thenThrow(new IllegalStateException("x"));
        assertThat(resolvers.resolve(TENANT, "finance", KINDS, "c")).as("never throws").isEmpty();

        assertThat(resolvers.resolve(TENANT, " ", KINDS, "c")).isEmpty();
        assertThat(resolvers.resolve(null, "finance", KINDS, "c")).isEmpty();
        assertThat(resolvers.resolve(TENANT, "finance", DoorKinds.NONE, "c")).as("no address kind").isEmpty();
        assertThat(Resolvers.address(Map.of("team", Map.of("lead", "lead@example.com")), "team.lead", KINDS))
                .isEqualTo("lead@example.com");
        assertThat(Resolvers.address(Map.of("members", List.of("a@example.com")), "members[]", KINDS)).isNull();
        assertThat(Resolvers.address(Map.of("email", List.of("a@example.com")), "email", KINDS)).isNull();
    }

    @Test
    @DisplayName("a tool runs no more than its limit a minute, and not at all while its label isn't in force or says "
            + "it doesn't read, or once removed")
    void limitedAndReviewed() {
        add("directory_lookup", "name", "email", 1);
        assertThat(resolvers.resolve(TENANT, "finance", KINDS, "c")).isPresent();
        assertThat(resolvers.resolve(TENANT, "finance", KINDS, "c")).as("over its limit").isEmpty();
        verify(mcp, times(1)).callToolResult(any(), any(), any(), any(), any(), any());
        assertThat(resolvers.take(UUID.randomUUID(), 1, NOW)).isTrue();
        UUID id = UUID.randomUUID();
        assertThat(resolvers.take(id, 2, NOW)).isTrue();
        assertThat(resolvers.take(id, 2, NOW.plusSeconds(10))).isTrue();
        assertThat(resolvers.take(id, 2, NOW.plusSeconds(20))).isFalse();
        assertThat(resolvers.take(id, 2, NOW.plusSeconds(61))).as("a minute on").isTrue();

        rows.get(0).setPerMinute(60);
        reads(ToolEffect.SEND);
        assertThat(resolvers.resolve(TENANT, "finance", KINDS, "c")).isEmpty();
        reads(null);
        assertThat(resolvers.resolve(TENANT, "finance", KINDS, "c")).isEmpty();
        verify(mcp, times(1)).callToolResult(any(), any(), any(), any(), any(), any());
        reads(ToolEffect.READ);
        resolvers.remove(TENANT, rows.get(0).getId(), "admin-b", NOW);
        assertThat(resolvers.resolve(TENANT, "finance", KINDS, "c")).isEmpty();
        verify(mcp, never()).callToolResult(any(), eq("other"), any(), any(), any(), any());
        verify(mcp, times(1)).callToolResult(any(), any(), any(), any(), any(), any());
    }
}
