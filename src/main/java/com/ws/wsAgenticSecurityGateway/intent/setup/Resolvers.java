package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.model.CapabilityDescriptor;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.service.CapabilityRegistryService;
import com.ws.wsAgenticSecurityGateway.intent.kind.DoorKinds;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolEffect;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolLabel;
import com.ws.wsAgenticSecurityGateway.intent.service.ToolLabelCatalog;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.service.McpClientService;
import io.modelcontextprotocol.spec.McpSchema;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Lazy;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Build order step 98: the tenant's directory tools, which find a send's recipient from a name the person wrote ("send
 * it to the finance team"). An admin sets a reviewed read tool up as one: the input that takes the name, the field of
 * its answer that gives the address, and how many times a minute the gateway may run it. The gateway runs it itself,
 * once per request, while the person's message is read: only while the tool's label is in force and says it reads,
 * within its limit, and with each run recorded like any call the gateway makes. A name finds a recipient only when the
 * answer matches the shape the tool declares and its field holds exactly one address; anything else finds nothing,
 * and the send then asks the person as before. What it finds is sealed into the request as the recipient the person
 * named, in the place of the name in their words, so the person sees it before any send.
 *
 * <p>The admin who sets a tool up as the directory says its address field is the system of record for names, so it
 * needs no mark of its own; the tool's reviewed label still has to be in force for it to run.</p>
 */
@Slf4j
@Service
public class Resolvers {

    /** The most directory tools one tenant may set up, tried oldest first. */
    static final int MOST = 5;
    /** The most runs a minute one directory tool may be given. */
    static final int MOST_PER_MINUTE = 60;
    static final int DEFAULT_PER_MINUTE = 10;
    /** The most tools offered to set up, inputs or fields listed for one, and levels of an answer looked into. */
    static final int MOST_CANDIDATES = 50;
    static final int MOST_PATHS = 30;
    static final int MOST_DEPTH = 3;

    static final String NO_TOOL = "Choose a connected tool to find recipients with.";
    static final String NOT_A_READ = "Only a tool whose reviewed label says it reads can find recipients. Review its "
            + "label first.";
    static final String NO_NAME_INPUT = "Choose the tool's input that takes the name: one of its text inputs.";
    static final String NO_FIELD = "Choose the field of the tool's answer that gives the address: a text field of the "
            + "answer it declares, outside any list.";
    static final String BAD_LIMIT = "Give how many times a minute it may run, from 1 to 60.";
    static final String TOO_MANY = "This tenant already has the most directory tools it may set up (5). Remove one "
            + "first.";
    static final String ALREADY = "This tool is already set up to find recipients.";
    static final String NO_SUCH = "There is no such directory tool.";

    private final IntentResolverRepository rows;
    private final CapabilityRegistryService registry;
    private final ObjectMapper json;
    private volatile ToolLabelCatalog labels;
    private volatile McpClientService mcp;
    private volatile ResultConformanceChecker shapes;
    /** Each directory tool's runs in the last minute, on this gateway copy. */
    private final Map<UUID, Deque<Instant>> runs = new ConcurrentHashMap<>();

    public Resolvers(IntentResolverRepository rows, CapabilityRegistryService registry, ObjectMapper json) {
        this.rows = rows;
        this.registry = registry;
        this.json = json;
    }

    @Autowired(required = false)
    public void setLabels(@Lazy ToolLabelCatalog labels) {
        this.labels = labels;
    }

    @Autowired(required = false)
    public void setMcp(@Lazy McpClientService mcp) {
        this.mcp = mcp;
    }

    @Autowired(required = false)
    public void setShapes(ResultConformanceChecker shapes) {
        this.shapes = shapes;
    }

    /** A recipient a directory tool found for a name: the address, and the tool that found it. */
    public record Found(String address, String tool) {
    }

    // ── For admins ──────────────────────────────────────────────────────────────

    /**
     * The tenant's directory tools, each with whether it can run now and its runs in the last minute, and the connected
     * tools that could be one: a reviewed read with a text input and a text field in its declared answer.
     */
    public SetupReviewService.Review list(String tenant, Instant now) {
        List<Map<String, Object>> out = new ArrayList<>();
        List<IntentResolverEntity> set = rows.findByWsTenantNameAndRemovedAtIsNullOrderByCreatedAtAsc(tenant);
        for (IntentResolverEntity r : set) {
            out.add(view(tenant, r, now));
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("resolvers", out);
        body.put("candidates", candidates(tenant, set));
        body.put("most", MOST);
        body.put("mostPerMinute", MOST_PER_MINUTE);
        body.put("defaultPerMinute", DEFAULT_PER_MINUTE);
        return SetupReviewService.Review.done(body);
    }

    /** The connected tools that could find recipients and aren't set up yet, by server and tool, up to so many. */
    private List<Map<String, Object>> candidates(String tenant, List<IntentResolverEntity> set) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (CapabilityDescriptor d : registry.getToolDescriptors()) {
            if (out.size() >= MOST_CANDIDATES) {
                break;
            }
            if (d == null || d.getServerConfigName() == null || d.getOriginalName() == null
                    || set.stream().anyMatch(r -> r.getServerName().equals(d.getServerConfigName())
                    && r.getToolName().equals(d.getOriginalName())) || !reads(tenant, d)) {
                continue;
            }
            List<String> inputs = textInputs(d.getInputSchema());
            List<String> fields = textFields(d.getOutputSchema());
            if (inputs.isEmpty() || fields.isEmpty()) {
                continue;
            }
            Map<String, Object> c = new LinkedHashMap<>();
            c.put("owner", d.getServerConfigName());
            c.put("tool", d.getOriginalName());
            c.put("publicName", d.getPublicName());
            c.put("inputs", inputs);
            c.put("fields", fields);
            out.add(c);
        }
        return out;
    }

    /**
     * Sets a reviewed read tool up as a directory tool, by its server and the name its server gives it, after checking
     * what the admin chose fits the tool now.
     */
    public SetupReviewService.Review add(String tenant, String owner, String toolName, String nameInput,
                                         String answerField, Integer perMinute, String actor, Instant now) {
        CapabilityDescriptor d = tool(owner, toolName);
        if (d == null) {
            return SetupReviewService.Review.refused(SetupReviewService.Status.NEEDS_INPUT, NO_TOOL);
        }
        if (!reads(tenant, d)) {
            return SetupReviewService.Review.refused(SetupReviewService.Status.NEEDS_INPUT, NOT_A_READ);
        }
        String input = nameInput == null ? null : nameInput.strip();
        if (input == null || !textInput(d.getInputSchema(), input)) {
            return SetupReviewService.Review.refused(SetupReviewService.Status.NEEDS_INPUT, NO_NAME_INPUT);
        }
        String field = answerField == null ? null : answerField.strip();
        if (field == null || !textField(d.getOutputSchema(), field)) {
            return SetupReviewService.Review.refused(SetupReviewService.Status.NEEDS_INPUT, NO_FIELD);
        }
        int limit = perMinute == null ? DEFAULT_PER_MINUTE : perMinute;
        if (limit < 1 || limit > MOST_PER_MINUTE) {
            return SetupReviewService.Review.refused(SetupReviewService.Status.NEEDS_INPUT, BAD_LIMIT);
        }
        List<IntentResolverEntity> now0 = rows.findByWsTenantNameAndRemovedAtIsNullOrderByCreatedAtAsc(tenant);
        if (now0.stream().anyMatch(r -> r.getServerName().equals(d.getServerConfigName())
                && r.getToolName().equals(d.getOriginalName()))) {
            return SetupReviewService.Review.refused(SetupReviewService.Status.CONFLICT, ALREADY);
        }
        if (now0.size() >= MOST) {
            return SetupReviewService.Review.refused(SetupReviewService.Status.CONFLICT, TOO_MANY);
        }
        IntentResolverEntity r = IntentResolverEntity.builder().id(UUID.randomUUID()).wsTenantName(tenant)
                .publicName(d.getPublicName()).serverName(d.getServerConfigName()).toolName(d.getOriginalName())
                .nameInput(input).answerField(field).perMinute(limit).createdBy(actor == null ? "admin" : actor)
                .createdAt(utc(now)).build();
        rows.save(r);
        log.info("Intent setup: '{}' set '{}' up to find recipients by name (input '{}', field '{}', {} a minute)",
                r.getCreatedBy(), r.getPublicName(), input, field, limit);
        return SetupReviewService.Review.done(Map.of("resolver", view(tenant, r, now)));
    }

    /** Stops a directory tool being used; it stays on record with who removed it. */
    public SetupReviewService.Review remove(String tenant, UUID id, String actor, Instant now) {
        Optional<IntentResolverEntity> found = id == null ? Optional.empty() : rows.findById(id);
        if (found.isEmpty() || !found.get().getWsTenantName().equals(tenant) || found.get().getRemovedAt() != null) {
            return SetupReviewService.Review.refused(SetupReviewService.Status.NOT_FOUND, NO_SUCH);
        }
        IntentResolverEntity r = found.get();
        r.setRemovedAt(utc(now));
        r.setRemovedBy(actor == null ? "admin" : actor);
        rows.save(r);
        runs.remove(r.getId());
        log.info("Intent setup: '{}' stopped '{}' finding recipients", r.getRemovedBy(), r.getPublicName());
        return SetupReviewService.Review.done(Map.of("removed", r.getId().toString()));
    }

    private Map<String, Object> view(String tenant, IntentResolverEntity r, Instant now) {
        Map<String, Object> v = new LinkedHashMap<>();
        v.put("id", r.getId().toString());
        v.put("tool", r.getPublicName());
        v.put("server", r.getServerName());
        v.put("nameInput", r.getNameInput());
        v.put("answerField", r.getAnswerField());
        v.put("perMinute", r.getPerMinute());
        v.put("usedLastMinute", used(r.getId(), now));
        v.put("state", state(tenant, r));
        v.put("setUpBy", r.getCreatedBy());
        v.put("setUpAt", r.getCreatedAt().toInstant(ZoneOffset.UTC).toString());
        return v;
    }

    /** Whether the tool can run now, in an admin's words. */
    private String state(String tenant, IntentResolverEntity r) {
        CapabilityDescriptor d = registered(r);
        if (d == null) {
            return "The tool isn't connected now";
        }
        if (!reads(tenant, d)) {
            return "Not used: the tool's reviewed label isn't in force, or doesn't say it reads";
        }
        if (!textField(d.getOutputSchema(), r.getAnswerField())) {
            return "Not used: the tool's answer no longer has this field";
        }
        return "Ready";
    }

    // ── For the gateway ─────────────────────────────────────────────────────────

    /**
     * The recipient the tenant's directory tools find for a name the person wrote, trying each in force, oldest first.
     * Empty when none can run, every one is at its limit, or none finds exactly one address of the kind. Never throws.
     */
    public Optional<Found> resolve(String tenant, String name, DoorKinds kinds, String correlationId) {
        String asked = name == null ? null : name.strip().replaceAll("\\s+", " ");
        if (tenant == null || asked == null || asked.isEmpty() || kinds == null
                || kinds.of(DoorKinds.RECIPIENT).isEmpty()) {
            return Optional.empty();
        }
        try {
            for (IntentResolverEntity r : rows.findByWsTenantNameAndRemovedAtIsNullOrderByCreatedAtAsc(tenant)) {
                Optional<Found> found = runOne(tenant, r, asked, kinds, correlationId);
                if (found.isPresent()) {
                    return found;
                }
            }
        } catch (RuntimeException e) {
            log.warn("[{}] Intent: the directory tools couldn't be used ({}); the name finds no recipient",
                    correlationId, e.getClass().getSimpleName());
        }
        return Optional.empty();
    }

    /**
     * The input a directory tool the tenant set up takes the name in, for the server's own tool name; empty when the
     * tool is none of the tenant's directory tools, or they couldn't be read. Never throws.
     */
    public Optional<String> nameInput(String tenant, String server, String toolName) {
        if (tenant == null || server == null || toolName == null) {
            return Optional.empty();
        }
        try {
            for (IntentResolverEntity r : rows.findByWsTenantNameAndRemovedAtIsNullOrderByCreatedAtAsc(tenant)) {
                if (server.equalsIgnoreCase(r.getServerName()) && toolName.equals(r.getToolName())) {
                    return Optional.ofNullable(r.getNameInput());
                }
            }
        } catch (RuntimeException e) {
            log.warn("Intent: the directory tools couldn't be read ({}); the step is checked as any other read",
                    e.getClass().getSimpleName());
        }
        return Optional.empty();
    }

    private Optional<Found> runOne(String tenant, IntentResolverEntity r, String name, DoorKinds kinds,
                                   String correlationId) {
        CapabilityDescriptor d = registered(r);
        McpClientService client = mcp;
        if (d == null || client == null || !reads(tenant, d) || !textField(d.getOutputSchema(), r.getAnswerField())) {
            log.info("[{}] Intent: directory tool '{}' can't run now; skipped", correlationId, r.getPublicName());
            return Optional.empty();
        }
        if (!take(r.getId(), r.getPerMinute(), Instant.now())) {
            log.warn("[{}] Intent: directory tool '{}' reached its {} runs a minute; skipped", correlationId,
                    r.getPublicName(), r.getPerMinute());
            return Optional.empty();
        }
        ObjectNode args = json.createObjectNode();
        args.put(r.getNameInput(), name);
        McpSchema.CallToolResult answer = client.callToolResult(correlationId, r.getServerName(), r.getToolName(),
                args, LocalDateTime.now(), null);
        Object part = answer == null ? null : answer.structuredContent();
        if (answer == null || Boolean.TRUE.equals(answer.isError()) || !(part instanceof Map<?, ?> raw)) {
            log.info("[{}] Intent: directory tool '{}' found nothing for the name", correlationId, r.getPublicName());
            return Optional.empty();
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> structured = (Map<String, Object>) raw;
        ResultConformanceChecker s = shapes;
        if (s == null || s.verdict(d.getOutputSchema(), false, structured)
                != ResultConformanceChecker.Outcome.CONFORMING) {
            log.warn("[{}] Intent: directory tool '{}' answered outside the shape it declares; not used",
                    correlationId, r.getPublicName());
            return Optional.empty();
        }
        String address = address(structured, r.getAnswerField(), kinds);
        if (address == null) {
            log.info("[{}] Intent: directory tool '{}' gave no one address for the name", correlationId,
                    r.getPublicName());
            return Optional.empty();
        }
        log.info("[{}] Intent: directory tool '{}' found the recipient for a name the person wrote", correlationId,
                r.getPublicName());
        return Optional.of(new Found(address, r.getPublicName()));
    }

    /** The one address of the kind the answer's field holds, as written; null for none, a list, or anything else. */
    static String address(Map<String, Object> answer, String field, DoorKinds kinds) {
        Object node = answer;
        for (String seg : field.split("\\.")) {
            if (!(node instanceof Map<?, ?> map) || seg.endsWith("[]")) {
                return null;
            }
            node = map.get(seg);
        }
        if (!(node instanceof String text)) {
            return null;
        }
        String v = text.strip();
        return !v.isEmpty() && kinds.valid(DoorKinds.RECIPIENT, v) && !kinds.isSelf(DoorKinds.RECIPIENT, v) ? v : null;
    }

    /** Takes one run of the tool's limit for the last minute; false when it has none left. */
    boolean take(UUID id, int perMinute, Instant now) {
        Deque<Instant> q = runs.computeIfAbsent(id, k -> new ArrayDeque<>());
        synchronized (q) {
            Instant since = now.minusSeconds(60);
            while (!q.isEmpty() && !q.peekFirst().isAfter(since)) {
                q.pollFirst();
            }
            if (q.size() >= perMinute) {
                return false;
            }
            q.addLast(now);
            return true;
        }
    }

    private int used(UUID id, Instant now) {
        Deque<Instant> q = runs.get(id);
        if (q == null) {
            return 0;
        }
        synchronized (q) {
            Instant since = now.minusSeconds(60);
            return (int) q.stream().filter(t -> t.isAfter(since)).count();
        }
    }

    private boolean reads(String tenant, CapabilityDescriptor d) {
        ToolLabelCatalog l = labels;
        Optional<ToolLabel> label = l == null ? Optional.empty()
                : l.inForce(tenant, d.getServerConfigName(), d.getOriginalName());
        return label.isPresent() && label.get().effect() == ToolEffect.READ;
    }

    private CapabilityDescriptor tool(String owner, String toolName) {
        if (owner == null || owner.isBlank() || toolName == null || toolName.isBlank()) {
            return null;
        }
        for (CapabilityDescriptor d : registry.getCapabilitiesByServer(owner.strip())) {
            if (d.getType() == CapabilityDescriptor.CapabilityType.TOOL
                    && toolName.strip().equals(d.getOriginalName())) {
                return d;
            }
        }
        return null;
    }

    private CapabilityDescriptor registered(IntentResolverEntity r) {
        for (CapabilityDescriptor d : registry.getCapabilitiesByServer(r.getServerName())) {
            if (d.getType() == CapabilityDescriptor.CapabilityType.TOOL
                    && r.getToolName().equals(d.getOriginalName())) {
                return d;
            }
        }
        return null;
    }

    /** The tool's inputs that take text, in the order its input shape lists them. */
    List<String> textInputs(String inputSchema) {
        List<String> out = new ArrayList<>();
        node(inputSchema).path("properties").fields().forEachRemaining(e -> {
            if (out.size() < MOST_PATHS && e.getValue().isObject() && "string".equals(e.getValue().path("type")
                    .asText(""))) {
                out.add(e.getKey());
            }
        });
        return out;
    }

    /** The text fields of the tool's declared answer outside any list, by path, a few levels deep. */
    List<String> textFields(String outputSchema) {
        List<String> out = new ArrayList<>();
        collect(node(outputSchema), "", 0, out);
        return out;
    }

    private static void collect(JsonNode schema, String prefix, int depth, List<String> out) {
        if (depth > MOST_DEPTH) {
            return;
        }
        schema.path("properties").fields().forEachRemaining(e -> {
            if (out.size() >= MOST_PATHS || !e.getValue().isObject() || e.getKey().contains(".")
                    || e.getKey().contains("[")) {
                return;
            }
            String path = prefix.isEmpty() ? e.getKey() : prefix + "." + e.getKey();
            String type = e.getValue().path("type").asText("");
            if ("string".equals(type)) {
                out.add(path);
            } else if ("object".equals(type)) {
                collect(e.getValue(), path, depth + 1, out);
            }
        });
    }

    /** Whether an input of the tool's input shape takes text. */
    boolean textInput(String inputSchema, String input) {
        JsonNode p = node(inputSchema).path("properties").path(input);
        return p.isObject() && "string".equals(p.path("type").asText(""));
    }

    /** Whether a field path of the tool's answer shape, outside any list, holds text. */
    boolean textField(String outputSchema, String path) {
        if (path == null || path.isBlank() || path.contains("[]")) {
            return false;
        }
        JsonNode n = node(outputSchema);
        for (String seg : path.split("\\.")) {
            n = n.path("properties").path(seg);
            if (!n.isObject()) {
                return false;
            }
        }
        return "string".equals(n.path("type").asText(""));
    }

    private JsonNode node(String schema) {
        if (schema == null || schema.isBlank()) {
            return json.createObjectNode();
        }
        try {
            return json.readTree(schema);
        } catch (Exception e) {
            return json.createObjectNode();
        }
    }

    private static LocalDateTime utc(Instant t) {
        return LocalDateTime.ofInstant(t, ZoneOffset.UTC);
    }
}
