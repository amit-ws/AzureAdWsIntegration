package com.ws.wsAgenticSecurityGateway.intent.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.ToolListingChangedEvent;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.model.CapabilityDescriptor;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.Pins;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredLabel;
import com.ws.wsAgenticSecurityGateway.intent.setup.DefinitionChange;
import com.ws.wsAgenticSecurityGateway.intent.setup.IntentCapabilityDefinitionEntity;
import com.ws.wsAgenticSecurityGateway.intent.setup.IntentCapabilityDefinitionRepository;
import com.ws.wsAgenticSecurityGateway.intent.setup.IntentCapabilityResultCheckEntity;
import com.ws.wsAgenticSecurityGateway.intent.setup.IntentCapabilityResultCheckRepository;
import com.ws.wsAgenticSecurityGateway.intent.setup.IntentCapabilitySnapshotEntity;
import com.ws.wsAgenticSecurityGateway.intent.setup.IntentCapabilitySnapshotRepository;
import com.ws.wsAgenticSecurityGateway.intent.setup.SetupGate;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.capability.entity.McpServerEntity;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.capability.repository.McpServerRepository;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.inbound.ToolListing;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * What agents are shown for each tool (engine plan, build order step 41): a tool an admin reviewed is shown with the
 * wording that was approved for it, whatever its server declares now, so a server can't change what agents read
 * without an admin seeing it first (basis: MCP-Scan pins tool descriptions against rug pulls; an updated browser
 * extension keeps its old permissions until the new ones are accepted).
 *
 * <ul>
 *   <li><b>Never reviewed where it is now:</b> as it declares itself, without a title or output shape, as before.
 *       Such a tool counts as unknown anyway (a change and a send).</li>
 *   <li><b>Reviewed:</b> the description, and the wording inside its input shape, of the version its label was
 *       approved for. Wording the approved version doesn't have (a new input's description) is left out, never shown
 *       unreviewed. The input shape itself is the one it declares now: a tool whose inputs changed counts as unknown
 *       until approved again, so nothing runs on the new inputs unreviewed; one that only gained optional inputs keeps
 *       its label (build order step 83), and a call that uses a new input asks the person first.</li>
 *   <li><b>Title:</b> only while its label decides (unchanged, changed in wording only, or only gained optional
 *       inputs), and the approved one.</li>
 *   <li><b>Output shape:</b> only while its label decides, when the shape it declares now is the approved one (wording
 *       aside), and every answer of this version checked so far matched it, at least one: the library turns an answer
 *       without a matching structured part into an error once a shape is listed.</li>
 *   <li><b>Can't be read:</b> a reviewed tool whose approved wording can't be read is shown without any wording, and
 *       its listing is worked out again a minute later.</li>
 * </ul>
 */
@Slf4j
@Component
public class ApprovedWording implements ToolListing {

    /** At most one warning a minute about listings that couldn't be worked out. */
    private static final long WARN_EVERY_MS = 60_000;

    private final ToolLabelCatalog catalog;
    private final McpServerRepository servers;
    private final IntentCapabilitySnapshotRepository snapshots;
    private final IntentCapabilityDefinitionRepository definitions;
    private final IntentCapabilityResultCheckRepository checks;
    private final SetupGate gate;

    /** Approved definitions by snapshot row and pin: a pin's definition never changes, so it is read once. */
    private final Map<String, String> approvedTexts = new ConcurrentHashMap<>();
    private final AtomicBoolean retry = new AtomicBoolean();
    private final AtomicLong lastWarn = new AtomicLong();

    private ApplicationEventPublisher events;

    public ApprovedWording(ToolLabelCatalog catalog, McpServerRepository servers,
                           IntentCapabilitySnapshotRepository snapshots,
                           IntentCapabilityDefinitionRepository definitions,
                           IntentCapabilityResultCheckRepository checks, SetupGate gate) {
        this.catalog = catalog;
        this.servers = servers;
        this.snapshots = snapshots;
        this.definitions = definitions;
        this.checks = checks;
        this.gate = gate;
    }

    @Autowired(required = false)
    public void setEvents(ApplicationEventPublisher events) {
        this.events = events;
    }

    @Override
    public View view(CapabilityDescriptor d) {
        View plain = ToolListing.plain(d);
        if (d == null || d.getType() != CapabilityDescriptor.CapabilityType.TOOL
                || !"MCP".equalsIgnoreCase(d.getProtocol()) || d.getServerConfigName() == null
                || d.getOriginalName() == null || gate == null || !gate.isOpen()) {
            return plain;
        }
        String owner = d.getServerConfigName();
        String key = d.getOriginalName();
        try {
            String tenant = servers.findByServerConfigName(owner).map(McpServerEntity::getWsTenantName).orElse(null);
            if (tenant == null || tenant.isBlank()) {
                return plain;
            }
            Optional<StoredLabel> deciding = catalog.findByKey(tenant, CapabilityType.TOOL, owner, key);
            StoredLabel label = deciding.isPresent() ? deciding.get()
                    : catalog.changedByKey(tenant, CapabilityType.TOOL, owner, key).orElse(null);
            if (label == null) {
                return plain; // never reviewed where it is now: as it declares itself, as before
            }
            IntentCapabilitySnapshotEntity row = row(tenant, owner, key);
            JsonNode approved = row == null ? null : approvedDefinition(row, label.pin());
            if (approved == null) {
                return withheld(d, null);
            }
            return reviewed(d, approved, deciding.isPresent(), outputShapeChecked(tenant, owner, row));
        } catch (RuntimeException e) {
            return withheld(d, e);
        }
    }

    /**
     * A reviewed tool as agents are shown it: the approved description, the input shape it declares now with the
     * approved wording, and its approved title and output shape where they may be shown.
     *
     * @param decides whether its label decides steps (unchanged, changed in wording only, or only gained optional
     *                inputs)
     * @param checked whether every answer of the version declared now matched its output shape, at least one
     */
    static View reviewed(CapabilityDescriptor d, JsonNode approved, boolean decides, boolean checked) {
        String description = text(approved.get("description"));
        String input = d.getInputSchema() == null ? null
                : json(DefinitionChange.overlaySchema(DefinitionChange.object(d.getInputSchema()),
                approved.get("inputSchema")), d.getInputSchema());
        String title = decides ? text(approved.get("title")) : null;
        String output = null;
        JsonNode declaredOut = DefinitionChange.object(d.getOutputSchema());
        JsonNode approvedOut = approved.get("outputSchema");
        if (decides && checked && declaredOut != null && approvedOut != null && approvedOut.isObject()
                && DefinitionChange.stripSchema(declaredOut).equals(DefinitionChange.stripSchema(approvedOut))) {
            output = json(DefinitionChange.overlaySchema(declaredOut, approvedOut), null);
        }
        return new View(title, description, input, output);
    }

    /**
     * A reviewed tool whose approved wording can't be read: no wording at all (never what its server declares now,
     * which nobody approved), worked out again a minute later.
     */
    private View withheld(CapabilityDescriptor d, RuntimeException e) {
        retry.set(true);
        long now = System.currentTimeMillis();
        long last = lastWarn.get();
        if (now - last >= WARN_EVERY_MS && lastWarn.compareAndSet(last, now)) {
            log.warn("The approved wording of '{}' couldn't be read{}; it is listed without a description until it "
                    + "can be", d.getPublicName(), e == null ? "" : " (" + e.getClass().getSimpleName() + ")");
        }
        JsonNode input = DefinitionChange.object(d.getInputSchema());
        return new View(null, null, input == null ? null : json(DefinitionChange.stripSchema(input), null), null);
    }

    /** Works the listings out again when one couldn't be read; quiet otherwise. */
    @Scheduled(fixedDelayString = "${ws.gateway.intent.listing-retry-ms:60000}", initialDelay = 60_000)
    public void retryWithheld() {
        if (retry.getAndSet(false) && events != null) {
            events.publishEvent(new ToolListingChangedEvent("approved wording read again", null));
        }
    }

    /** The tool's row in the tenant's record of what the server declares. */
    private IntentCapabilitySnapshotEntity row(String tenant, String owner, String key) {
        String keyS256 = Pins.s256(key);
        for (IntentCapabilitySnapshotEntity r : snapshots.findByWsTenantNameAndProtocolAndOwnerName(tenant, "MCP",
                owner)) {
            if ("TOOL".equals(r.getKind()) && keyS256.equals(r.getUpstreamKeyS256())) {
                return r;
            }
        }
        return null;
    }

    /** The definition of the version a label was approved for, or null when it isn't kept. */
    private JsonNode approvedDefinition(IntentCapabilitySnapshotEntity row, String pin) {
        if (pin == null) {
            return null;
        }
        String cacheKey = row.getId() + "|" + pin;
        String text = approvedTexts.get(cacheKey);
        if (text == null) {
            for (IntentCapabilityDefinitionEntity d : definitions.findBySnapshotIdOrderByFirstSeenAtAsc(row.getId())) {
                if (pin.equals(d.getPin()) && d.getDefinitionText() != null) {
                    text = d.getDefinitionText();
                }
            }
            if (text == null) {
                return null;
            }
            approvedTexts.put(cacheKey, text);
        }
        return DefinitionChange.object(text);
    }

    /**
     * Whether every answer of the version declared now (the row's pin) matched its output shape, at least one: no
     * answer without a structured part, none that didn't match, none that couldn't be checked.
     */
    private boolean outputShapeChecked(String tenant, String owner, IntentCapabilitySnapshotEntity row) {
        if (row.getPin() == null) {
            return false;
        }
        for (IntentCapabilityResultCheckEntity c : checks.findByWsTenantNameAndProtocolAndOwnerName(tenant, "MCP",
                owner)) {
            if (row.getUpstreamKeyS256().equals(c.getUpstreamKeyS256()) && row.getPin().equals(c.getPin())) {
                return c.allMatched();
            }
        }
        return false;
    }

    private static String text(JsonNode n) {
        return n != null && n.isTextual() ? n.asText() : null;
    }

    private static String json(JsonNode n, String fallback) {
        return n == null ? fallback : n.toString();
    }
}
